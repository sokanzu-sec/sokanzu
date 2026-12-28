"""The daily map: Cartography -> the pod-local Neo4j writer -> a dump in S3 -> the read-only reader.

Runs in the Sōkanzu image (Cartography plus this package), next to the `writer` container (writer.sh) of the same
pod. The two talk through files in HANDOFF_DIR: this module writes `synced` (or `failed`), the writer stops Neo4j,
dumps the database and writes `dumped`. Design: docs/architecture.md, docs/decisions/0003-neo4j-community-ce-2.md.

  1. AWS: one Cartography run over every account in ACCOUNTS_FILE, each through that account's read role
     (READ_ROLE_NAME, assumed from this pod's web-identity role, with EXTERNAL_ID). The run fails unless every one of
     those accounts is in the graph as synced by this run.
  2. Kubernetes: one Cartography run per cluster in CLUSTERS_FILE, as the same role of the cluster's account, which
     has a read-only EKS access entry (docs/integration.md).
  3. Paths: add the facts Cartography lacks (facts.py; roles listed per account, EC2NodeClasses per cluster), run
     every named query (paths.py) into HANDOFF_DIR/paths.json and, when the Strix hand-off is configured, write each
     product's hints (strix_handoff.py) into HANDOFF_DIR/hypotheses/.
  4. Upload the dump as dumps/<UTC time>.dump and the rows as paths/<UTC time>.json, then delete the reader pod so
     it loads the new dump.
  5. Import the path rows into DefectDojo (defectdojo_output.py), upload the Strix hints as hypotheses/<product>.md
     to the Strix results bucket, then store this run's counts as counts/<UTC time>.json, so the newest one is the
     last successful run (steps 1-5).
  6. Attach each finding's path picture when it is new (path_picture.py). Last, so a failure here fails the Job but
     holds back neither the hints nor the counts.

Cartography logs many read errors and still exits 0, so before step 3 the run counts what it read (EC2 instances and
IAM policy statements per account, pods and nodes per cluster) and fails when a count is zero or less than half of
the last successful run's (the completeness guard, docs/decisions/0005-completeness-guard.md).

Any failure in steps 1-3 stops the run before the upload: the reader keeps serving the last complete map. A failed
import, hint upload (step 5) or picture upload (step 6) fails the Job after the new map is live.

`python -m sokanzu token <cluster name> <profile>` is the kubeconfig exec plugin: it prints an EKS token.
`python -m sokanzu cartography <args>` is the Cartography CLI with run_cartography's workarounds.
"""

import base64
import datetime
import importlib.resources
import json
import logging
import os
import pathlib
import subprocess
import sys
import time

import boto3
import neo4j
from kubernetes import client as k8s_client
from kubernetes import config as k8s_config

from sokanzu import defectdojo_output, facts, paths, strix_handoff

log = logging.getLogger("sokanzu-sync")

HANDOFF = pathlib.Path(os.environ.get("HANDOFF_DIR", "/handoff"))
NEO4J_URI = "bolt://127.0.0.1:7687"
REGION = os.environ.get("AWS_REGION", "us-east-1")
# The role each mapped account trusts this pod's role to assume (docs/integration.md, "Read role").
READ_ROLE_NAME = os.environ.get("READ_ROLE_NAME", "sokanzu-read")
WORK = pathlib.Path(os.environ.get("HOME", "/tmp"))
AWS_CONFIG = WORK / "aws-config"

ACCOUNT_COUNTS = {
    "EC2 instances": """
MATCH (:AWSAccount {id: $target})-[:RESOURCE]->(n:EC2Instance)
WHERE n.lastupdated = $update_tag
RETURN count(DISTINCT n) AS count
""",
    "IAM policy statements": """
MATCH (:AWSAccount {id: $target})-[:RESOURCE]->(:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(n:AWSPolicyStatement)
WHERE n.lastupdated = $update_tag
RETURN count(DISTINCT n) AS count
""",
}
CLUSTER_COUNTS = {
    "pods": """
MATCH (:KubernetesCluster {name: $target})-[:RESOURCE]->(n:KubernetesPod)
WHERE n.lastupdated = $update_tag
RETURN count(DISTINCT n) AS count
""",
    "nodes": """
MATCH (:KubernetesCluster {name: $target})-[:RESOURCE]->(n:KubernetesNode)
WHERE n.lastupdated = $update_tag
RETURN count(DISTINCT n) AS count
""",
}


def read_table(path: str) -> list[list[str]]:
    """Lines of whitespace-separated fields; `#` starts a comment."""
    rows = []
    for line in pathlib.Path(path).read_text().splitlines():
        fields = line.split("#", 1)[0].split()
        if fields:
            rows.append(fields)
    return rows


def profile_name(account_id: str) -> str:
    return f"account-{account_id}"


def write_aws_config(account_ids: list[str]) -> None:
    """`default` is this pod's web-identity role; one profile per account chains into READ_ROLE_NAME.

    Cartography's --aws-sync-all-profiles skips the profile named `default`, so the hub itself is never
    synced as an account.
    """
    lines = [
        "[default]",
        f"region = {REGION}",
        f"role_arn = {os.environ['AWS_ROLE_ARN']}",
        f"web_identity_token_file = {os.environ['AWS_WEB_IDENTITY_TOKEN_FILE']}",
        "",
    ]
    for account_id in account_ids:
        lines += [
            f"[profile {profile_name(account_id)}]",
            f"region = {REGION}",
            f"role_arn = arn:aws:iam::{account_id}:role/{READ_ROLE_NAME}",
            f"external_id = {os.environ['EXTERNAL_ID']}",
            "source_profile = default",
            "role_session_name = sokanzu-map",
            "",
        ]
    AWS_CONFIG.write_text("\n".join(lines))
    # For this process too (describe_cluster, the upload), not only for the Cartography subprocesses.
    os.environ["AWS_CONFIG_FILE"] = str(AWS_CONFIG)


def eks_token(cluster_name: str, profile: str) -> dict:
    """An ExecCredential for EKS, as `aws eks get-token` builds it (a presigned GetCallerIdentity)."""
    session = boto3.Session(profile_name=profile)
    sts = session.client("sts", region_name=REGION, endpoint_url=f"https://sts.{REGION}.amazonaws.com")

    def add_cluster_header(request, **_):
        request.headers["x-k8s-aws-id"] = cluster_name

    sts.meta.events.register("before-sign.sts.GetCallerIdentity", add_cluster_header)
    url = sts.generate_presigned_url("get_caller_identity", Params={}, ExpiresIn=60, HttpMethod="GET")
    token = "k8s-aws-v1." + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    # EKS accepts a token for 15 minutes; ask for a new one after 14.
    expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=14)
    return {
        "kind": "ExecCredential",
        "apiVersion": "client.authentication.k8s.io/v1beta1",
        "status": {
            "token": token,
            "expirationTimestamp": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    }


def write_kubeconfig(cluster_name: str, account_id: str) -> tuple[pathlib.Path, str]:
    """One context, named by the cluster ARN, which Cartography's EKS module parses for the region."""
    profile = profile_name(account_id)
    eks = boto3.Session(profile_name=profile).client("eks", region_name=REGION)
    cluster = eks.describe_cluster(name=cluster_name)["cluster"]
    arn = cluster["arn"]
    kubeconfig = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [
            {
                "name": arn,
                "cluster": {
                    "server": cluster["endpoint"],
                    "certificate-authority-data": cluster["certificateAuthority"]["data"],
                },
            }
        ],
        "users": [
            {
                "name": arn,
                "user": {
                    "exec": {
                        "apiVersion": "client.authentication.k8s.io/v1beta1",
                        "command": sys.executable,
                        "args": ["-m", "sokanzu", "token", cluster_name, profile],
                        "env": [{"name": "AWS_CONFIG_FILE", "value": str(AWS_CONFIG)}],
                        "interactiveMode": "Never",
                    }
                },
            }
        ],
        "contexts": [{"name": arn, "context": {"cluster": arn, "user": arn}}],
        "current-context": arn,
    }
    path = WORK / f"kubeconfig-{cluster_name}"
    path.write_text(json.dumps(kubeconfig))
    return path, arn


def list_roles(account_id: str) -> list[dict]:
    """The account's IAM roles with their trust policies (iam:ListRoles, which Cartography calls too)."""
    iam = boto3.Session(profile_name=profile_name(account_id)).client("iam")
    return [role for page in iam.get_paginator("list_roles").paginate() for role in page["Roles"]]


def list_ec2nodeclasses(kubeconfig: pathlib.Path) -> list[dict]:
    """The cluster's Karpenter EC2NodeClass objects; none where Karpenter's CRD is not installed."""
    api = k8s_client.CustomObjectsApi(k8s_config.new_client_from_config(str(kubeconfig)))
    try:
        return api.list_cluster_custom_object("karpenter.k8s.aws", "v1", "ec2nodeclasses")["items"]
    except k8s_client.ApiException as error:
        if error.status == 404:
            return []
        raise


def with_named_principals(role: dict) -> dict:
    """The role with only the trust policy statements that have a Principal (not NotPrincipal)."""
    policy = role["AssumeRolePolicyDocument"]
    statements = [s for s in facts.as_list(policy["Statement"]) if "Principal" in s]
    return {**role, "AssumeRolePolicyDocument": {**policy, "Statement": statements}}


def permission_relationships_file() -> str:
    """Cartography's own list of the permission edges to draw (CAN_READ, CAN_WRITE, ...), from the installed package."""
    path = importlib.resources.files("cartography") / "data" / "permission_relationships.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"Cartography's permission mapping is not at {path}: no permission edge would be drawn")
    return str(path)


def run_cartography(args: list[str]) -> None:
    """The Cartography CLI, in this process; it exits with Cartography's code.

    Cartography looks for its permission mapping under the working directory and, when it is not there, only logs a
    warning and draws no permission edge, so it gets the packaged file's path (before args, so that args can override).

    Cartography (0.145.0) raises KeyError on a trust policy statement with NotPrincipal, which would fail the whole
    run, so its transform gets the roles without those statements. facts.role_trusts reads them from list_roles.
    """
    from cartography import cli
    from cartography.intel.aws import iam

    transform = iam.transform_role_trust_policies
    iam.transform_role_trust_policies = lambda roles, account_id: transform(
        [with_named_principals(role) for role in roles], account_id
    )
    sys.exit(cli.main(["--permission-relationships-file", permission_relationships_file(), *args]))


def cartography(args: list[str], extra_env: dict[str, str] | None = None) -> None:
    command = [sys.executable, "-m", "sokanzu", "cartography"]
    command += ["--neo4j-uri", NEO4J_URI, *args]
    log.info("running: %s", " ".join(command))
    env = {**os.environ, **(extra_env or {})}
    subprocess.run(command, env=env, check=True)


def unmapped_accounts(driver, account_ids: list[str], update_tag: int) -> list[str]:
    """Accounts this run did not sync: no AWSAccount node with inscope = true and this run's tag.

    inscope tells a synced account from the stub AWSAccount nodes Cartography writes, with the same
    tag, for accounts named in another account's trusts.
    """
    records, _, _ = driver.execute_query(
        "MATCH (a:AWSAccount) WHERE a.id IN $ids RETURN a.id AS id, a.inscope AS inscope, a.lastupdated AS lastupdated",
        parameters_={"ids": account_ids},
    )
    synced = {record["id"] for record in records if record["inscope"] is True and record["lastupdated"] == update_tag}
    return [account_id for account_id in account_ids if account_id not in synced]


def read_counts(driver, account_ids: list[str], cluster_arns: list[str], update_tag: int) -> dict[str, int]:
    """How much this run read, per mapped account and cluster: {"<target> <what>": count}."""
    counts = {}
    for targets, queries in (
        (account_ids, ACCOUNT_COUNTS),
        (cluster_arns, CLUSTER_COUNTS),
    ):
        for target in targets:
            for what, query in queries.items():
                records, _, _ = driver.execute_query(query, parameters_={"target": target, "update_tag": update_tag})
                counts[f"{target} {what}"] = records[0]["count"]
    return counts


def last_counts() -> dict[str, int]:
    """The counts of the last successful run (the newest counts/<UTC time>.json); empty before the first one."""
    bucket = os.environ["DUMP_BUCKET"]
    s3 = boto3.client("s3", region_name=REGION)
    keys = [
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="counts/")
        for item in page.get("Contents", [])
    ]
    if not keys:
        return {}
    return json.loads(s3.get_object(Bucket=bucket, Key=max(keys))["Body"].read())


def incomplete_reads(counts: dict[str, int], baseline: dict[str, int]) -> list[str]:
    """The counts that are zero, or that lost more than half of the baseline (pure, for tests)."""
    return [
        f"{name}: {count} (last successful run: {baseline.get(name, 'none')})"
        for name, count in counts.items()
        if count == 0 or count * 2 < baseline.get(name, 0)
    ]


def wait_for_neo4j(timeout_s: int = 600) -> None:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            with neo4j.GraphDatabase.driver(NEO4J_URI, auth=None) as driver:
                driver.verify_connectivity()
            return
        except Exception as error:  # the writer is still starting
            if time.monotonic() > deadline:
                raise RuntimeError(f"Neo4j writer not reachable at {NEO4J_URI}") from error
            time.sleep(5)


def wait_for_file(path: pathlib.Path, timeout_s: int) -> None:
    deadline = time.monotonic() + timeout_s
    while not path.exists():
        if (HANDOFF / "writer-failed").exists():
            raise RuntimeError("the writer container failed (see its log)")
        if time.monotonic() > deadline:
            raise RuntimeError(f"timed out waiting for {path}")
        time.sleep(5)


def upload_dump(stamp: str) -> None:
    """dumps/<stamp>.dump for the reader and paths/<stamp>.json (the path rows) for the later steps."""
    bucket = os.environ["DUMP_BUCKET"]
    # The hub's own IRSA credentials (environment), not an account profile.
    s3 = boto3.client("s3", region_name=REGION)
    for local, key in (
        (HANDOFF / "neo4j.dump", f"dumps/{stamp}.dump"),
        (HANDOFF / "paths.json", f"paths/{stamp}.json"),
    ):
        log.info(
            "uploading %s (%d bytes) to s3://%s/%s",
            local,
            local.stat().st_size,
            bucket,
            key,
        )
        s3.upload_file(str(local), bucket, key)


def store_counts(stamp: str, counts: dict[str, int]) -> None:
    """counts/<stamp>.json: the next run's baseline, so written only once the import and the hints succeeded."""
    boto3.client("s3", region_name=REGION).put_object(
        Bucket=os.environ["DUMP_BUCKET"],
        Key=f"counts/{stamp}.json",
        Body=json.dumps(counts, indent=1).encode(),
    )


def restart_reader() -> None:
    """Delete the reader pod; its StatefulSet recreates it and the new pod loads the newest dump."""
    k8s_config.load_incluster_config()
    namespace = pathlib.Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace").read_text().strip()
    name = "neo4j-reader-0"
    try:
        k8s_client.CoreV1Api().delete_namespaced_pod(name, namespace)
        log.info("deleted pod %s/%s; it reloads from the new dump", namespace, name)
    except k8s_client.ApiException as error:
        if error.status != 404:
            raise
        log.info("no %s pod to restart", name)


def sync() -> dict[str, int]:
    """Steps 1-3; returns this run's counts (read_counts)."""
    strix_products()  # a half-configured Strix hand-off fails before Cartography runs
    account_ids = [row[0] for row in read_table(os.environ["ACCOUNTS_FILE"])]
    clusters = read_table(os.environ["CLUSTERS_FILE"])
    write_aws_config(account_ids)
    wait_for_neo4j()

    regions = os.environ.get("AWS_REGIONS", REGION)
    update_tag = int(time.time())
    cartography(
        [
            "--selected-modules",
            "aws",
            "--aws-sync-all-profiles",
            "--aws-regions",
            regions,
            "--update-tag",
            str(update_tag),
        ]
    )
    with neo4j.GraphDatabase.driver(NEO4J_URI, auth=None) as driver:
        missing = unmapped_accounts(driver, account_ids, update_tag)
    if missing:
        raise RuntimeError(f"Cartography did not map account(s) {', '.join(missing)}")

    nodeclasses = {}
    for cluster_name, account_id in ((row[0], row[1]) for row in clusters):
        kubeconfig, cluster_arn = write_kubeconfig(cluster_name, account_id)
        # The EKS part of the Kubernetes module reads access entries with boto3's default session.
        cartography(
            [
                "--selected-modules",
                "kubernetes",
                "--k8s-kubeconfig",
                str(kubeconfig),
                "--managed-kubernetes",
                "eks",
                "--update-tag",
                str(update_tag),
            ],
            extra_env={"AWS_PROFILE": profile_name(account_id)},
        )
        nodeclasses[cluster_arn] = list_ec2nodeclasses(kubeconfig)

    with neo4j.GraphDatabase.driver(NEO4J_URI, auth=None) as driver:
        counts = read_counts(driver, account_ids, list(nodeclasses), update_tag)
    incomplete = incomplete_reads(counts, last_counts())
    if incomplete:
        raise RuntimeError(f"incomplete read: {'; '.join(incomplete)}")

    roles = [role for account_id in account_ids for role in list_roles(account_id)]
    add_facts_and_paths(nodeclasses, facts.role_trusts(roles))
    return counts


def strix_products() -> list[str] | None:
    """The Strix products to write hints for (strix_handoff.py), or None when the hand-off is not configured.

    The hand-off needs both STRIX_PRODUCTS_FILE and STRIX_RESULTS_BUCKET; one without the other is a configuration
    error and fails the run before anything is uploaded.
    """
    products_file = os.environ.get("STRIX_PRODUCTS_FILE", "").strip()
    bucket = os.environ.get("STRIX_RESULTS_BUCKET", "").strip()
    if bool(products_file) != bool(bucket):
        raise RuntimeError("the Strix hand-off needs both STRIX_PRODUCTS_FILE and STRIX_RESULTS_BUCKET, or neither")
    return strix_handoff.read_products(products_file) if products_file else None


def analyze(
    session,
    nodeclasses: dict[str, list[dict]],
    trusts: list[dict],
    products: list[str] | None,
    hypotheses_dir: pathlib.Path,
) -> tuple[list[dict], dict[str, set[str] | None]]:
    """Step 3 on any graph that Cartography built: the facts it lacks (facts.py), every named query (paths.py) and,
    for the given Strix products, their hint files in hypotheses_dir (strix_handoff.py). Returns the rows and the
    kinds of hint per product. Also used by the local demo (demo/run_demo.py)."""
    log.info("facts: %d assume edges", facts.add_assume_facts(session, trusts))
    for cluster_arn, objects in nodeclasses.items():
        log.info(
            "facts: %d EC2NodeClasses in %s",
            facts.add_nodeclass_facts(session, cluster_arn, objects),
            cluster_arn,
        )
    log.info(
        "facts: %d edges rest on an unevaluated condition",
        facts.add_condition_facts(session),
    )
    rows = paths.run_queries(session, paths.load_queries())
    found = {}
    if products is not None:
        found = strix_handoff.write_hypotheses(
            session,
            products,
            hypotheses_dir,
            os.environ.get("STRIX_CLUSTER_SUFFIX", strix_handoff.CLUSTER_SUFFIX),
        )
    return rows, found


def add_facts_and_paths(nodeclasses: dict[str, list[dict]], trusts: list[dict]) -> None:
    """Step 3 on the writer (analyze), into HANDOFF_DIR: paths.json and, for the Strix hand-off, hypotheses/."""
    products = strix_products()
    with (
        neo4j.GraphDatabase.driver(NEO4J_URI, auth=None) as driver,
        driver.session() as session,
    ):
        rows, found = analyze(session, nodeclasses, trusts, products, HANDOFF / "hypotheses")
    if products is None:
        log.info("strix hints: not configured (STRIX_PRODUCTS_FILE, STRIX_RESULTS_BUCKET)")
    for product, kinds in sorted(found.items()):
        if kinds is None:
            log.warning("strix hints: %s: not in the map", product)
        else:
            log.info("strix hints: %s: %s", product, ", ".join(sorted(kinds)) or "none")
    for query in sorted({row["query"] for row in rows}):
        log.info("paths: %s: %d rows", query, sum(row["query"] == query for row in rows))
    (HANDOFF / "paths.json").write_text(json.dumps(rows, indent=1))


def main() -> int:
    """`python -m sokanzu sync`: one whole run, steps 1-6."""
    try:
        counts = sync()
    except Exception:
        log.exception("sync failed; the reader keeps the previous map")
        (HANDOFF / "failed").touch()
        return 1

    (HANDOFF / "synced").touch()
    wait_for_file(HANDOFF / "dumped", timeout_s=1800)
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    upload_dump(stamp)
    restart_reader()
    imported = import_paths()
    upload_hypotheses()
    store_counts(stamp, counts)
    if imported is not None:
        attach_pictures(imported["test"])
    log.info("done: %s", stamp)
    return 0


def upload_hypotheses() -> None:
    """Step 5: hypotheses/<product>.md for every Strix product to the Strix results bucket (strix_handoff.py).

    Every product's file is overwritten on every successful run, empty when it has no hint, so a stale hint never
    reaches Strix. Nothing to do when the hand-off is not configured.
    """
    bucket = os.environ.get("STRIX_RESULTS_BUCKET", "").strip()
    if not bucket:
        return
    s3 = boto3.client("s3", region_name=REGION)
    for local in sorted((HANDOFF / "hypotheses").glob("*.md")):
        s3.upload_file(
            str(local),
            bucket,
            f"hypotheses/{local.name}",
            ExtraArgs={"ContentType": "text/markdown"},
        )
        log.info(
            "strix hints: s3://%s/hypotheses/%s (%d bytes)",
            bucket,
            local.name,
            local.stat().st_size,
        )


def import_paths() -> dict | None:
    """Step 5: every row of this run to the DefectDojo product (defectdojo_output.py); returns DefectDojo's answer,
    or None when the import is skipped.

    Reached only when every query ran on a map that passed the completeness guard (incomplete_reads), so
    close_old_findings may close the paths this run no longer finds. A read that lost no more than half of a count
    passes the guard (docs/decisions/0005-completeness-guard.md, "Residual risk").
    Without a token the import is skipped and the rest of the run stands.
    """
    token = os.environ.get("DEFECTDOJO_API_TOKEN", "").strip()
    if not token:
        log.warning("DefectDojo import skipped: no DEFECTDOJO_API_TOKEN")
        return None
    rows = json.loads((HANDOFF / "paths.json").read_text())
    scan_date = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d")
    result = defectdojo_output.reimport(rows, scan_date, os.environ["DEFECTDOJO_URL"], token)
    log.info("DefectDojo: %d path(s) -> test %s", len(rows), result.get("test"))
    return result


def attach_pictures(test_id: int) -> None:
    """Step 6: each active finding's path picture, uploaded only when it is new to the finding."""
    uploads = defectdojo_output.attach_pictures(
        json.loads((HANDOFF / "paths.json").read_text()),
        test_id,
        os.environ["DEFECTDOJO_URL"],
        os.environ["DEFECTDOJO_API_TOKEN"].strip(),
    )
    log.info("DefectDojo: %d new path picture(s)", uploads)


if __name__ == "__main__":
    sys.exit(main())
