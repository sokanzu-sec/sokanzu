"""sync: a run fails unless every account and cluster was read, and nothing is uploaded or imported from a run
that read too little."""

import http.server
import io
import json
import subprocess
import threading
from pathlib import Path

import pytest

from sokanzu import facts, sync

ADD_FACTS_AND_PATHS = sync.add_facts_and_paths

DUMP_BUCKET, STRIX_BUCKET = "sokanzu-example-dumps", "strix-results"
# strix_handoff.product_kinds per product: a hint, a checked product without one, one with no pod in the map.
STRIX_KINDS = {
    "storefront-api": {"imds"},
    "checkout-graphql": set(),
    "partner-portal": None,
}
HUB, WORKLOAD = "111111111111", "222222222222"


CLUSTER = "example-production"
COMPLETE = {
    f"{HUB} EC2 instances": 20,
    f"{HUB} IAM policy statements": 400,
    f"{WORKLOAD} EC2 instances": 60,
    f"{WORKLOAD} IAM policy statements": 900,
    f"{CLUSTER} pods": 300,
    f"{CLUSTER} nodes": 30,
}
LABELS = {
    "EC2Instance": "EC2 instances",
    "AWSPolicyStatement": "IAM policy statements",
    "KubernetesPod": "pods",
    "KubernetesNode": "nodes",
}


def all_synced(tag):
    return [(HUB, True, tag), (WORKLOAD, True, tag)]


class FakeWriter:
    """The writer Neo4j as sync() sees it: AWSAccount nodes, built from the tag Cartography ran with, and
    the number of nodes each Cartography module loaded under its tag."""

    def __init__(self, nodes, counts):
        self.nodes = nodes
        self.counts = counts
        self.tags = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def session(self):
        return self

    def execute_query(self, query, parameters_):
        if "target" in parameters_:
            label = next(label for label in LABELS if f"(n:{label})" in query)
            module = "kubernetes" if label.startswith("Kubernetes") else "aws"
            loaded = parameters_["update_tag"] == self.tags[module]
            name = f"{parameters_['target']} {LABELS[label]}"
            return [{"count": self.counts[name] if loaded else 0}], None, None
        rows = [
            {"id": account_id, "inscope": inscope, "lastupdated": lastupdated}
            for account_id, inscope, lastupdated in self.nodes(self.tags["aws"])
            if account_id in parameters_["ids"]
        ]
        return rows, None, None


class FakeS3:
    """The dump bucket and the Strix results bucket, each {key: bytes}, and the ContentType given per key."""

    def __init__(self):
        self.buckets = {DUMP_BUCKET: {}, STRIX_BUCKET: {}}
        self.content_types = {}

    def get_paginator(self, _):
        return self

    def paginate(self, Bucket, Prefix):
        keys = [key for key in self.buckets[Bucket] if key.startswith(Prefix)]
        return [{"Contents": [{"Key": key} for key in keys]}] if keys else [{}]

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.buckets[Bucket][Key])}

    def put_object(self, Bucket, Key, Body):
        self.buckets[Bucket][Key] = Body

    def upload_file(self, local, bucket, key, ExtraArgs=None):
        self.buckets[bucket][key] = Path(local).read_bytes()
        self.content_types[key] = (ExtraArgs or {}).get("ContentType")


class FakeIam:
    """One account's IAM: iam:ListRoles, one role per page."""

    def __init__(self, roles):
        self.roles = roles

    def client(self, _):
        return self

    def get_paginator(self, _):
        return self

    def paginate(self):
        return [{"Roles": [role]} for role in self.roles]


@pytest.fixture
def s3(monkeypatch):
    s3 = FakeS3()
    monkeypatch.setenv("DUMP_BUCKET", DUMP_BUCKET)
    monkeypatch.setattr(sync.boto3, "client", lambda service, region_name: s3)
    return s3


@pytest.fixture
def bucket(s3):
    return s3.buckets[DUMP_BUCKET]


@pytest.fixture
def fake_map(tmp_path, monkeypatch, bucket):
    """The hub and workload accounts, and the given clusters, against a fake Cartography and writer."""

    def install(nodes, clusters="# none\n", counts=COMPLETE, roles=None):
        (tmp_path / "accounts.txt").write_text(f"{HUB}  # hub\n{WORKLOAD}  # workload\n")
        (tmp_path / "clusters.txt").write_text(clusters)
        for name, value in {
            "ACCOUNTS_FILE": str(tmp_path / "accounts.txt"),
            "CLUSTERS_FILE": str(tmp_path / "clusters.txt"),
            "AWS_ROLE_ARN": f"arn:aws:iam::{HUB}:role/sokanzu-sync",
            "AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
            "EXTERNAL_ID": "example-external-id",
            "AWS_CONFIG_FILE": str(tmp_path / "aws-config"),
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(sync, "AWS_CONFIG", tmp_path / "aws-config")
        monkeypatch.setattr(sync, "wait_for_neo4j", lambda: None)

        writer = FakeWriter(nodes, counts)

        def cartography(args, extra_env=None):
            module = args[args.index("--selected-modules") + 1]
            writer.tags[module] = int(args[args.index("--update-tag") + 1])

        monkeypatch.setattr(sync, "cartography", cartography)
        monkeypatch.setattr(sync.neo4j.GraphDatabase, "driver", lambda uri, auth: writer)
        monkeypatch.setattr(
            sync.boto3,
            "Session",
            lambda profile_name: FakeIam((roles or {}).get(profile_name, [])),
        )
        # Step 2 (facts and named queries) has its own tests; here it only must not run on a partial map.
        step_2_calls = []
        monkeypatch.setattr(sync, "add_facts_and_paths", lambda *args: step_2_calls.append(args))
        return step_2_calls

    return install


@pytest.fixture
def run_sync(fake_map):
    def run(nodes):
        fake_map(nodes)
        sync.sync()

    return run


@pytest.fixture
def cluster_api(tmp_path):
    """A Kubernetes API that answers every request with one status and body; returns its kubeconfig."""
    servers = []

    def serve(status, body):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        kubeconfig = tmp_path / "kubeconfig"
        kubeconfig.write_text(
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "clusters": [{"name": "c", "cluster": {"server": url}}],
                    "users": [{"name": "u", "user": {}}],
                    "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}],
                    "current-context": "c",
                }
            )
        )
        return kubeconfig

    yield serve
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def run_main(fake_map, cluster_api, tmp_path, monkeypatch):
    """One whole run over both accounts and one cluster; returns the exit code and whether it imported."""
    products = tmp_path / "strix-products.txt"
    products.write_text("".join(f"{name} https://{name}.staging.example.com/graphql\n" for name in STRIX_KINDS))
    monkeypatch.setenv("STRIX_PRODUCTS_FILE", str(products))
    monkeypatch.setenv("STRIX_RESULTS_BUCKET", STRIX_BUCKET)

    monkeypatch.setenv("DEFECTDOJO_URL", "http://dojo")

    def run(
        counts=COMPLETE,
        nodeclass_status=404,
        import_error=None,
        token="t0ken",
        attach=lambda *_: 0,
    ):
        imports = []

        def reimport(*_):
            if import_error:
                raise import_error
            imports.append(True)
            return {"test": 42}

        monkeypatch.setenv("DEFECTDOJO_API_TOKEN", token)

        fake_map(all_synced, clusters=f"{CLUSTER} {WORKLOAD}\n", counts=counts)
        kubeconfig = cluster_api(nodeclass_status, {})
        monkeypatch.setattr(sync, "write_kubeconfig", lambda name, account_id: (kubeconfig, name))
        monkeypatch.setattr(sync, "HANDOFF", tmp_path)
        monkeypatch.setattr(sync, "add_facts_and_paths", ADD_FACTS_AND_PATHS)
        for name in ("add_assume_facts", "add_nodeclass_facts", "add_condition_facts"):
            monkeypatch.setattr(facts, name, lambda *_: 0)
        monkeypatch.setattr(sync.paths, "run_queries", lambda *_: [])
        monkeypatch.setattr(
            sync.strix_handoff,
            "product_kinds",
            lambda _, product, *__: STRIX_KINDS[product],
        )
        for name in ("dumped", "neo4j.dump"):
            (tmp_path / name).touch()
        monkeypatch.setattr(sync, "restart_reader", lambda: None)
        monkeypatch.setattr(sync.defectdojo_output, "reimport", reimport)
        monkeypatch.setattr(sync.defectdojo_output, "attach_pictures", attach)
        return sync.main(), bool(imports)

    return run


def prefixes(bucket):
    return sorted(key.split("/")[0] for key in bucket)


def test_every_account_synced_by_this_run_passes(run_sync):
    run_sync(lambda tag: [(HUB, True, tag), (WORKLOAD, True, tag)])


def test_an_account_cartography_skipped_fails_the_run(run_sync):
    with pytest.raises(RuntimeError, match=WORKLOAD):
        run_sync(lambda tag: [(HUB, True, tag)])


def test_a_stub_node_from_another_accounts_trust_does_not_count(run_sync):
    with pytest.raises(RuntimeError, match=WORKLOAD):
        run_sync(lambda tag: [(HUB, True, tag), (WORKLOAD, None, tag)])


def test_a_node_left_by_an_earlier_run_does_not_count(run_sync):
    with pytest.raises(RuntimeError, match=HUB):
        run_sync(lambda tag: [(HUB, True, tag - 86400), (WORKLOAD, True, tag)])


def test_a_trust_naming_a_role_of_an_account_synced_later_gives_an_edge(fake_map):
    target = f"arn:aws:iam::{HUB}:role/target"
    workload = f"arn:aws:iam::{WORKLOAD}:role/workload"
    trust_policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": workload},
                "Action": "sts:AssumeRole",
            }
        ]
    }
    step_2_calls = fake_map(
        all_synced,
        roles={f"account-{HUB}": [{"Arn": target, "AssumeRolePolicyDocument": trust_policy}]},
    )
    sync.sync()
    [(_, trusts)] = step_2_calls

    written = []

    class Session:
        """The writer after Cartography: the workload's grant, and no trust link to it."""

        def run(self, query, edges=None):
            if edges is not None:
                written.extend(edges)
                return self
            return [self] if query == facts.STATEMENTS else []

        def data(self):
            return {
                "principal": workload,
                "statement": "s1",
                "effect": "Allow",
                "conditions": None,
                "actions": ["sts:AssumeRole"],
                "not_actions": None,
                "resources": [target],
                "not_resources": None,
            }

        def execute_write(self, work):
            work(self)

        def consume(self):
            pass

    assert facts.add_assume_facts(Session(), trusts) == 1
    [edge] = written
    assert (edge["principal"], edge["role"]) == (workload, target)
    assert (edge["via"], edge["has_condition"]) == ("direct-trust", False)


@pytest.fixture
def cartography_package(tmp_path, monkeypatch):
    """A stand-in Cartography that, like 0.145.0, needs a Principal in every trust policy statement.

    Its CLI passes the roles through the IAM transform and prints the principals and its arguments; `--fail` makes it
    exit 1. Returns the package's permission mapping file.
    """

    def install(roles):
        package = tmp_path / "cartography"
        (package / "intel" / "aws").mkdir(parents=True)
        (package / "data").mkdir()
        mapping = package / "data" / "permission_relationships.yaml"
        mapping.touch()
        for directory in (package, package / "intel", package / "intel" / "aws"):
            (directory / "__init__.py").touch()
        (package / "intel" / "aws" / "iam.py").write_text(
            "def transform_role_trust_policies(roles, current_aws_account_id):\n"
            "    return {r['Arn']: [s['Principal'] for s in r['AssumeRolePolicyDocument']['Statement']]\n"
            "            for r in roles}\n"
            "def sync(roles):\n"
            "    return transform_role_trust_policies(roles, '1')\n"
        )
        (package / "cli.py").write_text(
            "import json, sys\n"
            "from cartography.intel.aws import iam\n"
            "def main(argv):\n"
            f"    principals = iam.sync(json.loads({json.dumps(roles)!r}))\n"
            "    print(json.dumps({'principals': principals, 'argv': argv}))\n"
            "    sys.exit(1 if '--fail' in argv else 0)\n"
        )
        monkeypatch.setenv("PYTHONPATH", str(tmp_path))
        return mapping

    return install


def test_cartography_survives_a_trust_policy_with_notprincipal(cartography_package, capfd):
    allow = {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
    deny = {"Effect": "Deny", "NotPrincipal": "*", "Action": "sts:AssumeRole"}
    cartography_package(
        [
            {"Arn": "mixed", "AssumeRolePolicyDocument": {"Statement": [deny, allow]}},
            {"Arn": "only", "AssumeRolePolicyDocument": {"Statement": deny}},
        ]
    )
    sync.cartography([])
    assert json.loads(capfd.readouterr().out)["principals"] == {"mixed": ["*"], "only": []}


def test_a_failed_cartography_run_raises(cartography_package):
    cartography_package([])
    with pytest.raises(subprocess.CalledProcessError):
        sync.cartography(["--fail"])


def test_cartography_gets_its_packaged_permission_mapping(cartography_package, capfd):
    """Its default is relative to the working directory: not found there, it skips the CAN_READ, ... edges."""
    mapping = cartography_package([])
    sync.cartography(["--selected-modules", "aws"])
    argv = json.loads(capfd.readouterr().out)["argv"]
    assert argv[argv.index("--permission-relationships-file") + 1] == str(mapping)
    assert argv[-2:] == ["--selected-modules", "aws"]


def test_a_missing_permission_mapping_fails_the_run(cartography_package, capfd):
    cartography_package([]).unlink()
    with pytest.raises(subprocess.CalledProcessError):
        sync.cartography([])
    output = capfd.readouterr()
    assert output.out == ""  # Cartography never started
    assert "permission_relationships.yaml" in output.err


def test_nodeclasses_are_listed(cluster_api):
    nodeclass = {"metadata": {"name": "default"}}
    assert sync.list_ec2nodeclasses(cluster_api(200, {"items": [nodeclass]})) == [nodeclass]


def test_a_cluster_without_karpenter_has_no_nodeclasses(cluster_api):
    assert sync.list_ec2nodeclasses(cluster_api(404, {})) == []


def test_unreadable_nodeclasses_fail_the_run_before_upload_and_import(run_main, bucket, tmp_path):
    assert run_main(nodeclass_status=403) == (1, False)
    assert bucket == {}
    assert (tmp_path / "failed").exists()
    assert not (tmp_path / "synced").exists()


def test_a_first_complete_run_uploads_imports_and_stores_its_counts(run_main, bucket):
    assert run_main() == (0, True)
    assert prefixes(bucket) == ["counts", "dumps", "paths"]
    stored = next(body for key, body in bucket.items() if key.startswith("counts/"))
    assert json.loads(stored) == COMPLETE


@pytest.mark.parametrize("name", COMPLETE)
def test_a_first_run_with_a_zero_count_fails(run_main, bucket, caplog, name):
    assert run_main({**COMPLETE, name: 0}) == (1, False)
    assert bucket == {}
    assert f"{name}: 0" in caplog.text


@pytest.mark.parametrize("name", COMPLETE)
@pytest.mark.parametrize("lost_all", [True, False])
def test_a_count_far_below_the_last_successful_run_fails(run_main, bucket, caplog, name, lost_all):
    bucket["counts/20261220T203000Z.json"] = json.dumps(COMPLETE).encode()
    count = 0 if lost_all else COMPLETE[name] // 2 - 1
    assert run_main({**COMPLETE, name: count}) == (1, False)
    assert prefixes(bucket) == ["counts"]
    assert f"{name}: {count} (last successful run: {COMPLETE[name]})" in caplog.text


def test_a_drop_of_half_passes(run_main, bucket):
    bucket["counts/20261220T203000Z.json"] = json.dumps(COMPLETE).encode()
    halved = {name: count // 2 for name, count in COMPLETE.items()}
    assert run_main(halved) == (0, True)


def test_the_newest_counts_are_the_baseline(run_main, bucket):
    tenfold = {name: count * 10 for name, count in COMPLETE.items()}
    bucket["counts/20261220T203000Z.json"] = json.dumps(COMPLETE).encode()
    bucket["counts/20261219T203000Z.json"] = json.dumps(tenfold).encode()
    assert run_main() == (0, True)


def test_a_new_cluster_without_a_baseline_passes(run_main, bucket):
    accounts_only = {k: v for k, v in COMPLETE.items() if CLUSTER not in k}
    bucket["counts/20261220T203000Z.json"] = json.dumps(accounts_only).encode()
    assert run_main() == (0, True)


def test_a_failed_import_leaves_the_baseline(run_main, bucket):
    with pytest.raises(OSError):
        run_main(import_error=OSError("DefectDojo is down"))
    assert prefixes(bucket) == ["dumps", "paths"]


def test_every_strix_product_gets_its_hints_file(run_main, s3, caplog):
    caplog.set_level("INFO")
    assert run_main() == (0, True)
    hints = s3.buckets[STRIX_BUCKET]
    assert set(hints) == {f"hypotheses/{product}.md" for product in STRIX_KINDS}
    assert {s3.content_types[key] for key in hints} == {"text/markdown"}
    assert {key for key, body in hints.items() if body} == {"hypotheses/storefront-api.md"}
    assert "checkout-graphql: none" in caplog.text
    [warning] = [r for r in caplog.records if r.levelname == "WARNING"]
    assert warning.getMessage() == "strix hints: partner-portal: not in the map"


def test_a_missing_products_file_setting_fails_the_run_before_upload(run_main, bucket, monkeypatch):
    monkeypatch.delenv("STRIX_PRODUCTS_FILE")
    assert run_main() == (1, False)
    assert bucket == {}


def test_a_missing_strix_bucket_setting_fails_the_run_before_upload(run_main, bucket, monkeypatch, caplog):
    monkeypatch.delenv("STRIX_RESULTS_BUCKET")
    assert run_main() == (1, False)
    assert bucket == {}
    assert "both STRIX_PRODUCTS_FILE and STRIX_RESULTS_BUCKET" in caplog.text


def test_without_the_strix_settings_the_hints_are_skipped(run_main, s3, monkeypatch, caplog):
    caplog.set_level("INFO")
    monkeypatch.delenv("STRIX_PRODUCTS_FILE")
    monkeypatch.delenv("STRIX_RESULTS_BUCKET")
    assert run_main() == (0, True)
    assert s3.buckets[STRIX_BUCKET] == {}
    assert prefixes(s3.buckets[DUMP_BUCKET]) == ["counts", "dumps", "paths"]
    assert "strix hints: not configured" in caplog.text


def test_the_strix_cluster_suffix_can_be_set(run_main, monkeypatch):
    suffixes = []
    monkeypatch.setenv("STRIX_CLUSTER_SUFFIX", "-prod")
    real = sync.strix_handoff.write_hypotheses

    def write(session, products, directory, suffix):
        suffixes.append(suffix)
        return real(session, products, directory, suffix)

    monkeypatch.setattr(sync.strix_handoff, "write_hypotheses", write)
    assert run_main() == (0, True)
    assert suffixes == ["-prod"]


def test_pictures_go_to_the_reimported_test_after_the_hints_and_counts(run_main, s3):
    seen = []

    def attach(*args):
        seen.append((args, prefixes(s3.buckets[DUMP_BUCKET])))
        assert len(s3.buckets[STRIX_BUCKET]) == len(STRIX_KINDS)
        return 1

    assert run_main(attach=attach) == (0, True)
    assert seen == [(([], 42, "http://dojo", "t0ken"), ["counts", "dumps", "paths"])]


def test_a_failed_picture_fails_the_run_but_not_the_hints_or_counts(run_main, s3):
    def attach(*_):
        raise OSError("media volume full")

    with pytest.raises(OSError, match="media volume full"):
        run_main(attach=attach)
    assert prefixes(s3.buckets[DUMP_BUCKET]) == ["counts", "dumps", "paths"]
    assert len(s3.buckets[STRIX_BUCKET]) == len(STRIX_KINDS)


def test_without_a_token_the_import_and_pictures_are_skipped(run_main, bucket):
    def attach(*_):
        raise AssertionError("no token, no pictures")

    assert run_main(token="", attach=attach) == (0, False)
    assert prefixes(bucket) == ["counts", "dumps", "paths"]
