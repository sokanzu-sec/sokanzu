"""facts.assume_edges: which principals a trust and their own policy let in."""

import json

import pytest

from sokanzu import facts

ACCOUNT_A = "111111111111"
ACCOUNT_B = "222222222222"
ROOT_A = f"arn:aws:iam::{ACCOUNT_A}:root"
ROOT_B = f"arn:aws:iam::{ACCOUNT_B}:root"
CI = f"arn:aws:iam::{ACCOUNT_A}:role/ci"
OTHER = f"arn:aws:iam::{ACCOUNT_B}:role/other-account-role"
TARGET = f"arn:aws:iam::{ACCOUNT_B}:role/DeployAdminRole"


def statement(
    effect,
    actions=None,
    resources=None,
    principal=CI,
    sid="s1",
    not_actions=None,
    not_resources=None,
    condition=None,
):
    """`condition`: the statement's Condition block, stored by Cartography as a JSON list of one."""
    return {
        "principal": principal,
        "statement": sid,
        "effect": effect,
        "actions": actions,
        "not_actions": not_actions,
        "resources": resources,
        "not_resources": not_resources,
        "conditions": json.dumps([condition]) if condition is not None else None,
    }


def trust(role=TARGET, trusted=ROOT_A, conditions=None):
    """`conditions`: the Condition block of each trusting statement, as Cartography stores them."""
    return {
        "role": role,
        "trusted": trusted,
        "conditions": json.dumps(conditions) if conditions is not None else None,
    }


def edges_under_trust(*conditions):
    return facts.assume_edges(
        [statement("Allow", ["sts:AssumeRole"], ["*"])],
        [trust(conditions=list(conditions))],
    )


def test_grant_plus_root_trust_gives_an_edge():
    edges = facts.assume_edges([statement("Allow", ["sts:AssumeRole"], [TARGET])], [trust()])
    assert edges == [
        {
            "principal": CI,
            "role": TARGET,
            "via": "account-root-trust",
            "external_id": False,
            "statement": "s1",
            "has_condition": False,
            "condition_keys": [],
        }
    ]


def test_wildcard_actions_and_resources_match_like_iam():
    for actions, resource in [
        (["sts:*"], "arn:aws:iam::*:role/DeployAdminRole"),
        (["*"], "*"),
        (["STS:Assume*"], f"arn:aws:iam::{ACCOUNT_B}:role/Deploy*"),
    ]:
        edges = facts.assume_edges([statement("Allow", actions, [resource])], [trust()])
        assert [e["role"] for e in edges] == [TARGET], (actions, resource)


def test_resource_match_is_case_sensitive():
    resource = f"arn:aws:iam::{ACCOUNT_B}:role/deployadminrole"
    assert facts.assume_edges([statement("Allow", ["sts:AssumeRole"], [resource])], [trust()]) == []


def test_trust_of_another_account_root_lets_nobody_from_this_account_in():
    edges = facts.assume_edges([statement("Allow", ["sts:AssumeRole"], ["*"])], [trust(trusted=ROOT_B)])
    assert edges == []


def test_no_grant_no_edge():
    edges = facts.assume_edges([statement("Allow", ["s3:GetObject"], ["*"])], [trust()])
    assert edges == []


def test_deny_on_the_role_removes_the_edge():
    statements = [
        statement("Allow", ["sts:AssumeRole"], ["*"]),
        statement("Deny", ["sts:AssumeRole"], [TARGET], sid="s2"),
    ]
    assert facts.assume_edges(statements, [trust()]) == []


def test_deny_of_another_principal_does_not_apply():
    statements = [
        statement("Allow", ["sts:AssumeRole"], [TARGET]),
        statement("Deny", ["sts:AssumeRole"], [TARGET], principal=OTHER, sid="s2"),
    ]
    assert len(facts.assume_edges(statements, [trust()])) == 1


def test_a_role_never_gets_an_edge_to_itself():
    statements = [
        statement(
            "Allow",
            ["sts:AssumeRole"],
            ["*"],
            principal=TARGET.replace(ACCOUNT_B, ACCOUNT_A),
        )
    ]
    own = trust(role=TARGET.replace(ACCOUNT_B, ACCOUNT_A))
    assert facts.assume_edges(statements, [own]) == []


def test_principal_arn_condition_that_matches_keeps_an_unconditional_edge():
    for condition in [
        {"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_A}:role/c?"}},
        {"ArnEquals": {"aws:PrincipalArn": [OTHER, "arn:aws:iam::*:role/ci"]}},
        {"StringLike": {"aws:principalarn": f"arn:aws:iam::{ACCOUNT_A}:role/*"}},
        {"StringEquals": {"aws:PrincipalArn": [CI]}},
        {
            "ArnLike": {"aws:PrincipalArn": CI},
            "StringEquals": {"sts:ExternalId": "x"},
        },
    ]:
        [edge] = edges_under_trust(condition)
        assert (edge["has_condition"], edge["condition_keys"]) == (False, []), condition


def test_principal_arn_condition_that_does_not_match_gives_no_edge():
    for condition in [
        {"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_A}:role/deployer-*"}},
        {"ArnEquals": {"aws:PrincipalArn": [f"arn:aws:iam::{ACCOUNT_A}:role/c"]}},
        {"StringEquals": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_A}:role/*"}},
        {"StringLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_A}:role/CI"}},
    ]:
        assert edges_under_trust(condition) == [], condition


def test_any_trusting_statement_that_lets_the_principal_in_is_enough():
    [edge] = edges_under_trust(
        {"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_A}:role/deployer-*"}},
        {"ArnLike": {"aws:PrincipalArn": CI}},
    )
    assert edge["has_condition"] is False


def test_a_key_that_is_not_evaluated_marks_the_edge_conditional():
    [edge] = edges_under_trust(
        {
            "ArnLike": {"aws:PrincipalArn": CI},
            "Bool": {"aws:MultiFactorAuthPresent": "true"},
            "ArnNotLike": {"aws:PrincipalArn": OTHER},
        }
    )
    assert edge["has_condition"] is True
    assert edge["condition_keys"] == ["aws:MultiFactorAuthPresent", "aws:PrincipalArn"]


GRANT = statement("Allow", ["sts:AssumeRole"], ["*"])
SOURCE_IP = {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
IS_CI = {"ArnLike": {"aws:PrincipalArn": CI}}
IS_OTHER = {"ArnLike": {"aws:PrincipalArn": OTHER}}


def marks(edges):
    return [(e["has_condition"], e["condition_keys"]) for e in edges]


def test_a_direct_trust_is_read_like_an_account_root_trust():
    def direct(conditions):
        return facts.assume_edges([GRANT], [trust(trusted=CI, conditions=conditions)])

    [edge] = direct(None)
    assert (edge["via"], edge["has_condition"]) == ("direct-trust", False)
    assert marks(direct([SOURCE_IP])) == [(True, ["aws:SourceIp"])]
    assert marks(direct([IS_CI])) == [(False, [])]
    assert direct([IS_OTHER]) == []


def trust_statement(principal, condition=None, effect="Allow", **action):
    statement = {
        "Effect": effect,
        "Principal": principal,
        **(action or {"Action": "sts:AssumeRole"}),
    }
    return statement if condition is None else {**statement, "Condition": condition}


def edges_under_policy(*statements):
    """The edges of CI's grant into a role with this trust policy, as iam:ListRoles returns it."""
    role = {
        "Arn": TARGET,
        "AssumeRolePolicyDocument": {"Statement": list(statements)},
    }
    return facts.assume_edges([GRANT], facts.role_trusts([role]))


def test_a_wildcard_trust_lets_every_principal_with_a_grant_in():
    for principal in ("*", {"AWS": "*"}, {"AWS": [OTHER, "*"]}):
        [edge] = edges_under_policy(trust_statement(principal))
        assert (edge["principal"], edge["role"]) == (CI, TARGET)
        assert (edge["via"], edge["has_condition"]) == ("any-principal-trust", False)


def test_a_wildcard_trust_is_read_with_its_conditions():
    org = {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}

    def wildcard(*conditions):
        return edges_under_policy(*(trust_statement("*", c) for c in conditions))

    assert marks(wildcard(org)) == [(True, ["aws:PrincipalOrgID"])]
    assert marks(wildcard(IS_CI)) == [(False, [])]
    assert wildcard(IS_OTHER) == []
    assert marks(wildcard(org, None)) == [(False, [])]
    assert marks(wildcard(IS_OTHER, org)) == [(True, ["aws:PrincipalOrgID"])]


def test_only_an_allow_of_assume_role_to_an_aws_principal_is_a_trust():
    for statement_ in [
        trust_statement({"AWS": ROOT_B}),
        trust_statement({"Service": "ec2.amazonaws.com"}),
        trust_statement({"Federated": "*"}),
        trust_statement("*", effect="Deny"),
        trust_statement("*", Action="sts:TagSession"),
        trust_statement("*", NotAction=["sts:AssumeRole"]),
    ]:
        assert edges_under_policy(statement_) == [], statement_
    for action in ({"Action": ["sts:TagSession", "sts:*"]}, {"NotAction": "iam:*"}):
        assert len(edges_under_policy(trust_statement("*", **action))) == 1, action


def test_a_named_principal_or_its_account_is_read_from_the_trust_policy():
    for principal, via in [
        (CI, "direct-trust"),
        ([OTHER, CI], "direct-trust"),
        (ROOT_A, "account-root-trust"),
        (ACCOUNT_A, "account-root-trust"),
    ]:
        named = {"AWS": principal}
        [edge] = edges_under_policy(trust_statement(named))
        assert (edge["via"], edge["has_condition"]) == (via, False)
        assert marks(edges_under_policy(trust_statement(named, SOURCE_IP))) == [(True, ["aws:SourceIp"])]
        assert edges_under_policy(trust_statement(named, IS_OTHER)) == []


def test_an_unconditional_deny_in_the_trust_policy_cancels_the_trust_it_names():
    allow = trust_statement({"AWS": CI})
    for denied in ({"AWS": CI}, {"AWS": ACCOUNT_A}, {"AWS": ROOT_A}, "*"):
        assert edges_under_policy(allow, trust_statement(denied, effect="Deny")) == []
    for other in (
        trust_statement({"AWS": OTHER}, effect="Deny"),
        trust_statement({"AWS": CI}, effect="Deny", Action="sts:TagSession"),
        trust_statement({"AWS": CI}, SOURCE_IP, effect="Deny"),
    ):
        assert marks(edges_under_policy(allow, other)) == [(False, [])], other


def not_principal(effect, **fields):
    return {
        "Effect": effect,
        "NotPrincipal": {"AWS": OTHER},
        "Action": "sts:AssumeRole",
        **fields,
    }


def test_a_deny_with_notprincipal_leaves_the_edge():
    allow = trust_statement({"AWS": CI})
    assert marks(edges_under_policy(allow, not_principal("Deny"))) == [(False, [])]


def test_an_allow_with_notprincipal_is_a_conditional_trust_of_everyone():
    [edge] = edges_under_policy(not_principal("Allow"))
    assert (edge["via"], edge["condition_keys"]) == (
        "any-principal-trust",
        ["NotPrincipal"],
    )
    assert edges_under_policy(not_principal("Allow", Condition=IS_OTHER)) == []
    assert marks(edges_under_policy(not_principal("Allow", Condition=SOURCE_IP))) == [
        (True, ["NotPrincipal", "aws:SourceIp"])
    ]


def test_a_trust_statement_without_a_principal_is_skipped():
    for effect in ("Allow", "Deny"):
        nobody = {"Effect": effect, "Action": "sts:AssumeRole"}
        assert edges_under_policy(nobody) == []
        assert len(edges_under_policy(nobody, trust_statement({"AWS": CI}))) == 1


def test_the_least_conditional_trust_describes_the_edge():
    trusts = [trust(trusted=CI, conditions=[SOURCE_IP]), trust()]
    for order in (trusts, trusts[::-1]):
        [edge] = facts.assume_edges([GRANT], order)
        assert (edge["via"], edge["has_condition"]) == ("account-root-trust", False)


def test_a_condition_on_the_grant_marks_or_removes_the_edge():
    def granted(condition):
        return facts.assume_edges(
            [statement("Allow", ["sts:AssumeRole"], ["*"], condition=condition)],
            [trust()],
        )

    assert marks(granted(SOURCE_IP)) == [(True, ["aws:SourceIp"])]
    assert marks(granted(IS_CI)) == [(False, [])]
    assert granted(IS_OTHER) == []
    [edge] = granted({"StringEquals": {"sts:ExternalId": "x"}})
    assert (edge["external_id"], edge["has_condition"]) == (True, False)


EXTERNAL_ID = {"StringEquals": {"sts:ExternalId": "x"}}


def test_external_id_describes_the_trusting_statement_the_edge_rests_on():
    for conditions, expected in [
        ([EXTERNAL_ID], (True, [])),
        ([EXTERNAL_ID, SOURCE_IP], (True, [])),
        ([IS_OTHER, EXTERNAL_ID], (True, [])),
        ([EXTERNAL_ID, IS_CI], (False, [])),
        ([{**EXTERNAL_ID, **SOURCE_IP}, SOURCE_IP], (False, ["aws:SourceIp"])),
    ]:
        for order in (conditions, conditions[::-1]):
            [edge] = edges_under_trust(*order)
            assert (edge["external_id"], edge["condition_keys"]) == expected, order


def test_a_way_in_without_an_external_id_wins_across_trusts_and_grants():
    needs_id = statement("Allow", ["sts:AssumeRole"], ["*"], sid="s0", condition=EXTERNAL_ID)
    [edge] = facts.assume_edges([needs_id, GRANT], [trust()])
    assert (edge["statement"], edge["external_id"]) == ("s1", False)
    [edge] = facts.assume_edges([GRANT], [trust(trusted=CI, conditions=[EXTERNAL_ID]), trust()])
    assert (edge["via"], edge["external_id"]) == ("account-root-trust", False)


def test_an_external_id_counts_only_under_an_operator_that_requires_one():
    for operator, value, required in [
        ("StringLike", "x*", True),
        ("ForAnyValue:StringNotEquals", "x", True),
        ("Null", "false", True),
        ("Null", "true", False),
        ("StringNotEquals", "x", False),
        ("StringEqualsIfExists", "x", False),
        ("ForAllValues:StringEquals", "x", False),
    ]:
        condition = {operator: {"sts:externalid": value}}
        granted = facts.assume_edges(
            [statement("Allow", ["sts:AssumeRole"], ["*"], condition=condition)],
            [trust()],
        )
        for [edge] in (granted, edges_under_trust(condition)):
            assert (edge["external_id"], edge["has_condition"]) == (required, False), operator


def test_an_unconditional_grant_wins_over_a_conditional_one():
    conditional = statement("Allow", ["sts:AssumeRole"], ["*"], sid="s0", condition=SOURCE_IP)
    [edge] = facts.assume_edges([conditional, GRANT], [trust()])
    assert (edge["statement"], edge["has_condition"]) == ("s1", False)


def test_a_deny_with_a_condition_removes_the_edge_only_when_it_surely_applies():
    def denied(condition):
        deny = statement("Deny", ["sts:*"], ["*"], sid="s2", condition=condition)
        return facts.assume_edges([GRANT, deny], [trust()])

    assert marks(denied(SOURCE_IP)) == [(True, ["aws:SourceIp"])]
    assert marks(denied({"StringNotEquals": {"sts:ExternalId": "x"}})) == [(True, ["sts:ExternalId"])]
    assert marks(denied(IS_OTHER)) == [(False, [])]
    assert denied(IS_CI) == []


def test_a_deny_with_notaction_or_notresource_covers_what_it_does_not_list():
    def denied(**fields):
        return facts.assume_edges([GRANT, statement("Deny", sid="s2", **fields)], [trust()])

    assert denied(not_actions=["s3:*"], resources=["*"]) == []
    assert denied(actions=["sts:AssumeRole"], not_resources=[OTHER]) == []
    assert marks(denied(not_actions=["STS:Assume*"], resources=["*"])) == [(False, [])]
    assert marks(denied(actions=["*"], not_resources=[TARGET])) == [(False, [])]
    assert marks(denied(not_actions=["s3:*"], not_resources=[OTHER], condition=SOURCE_IP)) == [(True, ["aws:SourceIp"])]


def test_a_grant_with_notaction_or_notresource_covers_what_it_does_not_list():
    for fields, roles in [
        ({"not_actions": ["iam:*"], "resources": ["*"]}, [TARGET]),
        ({"not_actions": ["sts:*"], "resources": ["*"]}, []),
        ({"actions": ["sts:AssumeRole"], "not_resources": [OTHER]}, [TARGET]),
        ({"actions": ["sts:AssumeRole"], "not_resources": [TARGET]}, []),
    ]:
        edges = facts.assume_edges([statement("Allow", **fields)], [trust()])
        assert [e["role"] for e in edges] == roles, fields


CLUSTER = "arn:aws:eks:us-east-1:333333333333:cluster/cluster-x"


def nodeclass(name, metadata_options=None, role="KarpenterNodeRole-cluster-x"):
    spec = {"role": role}
    if metadata_options is not None:
        spec["metadataOptions"] = metadata_options
    return {"metadata": {"name": name}, "spec": spec}


def test_nodeclass_settings_and_role_in_the_cluster_account():
    [fact] = facts.nodeclass_facts(
        CLUSTER,
        [nodeclass("default", {"httpPutResponseHopLimit": 3, "httpTokens": "required"})],
    )
    assert fact["hop_limit"] == 3 and fact["http_tokens"] == "required" and fact["http_endpoint"] == "enabled"
    assert fact["role_arn"] == "arn:aws:iam::333333333333:role/KarpenterNodeRole-cluster-x"


def test_nodeclass_without_metadata_options_gets_karpenter_defaults():
    [fact] = facts.nodeclass_facts(CLUSTER, [nodeclass("plain")])
    assert (fact["hop_limit"], fact["http_tokens"], fact["http_endpoint"]) == (
        1,
        "required",
        "enabled",
    )


def test_nodeclass_with_an_instance_profile_has_no_role():
    [fact] = facts.nodeclass_facts(CLUSTER, [nodeclass("profile", role=None)])
    assert fact["role"] is None and fact["role_arn"] is None


def condition_row(edge_type, blocks=None, federated=False, source=(), trusts=None):
    """A CONDITIONS row; `blocks` and each value of `trusts` (by service) are lists of Condition blocks, or None."""

    def stored(value):
        return value if value is None else json.dumps(value)

    return {
        "edge": "e1",
        "type": edge_type,
        "federated": federated,
        "conditions": stored(blocks),
        "source_labels": list(source),
        "trusts": [{"service": service, "conditions": stored(value)} for service, value in (trusts or {}).items()],
    }


VIA_KMS = {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}
PRINCIPAL_IS_CI = {"ArnLike": {"aws:PrincipalArn": CI}}
WITH_EXTERNAL_ID = {"StringEquals": {"sts:ExternalId": "x"}}


def test_a_statement_edge_rests_on_the_keys_of_its_condition():
    for condition, keys in (
        (None, []),
        ([VIA_KMS], ["kms:ViaService"]),
        ([PRINCIPAL_IS_CI], ["aws:PrincipalArn"]),
        ([WITH_EXTERNAL_ID], []),
    ):
        assert facts.unverified_keys(condition_row("STATEMENT", condition)) == keys


def test_a_federated_trust_rests_on_no_unverified_key():
    oidc = {"StringEquals": {"oidc.eks:sub": "system:serviceaccount:ci:ci"}}
    row = condition_row("TRUSTS_AWS_PRINCIPAL", [oidc], federated=True)
    assert facts.unverified_keys(row) == []


def test_a_trust_of_an_aws_principal_leaves_out_what_the_assume_facts_evaluate():
    org = {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}
    for blocks, keys in (
        (None, []),
        ([PRINCIPAL_IS_CI | WITH_EXTERNAL_ID], []),
        ([PRINCIPAL_IS_CI | org], ["aws:PrincipalOrgID"]),
        ([org, WITH_EXTERNAL_ID], []),
        ([{"ArnNotLike": {"aws:PrincipalArn": CI}}], ["aws:PrincipalArn"]),
    ):
        row = condition_row("TRUSTS_AWS_PRINCIPAL", blocks)
        assert facts.unverified_keys(row) == keys


def test_a_service_edge_rests_only_on_the_trust_of_its_own_service():
    account = [{"StringEquals": {"aws:SourceAccount": ACCOUNT_A}}]
    arn = [{"ArnLike": {"aws:SourceArn": "arn:aws:lambda:*"}}]
    ec2, function, scheduler = (f"{name}.amazonaws.com" for name in ("ec2", "lambda", "scheduler"))
    instance = ("AWSEC2Instance", "EC2Instance")
    for edge_type, source, trusts, keys in (
        ("STS_ASSUMEROLE_ALLOW", instance, {ec2: None, scheduler: account}, []),
        ("STS_ASSUMEROLE_ALLOW", instance, {scheduler: account, ec2: None}, []),
        (
            "STS_ASSUMEROLE_ALLOW",
            instance,
            {ec2: account, function: arn},
            ["aws:SourceAccount"],
        ),
        (
            "STS_ASSUMEROLE_ALLOW",
            ("AWSLambda",),
            {ec2: account, function: arn},
            ["aws:SourceArn"],
        ),
        (
            "AP_INSTANCE_ROLE",
            ("KarpenterEC2NodeClass",),
            {ec2: account, function: arn},
            ["aws:SourceAccount"],
        ),
        (
            "ASSUMES",
            ("AWSLambda",),
            {ec2: account, function: arn},
            ["aws:SourceArn"],
        ),
        ("ASSUMES", instance, {ec2: None, function: arn}, []),
        ("STS_ASSUMEROLE_ALLOW", instance, {None: None}, []),
    ):
        row = condition_row(edge_type, source=source, trusts=trusts)
        assert facts.unverified_keys(row) == keys


def test_every_edge_giving_a_role_to_a_service_gets_its_keys_whatever_its_type():
    account = [{"StringEquals": {"aws:SourceAccount": ACCOUNT_A}}]
    edges = [
        condition_row(edge_type, source=(label,), trusts={service: account}) | {"edge": edge_type}
        for edge_type, label, service in (
            ("ASSUMES", "AWSLambda", "lambda.amazonaws.com"),
            ("HAS_TASK_ROLE", "AWSECSTaskDefinition", "ecs-tasks.amazonaws.com"),
            ("GRANTS", "SomethingElse", "lambda.amazonaws.com"),
        )
    ]
    written = {}

    class Record(dict):
        def data(self):
            return dict(self)

    class Session:
        def run(self, _query, services=(), edges=None):
            if edges is not None:
                written.update({edge["edge"]: edge["keys"] for edge in edges})
                return self
            return [Record(row) for row in graph if set(row["source_labels"]) & set(services)]

        def execute_write(self, work):
            return work(self)

        def consume(self):
            return None

    graph = edges
    assert facts.add_condition_facts(Session()) == 2
    assert written == {
        "ASSUMES": ["aws:SourceAccount"],
        "HAS_TASK_ROLE": ["aws:SourceAccount"],
    }


class Transactions:
    """A session that records the edges of each write transaction; the one numbered `fail_at` raises."""

    def __init__(self, fail_at=None):
        self.written, self.fail_at = [], fail_at

    def execute_write(self, work):
        if len(self.written) == self.fail_at:
            raise RuntimeError("the transaction failed")
        return work(self)

    def run(self, _query, edges):
        self.written.append(edges)
        return self

    def consume(self):
        return None


def test_the_edges_are_written_in_transactions_of_at_most_batch_size(monkeypatch):
    monkeypatch.setattr(facts, "BATCH_SIZE", 10)
    edges = [{"edge": str(i)} for i in range(25)]
    session = Transactions()
    facts.write_in_batches(session, facts.WRITE_KEYS, edges)
    assert [len(batch) for batch in session.written] == [10, 10, 5]
    assert [edge for batch in session.written for edge in batch] == edges


def test_no_edge_needs_no_transaction():
    session = Transactions()
    facts.write_in_batches(session, facts.WRITE, [])
    assert session.written == []


def test_a_failed_batch_fails_the_write_and_stops_it(monkeypatch):
    monkeypatch.setattr(facts, "BATCH_SIZE", 10)
    session = Transactions(fail_at=1)
    with pytest.raises(RuntimeError, match="the transaction failed"):
        facts.write_in_batches(session, facts.WRITE, [{"edge": str(i)} for i in range(25)])
    assert [len(batch) for batch in session.written] == [10]
