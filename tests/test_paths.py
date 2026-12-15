import copy
import json
from pathlib import Path

import pytest

from iampath.cli import main
from iampath.graph import AttackGraph
from iampath.model import load
from iampath.techniques import ADMIN

EXAMPLE = Path(__file__).parent.parent / "examples" / "vulnerable-account.json"
ACCT = "111122223333"


def arn(kind, name):
    return f"arn:aws:iam::{ACCT}:{kind}/{name}"


@pytest.fixture(scope="module")
def raw():
    return json.loads(EXAMPLE.read_text())


@pytest.fixture(scope="module")
def graph(raw):
    return AttackGraph(load(raw))


def path_for(graph, kind, name):
    return graph.shortest_path(arn(kind, name))


def techniques(path):
    return [e.technique for e in path.edges]


@pytest.mark.parametrize("kind,name,expected", [
    ("user", "ci-bot", ["create-access-key"]),
    ("user", "intern-bob", ["create-policy-version"]),
    ("user", "helpdesk-frank", ["add-to-admin-group"]),
    ("user", "dev-alice", ["passrole-lambda", "attach-self-policy"]),
    ("user", "analyst-dave", ["assume-role", "update-trust-policy"]),
    ("role", "web-server", ["put-self-inline-policy"]),
])
def test_expected_paths(graph, kind, name, expected):
    path = path_for(graph, kind, name)
    assert path is not None
    assert techniques(path) == expected


def test_conditional_path_is_downgraded(graph):
    path = path_for(graph, "user", "ops-erin")
    assert techniques(path) == ["passrole-ec2", "put-self-inline-policy"]
    assert path.conditional and path.severity == "medium"


def test_admins_are_detected(graph):
    assert graph.admins == {arn("user", "break-glass"), arn("role", "OrganizationAdmin")}


@pytest.mark.parametrize("name", ["auditor", "contractor-carol", "break-glass"])
def test_no_path(graph, name):
    assert path_for(graph, "user", name) is None


def test_boundary_removal_unlocks_escalation(raw):
    data = copy.deepcopy(raw)
    carol = next(u for u in data["UserDetailList"] if u["UserName"] == "contractor-carol")
    carol["UserPolicyList"][0]["PolicyDocument"]["Statement"][0]["Action"].append(
        "iam:DeleteUserPermissionsBoundary")
    boundary = next(p for p in data["Policies"] if p["PolicyName"] == "contractor-boundary")
    boundary["PolicyVersionList"][0]["Document"]["Statement"].append(
        {"Effect": "Allow", "Action": "iam:DeleteUserPermissionsBoundary", "Resource": "*"})
    path = AttackGraph(load(data)).shortest_path(arn("user", "contractor-carol"))
    assert path is not None
    assert path.edges[0].target == ADMIN
    assert "iam:DeleteUserPermissionsBoundary" in path.edges[0].actions


def test_explicit_trust_needs_no_identity_grant(raw):
    data = copy.deepcopy(raw)
    role = next(r for r in data["RoleDetailList"] if r["RoleName"] == "OrganizationAdmin")
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = {"AWS": arn("user", "auditor")}
    path = AttackGraph(load(data)).shortest_path(arn("user", "auditor"))
    assert path is not None and techniques(path) == ["assume-role"]


def test_identity_deny_blocks_explicit_trust(raw):
    data = copy.deepcopy(raw)
    role = next(r for r in data["RoleDetailList"] if r["RoleName"] == "OrganizationAdmin")
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = {"AWS": arn("user", "auditor")}
    auditor = next(u for u in data["UserDetailList"] if u["UserName"] == "auditor")
    auditor["UserPolicyList"].append({"PolicyName": "deny-sts", "PolicyDocument": {
        "Statement": [{"Effect": "Deny", "Action": "sts:*", "Resource": "*"}]}})
    assert AttackGraph(load(data)).shortest_path(arn("user", "auditor")) is None


def test_cli_formats_and_exit_codes(tmp_path, capsys):
    assert main([str(EXAMPLE), "--no-color"]) == 0
    assert "[CRITICAL] user/ci-bot" in capsys.readouterr().out

    assert main([str(EXAMPLE), "--fail-on", "critical", "-f", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert len(report["paths"]) == 9

    sarif = tmp_path / "out.sarif"
    assert main([str(EXAMPLE), "-f", "sarif", "-o", str(sarif)]) == 0
    doc = json.loads(sarif.read_text())
    assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 9

    assert main([str(EXAMPLE), "-f", "mermaid", "--from", "dev-alice"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("flowchart LR") and "passrole-lambda" in out

    assert main([str(EXAMPLE), "--from", "nobody"]) == 2
