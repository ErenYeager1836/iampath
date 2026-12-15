import json
from urllib.parse import quote

import pytest

from iampath.policy import evaluate, load_document, parse_statements, wildcard_match


def stmts(*raw):
    return parse_statements({"Version": "2012-10-17", "Statement": list(raw)}, "test")


@pytest.mark.parametrize("pattern,value,ci,expected", [
    ("iam:*", "iam:CreateUser", True, True),
    ("IAM:create*", "iam:CreateUser", True, True),
    ("iam:Get?ser", "iam:GetUser", True, True),
    ("iam:*", "s3:GetObject", True, False),
    ("arn:aws:iam::1:user/*", "arn:aws:iam::1:user/alice", False, True),
    ("arn:aws:iam::1:user/[a]", "arn:aws:iam::1:user/a", False, False),  # brackets are literal
    ("arn:aws:iam::1:User/*", "arn:aws:iam::1:user/alice", False, False),  # ARNs case-sensitive
])
def test_wildcard_match(pattern, value, ci, expected):
    assert wildcard_match(pattern, value, case_insensitive=ci) is expected


def test_allow_and_implicit_deny():
    s = stmts({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
    assert evaluate(s, "s3:GetObject", "arn:aws:s3:::b/k")
    assert not evaluate(s, "s3:PutObject", "arn:aws:s3:::b/k")


def test_explicit_deny_wins():
    s = stmts(
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
    )
    d = evaluate(s, "iam:CreateUser", "*")
    assert not d and d.denied_by == ["test"]
    assert evaluate(s, "s3:GetObject", "*")


def test_conditional_allow_is_flagged_and_conditional_deny_ignored():
    s = stmts(
        {"Effect": "Allow", "Action": "ec2:*", "Resource": "*",
         "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
        {"Effect": "Deny", "Action": "ec2:TerminateInstances", "Resource": "*",
         "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}},
    )
    d = evaluate(s, "ec2:TerminateInstances", "*")
    assert d and d.conditional


def test_not_action_and_not_resource():
    s = stmts({"Effect": "Allow", "NotAction": "iam:*", "NotResource": "arn:aws:s3:::secret/*"})
    assert evaluate(s, "s3:GetObject", "arn:aws:s3:::public/x")
    assert not evaluate(s, "s3:GetObject", "arn:aws:s3:::secret/x")
    assert not evaluate(s, "iam:CreateUser", "*")


def test_permissions_boundary_intersects():
    identity = stmts({"Effect": "Allow", "Action": "*", "Resource": "*"})
    boundary = stmts({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
    assert evaluate(identity, "s3:GetObject", "*", boundary=boundary)
    assert not evaluate(identity, "iam:CreateUser", "*", boundary=boundary)


def test_policy_variable_substitution():
    s = stmts({"Effect": "Allow", "Action": "iam:CreateAccessKey",
               "Resource": "arn:aws:iam::1:user/${aws:username}"})
    ctx = {"aws:username": "alice"}
    assert evaluate(s, "iam:CreateAccessKey", "arn:aws:iam::1:user/alice", ctx)
    assert not evaluate(s, "iam:CreateAccessKey", "arn:aws:iam::1:user/bob", ctx)


def test_load_url_encoded_document():
    doc = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    assert load_document(quote(json.dumps(doc))) == doc
    assert load_document(json.dumps(doc)) == doc
