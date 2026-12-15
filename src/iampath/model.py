"""Load an AWS account snapshot from ``aws iam get-account-authorization-details``."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .policy import Decision, Statement, evaluate, parse_statements

# AWS-managed policies are only included in the export when they are attached,
# and some exports filter them out entirely. Keep the critical ones built in.
BUILTIN_MANAGED: dict[str, dict] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:*", "organizations:Describe*",
                       "organizations:List*"], "Resource": "*"}],
    },
}

# Actions that, taken together, indicate an effective administrator.
ADMIN_SENTINELS = (
    "iam:AttachUserPolicy",
    "iam:PutRolePolicy",
    "iam:CreateAccessKey",
    "sts:AssumeRole",
    "s3:GetObject",
    "ec2:RunInstances",
    "kms:Decrypt",
    "lambda:CreateFunction",
    "secretsmanager:GetSecretValue",
)


@dataclass
class ManagedPolicy:
    arn: str
    name: str
    statements: list[Statement]
    aws_managed: bool


@dataclass
class Principal:
    kind: str  # "user" | "role" | "group"
    name: str
    arn: str
    statements: list[Statement] = field(default_factory=list)
    boundary: list[Statement] | None = None
    groups: list[str] = field(default_factory=list)  # user -> group names
    attached_policies: set[str] = field(default_factory=set)  # direct + via groups
    trust: list[Statement] = field(default_factory=list)  # roles only
    has_instance_profile: bool = False

    @property
    def context(self) -> dict[str, str]:
        return {"aws:username": self.name} if self.kind == "user" else {}

    def can(self, action: str, resource: str = "*") -> Decision:
        return evaluate(self.statements, action, resource, self.context, self.boundary)

    def __hash__(self) -> int:
        return hash(self.arn)


@dataclass
class Account:
    account_id: str
    users: dict[str, Principal]
    roles: dict[str, Principal]
    groups: dict[str, Principal]
    policies: dict[str, ManagedPolicy]
    warnings: list[str] = field(default_factory=list)

    @property
    def principals(self) -> list[Principal]:
        return [*self.users.values(), *self.roles.values()]

    def by_arn(self, arn: str) -> Principal | None:
        for p in (*self.users.values(), *self.roles.values(), *self.groups.values()):
            if p.arn == arn:
                return p
        return None

    def root_arn(self) -> str:
        return f"arn:aws:iam::{self.account_id}:root"

    def is_admin(self, p: Principal) -> bool:
        return all(p.can(a) for a in ADMIN_SENTINELS)


def _default_doc(policy: dict) -> Any:
    for version in policy.get("PolicyVersionList", []):
        if version.get("IsDefaultVersion"):
            return version["Document"]
    raise ValueError(f"policy {policy.get('Arn')} has no default version")


def _inline(entries: list[dict], key: str, owner: str) -> list[Statement]:
    out: list[Statement] = []
    for e in entries:
        out += parse_statements(e["PolicyDocument"], f"{owner} inline:{e['PolicyName']}")
    return out


def load(source: str | Path | dict) -> Account:
    data = source if isinstance(source, dict) else json.loads(Path(source).read_text())
    warnings: list[str] = []

    policies: dict[str, ManagedPolicy] = {}
    for arn, doc in BUILTIN_MANAGED.items():
        name = arn.rsplit("/", 1)[-1]
        policies[arn] = ManagedPolicy(arn, name, parse_statements(doc, name), aws_managed=True)
    for pol in data.get("Policies", []):
        arn = pol["Arn"]
        policies[arn] = ManagedPolicy(
            arn=arn,
            name=pol["PolicyName"],
            statements=parse_statements(_default_doc(pol), pol["PolicyName"]),
            aws_managed=arn.startswith("arn:aws:iam::aws:"),
        )

    def managed(attached: list[dict], owner: str) -> tuple[list[Statement], set[str]]:
        stmts: list[Statement] = []
        arns: set[str] = set()
        for a in attached:
            arn = a["PolicyArn"]
            arns.add(arn)
            if arn in policies:
                stmts += policies[arn].statements
            else:
                warnings.append(f"{owner}: managed policy {arn} not in snapshot; ignored")
        return stmts, arns

    def boundary(entry: dict, owner: str) -> list[Statement] | None:
        pb = entry.get("PermissionsBoundary")
        if not pb:
            return None
        arn = pb["PermissionsBoundaryArn"]
        if arn not in policies:
            warnings.append(f"{owner}: boundary {arn} not in snapshot; treating as deny-all")
            return []
        return policies[arn].statements

    groups: dict[str, Principal] = {}
    for g in data.get("GroupDetailList", []):
        name = g["GroupName"]
        stmts, arns = managed(g.get("AttachedManagedPolicies", []), f"group/{name}")
        groups[name] = Principal(
            kind="group", name=name, arn=g["Arn"],
            statements=_inline(g.get("GroupPolicyList", []), "GroupPolicyList", f"group/{name}") + stmts,
            attached_policies=arns,
        )

    users: dict[str, Principal] = {}
    for u in data.get("UserDetailList", []):
        name = u["UserName"]
        stmts, arns = managed(u.get("AttachedManagedPolicies", []), f"user/{name}")
        stmts = _inline(u.get("UserPolicyList", []), "UserPolicyList", f"user/{name}") + stmts
        member_of = list(u.get("GroupList", []))
        for gname in member_of:
            if gname in groups:
                stmts += groups[gname].statements
                arns |= groups[gname].attached_policies
            else:
                warnings.append(f"user/{name}: group {gname} not in snapshot")
        users[name] = Principal(
            kind="user", name=name, arn=u["Arn"], statements=stmts,
            boundary=boundary(u, f"user/{name}"), groups=member_of, attached_policies=arns,
        )

    roles: dict[str, Principal] = {}
    for r in data.get("RoleDetailList", []):
        name = r["RoleName"]
        stmts, arns = managed(r.get("AttachedManagedPolicies", []), f"role/{name}")
        roles[name] = Principal(
            kind="role", name=name, arn=r["Arn"],
            statements=_inline(r.get("RolePolicyList", []), "RolePolicyList", f"role/{name}") + stmts,
            boundary=boundary(r, f"role/{name}"),
            attached_policies=arns,
            trust=parse_statements(r["AssumeRolePolicyDocument"], f"role/{name} trust"),
            has_instance_profile=bool(r.get("InstanceProfileList")),
        )

    account_id = ""
    for p in (*users.values(), *roles.values(), *groups.values()):
        account_id = p.arn.split(":")[4]
        break

    return Account(account_id, users, roles, groups, policies, warnings)
