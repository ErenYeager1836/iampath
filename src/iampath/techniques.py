"""Catalog of IAM privilege-escalation techniques.

Each technique inspects one source principal and yields :class:`Edge` objects
describing how that principal can gain the permissions of another principal,
or administrator access directly (target ``ADMIN``).

References: Rhino Security Labs' "AWS IAM Privilege Escalation" research,
MITRE ATT&CK for Cloud (IaaS).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from .model import ADMIN_SENTINELS, Account, Principal
from .policy import Decision, Statement, evaluate

ADMIN = "ADMIN"


@dataclass(frozen=True)
class Edge:
    source: str
    target: str  # principal ARN or ADMIN
    technique: str
    description: str
    actions: tuple[str, ...]
    attack_id: str  # MITRE ATT&CK technique id
    conditional: bool = False

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "target": self.target,
            "technique": self.technique,
            "description": self.description,
            "actions": list(self.actions),
            "mitre_attack": self.attack_id,
            "conditional": self.conditional,
        }


@dataclass
class _Check:
    """Accumulates required actions; fails fast when one is not allowed."""

    src: Principal
    actions: list[str] = field(default_factory=list)
    conditional: bool = False

    def need(self, action: str, resource: str = "*") -> bool:
        d = self.src.can(action, resource)
        if not d:
            return False
        self.actions.append(action)
        self.conditional |= d.conditional
        return True


def _admin_after_self_escalation(account: Account, src: Principal, chk: _Check) -> bool:
    """A principal that grants itself admin is still capped by its boundary."""
    if src.boundary is None:
        return True
    if all(evaluate(src.boundary, a, "*", src.context) for a in ADMIN_SENTINELS):
        return True
    action = (
        "iam:DeleteUserPermissionsBoundary" if src.kind == "user"
        else "iam:DeleteRolePermissionsBoundary"
    )
    return chk.need(action, src.arn)


def _edge(chk: _Check, target: str, technique: str, desc: str, attack: str) -> Edge:
    return Edge(chk.src.arn, target, technique, desc, tuple(chk.actions), attack, chk.conditional)


# --------------------------------------------------------------------------- #
# Self-escalation: principal -> ADMIN
# --------------------------------------------------------------------------- #

def attach_self_policy(acct: Account, src: Principal) -> Iterator[Edge]:
    action = "iam:AttachUserPolicy" if src.kind == "user" else "iam:AttachRolePolicy"
    chk = _Check(src)
    if chk.need(action, src.arn) and _admin_after_self_escalation(acct, src, chk):
        yield _edge(chk, ADMIN, "attach-self-policy",
                    f"Attach AdministratorAccess to itself with {action}", "T1098")


def put_self_inline_policy(acct: Account, src: Principal) -> Iterator[Edge]:
    action = "iam:PutUserPolicy" if src.kind == "user" else "iam:PutRolePolicy"
    chk = _Check(src)
    if chk.need(action, src.arn) and _admin_after_self_escalation(acct, src, chk):
        yield _edge(chk, ADMIN, "put-self-inline-policy",
                    f"Write an admin inline policy onto itself with {action}", "T1098")


def modify_own_group(acct: Account, src: Principal) -> Iterator[Edge]:
    if src.kind != "user":
        return
    for gname in src.groups:
        group = acct.groups.get(gname)
        if not group:
            continue
        for action in ("iam:AttachGroupPolicy", "iam:PutGroupPolicy"):
            chk = _Check(src)
            if chk.need(action, group.arn) and _admin_after_self_escalation(acct, src, chk):
                yield _edge(chk, ADMIN, "modify-own-group",
                            f"Grant admin to its own group '{gname}' with {action}", "T1098")


def add_self_to_admin_group(acct: Account, src: Principal) -> Iterator[Edge]:
    if src.kind != "user":
        return
    for gname, group in acct.groups.items():
        if gname in src.groups:
            continue
        if not all(evaluate(group.statements, a, "*") for a in ADMIN_SENTINELS):
            continue
        chk = _Check(src)
        if chk.need("iam:AddUserToGroup", group.arn) and _admin_after_self_escalation(acct, src, chk):
            yield _edge(chk, ADMIN, "add-to-admin-group",
                        f"Add itself to admin group '{gname}'", "T1098")


def create_policy_version(acct: Account, src: Principal) -> Iterator[Edge]:
    for arn in sorted(src.attached_policies):
        pol = acct.policies.get(arn)
        if pol is None or pol.aws_managed:
            continue
        chk = _Check(src)
        if chk.need("iam:CreatePolicyVersion", arn) and _admin_after_self_escalation(acct, src, chk):
            yield _edge(chk, ADMIN, "create-policy-version",
                        f"Publish an admin default version of attached policy '{pol.name}'", "T1098")


# --------------------------------------------------------------------------- #
# Lateral movement: principal -> another principal
# --------------------------------------------------------------------------- #

def user_credentials(acct: Account, src: Principal) -> Iterator[Edge]:
    for dst in acct.users.values():
        if dst.arn == src.arn:
            continue
        for action, tid, desc in (
            ("iam:CreateAccessKey", "create-access-key", "Mint an access key for"),
            ("iam:CreateLoginProfile", "create-login-profile", "Set a console password for"),
            ("iam:UpdateLoginProfile", "update-login-profile", "Reset the console password of"),
        ):
            chk = _Check(src)
            if chk.need(action, dst.arn):
                yield _edge(chk, dst.arn, tid, f"{desc} user '{dst.name}'", "T1098.001")


def trust_allows(acct: Account, role: Principal, src: Principal) -> Decision:
    """Can ``src`` call sts:AssumeRole on ``role``? Combines trust + identity policy."""
    explicit = account_wide = False
    conditional = False
    for st in role.trust:
        if not st.matches_action("sts:AssumeRole"):
            continue
        hit = None
        for ptype, val in st.principals:
            if ptype != "AWS":
                continue
            if val == src.arn:
                hit = "explicit"
            elif val in ("*", acct.root_arn(), acct.account_id):
                hit = hit or "account"
        if hit is None:
            continue
        if not st.is_allow:
            if not st.has_condition:
                return Decision(False, denied_by=[st.source])
            continue
        conditional |= st.has_condition
        explicit |= hit == "explicit"
        account_wide |= hit == "account"

    identity = src.can("sts:AssumeRole", role.arn)
    if explicit:
        # Same-account trust naming the principal directly needs no identity
        # grant, but an explicit identity Deny still wins.
        if identity.denied_by:
            return Decision(False, denied_by=identity.denied_by)
        return Decision(True, conditional=conditional, granted_by=[f"{role.name} trust"])
    if account_wide and identity:
        return Decision(True, conditional=conditional or identity.conditional,
                        granted_by=identity.granted_by)
    return Decision(False)


def assume_role(acct: Account, src: Principal) -> Iterator[Edge]:
    for dst in acct.roles.values():
        if dst.arn == src.arn:
            continue
        d = trust_allows(acct, dst, src)
        if d:
            yield Edge(src.arn, dst.arn, "assume-role", f"Assume role '{dst.name}'",
                       ("sts:AssumeRole",), "T1548.005", d.conditional)


def update_trust_policy(acct: Account, src: Principal) -> Iterator[Edge]:
    for dst in acct.roles.values():
        if dst.arn == src.arn or trust_allows(acct, dst, src):
            continue
        chk = _Check(src)
        if chk.need("iam:UpdateAssumeRolePolicy", dst.arn):
            yield _edge(chk, dst.arn, "update-trust-policy",
                        f"Rewrite the trust policy of '{dst.name}' to trust itself, then assume it",
                        "T1098")


def _trusts_service(role: Principal, service: str) -> bool:
    return any(
        st.is_allow and st.matches_action("sts:AssumeRole")
        and ("Service", service) in st.principals
        for st in role.trust
    )


# (technique id, service principal, [(action, resource template)], description, needs instance profile)
_PASSROLE: list[tuple[str, str, list[tuple[str, str]], str, bool]] = [
    ("passrole-lambda", "lambda.amazonaws.com",
     [("lambda:CreateFunction", "arn:aws:lambda:*:{acct}:function:iampath-probe"),
      ("lambda:InvokeFunction", "arn:aws:lambda:*:{acct}:function:iampath-probe")],
     "Create a Lambda function running as '{role}' and invoke it", False),
    ("passrole-ec2", "ec2.amazonaws.com",
     [("ec2:RunInstances", "*")],
     "Launch an EC2 instance with the instance profile of '{role}' and read IMDS credentials", True),
    ("passrole-cloudformation", "cloudformation.amazonaws.com",
     [("cloudformation:CreateStack", "arn:aws:cloudformation:*:{acct}:stack/iampath-probe/*")],
     "Deploy a CloudFormation stack executing as '{role}'", False),
    ("passrole-glue", "glue.amazonaws.com",
     [("glue:CreateDevEndpoint", "*")],
     "Create a Glue dev endpoint running as '{role}' and SSH into it", False),
    ("passrole-codebuild", "codebuild.amazonaws.com",
     [("codebuild:CreateProject", "arn:aws:codebuild:*:{acct}:project/iampath-probe"),
      ("codebuild:StartBuild", "arn:aws:codebuild:*:{acct}:project/iampath-probe")],
     "Run a CodeBuild project whose buildspec uses '{role}'", False),
    ("passrole-sagemaker", "sagemaker.amazonaws.com",
     [("sagemaker:CreateNotebookInstance", "*"),
      ("sagemaker:CreatePresignedNotebookInstanceUrl", "*")],
     "Open a SageMaker notebook running as '{role}'", False),
]


def pass_role(acct: Account, src: Principal) -> Iterator[Edge]:
    for dst in acct.roles.values():
        if dst.arn == src.arn:
            continue
        for tid, service, needs, desc, needs_profile in _PASSROLE:
            if needs_profile and not dst.has_instance_profile:
                continue
            if not _trusts_service(dst, service):
                continue
            chk = _Check(src)
            if not chk.need("iam:PassRole", dst.arn):
                continue
            if all(chk.need(a, r.format(acct=acct.account_id)) for a, r in needs):
                yield _edge(chk, dst.arn, tid, desc.format(role=dst.name), "T1548.005")


TECHNIQUES: list[Callable[[Account, Principal], Iterator[Edge]]] = [
    attach_self_policy,
    put_self_inline_policy,
    modify_own_group,
    add_self_to_admin_group,
    create_policy_version,
    user_credentials,
    assume_role,
    update_trust_policy,
    pass_role,
]


def all_edges(acct: Account) -> list[Edge]:
    edges: list[Edge] = []
    for src in acct.principals:
        for technique in TECHNIQUES:
            edges.extend(technique(acct, src))
    return edges


__all__ = ["ADMIN", "Edge", "TECHNIQUES", "all_edges", "trust_allows", "Statement"]
