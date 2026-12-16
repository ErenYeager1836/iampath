# iampath

**Find every way an AWS identity can become administrator, before an attacker does.**

[![CI](https://github.com/ErenYeager1836/iampath/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/iampath/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

`iampath` reads a snapshot of an AWS account's IAM configuration, models every
user, role, group and policy as a graph, and finds the **shortest
privilege-escalation path** from each identity to administrator. Each step is
mapped to the IAM actions it abuses and to MITRE ATT&CK.

It works offline on a JSON export, needs no credentials at analysis time, and
has no runtime dependencies.

```text
[HIGH] user/dev-alice -> admin in 2 steps
   1. Create a Lambda function running as 'lambda-deployer' and invoke it
      user/dev-alice -> role/lambda-deployer  [iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction]  passrole-lambda / T1548.005
   2. Attach AdministratorAccess to itself with iam:AttachRolePolicy
      role/lambda-deployer -> ADMIN  [iam:AttachRolePolicy]  attach-self-policy / T1098
```

## Why

Privilege escalation in AWS rarely comes from one obviously dangerous policy.
It comes from **chains**: a developer who can pass a role to Lambda, a role
that can edit its own permissions, or a trust policy that names the whole
account. Each policy looks reasonable on its own. Together they make a path to
admin. `iampath` finds these chains automatically.

## Attack graph of the example account

```mermaid
flowchart LR
    n0["role/data-pipeline"] -->|update-trust-policy| n1["role/OrganizationAdmin"]
    n2["role/lambda-deployer"] -->|attach-self-policy| n3["ADMIN"]
    n4["role/web-server"] -->|put-self-inline-policy| n3["ADMIN"]
    n5["user/ci-bot"] -->|create-access-key| n6["user/break-glass"]
    n7["user/helpdesk-frank"] -->|add-to-admin-group| n3["ADMIN"]
    n8["user/intern-bob"] -->|create-policy-version| n3["ADMIN"]
    n9["user/analyst-dave"] -->|assume-role| n0["role/data-pipeline"]
    n10["user/dev-alice"] -->|passrole-lambda| n2["role/lambda-deployer"]
    n11["user/ops-erin"] -.->|passrole-ec2| n4["role/web-server"]
    style n1 fill:#c62828,color:#fff
    style n3 fill:#c62828,color:#fff
    style n6 fill:#c62828,color:#fff
```

Dashed edges depend on an IAM `Condition` (here, MFA) and are lowered in severity.

## Quick start

```bash
pip install git+https://github.com/ErenYeager1836/iampath
aws iam get-account-authorization-details > account.json   # needs iam:GetAccountAuthorizationDetails
iampath account.json
```

Try it on the bundled, deliberately vulnerable account:

```bash
iampath examples/vulnerable-account.json
```

### Options

| Flag | Purpose |
|---|---|
| `-f text\|json\|mermaid\|sarif` | Output format |
| `-o FILE` | Write to a file |
| `--from NAME_OR_ARN` | Only analyze paths starting at one principal |
| `--fail-on SEVERITY` | Exit 1 if a path at or above `low`/`medium`/`high`/`critical` exists (for CI gates) |

### Run it in CI and show findings in GitHub code scanning

```yaml
- run: iampath account.json -f sarif -o iampath.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: iampath.sarif
```

## Techniques detected

| Technique | Abused permissions | ATT&CK |
|---|---|---|
| `attach-self-policy` | `iam:AttachUserPolicy` / `iam:AttachRolePolicy` on itself | T1098 |
| `put-self-inline-policy` | `iam:PutUserPolicy` / `iam:PutRolePolicy` on itself | T1098 |
| `modify-own-group` | `iam:AttachGroupPolicy` / `iam:PutGroupPolicy` on a group it belongs to | T1098 |
| `add-to-admin-group` | `iam:AddUserToGroup` on an admin group | T1098 |
| `create-policy-version` | `iam:CreatePolicyVersion` on a customer-managed policy attached to it | T1098 |
| `create-access-key` | `iam:CreateAccessKey` on another user | T1098.001 |
| `create-login-profile` / `update-login-profile` | Console password for another user | T1098.001 |
| `assume-role` | `sts:AssumeRole` + a trust policy that admits it | T1548.005 |
| `update-trust-policy` | `iam:UpdateAssumeRolePolicy` on a role | T1098 |
| `passrole-lambda` | `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | T1548.005 |
| `passrole-ec2` | `iam:PassRole` + `ec2:RunInstances` (role with an instance profile) | T1548.005 |
| `passrole-cloudformation` | `iam:PassRole` + `cloudformation:CreateStack` | T1548.005 |
| `passrole-glue` | `iam:PassRole` + `glue:CreateDevEndpoint` | T1548.005 |
| `passrole-codebuild` | `iam:PassRole` + `codebuild:CreateProject` + `codebuild:StartBuild` | T1548.005 |
| `passrole-sagemaker` | `iam:PassRole` + `sagemaker:CreateNotebookInstance` + presigned URL | T1548.005 |

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # lets the action upload findings to code scanning

jobs:
  iampath:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # produce the export with read-only credentials, for example via OIDC:
      #   aws iam get-account-authorization-details > account.json
      - uses: ErenYeager1836/iampath@v0
        with:
          snapshot: account.json
          fail-on: high
```

| Input | Default | Purpose |
|---|---|---|
| `snapshot` | required | Output of `aws iam get-account-authorization-details`, saved as JSON |
| `fail-on` | | Fail the job at or above `low`, `medium`, `high` or `critical`; empty never fails on findings |
| `start` | | Only analyse paths starting at this user or role |
| `upload-sarif` | `true` | Upload to code scanning (needs `security-events: write`) |

Outputs: `sarif-file` and `exit-code`. The account export contains your IAM configuration,
so keep it out of public repositories and artifacts.

## How it works

```
account.json ─► model.py ─► policy.py ─► techniques.py ─► graph.py ─► report.py
               (parse)     (evaluate)    (edges)          (BFS)       (text/json/mermaid/sarif)
```

1. **Model**: parses users, groups, roles, inline and managed policies, trust
   policies, instance profiles and permissions boundaries. Accepts both
   CLI-decoded and URL-encoded policy documents.
2. **Policy engine** (`policy.py`) evaluates `Action`/`NotAction`,
   `Resource`/`NotResource`, wildcards, explicit Deny, permissions boundaries
   and `${aws:username}` policy variables.
3. **Techniques**: each technique checks whether a principal holds every
   permission it needs and emits a directed edge to another principal or to `ADMIN`.
4. **Graph search**: breadth-first search finds the shortest path from every
   identity to an effective administrator. Unconditional edges are tried first.
5. **Severity**: a 1-step path is `critical` and a 2-step path is `high`. Longer
   paths are `medium`. A path that depends on a `Condition` drops one level.

### AWS semantics it models correctly

- **Explicit Deny always wins**, including over a trust policy that names the principal.
- **Same-account trust nuance**: if a role's trust policy names a principal's
  ARN directly, that principal needs *no* identity-policy grant for
  `sts:AssumeRole`. If the trust policy names the account root, it does.
- **Permissions boundaries cap self-escalation.** A user who attaches
  `AdministratorAccess` to themselves is still limited by their boundary,
  unless they can also call `iam:DeleteUserPermissionsBoundary`. `iampath`
  then includes that call in the path.

## Limitations

`iampath` is a static analyzer, so it errs on the side of reporting a path:

- `Condition` blocks are not evaluated. Paths that rely on them are marked
  `conditional` for manual review, and a conditional Deny is assumed not to apply.
- Service Control Policies, resource-based policies other than role trust
  policies, and session policies are out of scope.
- Cross-account trust is not followed. Only principals inside the snapshot are analyzed.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q && ruff check .
```

The test suite covers the policy engine (wildcards, Deny precedence,
boundaries, variables, encodings) and every technique end to end against
`examples/vulnerable-account.json`.

## Responsible use

Run `iampath` only against AWS accounts you own or are explicitly authorized to
assess. It reads an exported configuration file and never makes changes to an account.

## References

- Rhino Security Labs, *AWS IAM Privilege Escalation: Methods and Mitigation*
- AWS docs, *Policy evaluation logic*
- MITRE ATT&CK, *Cloud matrix*

## License

MIT
