# AWS IAM Security Auditor (local AI-assisted)

A read-only AWS IAM inventory and heuristic security assessment tool. Python rules produce the findings; local Ollama/Qwen explains those findings in a separate report.

## Safety model

- Uses AWS IAM read APIs only.
- Never retrieves secret access-key material.
- Never changes AWS resources or policies.
- Treats model output as advisory, not authoritative.
- Run first against a sandbox AWS account or a dedicated read-only audit role.

## 1. Arch Linux setup

```bash
sudo pacman -S --needed python python-pip python-virtualenv git aws-cli
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pyyaml
```

## 2. AWS credentials

Configure a named profile using your normal approved AWS process:

```bash
aws configure --profile security-audit
aws sts get-caller-identity --profile security-audit
```

Prefer IAM Identity Center / SSO for human access where your organization uses it:

```bash
aws configure sso --profile security-audit
aws sso login --profile security-audit
aws sts get-caller-identity --profile security-audit
```

The identity needs read-only permissions for the IAM inventory and access-key metadata calls used by this project. A starting policy is included in `iam-readonly-policy.json`; have an AWS administrator review and attach it through your normal change process. Do not use root credentials.

## 3. Configure

Edit `config.yaml`. Keep Ollama bound to `127.0.0.1:11434`.

## 4. Run

```bash
python main.py --profile security-audit
```

Skip AI and run deterministic rules only:

```bash
python main.py --profile security-audit --no-ai
```

Run tests:

```bash
pytest -q
```

Reports are written to `reports/`.

## Current detection coverage

- IAM user with no registered MFA device.
- Active access key with no recorded last-use timestamp.
- Allow statements containing wildcard actions or resources.
- Role trust policy with wildcard principal.
- Attached and inline user/role policies, where included in the IAM authorization details response.

## Known limitations

This is for educational purpose, not a replacement for IAM Access Analyzer, AWS Config, Security Hub, formal policy evaluation or a professional cloud security assessment. It does not calculate all effective permissions or inspect every AWS resource policy, SCP, permissions boundary, session policy, identity provider or service control. A wildcard heuristic can produce false positives and misses contextual risks. Findings require human validation.
