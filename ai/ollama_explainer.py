from __future__ import annotations

import json
import os
from ollama import Client


def explain_findings(findings: list[dict], host: str, model: str,
                     timeout_seconds: int = 180) -> str:
    """Ask local Ollama to explain existing findings; it cannot alter audit results."""
    client = Client(host=host, timeout=timeout_seconds)
    payload = json.dumps(findings, indent=2)
    prompt = f"""
You are assisting a cloud security engineer.
Explain the following already-detected AWS IAM findings.

Rules:
- Do not invent findings or claim that a configuration is exploitable without evidence.
- Preserve the finding severity; you may explain why human review could change prioritization.
- For each finding, explain impact, validation steps, and least-privilege remediation.
- Clearly distinguish evidence from assumptions.
- Do not ask for AWS credentials, secrets, access keys or account-specific sensitive data.
- Return concise Markdown.

Findings:
{payload}
"""
    response = client.chat(
        model=model,
        messages=[
            {"role": "system", "content": "You are a cautious AWS IAM security reviewer."},
            {"role": "user", "content": prompt},
        ],
        options={"temperature": 0.1, "num_ctx": 8192},
    )
    return response.message.content or "No explanation returned."
