import argparse
import os
import yaml

from auditor.iam_auditor import IAMAuditor, write_reports
from ai.ollama_explainer import explain_findings


def main():
    parser = argparse.ArgumentParser(description="Read-only AWS IAM Security Auditor")
    parser.add_argument("--profile", help="AWS CLI profile (overrides config)")
    parser.add_argument("--region", help="AWS region (IAM is global; used for session setup)")
    parser.add_argument("--no-ai", action="store_true", help="Skip local Ollama explanations")
    args = parser.parse_args()

    with open("config.yaml", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    profile = args.profile or config["aws"].get("profile")
    region = args.region or config["aws"].get("region", "us-east-1")

    auditor = IAMAuditor(profile=profile, region=region)
    result = auditor.run()
    json_path, md_path = write_reports(result)

    print(f"Account: {result['account_id']}")
    print(f"Inventory: {result['inventory']}")
    print(f"Findings: {result['finding_counts']}")
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {md_path}")

    use_ai = config["aws"].get("use_local_ai", True) and not args.no_ai
    if use_ai and result["findings"]:
        ollama_cfg = config["ollama"]
        try:
            explanation = explain_findings(
                result["findings"],
                ollama_cfg["host"],
                ollama_cfg["model"],
                int(ollama_cfg.get("timeout_seconds", 180)),
            )
            ai_path = md_path.replace(".md", "-ai-explanations.md")
            with open(ai_path, "w", encoding="utf-8") as f:
                f.write("# Local AI explanations\n\n")
                f.write("> AI-generated interpretation. Validate all recommendations independently.\n\n")
                f.write(explanation)
            print(f"AI explanation: {ai_path}")
        except Exception as exc:
            print(f"Local AI explanation skipped: {exc}")
            print("The deterministic audit reports are still available.")


if __name__ == "__main__":
    main()
