from auditor.iam_auditor import analyze_policy, analyze_trust_policy

def test_group_policy_wildcard_detected():
    findings = analyze_policy(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                }
            ]
        },
        "Developers",
        "group policy"
    )

    assert any(
        f["severity"] == "CRITICAL"
        for f in findings
    )
def test_wildcard_policy_detected():
    findings = analyze_policy({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }]
    }, "test-user", "unit test")
    assert any(f["severity"] == "CRITICAL" for f in findings)


def test_restricted_policy_not_flagged_for_wildcard():
    findings = analyze_policy({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": ["arn:aws:s3:::example/*"]
        }]
    }, "test-user", "unit test")
    assert findings == []


def test_wildcard_trust_detected():
    findings = analyze_trust_policy({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRole"
        }]
    }, "test-role")
    assert findings and findings[0]["severity"] == "CRITICAL"
