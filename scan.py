import json
from pathlib import Path

from src.aws_posture_scanner.checks import (
    check_cloudtrail,
    check_ebs_volumes,
    check_s3_buckets,
    check_security_groups,
)


def main():
    snapshot_path = Path("sample_data/aws_snapshot.json")
    snapshot = json.loads(snapshot_path.read_text())

    findings = check_s3_buckets(snapshot)

    findings.extend(check_security_groups(snapshot))

    findings.extend(check_ebs_volumes(snapshot))

    findings.extend(check_cloudtrail(snapshot))

    print(f"Scan completed: {len(findings)} finding(s)\n")

    for number, finding in enumerate(findings, start=1):
        print(f"{number}. [{finding['severity']}] {finding['issue']}")
        print(f"   Resource: {finding['resource']}")
        print(f"   Fix: {finding['remediation']}\n")

    reports_directory = Path("reports")
    reports_directory.mkdir(exist_ok=True)

    report_path = reports_directory / "findings.json"
    report_path.write_text(json.dumps(findings, indent=2) + "\n")

    print(f"Report saved to: {report_path}")


if __name__ == "__main__":
    main()
