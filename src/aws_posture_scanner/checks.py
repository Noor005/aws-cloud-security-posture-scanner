def check_s3_buckets(snapshot):
    """Return security findings for the S3 buckets in a snapshot."""

    findings = []

    for bucket in snapshot.get("s3_buckets", []):
        bucket_name = bucket["name"]

        if not bucket.get("public_access_block", False):
            findings.append(
                {
                    "severity": "HIGH",
                    "resource": bucket_name,
                    "issue": "S3 Block Public Access is not enabled",
                    "remediation": "Enable all S3 Block Public Access settings.",
                }
            )

        if not bucket.get("encryption", False):
            findings.append(
                {
                    "severity": "HIGH",
                    "resource": bucket_name,
                    "issue": "S3 default encryption is not configured",
                    "remediation": "Configure default server-side encryption.",
                }
            )

        if bucket.get("versioning") != "Enabled":
            findings.append(
                {
                    "severity": "MEDIUM",
                    "resource": bucket_name,
                    "issue": "S3 versioning is not enabled",
                    "remediation": "Enable bucket versioning.",
                }
            )

    return findings
def check_security_groups(snapshot):
    """Return findings for security groups with risky public access."""

    findings = []

    for group in snapshot.get("security_groups", []):
        for permission in group.get("ip_permissions", []):
            if permission.get("cidr") != "0.0.0.0/0":
                continue

            from_port = permission.get("from_port")
            to_port = permission.get("to_port")

            if from_port <= 22 <= to_port:
                findings.append(
                    {
                        "severity": "HIGH",
                        "resource": group["group_id"],
                        "issue": "SSH is exposed to the internet",
                        "remediation": (
                            "Restrict port 22 to approved networks or use "
                            "AWS Systems Manager Session Manager."
                        ),
                    }
                )

    return findings
def check_cloudtrail(snapshot):
    """Return findings for insecure CloudTrail configuration."""

    findings = []
    cloudtrail = snapshot.get("cloudtrail", {})

    if not cloudtrail.get("enabled", False):
        findings.append(
            {
                "severity": "HIGH",
                "resource": "CloudTrail",
                "issue": "CloudTrail logging is not enabled",
                "remediation": "Enable CloudTrail to record AWS account activity.",
            }
        )

    if not cloudtrail.get("multi_region", False):
        findings.append(
            {
                "severity": "MEDIUM",
                "resource": "CloudTrail",
                "issue": "CloudTrail is not configured for all regions",
                "remediation": "Configure a multi-region CloudTrail trail.",
            }
        )

    if not cloudtrail.get("log_file_validation", False):
        findings.append(
            {
                "severity": "MEDIUM",
                "resource": "CloudTrail",
                "issue": "CloudTrail log-file validation is disabled",
                "remediation": "Enable log-file validation for integrity checking.",
            }
        )

    return findings
def check_ebs_volumes(snapshot):
    """Return findings for unencrypted EBS volumes."""

    findings = []

    for volume in snapshot.get("ebs_volumes", []):
        if not volume.get("encrypted", False):
            findings.append(
                {
                    "severity": "HIGH",
                    "resource": volume["volume_id"],
                    "issue": "EBS volume is not encrypted",
                    "remediation": (
                        "Create an encrypted snapshot and replace the "
                        "unencrypted volume."
                    ),
                }
            )

    return findings
