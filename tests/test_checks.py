import unittest

from src.aws_posture_scanner.checks import (
    check_cloudtrail,
    check_ebs_volumes,
    check_s3_buckets,
    check_security_groups,

)


class S3SecurityChecksTest(unittest.TestCase):

    def test_secure_bucket_has_no_findings(self):
        snapshot = {
            "s3_buckets": [
                {
                    "name": "secure-bucket",
                    "public_access_block": True,
                    "encryption": True,
                    "versioning": "Enabled",
                }
            ]
        }

        findings = check_s3_buckets(snapshot)

        self.assertEqual(findings, [])

    def test_risky_bucket_has_three_findings(self):
        snapshot = {
            "s3_buckets": [
                {
                    "name": "risky-bucket",
                    "public_access_block": False,
                    "encryption": False,
                    "versioning": "Disabled",
                }
            ]
        }

        findings = check_s3_buckets(snapshot)

        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[2]["severity"], "MEDIUM")

class SecurityGroupChecksTest(unittest.TestCase):

    def test_public_ssh_creates_high_finding(self):
        snapshot = {
            "security_groups": [
                {
                    "group_id": "sg-public-admin",
                    "ip_permissions": [
                        {
                            "from_port": 22,
                            "to_port": 22,
                            "cidr": "0.0.0.0/0",
                        }
                    ],
                }
            ]
        }

        findings = check_security_groups(snapshot)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(
            findings[0]["issue"],
            "SSH is exposed to the internet",
        )

class CloudTrailChecksTest(unittest.TestCase):

    def test_disabled_cloudtrail_has_three_findings(self):
        snapshot = {
            "cloudtrail": {
                "enabled": False,
                "multi_region": False,
                "log_file_validation": False,
            }
        }

        findings = check_cloudtrail(snapshot)

        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["resource"], "CloudTrail")



if __name__ == "__main__":
    unittest.main()
class EBSVolumeChecksTest(unittest.TestCase):

    def test_unencrypted_volume_creates_high_finding(self):
        snapshot = {
            "ebs_volumes": [
                {
                    "volume_id": "vol-unencrypted-test",
                    "encrypted": False,
                }
            ]
        }

        findings = check_ebs_volumes(snapshot)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(
            findings[0]["issue"],
            "EBS volume is not encrypted",
        )
