# AWS Cloud Security Posture Scanner

A Python security automation project that evaluates AWS configuration snapshots, identifies common cloud security risks, assigns severity levels, recommends remediation, and saves findings as a JSON report.

The scanner currently operates in offline demonstration mode, allowing its detection logic to be tested safely without creating or modifying AWS resources.

## Security checks

The scanner identifies:

- S3 Block Public Access not enabled
- S3 default encryption not configured
- S3 versioning not enabled
- Security groups exposing SSH to the internet
- CloudTrail logging not enabled
- CloudTrail not configured for all regions
- CloudTrail log-file validation disabled
- Unencrypted EBS volumes

## How it works

1. Reads a normalized AWS configuration snapshot from JSON.
2. Evaluates resources using Python security rules.
3. Assigns `HIGH` or `MEDIUM` severity.
4. Prints findings and recommended remediation.
5. Saves structured results to `reports/findings.json`.

## Technologies

- Python
- JSON
- AWS security concepts
- Unit testing
- GitHub Actions
- Git

## Project structure

```text
.
├── .github/workflows/security-check.yml
├── sample_data/aws_snapshot.json
├── src/aws_posture_scanner/
│   ├── __init__.py
│   └── checks.py
├── tests/test_checks.py
├── scan.py
├── requirements.txt
└── README.md
```

## Run locally

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Run the scanner:

```bash
python scan.py
```

## Run the tests

```bash
python -m unittest discover -s tests -v
```

The test suite validates secure and insecure S3 configurations, public SSH exposure, disabled CloudTrail controls, and unencrypted EBS volumes.

## Example finding

```text
[HIGH] EBS volume is not encrypted
Resource: vol-unencrypted-example
Fix: Create an encrypted snapshot and replace the unencrypted volume.
```

## Security and safety

- The included snapshot contains fictional resources.
- The current scanner does not deploy or modify AWS resources.
- Findings are written locally to an ignored `reports/` directory.
- GitHub Actions automatically checks syntax, runs tests, and executes the sample scan.

## Future improvement

Add a read-only Boto3 collector that gathers live AWS configuration data using least-privilege permissions and passes the normalized results to the existing detection engine.
