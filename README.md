# CutCloudWaste AWS Audit Tool

A comprehensive Python tool that audits your AWS account for waste and overspending, generating a detailed PDF report with potential savings.

## Features

### Audit Checks
- **EC2**: Idle instances, stopped with EBS, previous-gen types, oversized
- **EBS**: Unattached volumes, old snapshots, gp2→gp3 opportunities
- **Elastic IPs**: Unattached IPs ($3.60/month each!)
- **RDS**: Idle databases, old snapshots, unnecessary Multi-AZ, previous-gen
- **Load Balancers**: No healthy targets, no traffic
- **S3**: Missing lifecycle policies, storage class optimization, incomplete multipart uploads
- **NAT Gateways**: Low utilization
- **Lambda**: Over-provisioned memory, unused functions
- **CloudWatch**: Excessive log retention

### Output
- Professional PDF report with:
  - Executive summary with total potential savings
  - Resource-by-resource findings with $ estimates
  - Prioritized recommendations

## Installation

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Basic Usage
```bash
python -m src.main --access-key YOUR_ACCESS_KEY --secret-key YOUR_SECRET_KEY
```

### Specify Regions
```bash
python -m src.main --access-key KEY --secret-key SECRET --regions us-east-1,us-west-2
```

### Output to Specific File
```bash
python -m src.main --access-key KEY --secret-key SECRET --output my-report.pdf
```

### Full Options
```bash
python -m src.main --help
```

## Required AWS Permissions

The tool requires read-only access to audit resources. Recommended IAM policy:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ec2:Describe*",
                "rds:Describe*",
                "s3:GetBucketLocation",
                "s3:GetLifecycleConfiguration",
                "s3:ListAllMyBuckets",
                "s3:ListBucket",
                "s3:ListBucketMultipartUploads",
                "elasticloadbalancing:Describe*",
                "lambda:List*",
                "lambda:GetFunction",
                "cloudwatch:GetMetricStatistics",
                "cloudwatch:ListMetrics",
                "logs:DescribeLogGroups",
                "pricing:GetProducts"
            ],
            "Resource": "*"
        }
    ]
}
```

Or simply attach the `ReadOnlyAccess` managed policy.

## Security

- Credentials are **never logged** or stored
- Credentials are used only during execution
- All temporary files are cleaned up
- Report contains resource IDs but no sensitive data

## Project Structure

```
audit-tool/
├── requirements.txt
├── README.md
├── src/
│   ├── __init__.py
│   ├── main.py              # CLI entry point
│   ├── auditors/            # Service-specific auditors
│   │   ├── __init__.py
│   │   ├── base.py          # Base auditor class
│   │   ├── ec2.py
│   │   ├── ebs.py
│   │   ├── elastic_ip.py
│   │   ├── rds.py
│   │   ├── s3.py
│   │   ├── elb.py
│   │   ├── lambda_.py
│   │   ├── nat_gateway.py
│   │   └── cloudwatch.py
│   ├── report/
│   │   ├── __init__.py
│   │   └── pdf_generator.py # PDF report generation
│   └── utils/
│       ├── __init__.py
│       ├── pricing.py       # AWS pricing estimates
│       └── aws_helpers.py   # AWS utility functions
└── tests/
    └── ...
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

MIT License - See LICENSE file for details.

---

Built by [CutCloudWaste.com](https://cutcloudwaste.com)
