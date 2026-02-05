# CutCloudWaste CLI

Find orphaned and idle AWS resources costing you money.

![Python](https://img.shields.io/badge/python-3.9+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## What It Finds

| Service | Waste Types |
|---------|-------------|
| **EC2** | Idle instances, stopped instances with EBS, previous-gen types, oversized |
| **EBS** | Unattached volumes, old snapshots, gp2→gp3 opportunities |
| **Elastic IPs** | Unattached IPs ($3.60/month each!) |
| **RDS** | Idle databases, old snapshots, unnecessary Multi-AZ |
| **Load Balancers** | No healthy targets, no traffic |
| **S3** | Missing lifecycle policies, incomplete multipart uploads |
| **NAT Gateways** | Low utilization |
| **Lambda** | Over-provisioned memory, unused functions |
| **CloudWatch** | Excessive log retention |

## Installation

```bash
pip install cutcloudwaste
```

Or from source:

```bash
git clone https://github.com/TheLittleAppCo/cutcloudwaste-cli.git
cd cutcloudwaste-cli
pip install -e .
```

## Usage

```bash
# Basic scan
cutcloudwaste --access-key YOUR_KEY --secret-key YOUR_SECRET

# Specific regions
cutcloudwaste --access-key KEY --secret-key SECRET --regions us-east-1,us-west-2

# Output to specific file
cutcloudwaste --access-key KEY --secret-key SECRET --output my-report.pdf
```

Or run directly with Python:

```bash
python -m src.main --access-key KEY --secret-key SECRET
```

## Output

Generates a professional PDF report with:
- Executive summary with total potential savings
- Resource-by-resource findings with $ estimates
- Prioritized recommendations

## Required AWS Permissions

Read-only access is sufficient. Attach the `ReadOnlyAccess` managed policy, or use this minimal policy:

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

## Security

- Credentials are **never** logged or stored
- Used only during execution
- Report contains resource IDs but no sensitive data

## Contributing

PRs welcome! Please open an issue first to discuss major changes.

## License

MIT - See [LICENSE](LICENSE)

---

Built by [CutCloudWaste.com](https://cutcloudwaste.com)
