"""AWS Pricing Estimator

Provides cost estimates for AWS resources. Uses approximate pricing
that can be updated or replaced with AWS Pricing API calls.
"""

import logging
from typing import Dict, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class PricingInfo:
    """Pricing information for a resource type."""
    hourly_rate: float = 0.0
    monthly_rate: float = 0.0
    gb_month_rate: float = 0.0
    description: str = ""


class PricingEstimator:
    """
    Estimates AWS resource costs.
    
    Uses approximate on-demand pricing for US regions.
    Actual costs may vary by region and usage patterns.
    """
    
    # EC2 Instance pricing (hourly, on-demand, us-east-1)
    EC2_PRICING: Dict[str, float] = {
        # Current Generation
        't3.nano': 0.0052,
        't3.micro': 0.0104,
        't3.small': 0.0208,
        't3.medium': 0.0416,
        't3.large': 0.0832,
        't3.xlarge': 0.1664,
        't3.2xlarge': 0.3328,
        'm5.large': 0.096,
        'm5.xlarge': 0.192,
        'm5.2xlarge': 0.384,
        'm5.4xlarge': 0.768,
        'm6i.large': 0.096,
        'm6i.xlarge': 0.192,
        'm6i.2xlarge': 0.384,
        'c5.large': 0.085,
        'c5.xlarge': 0.17,
        'c5.2xlarge': 0.34,
        'c6i.large': 0.085,
        'c6i.xlarge': 0.17,
        'r5.large': 0.126,
        'r5.xlarge': 0.252,
        'r5.2xlarge': 0.504,
        'r6i.large': 0.126,
        'r6i.xlarge': 0.252,
        
        # Previous Generation (typically 10-30% more expensive or similar)
        't2.nano': 0.0058,
        't2.micro': 0.0116,
        't2.small': 0.023,
        't2.medium': 0.0464,
        't2.large': 0.0928,
        't2.xlarge': 0.1856,
        'm4.large': 0.10,
        'm4.xlarge': 0.20,
        'm4.2xlarge': 0.40,
        'm3.large': 0.133,
        'm3.xlarge': 0.266,
        'c4.large': 0.10,
        'c4.xlarge': 0.199,
        'c3.large': 0.105,
        'r4.large': 0.133,
        'r4.xlarge': 0.266,
        'r3.large': 0.166,
        'i2.xlarge': 0.853,
        'd2.xlarge': 0.69,
    }
    
    # RDS Instance pricing (hourly, on-demand, Single-AZ, us-east-1)
    RDS_PRICING: Dict[str, float] = {
        'db.t3.micro': 0.017,
        'db.t3.small': 0.034,
        'db.t3.medium': 0.068,
        'db.t3.large': 0.136,
        'db.m5.large': 0.171,
        'db.m5.xlarge': 0.342,
        'db.m5.2xlarge': 0.684,
        'db.m6i.large': 0.171,
        'db.m6i.xlarge': 0.342,
        'db.r5.large': 0.24,
        'db.r5.xlarge': 0.48,
        'db.r6i.large': 0.24,
        # Previous gen
        'db.t2.micro': 0.017,
        'db.t2.small': 0.034,
        'db.t2.medium': 0.068,
        'db.m4.large': 0.175,
        'db.m4.xlarge': 0.35,
        'db.r4.large': 0.25,
        'db.r3.large': 0.24,
    }
    
    # EBS Volume pricing (per GB-month)
    EBS_PRICING: Dict[str, float] = {
        'gp2': 0.10,
        'gp3': 0.08,
        'io1': 0.125,
        'io2': 0.125,
        'st1': 0.045,
        'sc1': 0.015,
        'standard': 0.05,  # Magnetic
    }
    
    # EBS Snapshot pricing (per GB-month)
    SNAPSHOT_PRICE_PER_GB = 0.05
    
    # Elastic IP pricing (per hour when unattached)
    ELASTIC_IP_HOURLY = 0.005  # ~$3.60/month
    
    # NAT Gateway pricing
    NAT_GATEWAY_HOURLY = 0.045  # ~$32/month
    NAT_GATEWAY_PER_GB = 0.045
    
    # Load Balancer pricing (hourly)
    ALB_HOURLY = 0.0225  # ~$16/month
    NLB_HOURLY = 0.0225
    CLB_HOURLY = 0.025
    
    # S3 pricing (per GB-month)
    S3_STANDARD_PER_GB = 0.023
    S3_IA_PER_GB = 0.0125
    S3_GLACIER_PER_GB = 0.004
    S3_GLACIER_DEEP_PER_GB = 0.00099
    
    # Lambda pricing
    LAMBDA_PER_GB_SECOND = 0.0000166667
    LAMBDA_PER_REQUEST = 0.0000002
    
    # CloudWatch Logs
    CLOUDWATCH_LOGS_PER_GB = 0.50  # Ingestion
    CLOUDWATCH_LOGS_STORAGE_PER_GB = 0.03  # Storage per month
    
    @classmethod
    def get_ec2_hourly_rate(cls, instance_type: str) -> float:
        """Get EC2 instance hourly rate."""
        return cls.EC2_PRICING.get(instance_type, 0.10)  # Default estimate
    
    @classmethod
    def get_ec2_monthly_rate(cls, instance_type: str) -> float:
        """Get EC2 instance monthly rate (730 hours)."""
        return cls.get_ec2_hourly_rate(instance_type) * 730
    
    @classmethod
    def get_rds_hourly_rate(cls, instance_class: str, multi_az: bool = False) -> float:
        """Get RDS instance hourly rate."""
        rate = cls.RDS_PRICING.get(instance_class, 0.20)
        return rate * 2 if multi_az else rate
    
    @classmethod
    def get_rds_monthly_rate(cls, instance_class: str, multi_az: bool = False) -> float:
        """Get RDS instance monthly rate."""
        return cls.get_rds_hourly_rate(instance_class, multi_az) * 730
    
    @classmethod
    def get_ebs_monthly_rate(cls, volume_type: str, size_gb: int) -> float:
        """Get EBS volume monthly rate."""
        rate = cls.EBS_PRICING.get(volume_type, 0.10)
        return rate * size_gb
    
    @classmethod
    def get_snapshot_monthly_rate(cls, size_gb: float) -> float:
        """Get EBS snapshot monthly rate."""
        return cls.SNAPSHOT_PRICE_PER_GB * size_gb
    
    @classmethod
    def get_elastic_ip_monthly_rate(cls) -> float:
        """Get unattached Elastic IP monthly rate."""
        return cls.ELASTIC_IP_HOURLY * 730
    
    @classmethod
    def get_nat_gateway_monthly_rate(cls, data_processed_gb: float = 0) -> float:
        """Get NAT Gateway monthly rate."""
        hourly_cost = cls.NAT_GATEWAY_HOURLY * 730
        data_cost = cls.NAT_GATEWAY_PER_GB * data_processed_gb
        return hourly_cost + data_cost
    
    @classmethod
    def get_alb_monthly_rate(cls) -> float:
        """Get ALB monthly rate (base, without LCU charges)."""
        return cls.ALB_HOURLY * 730
    
    @classmethod
    def get_nlb_monthly_rate(cls) -> float:
        """Get NLB monthly rate (base)."""
        return cls.NLB_HOURLY * 730
    
    @classmethod
    def get_clb_monthly_rate(cls) -> float:
        """Get Classic LB monthly rate."""
        return cls.CLB_HOURLY * 730
    
    @classmethod
    def get_gp2_to_gp3_savings(cls, size_gb: int) -> float:
        """Calculate monthly savings from gp2 to gp3 migration."""
        gp2_cost = cls.EBS_PRICING['gp2'] * size_gb
        gp3_cost = cls.EBS_PRICING['gp3'] * size_gb
        return gp2_cost - gp3_cost
    
    @classmethod
    def get_s3_storage_monthly_rate(cls, size_gb: float, storage_class: str = 'STANDARD') -> float:
        """Get S3 storage monthly rate."""
        rates = {
            'STANDARD': cls.S3_STANDARD_PER_GB,
            'STANDARD_IA': cls.S3_IA_PER_GB,
            'ONEZONE_IA': cls.S3_IA_PER_GB * 0.8,
            'GLACIER': cls.S3_GLACIER_PER_GB,
            'GLACIER_IR': cls.S3_GLACIER_PER_GB * 2.5,
            'DEEP_ARCHIVE': cls.S3_GLACIER_DEEP_PER_GB,
        }
        rate = rates.get(storage_class, cls.S3_STANDARD_PER_GB)
        return rate * size_gb
    
    @classmethod
    def get_lambda_monthly_rate(cls, memory_mb: int, avg_duration_ms: float, 
                                monthly_invocations: int) -> float:
        """Estimate Lambda monthly cost."""
        gb_seconds = (memory_mb / 1024) * (avg_duration_ms / 1000) * monthly_invocations
        compute_cost = gb_seconds * cls.LAMBDA_PER_GB_SECOND
        request_cost = monthly_invocations * cls.LAMBDA_PER_REQUEST
        return compute_cost + request_cost
    
    @classmethod
    def get_cloudwatch_logs_monthly_rate(cls, size_gb: float) -> float:
        """Get CloudWatch Logs storage monthly rate."""
        return size_gb * cls.CLOUDWATCH_LOGS_STORAGE_PER_GB
    
    @classmethod
    def estimate_idle_ec2_savings(cls, instance_type: str) -> float:
        """Estimate monthly savings from terminating idle EC2."""
        return cls.get_ec2_monthly_rate(instance_type)
    
    @classmethod
    def estimate_stopped_ec2_savings(cls, ebs_volumes: list) -> float:
        """Estimate monthly savings from terminating stopped EC2 with EBS."""
        total = 0.0
        for vol in ebs_volumes:
            vol_type = vol.get('VolumeType', 'gp2')
            size = vol.get('Size', 0)
            total += cls.get_ebs_monthly_rate(vol_type, size)
        return total
    
    @classmethod
    def is_previous_gen_ec2(cls, instance_type: str) -> bool:
        """Check if EC2 instance type is previous generation."""
        prev_gen_prefixes = [
            't1.', 't2.',
            'm1.', 'm2.', 'm3.', 'm4.',
            'c1.', 'c3.', 'c4.',
            'r3.', 'r4.',
            'i2.', 'd2.',
            'g2.', 'p2.',
            'x1.', 'x1e.',
        ]
        return any(instance_type.startswith(prefix) for prefix in prev_gen_prefixes)
    
    @classmethod
    def is_previous_gen_rds(cls, instance_class: str) -> bool:
        """Check if RDS instance class is previous generation."""
        prev_gen_prefixes = [
            'db.t1.', 'db.t2.',
            'db.m1.', 'db.m2.', 'db.m3.', 'db.m4.',
            'db.r3.', 'db.r4.',
            'db.cr1.',
        ]
        return any(instance_class.startswith(prefix) for prefix in prev_gen_prefixes)
    
    @classmethod
    def format_currency(cls, amount: float) -> str:
        """Format amount as currency string."""
        if amount >= 1000:
            return f"${amount:,.0f}"
        elif amount >= 100:
            return f"${amount:.0f}"
        elif amount >= 1:
            return f"${amount:.2f}"
        else:
            return f"${amount:.4f}"
