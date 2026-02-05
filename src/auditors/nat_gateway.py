"""NAT Gateway Auditor"""

import logging
from typing import List, Dict

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_cloudwatch_metric

logger = logging.getLogger(__name__)


class NATGatewayAuditor(BaseAuditor):
    """Auditor for NAT Gateways."""
    
    SERVICE_NAME = "NAT Gateway"
    
    # Thresholds
    LOW_TRAFFIC_GB_PER_DAY = 1.0  # GB/day considered low utilization
    MONITORING_DAYS = 7
    
    def audit(self) -> List[Finding]:
        """Run NAT Gateway audit checks."""
        logger.info(f"Auditing NAT Gateways in {self.region}")
        
        ec2 = self.get_client('ec2')
        cloudwatch = self.get_client('cloudwatch')
        
        result = self.safe_api_call(ec2.describe_nat_gateways)
        if not result:
            return self.findings
        
        nat_gateways = [
            ngw for ngw in result.get('NatGateways', [])
            if ngw.get('State') == 'available'
        ]
        
        logger.info(f"Found {len(nat_gateways)} active NAT Gateways in {self.region}")
        
        for ngw in nat_gateways:
            ngw_id = ngw['NatGatewayId']
            
            # Check for low utilization
            self._check_utilization(cloudwatch, ngw)
        
        # Check for multiple NAT Gateways in same VPC
        self._check_redundancy(nat_gateways)
        
        return self.findings
    
    def _check_utilization(self, cloudwatch, ngw: Dict):
        """Check NAT Gateway utilization."""
        ngw_id = ngw['NatGatewayId']
        vpc_id = ngw.get('VpcId', 'unknown')
        subnet_id = ngw.get('SubnetId', 'unknown')
        
        # Get bytes out (traffic going through NAT)
        bytes_out = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/NATGateway',
            metric_name='BytesOutToDestination',
            dimensions=[{'Name': 'NatGatewayId', 'Value': ngw_id}],
            days=self.MONITORING_DAYS,
            statistic='Sum'
        )
        
        bytes_in = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/NATGateway',
            metric_name='BytesInFromDestination',
            dimensions=[{'Name': 'NatGatewayId', 'Value': ngw_id}],
            days=self.MONITORING_DAYS,
            statistic='Sum'
        )
        
        total_bytes = (bytes_out or 0) + (bytes_in or 0)
        total_gb = total_bytes / (1024 ** 3)
        daily_avg_gb = total_gb / self.MONITORING_DAYS
        
        # Check for very low traffic
        if daily_avg_gb < self.LOW_TRAFFIC_GB_PER_DAY:
            # NAT Gateway base cost is ~$32/month plus data processing
            monthly_cost = PricingEstimator.get_nat_gateway_monthly_rate(daily_avg_gb * 30)
            
            self.add_finding(
                resource_id=ngw_id,
                issue=f"Low-utilization NAT Gateway ({daily_avg_gb:.2f} GB/day avg over {self.MONITORING_DAYS} days)",
                recommendation="Review if NAT Gateway is needed. Consider NAT instances for low-traffic scenarios, or VPC endpoints for AWS services",
                estimated_monthly_savings=monthly_cost * 0.5,  # Conservative estimate
                severity=Severity.MEDIUM if daily_avg_gb < 0.1 else Severity.LOW,
                details={
                    'nat_gateway_id': ngw_id,
                    'vpc_id': vpc_id,
                    'subnet_id': subnet_id,
                    'daily_avg_gb': daily_avg_gb,
                    'total_gb_7_days': total_gb,
                    'monthly_cost': monthly_cost,
                }
            )
        
        # Check for zero traffic (might be unused)
        if total_bytes == 0:
            monthly_cost = PricingEstimator.get_nat_gateway_monthly_rate(0)
            
            self.add_finding(
                resource_id=ngw_id,
                issue=f"NAT Gateway with zero traffic over {self.MONITORING_DAYS} days",
                recommendation="Delete if not in use",
                estimated_monthly_savings=monthly_cost,
                severity=Severity.HIGH,
                details={
                    'nat_gateway_id': ngw_id,
                    'vpc_id': vpc_id,
                    'subnet_id': subnet_id,
                    'monitoring_days': self.MONITORING_DAYS,
                }
            )
    
    def _check_redundancy(self, nat_gateways: List[Dict]):
        """Check for potentially unnecessary NAT Gateway redundancy."""
        # Group by VPC
        vpc_nat_gateways: Dict[str, List[Dict]] = {}
        
        for ngw in nat_gateways:
            vpc_id = ngw.get('VpcId', 'unknown')
            if vpc_id not in vpc_nat_gateways:
                vpc_nat_gateways[vpc_id] = []
            vpc_nat_gateways[vpc_id].append(ngw)
        
        # Flag VPCs with multiple NAT Gateways (informational)
        for vpc_id, ngws in vpc_nat_gateways.items():
            if len(ngws) > 1:
                # This might be intentional for HA, but worth noting
                monthly_cost_per_ngw = PricingEstimator.get_nat_gateway_monthly_rate(0)
                total_monthly = monthly_cost_per_ngw * len(ngws)
                
                # Low severity - multiple NAT GWs might be intentional for HA
                self.add_finding(
                    resource_id=vpc_id,
                    issue=f"VPC has {len(ngws)} NAT Gateways (${total_monthly:.0f}/month base cost)",
                    recommendation="Review if all NAT Gateways are needed. One per AZ is typical for HA, but non-prod may only need one",
                    estimated_monthly_savings=monthly_cost_per_ngw,  # Potential to remove one
                    severity=Severity.INFO,
                    details={
                        'vpc_id': vpc_id,
                        'nat_gateway_count': len(ngws),
                        'nat_gateway_ids': [n['NatGatewayId'] for n in ngws],
                        'subnets': [n.get('SubnetId') for n in ngws],
                    }
                )
