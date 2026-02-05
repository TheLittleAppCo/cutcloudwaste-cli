"""Elastic Load Balancer Auditor"""

import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_cloudwatch_metric

logger = logging.getLogger(__name__)


class ELBAuditor(BaseAuditor):
    """Auditor for Elastic Load Balancers (ALB, NLB, CLB)."""
    
    SERVICE_NAME = "ELB"
    
    # Thresholds
    LOW_REQUEST_THRESHOLD = 100  # Requests per day considered "no traffic"
    MONITORING_DAYS = 7
    
    def audit(self) -> List[Finding]:
        """Run ELB audit checks."""
        logger.info(f"Auditing Load Balancers in {self.region}")
        
        # Audit v2 load balancers (ALB, NLB)
        self._audit_v2_load_balancers()
        
        # Audit Classic Load Balancers
        self._audit_classic_load_balancers()
        
        return self.findings
    
    def _audit_v2_load_balancers(self):
        """Audit ALBs and NLBs."""
        elbv2 = self.get_client('elbv2')
        cloudwatch = self.get_client('cloudwatch')
        
        result = self.safe_api_call(elbv2.describe_load_balancers)
        if not result:
            return
        
        lbs = result.get('LoadBalancers', [])
        logger.info(f"Found {len(lbs)} v2 load balancers in {self.region}")
        
        for lb in lbs:
            lb_arn = lb['LoadBalancerArn']
            lb_name = lb['LoadBalancerName']
            lb_type = lb['Type']  # 'application' or 'network'
            state = lb.get('State', {}).get('Code', 'unknown')
            
            if state != 'active':
                continue
            
            # Check for healthy targets
            self._check_target_health(elbv2, lb)
            
            # Check for traffic
            self._check_traffic(cloudwatch, lb)
    
    def _check_target_health(self, elbv2, lb: Dict):
        """Check if load balancer has healthy targets."""
        lb_arn = lb['LoadBalancerArn']
        lb_name = lb['LoadBalancerName']
        lb_type = lb['Type']
        
        # Get target groups
        tg_result = self.safe_api_call(
            elbv2.describe_target_groups,
            LoadBalancerArn=lb_arn
        )
        
        if not tg_result:
            return
        
        target_groups = tg_result.get('TargetGroups', [])
        
        if not target_groups:
            # No target groups attached
            monthly_cost = (PricingEstimator.get_alb_monthly_rate() 
                          if lb_type == 'application' 
                          else PricingEstimator.get_nlb_monthly_rate())
            
            self.add_finding(
                resource_id=lb_name,
                issue=f"Load balancer '{lb_name}' has no target groups",
                recommendation="Delete if not in use, or attach target groups",
                estimated_monthly_savings=monthly_cost,
                severity=Severity.HIGH,
                details={
                    'lb_name': lb_name,
                    'lb_type': lb_type,
                    'lb_arn': lb_arn,
                }
            )
            return
        
        # Check health of all target groups
        all_unhealthy = True
        total_healthy = 0
        total_targets = 0
        
        for tg in target_groups:
            tg_arn = tg['TargetGroupArn']
            
            health_result = self.safe_api_call(
                elbv2.describe_target_health,
                TargetGroupArn=tg_arn
            )
            
            if health_result:
                targets = health_result.get('TargetHealthDescriptions', [])
                total_targets += len(targets)
                
                for target in targets:
                    state = target.get('TargetHealth', {}).get('State', '')
                    if state == 'healthy':
                        all_unhealthy = False
                        total_healthy += 1
        
        if total_targets > 0 and all_unhealthy:
            monthly_cost = (PricingEstimator.get_alb_monthly_rate() 
                          if lb_type == 'application' 
                          else PricingEstimator.get_nlb_monthly_rate())
            
            self.add_finding(
                resource_id=lb_name,
                issue=f"Load balancer '{lb_name}' has no healthy targets ({total_targets} targets, all unhealthy)",
                recommendation="Fix target health issues or delete load balancer if not needed",
                estimated_monthly_savings=monthly_cost,
                severity=Severity.HIGH,
                details={
                    'lb_name': lb_name,
                    'lb_type': lb_type,
                    'total_targets': total_targets,
                    'healthy_targets': total_healthy,
                }
            )
    
    def _check_traffic(self, cloudwatch, lb: Dict):
        """Check if load balancer has traffic."""
        lb_arn = lb['LoadBalancerArn']
        lb_name = lb['LoadBalancerName']
        lb_type = lb['Type']
        
        # Extract the ARN suffix for CloudWatch dimensions
        # Format: arn:aws:elasticloadbalancing:region:account:loadbalancer/app/name/id
        arn_parts = lb_arn.split(':loadbalancer/')
        if len(arn_parts) < 2:
            return
        
        lb_suffix = arn_parts[1]  # e.g., "app/my-lb/1234567890"
        
        # Get request count (for ALB)
        if lb_type == 'application':
            request_count = get_cloudwatch_metric(
                cloudwatch,
                namespace='AWS/ApplicationELB',
                metric_name='RequestCount',
                dimensions=[{'Name': 'LoadBalancer', 'Value': lb_suffix}],
                days=self.MONITORING_DAYS,
                statistic='Sum'
            )
            
            if request_count is not None:
                daily_avg = request_count / self.MONITORING_DAYS
                
                if daily_avg < self.LOW_REQUEST_THRESHOLD:
                    monthly_cost = PricingEstimator.get_alb_monthly_rate()
                    
                    self.add_finding(
                        resource_id=lb_name,
                        issue=f"ALB '{lb_name}' has very low traffic ({daily_avg:.0f} requests/day avg)",
                        recommendation="Review if this load balancer is still needed",
                        estimated_monthly_savings=monthly_cost,
                        severity=Severity.MEDIUM,
                        details={
                            'lb_name': lb_name,
                            'daily_avg_requests': daily_avg,
                            'monitoring_days': self.MONITORING_DAYS,
                        }
                    )
    
    def _audit_classic_load_balancers(self):
        """Audit Classic Load Balancers."""
        elb = self.get_client('elb')
        cloudwatch = self.get_client('cloudwatch')
        
        result = self.safe_api_call(elb.describe_load_balancers)
        if not result:
            return
        
        lbs = result.get('LoadBalancerDescriptions', [])
        logger.info(f"Found {len(lbs)} Classic load balancers in {self.region}")
        
        for lb in lbs:
            lb_name = lb['LoadBalancerName']
            instances = lb.get('Instances', [])
            
            # Flag CLBs - they're deprecated
            self._flag_classic_lb(lb)
            
            # Check for no instances
            if not instances:
                monthly_cost = PricingEstimator.get_clb_monthly_rate()
                
                self.add_finding(
                    resource_id=lb_name,
                    issue=f"Classic Load Balancer '{lb_name}' has no registered instances",
                    recommendation="Migrate to ALB/NLB and delete, or register instances",
                    estimated_monthly_savings=monthly_cost,
                    severity=Severity.HIGH,
                    details={
                        'lb_name': lb_name,
                        'instance_count': 0,
                    }
                )
    
    def _flag_classic_lb(self, lb: Dict):
        """Flag Classic Load Balancer for migration."""
        lb_name = lb['LoadBalancerName']
        instances = lb.get('Instances', [])
        
        # CLBs should be migrated to ALB/NLB
        # Savings come from better pricing model and features
        self.add_finding(
            resource_id=lb_name,
            issue=f"Classic Load Balancer '{lb_name}' - deprecated, should migrate",
            recommendation="Migrate to Application Load Balancer (ALB) for HTTP/HTTPS or Network Load Balancer (NLB) for TCP",
            estimated_monthly_savings=5.0,  # Rough estimate of migration benefit
            severity=Severity.LOW,
            details={
                'lb_name': lb_name,
                'instance_count': len(instances),
                'migration_benefit': 'Better features, potentially lower cost with new pricing model',
            }
        )
