"""CloudWatch Logs Auditor"""

import logging
from typing import List, Dict, Optional

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator

logger = logging.getLogger(__name__)


class CloudWatchAuditor(BaseAuditor):
    """Auditor for CloudWatch Logs."""
    
    SERVICE_NAME = "CloudWatch"
    
    # Retention periods in days that are considered excessive for most use cases
    EXCESSIVE_RETENTION_DAYS = 365  # 1 year
    RECOMMENDED_RETENTION_DAYS = 90
    
    def audit(self) -> List[Finding]:
        """Run CloudWatch audit checks."""
        logger.info(f"Auditing CloudWatch in {self.region}")
        
        logs = self.get_client('logs')
        
        # Audit log groups
        self._audit_log_groups(logs)
        
        return self.findings
    
    def _audit_log_groups(self, logs):
        """Audit CloudWatch Log Groups."""
        log_groups = self._list_log_groups(logs)
        
        if not log_groups:
            return
        
        logger.info(f"Found {len(log_groups)} log groups in {self.region}")
        
        # Analyze retention settings
        never_expire_groups = []
        excessive_retention_groups = []
        
        for lg in log_groups:
            name = lg['logGroupName']
            retention = lg.get('retentionInDays')  # None means never expire
            stored_bytes = lg.get('storedBytes', 0)
            
            if retention is None:
                never_expire_groups.append({
                    'name': name,
                    'stored_bytes': stored_bytes,
                })
            elif retention > self.EXCESSIVE_RETENTION_DAYS:
                excessive_retention_groups.append({
                    'name': name,
                    'retention': retention,
                    'stored_bytes': stored_bytes,
                })
        
        # Report findings
        for lg in never_expire_groups:
            self._flag_never_expire(lg)
        
        for lg in excessive_retention_groups:
            self._flag_excessive_retention(lg)
    
    def _list_log_groups(self, logs) -> List[Dict]:
        """List all log groups."""
        groups = []
        
        result = self.safe_api_call(logs.describe_log_groups)
        if not result:
            return groups
        
        groups.extend(result.get('logGroups', []))
        
        # Handle pagination
        while result and result.get('nextToken'):
            result = self.safe_api_call(
                logs.describe_log_groups,
                nextToken=result['nextToken']
            )
            if result:
                groups.extend(result.get('logGroups', []))
        
        return groups
    
    def _flag_never_expire(self, lg: Dict):
        """Flag log group with no expiration."""
        name = lg['name']
        stored_bytes = lg['stored_bytes']
        stored_gb = stored_bytes / (1024 ** 3)
        
        # Calculate current monthly storage cost
        monthly_cost = stored_gb * PricingEstimator.CLOUDWATCH_LOGS_STORAGE_PER_GB
        
        # Estimate savings from setting retention
        # If we set 90-day retention, we'd eventually reduce to ~25% of current
        estimated_savings = monthly_cost * 0.75 if stored_gb > 1 else monthly_cost * 0.5
        
        self.add_finding(
            resource_id=name,
            issue=f"Log group '{name}' has no expiration (currently {stored_gb:.2f} GB)",
            recommendation=f"Set retention policy (e.g., {self.RECOMMENDED_RETENTION_DAYS} days) to control costs",
            estimated_monthly_savings=estimated_savings,
            severity=Severity.MEDIUM if stored_gb > 10 else Severity.LOW,
            details={
                'log_group_name': name,
                'stored_gb': stored_gb,
                'current_monthly_cost': monthly_cost,
                'recommended_retention_days': self.RECOMMENDED_RETENTION_DAYS,
            }
        )
    
    def _flag_excessive_retention(self, lg: Dict):
        """Flag log group with excessive retention."""
        name = lg['name']
        retention = lg['retention']
        stored_bytes = lg['stored_bytes']
        stored_gb = stored_bytes / (1024 ** 3)
        
        # Skip small log groups
        if stored_gb < 0.1:
            return
        
        monthly_cost = stored_gb * PricingEstimator.CLOUDWATCH_LOGS_STORAGE_PER_GB
        
        # Estimate savings from reducing retention
        # Rough estimate: reducing from 365 to 90 days saves ~75% storage
        retention_ratio = self.RECOMMENDED_RETENTION_DAYS / retention
        estimated_savings = monthly_cost * (1 - retention_ratio)
        
        if estimated_savings < 0.50:  # Skip if savings are minimal
            return
        
        self.add_finding(
            resource_id=name,
            issue=f"Log group '{name}' has {retention}-day retention ({stored_gb:.2f} GB)",
            recommendation=f"Consider reducing retention to {self.RECOMMENDED_RETENTION_DAYS} days",
            estimated_monthly_savings=estimated_savings,
            severity=Severity.LOW,
            details={
                'log_group_name': name,
                'current_retention_days': retention,
                'recommended_retention_days': self.RECOMMENDED_RETENTION_DAYS,
                'stored_gb': stored_gb,
                'current_monthly_cost': monthly_cost,
            }
        )
