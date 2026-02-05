"""Lambda Function Auditor"""

import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_cloudwatch_metric

logger = logging.getLogger(__name__)


class LambdaAuditor(BaseAuditor):
    """Auditor for Lambda functions."""
    
    SERVICE_NAME = "Lambda"
    
    # Thresholds
    UNUSED_DAYS = 30  # Days without invocation to consider unused
    MEMORY_UTILIZATION_THRESHOLD = 50  # % - if max memory used is below this, oversized
    
    def audit(self) -> List[Finding]:
        """Run Lambda audit checks."""
        logger.info(f"Auditing Lambda in {self.region}")
        
        lambda_client = self.get_client('lambda')
        cloudwatch = self.get_client('cloudwatch')
        
        # List all functions
        functions = self._list_functions(lambda_client)
        if not functions:
            return self.findings
        
        logger.info(f"Found {len(functions)} Lambda functions in {self.region}")
        
        for func in functions:
            func_name = func['FunctionName']
            memory_mb = func.get('MemorySize', 128)
            timeout = func.get('Timeout', 3)
            runtime = func.get('Runtime', 'unknown')
            
            # Check for unused functions
            self._check_unused(cloudwatch, func)
            
            # Check for over-provisioned memory
            self._check_memory_sizing(cloudwatch, func)
        
        return self.findings
    
    def _list_functions(self, lambda_client) -> List[Dict]:
        """List all Lambda functions."""
        functions = []
        
        result = self.safe_api_call(lambda_client.list_functions)
        if not result:
            return functions
        
        functions.extend(result.get('Functions', []))
        
        # Handle pagination
        while result and result.get('NextMarker'):
            result = self.safe_api_call(
                lambda_client.list_functions,
                Marker=result['NextMarker']
            )
            if result:
                functions.extend(result.get('Functions', []))
        
        return functions
    
    def _check_unused(self, cloudwatch, func: Dict):
        """Check for unused Lambda functions."""
        func_name = func['FunctionName']
        memory_mb = func.get('MemorySize', 128)
        
        # Get invocation count
        invocations = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/Lambda',
            metric_name='Invocations',
            dimensions=[{'Name': 'FunctionName', 'Value': func_name}],
            days=self.UNUSED_DAYS,
            statistic='Sum'
        )
        
        if invocations is not None and invocations == 0:
            # Calculate monthly cost based on configured memory
            # Even unused functions have some cost if they have provisioned concurrency
            # For standard functions, cost is 0 when not invoked, but it's still waste
            estimated_value = 5.0  # Symbolic value for cleanup benefit
            
            self.add_finding(
                resource_id=func_name,
                issue=f"Lambda function '{func_name}' has not been invoked in {self.UNUSED_DAYS} days",
                recommendation="Review and delete if no longer needed",
                estimated_monthly_savings=estimated_value,
                severity=Severity.LOW,
                details={
                    'function_name': func_name,
                    'memory_mb': memory_mb,
                    'runtime': func.get('Runtime'),
                    'last_modified': func.get('LastModified'),
                    'days_monitored': self.UNUSED_DAYS,
                }
            )
    
    def _check_memory_sizing(self, cloudwatch, func: Dict):
        """Check for over-provisioned Lambda memory."""
        func_name = func['FunctionName']
        configured_memory = func.get('MemorySize', 128)
        
        # Skip small functions - not worth optimizing
        if configured_memory <= 256:
            return
        
        # Get max memory used
        # Note: This requires enhanced Lambda metrics or custom logging
        # Using a heuristic based on duration and memory for now
        
        avg_duration = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/Lambda',
            metric_name='Duration',
            dimensions=[{'Name': 'FunctionName', 'Value': func_name}],
            days=14,
            statistic='Average'
        )
        
        invocations = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/Lambda',
            metric_name='Invocations',
            dimensions=[{'Name': 'FunctionName', 'Value': func_name}],
            days=30,
            statistic='Sum'
        )
        
        if avg_duration is None or invocations is None or invocations == 0:
            return
        
        # Estimate monthly invocations
        daily_invocations = invocations / 30
        monthly_invocations = int(daily_invocations * 30)
        
        # Check for potentially oversized based on duration patterns
        # Very short duration with high memory might indicate oversizing
        if avg_duration < 1000 and configured_memory >= 1024:  # < 1s with >= 1GB
            current_cost = PricingEstimator.get_lambda_monthly_rate(
                configured_memory, avg_duration, monthly_invocations
            )
            
            # Estimate cost with smaller memory
            suggested_memory = max(256, configured_memory // 2)
            potential_cost = PricingEstimator.get_lambda_monthly_rate(
                suggested_memory, avg_duration * 1.2,  # Slightly longer with less memory
                monthly_invocations
            )
            
            savings = current_cost - potential_cost
            
            if savings > 1.0:  # Only flag if savings are meaningful
                self.add_finding(
                    resource_id=func_name,
                    issue=f"Lambda '{func_name}' may be over-provisioned ({configured_memory}MB, avg duration {avg_duration:.0f}ms)",
                    recommendation=f"Test with {suggested_memory}MB memory - short duration suggests lower memory may work",
                    estimated_monthly_savings=savings,
                    severity=Severity.LOW,
                    details={
                        'function_name': func_name,
                        'configured_memory_mb': configured_memory,
                        'suggested_memory_mb': suggested_memory,
                        'avg_duration_ms': avg_duration,
                        'monthly_invocations': monthly_invocations,
                        'current_monthly_cost': current_cost,
                        'potential_monthly_cost': potential_cost,
                    }
                )
