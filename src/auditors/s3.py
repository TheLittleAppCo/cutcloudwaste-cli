"""S3 Bucket Auditor"""

import logging
from typing import List, Dict, Optional

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator

logger = logging.getLogger(__name__)


class S3Auditor(BaseAuditor):
    """Auditor for S3 buckets."""
    
    SERVICE_NAME = "S3"
    
    def __init__(self, session, region: str):
        super().__init__(session, region)
        # S3 is global but buckets have regions
        self._is_primary_region = (region == 'us-east-1')
    
    def audit(self) -> List[Finding]:
        """Run S3 audit checks."""
        # Only run S3 audit once from us-east-1 (S3 is global)
        if not self._is_primary_region:
            return self.findings
        
        logger.info("Auditing S3 buckets (global)")
        
        s3 = self.get_client('s3')
        
        # List all buckets
        result = self.safe_api_call(s3.list_buckets)
        if not result:
            return self.findings
        
        buckets = result.get('Buckets', [])
        logger.info(f"Found {len(buckets)} S3 buckets")
        
        for bucket in buckets:
            bucket_name = bucket['Name']
            
            # Get bucket region
            bucket_region = self._get_bucket_region(s3, bucket_name)
            
            # Check lifecycle policy
            self._check_lifecycle_policy(s3, bucket_name, bucket_region)
            
            # Check for incomplete multipart uploads
            self._check_multipart_uploads(s3, bucket_name, bucket_region)
        
        return self.findings
    
    def _get_bucket_region(self, s3, bucket_name: str) -> str:
        """Get the region of a bucket."""
        try:
            response = s3.get_bucket_location(Bucket=bucket_name)
            location = response.get('LocationConstraint')
            # None means us-east-1
            return location if location else 'us-east-1'
        except Exception as e:
            logger.debug(f"Could not get location for {bucket_name}: {e}")
            return 'unknown'
    
    def _check_lifecycle_policy(self, s3, bucket_name: str, bucket_region: str):
        """Check if bucket has lifecycle policy."""
        try:
            s3.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            # Has lifecycle policy - good
            return
        except s3.exceptions.ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code == 'NoSuchLifecycleConfiguration':
                # No lifecycle policy - flag it
                self._flag_no_lifecycle(bucket_name, bucket_region)
            elif error_code in ['AccessDenied', 'AccessDeniedException']:
                logger.debug(f"Access denied to lifecycle for {bucket_name}")
            else:
                logger.debug(f"Error checking lifecycle for {bucket_name}: {e}")
    
    def _flag_no_lifecycle(self, bucket_name: str, bucket_region: str):
        """Flag bucket without lifecycle policy."""
        # Estimate potential savings - this varies widely based on bucket size
        # We'll use a conservative estimate
        estimated_savings = 10.0  # Conservative baseline
        
        self.add_finding(
            resource_id=bucket_name,
            issue=f"Bucket '{bucket_name}' has no lifecycle policy",
            recommendation="Add lifecycle rules to transition old objects to cheaper storage classes or delete",
            estimated_monthly_savings=estimated_savings,
            severity=Severity.LOW,
            details={
                'bucket_name': bucket_name,
                'bucket_region': bucket_region,
                'suggestion': 'Consider: Transition to S3-IA after 30 days, Glacier after 90 days, delete after 365 days',
            }
        )
    
    def _check_multipart_uploads(self, s3, bucket_name: str, bucket_region: str):
        """Check for incomplete multipart uploads."""
        try:
            response = s3.list_multipart_uploads(Bucket=bucket_name)
            uploads = response.get('Uploads', [])
            
            if uploads:
                # Count and estimate size
                upload_count = len(uploads)
                
                # Get more details if many uploads
                total_estimated_gb = upload_count * 0.1  # Rough estimate
                monthly_cost = total_estimated_gb * PricingEstimator.S3_STANDARD_PER_GB
                
                self.add_finding(
                    resource_id=bucket_name,
                    issue=f"Bucket '{bucket_name}' has {upload_count} incomplete multipart uploads",
                    recommendation="Abort incomplete uploads or add lifecycle rule to auto-cleanup",
                    estimated_monthly_savings=monthly_cost if monthly_cost > 0.01 else 1.0,
                    severity=Severity.LOW if upload_count < 10 else Severity.MEDIUM,
                    details={
                        'bucket_name': bucket_name,
                        'bucket_region': bucket_region,
                        'incomplete_upload_count': upload_count,
                    }
                )
        
        except s3.exceptions.ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code not in ['AccessDenied', 'AccessDeniedException']:
                logger.debug(f"Error checking multipart uploads for {bucket_name}: {e}")
