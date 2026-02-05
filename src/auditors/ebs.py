"""EBS Volume and Snapshot Auditor"""

import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_tag_value, is_protected_resource

logger = logging.getLogger(__name__)


class EBSAuditor(BaseAuditor):
    """Auditor for EBS volumes and snapshots."""
    
    SERVICE_NAME = "EBS"
    
    # Thresholds
    SNAPSHOT_AGE_DAYS = 30  # Flag snapshots older than this
    
    def audit(self) -> List[Finding]:
        """Run EBS audit checks."""
        logger.info(f"Auditing EBS in {self.region}")
        
        ec2 = self.get_client('ec2')
        
        # Audit volumes
        self._audit_volumes(ec2)
        
        # Audit snapshots
        self._audit_snapshots(ec2)
        
        return self.findings
    
    def _audit_volumes(self, ec2):
        """Audit EBS volumes for waste."""
        result = self.safe_api_call(ec2.describe_volumes)
        if not result:
            return
        
        volumes = result.get('Volumes', [])
        logger.info(f"Found {len(volumes)} EBS volumes in {self.region}")
        
        for volume in volumes:
            volume_id = volume['VolumeId']
            volume_type = volume['VolumeType']
            size_gb = volume['Size']
            state = volume['State']
            attachments = volume.get('Attachments', [])
            tags = volume.get('Tags', [])
            name = get_tag_value(tags, 'Name', volume_id)
            
            # Skip protected resources (tagged as backup, retain, do-not-delete, etc.)
            if is_protected_resource(tags):
                logger.debug(f"Skipping protected volume {volume_id} ({name})")
                continue
            
            # Check for unattached volumes
            if state == 'available' and not attachments:
                self._flag_unattached_volume(volume, name)
            
            # Check for gp2 volumes (should be gp3)
            if volume_type == 'gp2':
                self._flag_gp2_volume(volume, name)
    
    def _flag_unattached_volume(self, volume: Dict, name: str):
        """Flag unattached EBS volume."""
        volume_id = volume['VolumeId']
        volume_type = volume['VolumeType']
        size_gb = volume['Size']
        create_time = volume['CreateTime']
        
        monthly_cost = PricingEstimator.get_ebs_monthly_rate(volume_type, size_gb)
        
        # Calculate age
        now = datetime.now(timezone.utc)
        age_days = (now - create_time).days
        
        self.add_finding(
            resource_id=volume_id,
            issue=f"Unattached volume '{name}' ({size_gb} GB {volume_type}) - {age_days} days old",
            recommendation="Delete if no longer needed, or create snapshot and delete",
            estimated_monthly_savings=monthly_cost,
            severity=Severity.HIGH if monthly_cost > 20 else Severity.MEDIUM,
            details={
                'volume_name': name,
                'volume_type': volume_type,
                'size_gb': size_gb,
                'age_days': age_days,
                'create_time': create_time.isoformat(),
            }
        )
    
    def _flag_gp2_volume(self, volume: Dict, name: str):
        """Flag gp2 volumes that should be migrated to gp3."""
        volume_id = volume['VolumeId']
        size_gb = volume['Size']
        
        # gp3 is 20% cheaper and offers better baseline performance
        savings = PricingEstimator.get_gp2_to_gp3_savings(size_gb)
        
        self.add_finding(
            resource_id=volume_id,
            issue=f"Volume '{name}' ({size_gb} GB) uses gp2 instead of gp3",
            recommendation="Migrate to gp3 for 20% cost savings with better baseline performance (no downtime required)",
            estimated_monthly_savings=savings,
            severity=Severity.LOW if savings < 5 else Severity.MEDIUM,
            details={
                'volume_name': name,
                'size_gb': size_gb,
                'current_type': 'gp2',
                'recommended_type': 'gp3',
            }
        )
    
    def _audit_snapshots(self, ec2):
        """Audit EBS snapshots for waste."""
        # Get only snapshots owned by this account
        result = self.safe_api_call(
            ec2.describe_snapshots,
            OwnerIds=['self']
        )
        if not result:
            return
        
        snapshots = result.get('Snapshots', [])
        logger.info(f"Found {len(snapshots)} EBS snapshots in {self.region}")
        
        now = datetime.now(timezone.utc)
        
        for snapshot in snapshots:
            snapshot_id = snapshot['SnapshotId']
            volume_id = snapshot.get('VolumeId', 'N/A')
            size_gb = snapshot.get('VolumeSize', 0)
            start_time = snapshot['StartTime']
            description = snapshot.get('Description', '')
            tags = snapshot.get('Tags', [])
            name = get_tag_value(tags, 'Name', snapshot_id)
            
            # Skip protected resources (tagged as backup, retain, do-not-delete, etc.)
            if is_protected_resource(tags):
                logger.debug(f"Skipping protected snapshot {snapshot_id} ({name})")
                continue
            
            age_days = (now - start_time).days
            
            # Flag old snapshots
            if age_days > self.SNAPSHOT_AGE_DAYS:
                # Check if it's a manual snapshot (not from automated backup)
                is_automated = self._is_automated_snapshot(snapshot)
                
                if not is_automated:
                    self._flag_old_snapshot(snapshot, name, age_days)
    
    def _is_automated_snapshot(self, snapshot: Dict) -> bool:
        """Check if snapshot appears to be from automated backups."""
        description = snapshot.get('Description', '').lower()
        
        # Common automated backup patterns
        automated_patterns = [
            'created by createimage',
            'copied for destinationami',
            'aws backup',
            'created for policy',
            'dlm',  # Data Lifecycle Manager
        ]
        
        return any(pattern in description for pattern in automated_patterns)
    
    def _flag_old_snapshot(self, snapshot: Dict, name: str, age_days: int):
        """Flag old manual snapshot."""
        snapshot_id = snapshot['SnapshotId']
        volume_id = snapshot.get('VolumeId', 'N/A')
        size_gb = snapshot.get('VolumeSize', 0)
        description = snapshot.get('Description', '')
        
        monthly_cost = PricingEstimator.get_snapshot_monthly_rate(size_gb)
        
        self.add_finding(
            resource_id=snapshot_id,
            issue=f"Old snapshot '{name}' ({size_gb} GB) - {age_days} days old",
            recommendation="Review and delete if no longer needed for recovery",
            estimated_monthly_savings=monthly_cost,
            severity=Severity.LOW if age_days < 90 else Severity.MEDIUM,
            details={
                'snapshot_name': name,
                'volume_id': volume_id,
                'size_gb': size_gb,
                'age_days': age_days,
                'description': description[:100],  # Truncate long descriptions
            }
        )
