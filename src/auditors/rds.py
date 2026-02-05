"""RDS Auditor"""

import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_cloudwatch_metric, get_tag_value, is_protected_resource

logger = logging.getLogger(__name__)


class RDSAuditor(BaseAuditor):
    """Auditor for RDS instances and snapshots."""
    
    SERVICE_NAME = "RDS"
    
    # Thresholds
    IDLE_CONNECTIONS_THRESHOLD = 5  # Avg connections per day
    IDLE_DAYS = 7
    SNAPSHOT_AGE_DAYS = 30
    
    def audit(self) -> List[Finding]:
        """Run RDS audit checks."""
        logger.info(f"Auditing RDS in {self.region}")
        
        rds = self.get_client('rds')
        cloudwatch = self.get_client('cloudwatch')
        
        # Audit instances
        self._audit_instances(rds, cloudwatch)
        
        # Audit snapshots
        self._audit_snapshots(rds)
        
        return self.findings
    
    def _audit_instances(self, rds, cloudwatch):
        """Audit RDS instances."""
        result = self.safe_api_call(rds.describe_db_instances)
        if not result:
            return
        
        instances = result.get('DBInstances', [])
        logger.info(f"Found {len(instances)} RDS instances in {self.region}")
        
        for instance in instances:
            db_id = instance['DBInstanceIdentifier']
            instance_class = instance['DBInstanceClass']
            engine = instance['Engine']
            multi_az = instance.get('MultiAZ', False)
            status = instance.get('DBInstanceStatus', 'unknown')
            tags = instance.get('TagList', [])
            
            if status != 'available':
                continue
            
            # Skip protected resources
            if is_protected_resource(tags):
                logger.debug(f"Skipping protected RDS instance {db_id}")
                continue
            
            # Check for idle databases
            self._check_idle_database(cloudwatch, instance)
            
            # Check for Multi-AZ on non-production
            if multi_az:
                self._check_multi_az_nonprod(instance)
            
            # Check for previous generation
            self._check_previous_gen(instance)
    
    def _check_idle_database(self, cloudwatch, instance: Dict):
        """Check for idle RDS databases."""
        db_id = instance['DBInstanceIdentifier']
        instance_class = instance['DBInstanceClass']
        multi_az = instance.get('MultiAZ', False)
        
        # Get database connections
        connections = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/RDS',
            metric_name='DatabaseConnections',
            dimensions=[{'Name': 'DBInstanceIdentifier', 'Value': db_id}],
            days=self.IDLE_DAYS
        )
        
        if connections is not None and connections < self.IDLE_CONNECTIONS_THRESHOLD:
            monthly_cost = PricingEstimator.get_rds_monthly_rate(instance_class, multi_az)
            
            # Also consider storage cost
            storage_gb = instance.get('AllocatedStorage', 0)
            storage_cost = storage_gb * 0.115  # Approximate gp2 RDS storage
            total_cost = monthly_cost + storage_cost
            
            self.add_finding(
                resource_id=db_id,
                issue=f"Idle RDS instance ({instance_class}) - avg {connections:.1f} connections over {self.IDLE_DAYS} days",
                recommendation="Review database usage. Consider stopping (if supported), downsizing, or terminating",
                estimated_monthly_savings=total_cost,
                severity=Severity.HIGH if total_cost > 100 else Severity.MEDIUM,
                details={
                    'db_identifier': db_id,
                    'instance_class': instance_class,
                    'engine': instance.get('Engine'),
                    'avg_connections': connections,
                    'multi_az': multi_az,
                    'storage_gb': storage_gb,
                }
            )
    
    def _check_multi_az_nonprod(self, instance: Dict):
        """Check for Multi-AZ on potentially non-production databases."""
        db_id = instance['DBInstanceIdentifier']
        instance_class = instance['DBInstanceClass']
        
        # Heuristics for non-production
        nonprod_indicators = ['dev', 'test', 'staging', 'qa', 'demo', 'sandbox', 'temp']
        db_id_lower = db_id.lower()
        
        is_likely_nonprod = any(indicator in db_id_lower for indicator in nonprod_indicators)
        
        if is_likely_nonprod:
            # Multi-AZ doubles the instance cost
            single_az_cost = PricingEstimator.get_rds_monthly_rate(instance_class, False)
            multi_az_cost = PricingEstimator.get_rds_monthly_rate(instance_class, True)
            savings = multi_az_cost - single_az_cost
            
            self.add_finding(
                resource_id=db_id,
                issue=f"Non-production database '{db_id}' has Multi-AZ enabled",
                recommendation="Disable Multi-AZ for dev/test/staging environments to save ~50%",
                estimated_monthly_savings=savings,
                severity=Severity.MEDIUM,
                details={
                    'db_identifier': db_id,
                    'instance_class': instance_class,
                    'current_monthly_cost': multi_az_cost,
                    'potential_monthly_cost': single_az_cost,
                }
            )
    
    def _check_previous_gen(self, instance: Dict):
        """Check for previous generation RDS instance classes."""
        db_id = instance['DBInstanceIdentifier']
        instance_class = instance['DBInstanceClass']
        multi_az = instance.get('MultiAZ', False)
        
        if PricingEstimator.is_previous_gen_rds(instance_class):
            monthly_cost = PricingEstimator.get_rds_monthly_rate(instance_class, multi_az)
            # Estimate 10-20% savings from migration
            estimated_savings = monthly_cost * 0.15
            
            current_gen = self._suggest_current_gen(instance_class)
            
            self.add_finding(
                resource_id=db_id,
                issue=f"RDS instance uses previous-gen class {instance_class}",
                recommendation=f"Migrate to current generation ({current_gen}) for better price/performance",
                estimated_monthly_savings=estimated_savings,
                severity=Severity.MEDIUM,
                details={
                    'db_identifier': db_id,
                    'current_class': instance_class,
                    'suggested_class': current_gen,
                    'current_monthly_cost': monthly_cost,
                }
            )
    
    def _suggest_current_gen(self, prev_gen_class: str) -> str:
        """Suggest current generation equivalent."""
        mappings = {
            'db.t2': 'db.t3',
            'db.m3': 'db.m5',
            'db.m4': 'db.m5',
            'db.r3': 'db.r5',
            'db.r4': 'db.r5',
        }
        
        for old, new in mappings.items():
            if prev_gen_class.startswith(old):
                return prev_gen_class.replace(old, new)
        
        return prev_gen_class
    
    def _audit_snapshots(self, rds):
        """Audit RDS snapshots."""
        result = self.safe_api_call(
            rds.describe_db_snapshots,
            SnapshotType='manual'  # Only manual snapshots (automated are managed by retention)
        )
        if not result:
            return
        
        snapshots = result.get('DBSnapshots', [])
        logger.info(f"Found {len(snapshots)} manual RDS snapshots in {self.region}")
        
        now = datetime.now(timezone.utc)
        
        for snapshot in snapshots:
            snapshot_id = snapshot['DBSnapshotIdentifier']
            db_id = snapshot.get('DBInstanceIdentifier', 'N/A')
            create_time = snapshot.get('SnapshotCreateTime')
            storage_gb = snapshot.get('AllocatedStorage', 0)
            status = snapshot.get('Status', '')
            
            if status != 'available' or not create_time:
                continue
            
            age_days = (now - create_time).days
            
            if age_days > self.SNAPSHOT_AGE_DAYS:
                # Snapshot storage cost (~$0.095/GB-month)
                monthly_cost = storage_gb * 0.095
                
                self.add_finding(
                    resource_id=snapshot_id,
                    issue=f"Old manual RDS snapshot ({storage_gb} GB) - {age_days} days old",
                    recommendation="Review and delete if no longer needed for recovery",
                    estimated_monthly_savings=monthly_cost,
                    severity=Severity.LOW if age_days < 90 else Severity.MEDIUM,
                    details={
                        'snapshot_id': snapshot_id,
                        'db_identifier': db_id,
                        'storage_gb': storage_gb,
                        'age_days': age_days,
                        'create_time': create_time.isoformat(),
                    }
                )
