"""EC2 Instance Auditor"""

import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any

from .base import BaseAuditor, Finding, Severity, Confidence
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_cloudwatch_metric, get_tag_value, is_protected_resource

logger = logging.getLogger(__name__)


class EC2Auditor(BaseAuditor):
    """Auditor for EC2 instances and related resources."""
    
    SERVICE_NAME = "EC2"
    
    # Thresholds
    IDLE_CPU_THRESHOLD = 5.0  # %
    IDLE_NETWORK_THRESHOLD = 5000  # bytes per period
    IDLE_DAYS = 14
    
    def audit(self) -> List[Finding]:
        """Run EC2 audit checks."""
        logger.info(f"Auditing EC2 in {self.region}")
        
        ec2 = self.get_client('ec2')
        cloudwatch = self.get_client('cloudwatch')
        
        # Get all instances
        instances = self._get_instances(ec2)
        if not instances:
            logger.debug(f"No EC2 instances found in {self.region}")
            return self.findings
        
        logger.info(f"Found {len(instances)} EC2 instances in {self.region}")
        
        for instance in instances:
            instance_id = instance['InstanceId']
            instance_type = instance['InstanceType']
            state = instance['State']['Name']
            tags = instance.get('Tags', [])
            name = get_tag_value(tags, 'Name', instance_id)
            
            # Skip protected resources (tagged as backup, retain, do-not-delete, etc.)
            if is_protected_resource(tags):
                logger.debug(f"Skipping protected instance {instance_id} ({name})")
                continue
            
            # Check stopped instances with EBS
            if state == 'stopped':
                self._check_stopped_instance(ec2, instance, name)
            
            # Check running instances
            elif state == 'running':
                # Check for idle instances
                self._check_idle_instance(cloudwatch, instance, name)
                
                # Check for previous generation
                self._check_previous_gen(instance, name)
                
                # Check for oversized instances
                self._check_oversized(cloudwatch, instance, name)
        
        return self.findings
    
    def _get_instances(self, ec2) -> List[Dict]:
        """Get all EC2 instances."""
        instances = []
        result = self.safe_api_call(ec2.describe_instances)
        
        if result:
            for reservation in result.get('Reservations', []):
                instances.extend(reservation.get('Instances', []))
        
        return instances
    
    def _check_stopped_instance(self, ec2, instance: Dict, name: str):
        """Check stopped instances for attached EBS volumes."""
        instance_id = instance['InstanceId']
        block_devices = instance.get('BlockDeviceMappings', [])
        
        if not block_devices:
            return
        
        # Get volume details
        volume_ids = [bd['Ebs']['VolumeId'] for bd in block_devices if 'Ebs' in bd]
        if not volume_ids:
            return
        
        volumes_response = self.safe_api_call(
            ec2.describe_volumes,
            VolumeIds=volume_ids
        )
        
        if not volumes_response:
            return
        
        volumes = volumes_response.get('Volumes', [])
        total_size = sum(v.get('Size', 0) for v in volumes)
        total_cost = sum(
            PricingEstimator.get_ebs_monthly_rate(v.get('VolumeType', 'gp2'), v.get('Size', 0))
            for v in volumes
        )
        
        # Check how long it's been stopped
        state_reason = instance.get('StateTransitionReason', '')
        
        self.add_finding(
            resource_id=instance_id,
            issue=f"Stopped instance '{name}' with {len(volumes)} attached EBS volumes ({total_size} GB)",
            recommendation="Terminate instance and delete volumes if no longer needed, or create AMI and terminate",
            estimated_monthly_savings=total_cost,
            severity=Severity.HIGH if total_cost > 50 else Severity.MEDIUM,
            confidence=Confidence.HIGH,  # Stopped instances are clearly not in use
            details={
                'instance_name': name,
                'instance_type': instance['InstanceType'],
                'volume_count': len(volumes),
                'total_storage_gb': total_size,
                'state_reason': state_reason,
            }
        )
    
    def _check_idle_instance(self, cloudwatch, instance: Dict, name: str):
        """Check for idle running instances."""
        instance_id = instance['InstanceId']
        instance_type = instance['InstanceType']
        
        # Get CPU utilization
        cpu_avg = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/EC2',
            metric_name='CPUUtilization',
            dimensions=[{'Name': 'InstanceId', 'Value': instance_id}],
            days=self.IDLE_DAYS
        )
        
        # Get network in
        network_in = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/EC2',
            metric_name='NetworkIn',
            dimensions=[{'Name': 'InstanceId', 'Value': instance_id}],
            days=self.IDLE_DAYS,
            statistic='Sum'
        )
        
        # Get network out
        network_out = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/EC2',
            metric_name='NetworkOut',
            dimensions=[{'Name': 'InstanceId', 'Value': instance_id}],
            days=self.IDLE_DAYS,
            statistic='Sum'
        )
        
        # Determine if idle
        is_idle = False
        idle_reasons = []
        
        if cpu_avg is not None and cpu_avg < self.IDLE_CPU_THRESHOLD:
            is_idle = True
            idle_reasons.append(f"CPU avg {cpu_avg:.1f}%")
        
        total_network = (network_in or 0) + (network_out or 0)
        if total_network < self.IDLE_NETWORK_THRESHOLD:
            if cpu_avg is not None and cpu_avg < self.IDLE_CPU_THRESHOLD:
                idle_reasons.append(f"minimal network traffic")
        
        if is_idle and idle_reasons:
            monthly_cost = PricingEstimator.get_ec2_monthly_rate(instance_type)
            
            self.add_finding(
                resource_id=instance_id,
                issue=f"Idle instance '{name}' ({instance_type}) - {', '.join(idle_reasons)} over {self.IDLE_DAYS} days",
                recommendation="Review workload. Consider stopping/terminating if unused, or downsizing",
                estimated_monthly_savings=monthly_cost,
                severity=Severity.HIGH if monthly_cost > 100 else Severity.MEDIUM,
                confidence=Confidence.MEDIUM,  # Low CPU doesn't always mean idle
                context_note="Low CPU doesn't always mean unused — check if workload is memory or I/O bound",
                details={
                    'instance_name': name,
                    'instance_type': instance_type,
                    'cpu_avg': cpu_avg,
                    'network_in_bytes': network_in,
                    'network_out_bytes': network_out,
                    'days_monitored': self.IDLE_DAYS,
                }
            )
    
    def _check_previous_gen(self, instance: Dict, name: str):
        """Check for previous generation instance types."""
        instance_id = instance['InstanceId']
        instance_type = instance['InstanceType']
        
        if PricingEstimator.is_previous_gen_ec2(instance_type):
            monthly_cost = PricingEstimator.get_ec2_monthly_rate(instance_type)
            # Estimate 10-20% savings from migration
            estimated_savings = monthly_cost * 0.15
            
            # Suggest current gen equivalent
            current_gen = self._suggest_current_gen(instance_type)
            
            self.add_finding(
                resource_id=instance_id,
                issue=f"Instance '{name}' uses previous-gen type {instance_type}",
                recommendation=f"Migrate to current generation ({current_gen}) for better price/performance",
                estimated_monthly_savings=estimated_savings,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,  # Previous gen is objectively outdated
                details={
                    'instance_name': name,
                    'current_type': instance_type,
                    'suggested_type': current_gen,
                    'current_monthly_cost': monthly_cost,
                }
            )
    
    def _check_oversized(self, cloudwatch, instance: Dict, name: str):
        """Check for oversized instances based on utilization."""
        instance_id = instance['InstanceId']
        instance_type = instance['InstanceType']
        
        # Get max CPU over period
        cpu_max = get_cloudwatch_metric(
            cloudwatch,
            namespace='AWS/EC2',
            metric_name='CPUUtilization',
            dimensions=[{'Name': 'InstanceId', 'Value': instance_id}],
            days=14,
            statistic='Maximum'
        )
        
        # If max CPU never exceeds 30%, likely oversized
        if cpu_max is not None and cpu_max < 30:
            monthly_cost = PricingEstimator.get_ec2_monthly_rate(instance_type)
            # Estimate potential to downsize by 50%
            potential_savings = monthly_cost * 0.5
            
            self.add_finding(
                resource_id=instance_id,
                issue=f"Potentially oversized instance '{name}' ({instance_type}) - max CPU {cpu_max:.1f}%",
                recommendation="Consider downsizing to a smaller instance type",
                estimated_monthly_savings=potential_savings,
                severity=Severity.LOW,
                confidence=Confidence.LOW,  # May be memory-bound or have bursty workloads
                context_note="Consider memory and I/O usage before downsizing — CPU alone isn't the full picture",
                details={
                    'instance_name': name,
                    'instance_type': instance_type,
                    'cpu_max': cpu_max,
                    'current_monthly_cost': monthly_cost,
                }
            )
    
    def _suggest_current_gen(self, prev_gen_type: str) -> str:
        """Suggest a current generation equivalent for a previous gen type."""
        # Mapping of previous to current generation
        mappings = {
            't2': 't3',
            'm3': 'm5',
            'm4': 'm5',
            'c3': 'c5',
            'c4': 'c5',
            'r3': 'r5',
            'r4': 'r5',
            'i2': 'i3',
            'd2': 'd3',
        }
        
        # Extract family and size
        parts = prev_gen_type.split('.')
        if len(parts) != 2:
            return prev_gen_type
        
        family, size = parts
        
        # Find mapping
        for old, new in mappings.items():
            if family.startswith(old):
                return f"{new}.{size}"
        
        return prev_gen_type
