"""Elastic IP Auditor"""

import logging
from typing import List

from .base import BaseAuditor, Finding, Severity
from ..utils.pricing import PricingEstimator
from ..utils.aws_helpers import get_tag_value, is_protected_resource

logger = logging.getLogger(__name__)


class ElasticIPAuditor(BaseAuditor):
    """Auditor for Elastic IP addresses."""
    
    SERVICE_NAME = "Elastic IP"
    
    def audit(self) -> List[Finding]:
        """Run Elastic IP audit checks."""
        logger.info(f"Auditing Elastic IPs in {self.region}")
        
        ec2 = self.get_client('ec2')
        
        result = self.safe_api_call(ec2.describe_addresses)
        if not result:
            return self.findings
        
        addresses = result.get('Addresses', [])
        logger.info(f"Found {len(addresses)} Elastic IPs in {self.region}")
        
        for addr in addresses:
            public_ip = addr.get('PublicIp')
            allocation_id = addr.get('AllocationId', public_ip)
            instance_id = addr.get('InstanceId')
            association_id = addr.get('AssociationId')
            network_interface_id = addr.get('NetworkInterfaceId')
            tags = addr.get('Tags', [])
            name = get_tag_value(tags, 'Name', public_ip)
            
            # Skip protected resources
            if is_protected_resource(tags):
                logger.debug(f"Skipping protected Elastic IP {public_ip} ({name})")
                continue
            
            # Check if unattached
            if not instance_id and not network_interface_id:
                self._flag_unattached_eip(addr, name)
            elif not association_id:
                # Has network interface but no association - still costs money
                self._flag_unassociated_eip(addr, name)
        
        return self.findings
    
    def _flag_unattached_eip(self, addr: dict, name: str):
        """Flag completely unattached Elastic IP."""
        public_ip = addr.get('PublicIp')
        allocation_id = addr.get('AllocationId', public_ip)
        domain = addr.get('Domain', 'vpc')
        
        monthly_cost = PricingEstimator.get_elastic_ip_monthly_rate()
        
        self.add_finding(
            resource_id=allocation_id,
            issue=f"Unattached Elastic IP {public_ip} ('{name}')",
            recommendation="Release this Elastic IP if no longer needed",
            estimated_monthly_savings=monthly_cost,
            severity=Severity.MEDIUM,  # Easy win
            details={
                'public_ip': public_ip,
                'allocation_id': allocation_id,
                'domain': domain,
                'name': name,
            }
        )
    
    def _flag_unassociated_eip(self, addr: dict, name: str):
        """Flag EIP with network interface but no active association."""
        public_ip = addr.get('PublicIp')
        allocation_id = addr.get('AllocationId', public_ip)
        network_interface_id = addr.get('NetworkInterfaceId')
        
        monthly_cost = PricingEstimator.get_elastic_ip_monthly_rate()
        
        self.add_finding(
            resource_id=allocation_id,
            issue=f"Elastic IP {public_ip} ('{name}') attached to unused network interface",
            recommendation="Review network interface {network_interface_id}; release EIP if not needed",
            estimated_monthly_savings=monthly_cost,
            severity=Severity.LOW,
            details={
                'public_ip': public_ip,
                'allocation_id': allocation_id,
                'network_interface_id': network_interface_id,
                'name': name,
            }
        )
