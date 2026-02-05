"""Tests for auditor classes."""

import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timezone

from src.auditors.base import BaseAuditor, Finding, Severity
from src.auditors.ec2 import EC2Auditor
from src.auditors.ebs import EBSAuditor
from src.auditors.elastic_ip import ElasticIPAuditor


class TestFinding:
    """Tests for Finding dataclass."""
    
    def test_finding_creation(self):
        """Test creating a Finding."""
        finding = Finding(
            resource_type="EC2",
            resource_id="i-1234567890",
            region="us-east-1",
            issue="Test issue",
            recommendation="Test recommendation",
            estimated_monthly_savings=100.0,
            severity=Severity.HIGH,
        )
        
        assert finding.resource_type == "EC2"
        assert finding.resource_id == "i-1234567890"
        assert finding.estimated_monthly_savings == 100.0
        assert finding.severity == Severity.HIGH
    
    def test_annual_savings(self):
        """Test annual savings calculation."""
        finding = Finding(
            resource_type="EC2",
            resource_id="i-123",
            region="us-east-1",
            issue="Test",
            recommendation="Test",
            estimated_monthly_savings=100.0,
            severity=Severity.MEDIUM,
        )
        
        assert finding.estimated_annual_savings == 1200.0
    
    def test_to_dict(self):
        """Test converting Finding to dict."""
        finding = Finding(
            resource_type="EC2",
            resource_id="i-123",
            region="us-east-1",
            issue="Test issue",
            recommendation="Test rec",
            estimated_monthly_savings=50.0,
            severity=Severity.LOW,
            details={'key': 'value'},
        )
        
        d = finding.to_dict()
        
        assert d['resource_type'] == "EC2"
        assert d['severity'] == "low"
        assert d['estimated_annual_savings'] == 600.0
        assert d['details'] == {'key': 'value'}


class TestElasticIPAuditor:
    """Tests for Elastic IP auditor."""
    
    def test_flags_unattached_eip(self):
        """Test that unattached Elastic IPs are flagged."""
        # Create mock session
        mock_session = Mock()
        mock_ec2 = Mock()
        mock_session.client.return_value = mock_ec2
        
        # Mock describe_addresses response
        mock_ec2.describe_addresses.return_value = {
            'Addresses': [
                {
                    'PublicIp': '1.2.3.4',
                    'AllocationId': 'eipalloc-123',
                    'Domain': 'vpc',
                    # No InstanceId, no NetworkInterfaceId = unattached
                },
            ]
        }
        
        auditor = ElasticIPAuditor(mock_session, 'us-east-1')
        findings = auditor.audit()
        
        assert len(findings) == 1
        assert findings[0].resource_id == 'eipalloc-123'
        assert 'Unattached' in findings[0].issue
        assert findings[0].estimated_monthly_savings > 0
    
    def test_ignores_attached_eip(self):
        """Test that attached Elastic IPs are not flagged."""
        mock_session = Mock()
        mock_ec2 = Mock()
        mock_session.client.return_value = mock_ec2
        
        mock_ec2.describe_addresses.return_value = {
            'Addresses': [
                {
                    'PublicIp': '1.2.3.4',
                    'AllocationId': 'eipalloc-123',
                    'InstanceId': 'i-123',  # Attached to instance
                    'AssociationId': 'eipassoc-123',
                    'NetworkInterfaceId': 'eni-123',
                },
            ]
        }
        
        auditor = ElasticIPAuditor(mock_session, 'us-east-1')
        findings = auditor.audit()
        
        assert len(findings) == 0


class TestEBSAuditor:
    """Tests for EBS auditor."""
    
    def test_flags_unattached_volume(self):
        """Test that unattached volumes are flagged."""
        mock_session = Mock()
        mock_ec2 = Mock()
        mock_session.client.return_value = mock_ec2
        
        mock_ec2.describe_volumes.return_value = {
            'Volumes': [
                {
                    'VolumeId': 'vol-123',
                    'VolumeType': 'gp2',
                    'Size': 100,
                    'State': 'available',
                    'Attachments': [],
                    'CreateTime': datetime(2024, 1, 1, tzinfo=timezone.utc),
                },
            ]
        }
        
        mock_ec2.describe_snapshots.return_value = {'Snapshots': []}
        
        auditor = EBSAuditor(mock_session, 'us-east-1')
        findings = auditor.audit()
        
        # Should have at least the unattached volume finding
        unattached_findings = [f for f in findings if 'Unattached' in f.issue]
        assert len(unattached_findings) >= 1
    
    def test_flags_gp2_volumes(self):
        """Test that gp2 volumes are flagged for migration."""
        mock_session = Mock()
        mock_ec2 = Mock()
        mock_session.client.return_value = mock_ec2
        
        mock_ec2.describe_volumes.return_value = {
            'Volumes': [
                {
                    'VolumeId': 'vol-123',
                    'VolumeType': 'gp2',
                    'Size': 100,
                    'State': 'in-use',
                    'Attachments': [{'InstanceId': 'i-123'}],
                    'CreateTime': datetime(2024, 1, 1, tzinfo=timezone.utc),
                },
            ]
        }
        
        mock_ec2.describe_snapshots.return_value = {'Snapshots': []}
        
        auditor = EBSAuditor(mock_session, 'us-east-1')
        findings = auditor.audit()
        
        gp2_findings = [f for f in findings if 'gp2' in f.issue and 'gp3' in f.issue]
        assert len(gp2_findings) == 1


class TestSeverity:
    """Tests for Severity enum."""
    
    def test_severity_values(self):
        """Test severity enum values."""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"
