"""Base Auditor Class"""

import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class Severity(Enum):
    """Finding severity levels."""
    CRITICAL = "critical"  # Immediate action needed, high cost
    HIGH = "high"          # Significant waste, should address soon
    MEDIUM = "medium"      # Moderate waste, plan to address
    LOW = "low"            # Minor optimization opportunity
    INFO = "info"          # Informational finding


class Confidence(Enum):
    """Finding confidence levels."""
    HIGH = "high"      # Definitely waste (unattached EBS, 0 connections for 90+ days)
    MEDIUM = "medium"  # Likely waste (low CPU, but might be memory-bound)
    LOW = "low"        # Possibly waste (needs human review)


@dataclass
class Finding:
    """Represents an audit finding."""
    resource_type: str
    resource_id: str
    region: str
    issue: str
    recommendation: str
    estimated_monthly_savings: float
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    context_note: Optional[str] = None  # Additional context, e.g., "This might be a DR database"
    details: Dict[str, Any] = field(default_factory=dict)
    
    @property
    def estimated_annual_savings(self) -> float:
        """Calculate annual savings."""
        return self.estimated_monthly_savings * 12
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary."""
        result = {
            'resource_type': self.resource_type,
            'resource_id': self.resource_id,
            'region': self.region,
            'issue': self.issue,
            'recommendation': self.recommendation,
            'estimated_monthly_savings': self.estimated_monthly_savings,
            'estimated_annual_savings': self.estimated_annual_savings,
            'severity': self.severity.value,
            'confidence': self.confidence.value,
            'details': self.details,
        }
        if self.context_note:
            result['context_note'] = self.context_note
        return result


class BaseAuditor(ABC):
    """Base class for all AWS service auditors."""
    
    # Override in subclasses
    SERVICE_NAME: str = "Unknown"
    
    def __init__(self, session: boto3.Session, region: str):
        """
        Initialize auditor.
        
        Args:
            session: boto3 session with credentials
            region: AWS region to audit
        """
        self.session = session
        self.region = region
        self.findings: List[Finding] = []
        self._clients: Dict[str, Any] = {}
    
    def get_client(self, service_name: str):
        """Get or create a boto3 client for a service."""
        if service_name not in self._clients:
            self._clients[service_name] = self.session.client(
                service_name, 
                region_name=self.region
            )
        return self._clients[service_name]
    
    @abstractmethod
    def audit(self) -> List[Finding]:
        """
        Run the audit and return findings.
        
        Must be implemented by subclasses.
        
        Returns:
            List of Finding objects
        """
        pass
    
    def add_finding(
        self,
        resource_id: str,
        issue: str,
        recommendation: str,
        estimated_monthly_savings: float,
        severity: Severity,
        confidence: Confidence = Confidence.MEDIUM,
        context_note: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> Finding:
        """
        Add a finding to the audit results.
        
        Args:
            resource_id: AWS resource identifier
            issue: Description of the issue found
            recommendation: Recommended action
            estimated_monthly_savings: Estimated monthly cost savings
            severity: Severity level
            confidence: Confidence level (HIGH, MEDIUM, LOW)
            context_note: Optional note explaining context or caveats
            details: Additional details dictionary
        
        Returns:
            The created Finding object
        """
        finding = Finding(
            resource_type=self.SERVICE_NAME,
            resource_id=resource_id,
            region=self.region,
            issue=issue,
            recommendation=recommendation,
            estimated_monthly_savings=estimated_monthly_savings,
            severity=severity,
            confidence=confidence,
            context_note=context_note,
            details=details or {}
        )
        self.findings.append(finding)
        logger.debug(f"Finding: {self.SERVICE_NAME} - {resource_id} - {issue}")
        return finding
    
    @staticmethod
    def _sanitize_error_message(message: str) -> str:
        """
        Remove potentially sensitive information from error messages.
        
        Sanitizes:
        - AWS account IDs (12-digit numbers)
        - ARNs (arn:aws:...)
        - Access key IDs (AKIA...)
        
        Args:
            message: Original error message
            
        Returns:
            Sanitized message safe for logging
        """
        # Remove account IDs (12 consecutive digits)
        message = re.sub(r'\b\d{12}\b', '[ACCOUNT_ID]', message)
        # Remove ARNs
        message = re.sub(r'arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d*:[^\s"\']+', '[ARN]', message)
        # Remove access key patterns (AKIA followed by 16 alphanumeric chars)
        message = re.sub(r'\bAKIA[A-Z0-9]{16}\b', '[ACCESS_KEY]', message)
        # Remove secret access keys (40 char base64-like strings)
        message = re.sub(r'\b[A-Za-z0-9/+=]{40}\b', '[SECRET]', message)
        return message
    
    def safe_api_call(self, func, *args, **kwargs):
        """
        Safely make an API call with error handling.
        
        Args:
            func: Callable to execute
            *args, **kwargs: Arguments to pass to the callable
        
        Returns:
            Result of the function call, or None on error
        """
        try:
            return func(*args, **kwargs)
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            error_msg = e.response.get('Error', {}).get('Message', str(e))
            # Sanitize error message to prevent sensitive data leakage
            error_msg = self._sanitize_error_message(error_msg)
            
            # Permission errors are common and expected
            if error_code in ['AccessDenied', 'UnauthorizedOperation', 'AccessDeniedException']:
                logger.warning(f"{self.SERVICE_NAME}: Access denied in {self.region}")
            elif error_code == 'OptInRequired':
                logger.debug(f"{self.SERVICE_NAME}: Region {self.region} not opted in")
            else:
                logger.error(f"{self.SERVICE_NAME} error in {self.region}: {error_code} - {error_msg}")
            return None
        except Exception as e:
            # Sanitize unexpected error messages too
            error_msg = self._sanitize_error_message(str(e))
            logger.error(f"{self.SERVICE_NAME} unexpected error in {self.region}: {error_msg}")
            return None
    
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(region={self.region}, findings={len(self.findings)})"
