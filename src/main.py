"""
CutCloudWaste AWS Audit Tool

Main entry point for running AWS waste audits.
"""

import argparse
import logging
import os
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

from .auditors import (
    EC2Auditor,
    EBSAuditor,
    ElasticIPAuditor,
    RDSAuditor,
    ELBAuditor,
    S3Auditor,
    LambdaAuditor,
    NATGatewayAuditor,
    CloudWatchAuditor,
)
from .auditors.base import Finding
from .report.pdf_generator import PDFReportGenerator

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# All auditor classes
AUDITORS = [
    EC2Auditor,
    EBSAuditor,
    ElasticIPAuditor,
    RDSAuditor,
    ELBAuditor,
    S3Auditor,
    LambdaAuditor,
    NATGatewayAuditor,
    CloudWatchAuditor,
]

# Default regions to scan
DEFAULT_REGIONS = [
    'us-east-1',
    'us-east-2',
    'us-west-1',
    'us-west-2',
    'eu-west-1',
    'eu-west-2',
    'eu-central-1',
    'ap-southeast-1',
    'ap-southeast-2',
    'ap-northeast-1',
]


def get_all_regions(session: boto3.Session) -> List[str]:
    """Get all available AWS regions."""
    try:
        ec2 = session.client('ec2', region_name='us-east-1')
        regions = ec2.describe_regions(AllRegions=False)
        return [r['RegionName'] for r in regions['Regions']]
    except Exception as e:
        logger.warning(f"Could not fetch regions, using defaults: {e}")
        return DEFAULT_REGIONS


def create_session(
    access_key: Optional[str] = None,
    secret_key: Optional[str] = None,
    session_token: Optional[str] = None,
    profile: Optional[str] = None,
) -> boto3.Session:
    """
    Create boto3 session using credentials in priority order:
    1. Explicit credentials (access_key/secret_key) - with security warning
    2. AWS profile
    3. Default credential chain (env vars, instance roles, etc.)
    
    Args:
        access_key: AWS Access Key ID (optional)
        secret_key: AWS Secret Access Key (optional)
        session_token: AWS Session Token for temporary credentials (optional)
        profile: AWS profile name (optional)
    
    Returns:
        boto3.Session configured with credentials
    """
    # Option 1: Explicit credentials provided
    if access_key and secret_key:
        logger.warning(
            "⚠️  Using credentials passed via CLI. For better security, consider using "
            "environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) or AWS profiles."
        )
        return boto3.Session(
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            aws_session_token=session_token,
        )
    
    # Option 2: Named profile
    if profile:
        logger.info(f"Using AWS profile: {profile}")
        return boto3.Session(profile_name=profile)
    
    # Option 3: Environment variables (boto3 handles this automatically)
    if os.environ.get('AWS_ACCESS_KEY_ID') and os.environ.get('AWS_SECRET_ACCESS_KEY'):
        logger.info("Using credentials from environment variables")
        return boto3.Session()
    
    # Option 4: Default credential chain (instance roles, config files, etc.)
    logger.info("Using default AWS credential chain")
    return boto3.Session()


def validate_credentials(session: boto3.Session) -> tuple[bool, Optional[str]]:
    """
    Validate AWS credentials and return account ID.
    
    Returns:
        Tuple of (is_valid, account_id or error_message)
    """
    try:
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        return True, identity['Account']
    except NoCredentialsError:
        return False, "No AWS credentials found"
    except ClientError as e:
        return False, str(e)
    except Exception as e:
        return False, str(e)


def estimate_scan_time(session: boto3.Session, regions: List[str]) -> Tuple[int, str]:
    """
    Estimate scan time based on resource count in the account.
    
    Args:
        session: boto3 Session with credentials
        regions: List of regions to scan
        
    Returns:
        Tuple of (estimated_seconds, human_readable_estimate)
    """
    try:
        # Quick count of EC2 instances in first region as a proxy for account size
        ec2 = session.client('ec2', region_name=regions[0] if regions else 'us-east-1')
        response = ec2.describe_instances(MaxResults=200)
        instance_count = sum(len(r['Instances']) for r in response.get('Reservations', []))
        
        # Rough estimate:
        # - Base time: 30 seconds
        # - Per instance per region: ~0.5 seconds (CloudWatch calls)
        # - Multiply by number of auditors (9)
        base_time = 30
        per_resource_time = 0.3  # seconds per resource
        estimated_resources = instance_count * len(regions) * 1.5  # instances + other resources
        
        estimated_seconds = int(base_time + (estimated_resources * per_resource_time))
        estimated_seconds = min(estimated_seconds, 1200)  # Cap at 20 minutes
        
        if estimated_seconds < 60:
            human_readable = "about 1 minute"
        elif estimated_seconds < 120:
            human_readable = "1-2 minutes"
        elif estimated_seconds < 300:
            human_readable = "2-5 minutes"
        elif estimated_seconds < 600:
            human_readable = "5-10 minutes"
        else:
            human_readable = "10-20 minutes"
        
        return estimated_seconds, human_readable
        
    except Exception as e:
        logger.debug(f"Could not estimate scan time: {e}")
        return 120, "a few minutes"


def run_audit(
    session: boto3.Session,
    regions: Optional[List[str]] = None,
    output_dir: str = './reports',
    company_name: Optional[str] = None,
    parallel: bool = True,
    max_workers: int = 5,
) -> Tuple[str, List[Finding]]:
    """
    Run the full AWS audit.
    
    Args:
        session: boto3 Session with credentials configured
        regions: List of regions to scan (None = all regions)
        output_dir: Directory to save the report
        company_name: Client company name for the report
        parallel: Whether to run scans in parallel (default True)
        max_workers: Maximum parallel workers (default 5)
        
    Returns:
        Tuple of (report_path, all_findings)
    """
    start_time = time.time()
    
    # Validate credentials
    is_valid, result = validate_credentials(session)
    if not is_valid:
        raise ValueError(f"Invalid credentials: {result}")
    
    account_id = result
    logger.info(f"Authenticated to AWS account: ****{account_id[-4:]}")
    
    # Determine regions
    if regions is None:
        regions = get_all_regions(session)
    
    logger.info(f"Scanning {len(regions)} regions: {', '.join(regions)}")
    
    # Estimate scan time
    estimated_seconds, human_readable = estimate_scan_time(session, regions)
    logger.info(f"Estimated scan time: {human_readable}")
    
    # Run audits
    all_findings: List[Finding] = []
    
    def scan_auditor_region(auditor_class, region) -> List[Finding]:
        """Run a single auditor in a single region."""
        try:
            auditor = auditor_class(session, region)
            findings = auditor.audit()
            if findings:
                logger.info(f"  {auditor_class.__name__} in {region}: {len(findings)} findings")
            return findings
        except Exception as e:
            logger.error(f"Error running {auditor_class.__name__} in {region}: {e}")
            return []
    
    if parallel:
        # Parallel scanning with thread pool
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = []
            for auditor_class in AUDITORS:
                auditor_name = auditor_class.__name__
                logger.info(f"Queueing {auditor_name}...")
                for region in regions:
                    futures.append(
                        executor.submit(scan_auditor_region, auditor_class, region)
                    )
            
            # Collect results as they complete
            for future in as_completed(futures):
                try:
                    findings = future.result()
                    all_findings.extend(findings)
                except Exception as e:
                    logger.error(f"Scan task failed: {e}")
    else:
        # Sequential scanning (original behavior)
        for auditor_class in AUDITORS:
            auditor_name = auditor_class.__name__
            logger.info(f"Running {auditor_name}...")
            
            for region in regions:
                findings = scan_auditor_region(auditor_class, region)
                all_findings.extend(findings)
    
    # Calculate totals and timing
    elapsed_time = time.time() - start_time
    total_savings = sum(f.estimated_monthly_savings or 0 for f in all_findings)
    
    logger.info(f"\n{'='*50}")
    logger.info(f"Audit Complete!")
    logger.info(f"Scan time: {elapsed_time:.1f} seconds ({elapsed_time/60:.1f} minutes)")
    logger.info(f"Total findings: {len(all_findings)}")
    logger.info(f"Estimated monthly savings: ${total_savings:,.2f}")
    logger.info(f"{'='*50}\n")
    
    # Generate report
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    masked_account = f"****{account_id[-4:]}"
    report_filename = f"audit_{masked_account}_{timestamp}.pdf"
    report_path = Path(output_dir) / report_filename
    
    generator = PDFReportGenerator(str(report_path))
    generator.generate(
        findings=all_findings,
        account_id=account_id,
        regions_scanned=regions,
        company_name=company_name,
    )
    
    logger.info(f"Report saved to: {report_path}")
    
    return str(report_path), all_findings


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description='CutCloudWaste AWS Audit Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run audit using default AWS credentials (recommended)
  python -m src.main
  
  # Run audit using a named AWS profile
  python -m src.main --profile production
  
  # Run audit with explicit credentials (less secure - visible in process list)
  python -m src.main --access-key AKIA... --secret-key ...
  
  # Using environment variables (recommended for CI/CD)
  export AWS_ACCESS_KEY_ID=AKIA...
  export AWS_SECRET_ACCESS_KEY=...
  python -m src.main
  
  # Specify regions
  python -m src.main --regions us-east-1 us-west-2
  
  # Set output directory
  python -m src.main --output ./my-reports

Security Note: 
  Prefer environment variables or AWS profiles over CLI arguments.
  CLI credentials may be visible in process listings and shell history.
        """
    )
    
    # Credential options (all optional - will use default chain if none provided)
    cred_group = parser.add_argument_group('credentials', 'AWS credential options (optional)')
    cred_group.add_argument(
        '--access-key',
        help='AWS Access Key ID (prefer env vars or profiles for security)'
    )
    cred_group.add_argument(
        '--secret-key',
        help='AWS Secret Access Key (prefer env vars or profiles for security)'
    )
    cred_group.add_argument(
        '--session-token',
        help='AWS Session Token (for temporary credentials)'
    )
    cred_group.add_argument(
        '--profile',
        help='AWS profile name from ~/.aws/credentials'
    )
    
    parser.add_argument(
        '--regions',
        nargs='+',
        help='Specific regions to scan (default: all available regions)'
    )
    parser.add_argument(
        '--output',
        default='./reports',
        help='Output directory for reports (default: ./reports)'
    )
    parser.add_argument(
        '--company',
        help='Company name for the report'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose logging (may expose sensitive info in logs)'
    )
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.warning(
            "⚠️  Verbose mode enabled. Debug logs may contain sensitive information. "
            "Do not share logs publicly."
        )
    
    # Validate credential arguments
    if (args.access_key and not args.secret_key) or (args.secret_key and not args.access_key):
        parser.error("--access-key and --secret-key must be provided together")
    
    try:
        # Create session with appropriate credentials
        session = create_session(
            access_key=args.access_key,
            secret_key=args.secret_key,
            session_token=args.session_token,
            profile=args.profile,
        )
        
        report_path, findings = run_audit(
            session=session,
            regions=args.regions,
            output_dir=args.output,
            company_name=args.company,
        )
        
        print(f"\n✅ Audit complete!")
        print(f"   Findings: {len(findings)}")
        print(f"   Report: {report_path}")
        
    except ValueError as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\nAudit cancelled.")
        sys.exit(130)
    except Exception as e:
        logger.exception("Unexpected error")
        print(f"\n❌ Unexpected error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
