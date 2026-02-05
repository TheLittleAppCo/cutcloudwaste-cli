# Security Review: CutCloudWaste AWS Audit Tool

**Review Date:** 2025-02-02  
**Reviewer:** Security Red Team (Automated)  
**Codebase Version:** Initial Release  

---

## Executive Summary

The CutCloudWaste AWS Audit Tool demonstrates generally good security practices with no critical vulnerabilities found. However, several **High** and **Medium** severity issues should be addressed before production deployment, particularly around credential handling and dependency management.

**Total Findings:** 10
- Critical: 0
- High: 2
- Medium: 4
- Low: 4

---

## Findings

### HIGH-001: Credentials Exposed via Command Line Arguments

**Severity:** High  
**File:** `src/main.py` (lines 153-165)  
**CWE:** CWE-214 (Invocation of Process Using Visible Sensitive Information)

**Description:**  
AWS credentials (access key and secret key) are passed as command line arguments. This exposes credentials in several ways:
- Process listings (`ps aux`, `/proc/<pid>/cmdline`)
- Shell history (`~/.bash_history`, `~/.zsh_history`)
- System logs
- Process monitoring tools

**Current Code:**
```python
parser.add_argument(
    '--access-key',
    required=True,
    help='AWS Access Key ID'
)
parser.add_argument(
    '--secret-key',
    required=True,
    help='AWS Secret Access Key'
)
```

**Recommendation:**  
Support multiple credential methods in priority order:
1. AWS credential files (`~/.aws/credentials`)
2. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`)
3. IAM instance profiles (for EC2/Lambda execution)
4. CLI arguments as fallback (with warning)

**Suggested Fix:**
```python
import os

def get_aws_session(args) -> boto3.Session:
    """
    Create boto3 session using credentials in priority order:
    1. CLI arguments (if provided)
    2. Environment variables
    3. Default boto3 credential chain (profiles, instance roles, etc.)
    """
    # Check for CLI credentials (with warning)
    if args.access_key and args.secret_key:
        logger.warning(
            "⚠️  Credentials passed via CLI arguments. "
            "Consider using environment variables or AWS profiles for better security."
        )
        return boto3.Session(
            aws_access_key_id=args.access_key,
            aws_secret_access_key=args.secret_key,
        )
    
    # Check for environment variables
    if os.environ.get('AWS_ACCESS_KEY_ID') and os.environ.get('AWS_SECRET_ACCESS_KEY'):
        logger.info("Using credentials from environment variables")
        return boto3.Session()
    
    # Check for profile
    if args.profile:
        logger.info(f"Using AWS profile: {args.profile}")
        return boto3.Session(profile_name=args.profile)
    
    # Fall back to default credential chain
    logger.info("Using default AWS credential chain")
    return boto3.Session()

# Update argument parser
parser.add_argument(
    '--access-key',
    required=False,  # No longer required
    help='AWS Access Key ID (prefer env vars or profiles)'
)
parser.add_argument(
    '--secret-key',
    required=False,
    help='AWS Secret Access Key (prefer env vars or profiles)'
)
parser.add_argument(
    '--profile',
    help='AWS profile name from ~/.aws/credentials'
)
```

---

### HIGH-002: Dependencies Not Pinned to Exact Versions

**Severity:** High  
**File:** `requirements.txt`  
**CWE:** CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)

**Description:**  
Dependencies specify minimum versions (e.g., `boto3>=1.34.0`) rather than exact pinned versions. This creates supply chain attack risks where a compromised future version could be automatically installed.

**Current Code:**
```text
boto3>=1.34.0
botocore>=1.34.0
reportlab>=4.0.0
python-dateutil>=2.8.0
pytest>=7.0.0
```

**Recommendation:**  
Pin exact versions and consider adding hash verification for production deployments.

**Suggested Fix:**
Create `requirements.txt` with exact versions:
```text
# AWS SDK
boto3==1.34.34
botocore==1.34.34

# PDF generation
reportlab==4.0.8

# Utilities
python-dateutil==2.8.2

# Development (move to requirements-dev.txt)
pytest==7.4.4
pytest-cov==4.1.0
black==24.1.1
flake8==7.0.0
mypy==1.8.0
```

For enhanced security, generate with hashes:
```bash
pip-compile --generate-hashes requirements.in > requirements.txt
```

---

### MEDIUM-001: Error Messages May Leak Sensitive Information

**Severity:** Medium  
**File:** `src/auditors/base.py` (lines 114-121)  
**CWE:** CWE-209 (Generation of Error Message Containing Sensitive Information)

**Description:**  
AWS error messages are logged directly, which may contain ARNs, account IDs, or other infrastructure details in production logs.

**Current Code:**
```python
error_msg = e.response.get('Error', {}).get('Message', str(e))
# ...
logger.error(f"{self.SERVICE_NAME} error in {self.region}: {error_code} - {error_msg}")
```

**Recommendation:**  
Sanitize error messages before logging, or use structured logging with sensitive field handling.

**Suggested Fix:**
```python
def _sanitize_error_message(self, message: str) -> str:
    """Remove potentially sensitive information from error messages."""
    import re
    # Remove account IDs (12 digits)
    message = re.sub(r'\b\d{12}\b', '[ACCOUNT_ID]', message)
    # Remove ARNs
    message = re.sub(r'arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d*:[^\s]+', '[ARN]', message)
    # Remove access key patterns
    message = re.sub(r'\bAKIA[A-Z0-9]{16}\b', '[ACCESS_KEY]', message)
    return message

# In safe_api_call:
error_msg = self._sanitize_error_message(
    e.response.get('Error', {}).get('Message', str(e))
)
logger.error(f"{self.SERVICE_NAME} error in {self.region}: {error_code} - {error_msg}")
```

---

### MEDIUM-002: Report Output Directory Permissions Not Verified

**Severity:** Medium  
**File:** `src/main.py`, `src/report/pdf_generator.py`  
**CWE:** CWE-732 (Incorrect Permission Assignment for Critical Resource)

**Description:**  
Reports containing infrastructure details are written without verifying the output directory has appropriate permissions. Reports could be written to world-readable locations.

**Current Code:**
```python
self.output_path = Path(output_path)
self.output_path.parent.mkdir(parents=True, exist_ok=True)
```

**Recommendation:**  
Verify and set appropriate permissions on report files and directories.

**Suggested Fix:**
```python
import os
import stat

def __init__(self, output_path: str):
    self.output_path = Path(output_path)
    self.output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Set restrictive permissions on output directory (owner read/write/execute only)
    os.chmod(self.output_path.parent, stat.S_IRWXU)

def generate(self, ...):
    # ... existing code ...
    
    # Build PDF
    doc.build(story)
    
    # Set restrictive permissions on report file (owner read/write only)
    os.chmod(self.output_path, stat.S_IRUSR | stat.S_IWUSR)
    
    logger.info(f"Report saved to: {self.output_path}")
    return str(self.output_path)
```

---

### MEDIUM-003: PDF Generator References Non-Existent Attribute

**Severity:** Medium (Bug, not security)  
**File:** `src/report/pdf_generator.py` (lines 117, 137, 235)  
**CWE:** N/A (Functional Bug)

**Description:**  
The PDF generator references `finding.service` but the `Finding` dataclass uses `resource_type`. This will cause an `AttributeError` at runtime.

**Current Code:**
```python
# Line 117
findings_by_service[service] = findings_by_service.get(service, 0) + 1

# Line 137
for service, count in sorted(findings_by_service.items(), key=lambda x: -x[1]):
    svc_savings = sum(
        f.estimated_monthly_savings or 0
        for f in findings if f.service == service  # BUG: should be f.resource_type
    )
```

**Fix:**
```python
# Line 115-117
for f in findings:
    service = f.resource_type  # Fixed: use resource_type instead of service
    findings_by_service[service] = findings_by_service.get(service, 0) + 1

# Line 235
Paragraph(f"<b>#{i}</b> | {finding.resource_type}", self.styles['BodyText']),  # Fixed
```

---

### MEDIUM-004: Verbose Mode May Expose Sensitive Debug Information

**Severity:** Medium  
**File:** `src/main.py` (line 179)  
**CWE:** CWE-215 (Insertion of Sensitive Information Into Debugging Code)

**Description:**  
The `--verbose` flag enables DEBUG level logging, which could expose more sensitive information in logs, including potentially detailed API responses.

**Current Code:**
```python
if args.verbose:
    logging.getLogger().setLevel(logging.DEBUG)
```

**Recommendation:**  
Use a custom logger that filters sensitive information even at DEBUG level, or document the security implications.

**Suggested Fix:**
```python
if args.verbose:
    logging.getLogger().setLevel(logging.DEBUG)
    logger.warning(
        "⚠️  Verbose mode enabled. Debug logs may contain sensitive information. "
        "Do not share logs publicly."
    )
```

---

### LOW-001: Rate Limiting Not Applied to Pagination

**Severity:** Low  
**File:** `src/utils/aws_helpers.py`  
**CWE:** CWE-770 (Allocation of Resources Without Limits or Throttling)

**Description:**  
The `handle_rate_limit` decorator exists but is not applied to pagination functions, which could hit API rate limits during large audits.

**Recommendation:**  
Apply the decorator to paginated calls or implement backoff in the `paginate_results` function.

---

### LOW-002: Partial Account ID in Logs

**Severity:** Low  
**File:** `src/main.py` (line 95)  
**CWE:** CWE-532 (Insertion of Sensitive Information into Log File)

**Description:**  
While account IDs are partially masked (`****{account_id[-4:]}`), the last 4 digits could still be useful for correlation attacks. The full account ID is also passed to the PDF generator.

**Current Code:**
```python
logger.info(f"Authenticated to AWS account: ****{account_id[-4:]}")
```

**Recommendation:**  
This is acceptable for operational logging, but consider not logging any portion in high-security environments.

---

### LOW-003: No Input Validation on Region Names

**Severity:** Low  
**File:** `src/main.py`  
**CWE:** CWE-20 (Improper Input Validation)

**Description:**  
Region names passed via CLI are not validated against the list of valid AWS regions before use.

**Recommendation:**  
Validate region names against AWS's region list or catch and handle invalid region errors gracefully.

**Suggested Fix:**
```python
VALID_REGIONS = [
    'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2',
    'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-north-1',
    'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3',
    'ap-southeast-1', 'ap-southeast-2', 'ap-south-1',
    'sa-east-1', 'ca-central-1',
    # ... add others
]

def validate_regions(regions: List[str]) -> List[str]:
    """Validate and return list of regions."""
    invalid = [r for r in regions if r not in VALID_REGIONS]
    if invalid:
        logger.warning(f"Unknown regions will be skipped: {invalid}")
    return [r for r in regions if r in VALID_REGIONS]
```

---

### LOW-004: No Session Token Support

**Severity:** Low  
**File:** `src/main.py`  
**CWE:** N/A (Feature Gap)

**Description:**  
The tool doesn't support AWS session tokens, which are required for temporary credentials (e.g., from `sts:AssumeRole` or MFA-protected sessions).

**Recommendation:**  
Add `--session-token` argument or support it via environment variable `AWS_SESSION_TOKEN`.

---

## Positive Security Practices Observed

The following good security practices are already implemented:

1. **No credential persistence** - Credentials are used only during execution and not stored
2. **No temporary file creation** - Report generation is done in-memory
3. **Read-only AWS operations** - All AWS API calls are read-only (`Describe*`, `List*`, `Get*`)
4. **Error handling** - Graceful handling of permission denied errors
5. **Account ID masking in reports** - PDF reports mask account ID (`****XXXX`)
6. **Clean exception handling** - No stack traces exposed to users
7. **Uses boto3's secure defaults** - TLS verification, credential provider chain

---

## Recommendations Summary

### Immediate Actions (High Priority)
1. Implement alternative credential methods (environment variables, AWS profiles)
2. Pin dependencies to exact versions
3. Fix the `finding.service` → `finding.resource_type` bug

### Short-term Improvements (Medium Priority)
4. Sanitize error messages before logging
5. Set restrictive file permissions on reports
6. Add security warning for verbose mode

### Nice-to-Have (Low Priority)
7. Apply rate limiting to pagination
8. Validate region input
9. Add session token support
10. Consider optional report anonymization for sharing

---

## Testing Recommendations

Add security-focused test cases:

```python
# tests/test_security.py

def test_credentials_not_in_logs(caplog):
    """Ensure credentials don't appear in logs."""
    # Run audit and capture logs
    # Assert access_key and secret_key don't appear
    
def test_error_messages_sanitized():
    """Ensure ARNs and account IDs are sanitized in error logs."""
    
def test_report_permissions():
    """Ensure report files have restrictive permissions."""
    
def test_no_temp_files_created(tmp_path):
    """Ensure no temporary files with sensitive data are created."""
```

---

## Appendix: Files Reviewed

- `src/main.py`
- `src/auditors/base.py`
- `src/auditors/ec2.py`
- `src/auditors/ebs.py`
- `src/auditors/elastic_ip.py`
- `src/auditors/rds.py`
- `src/auditors/elb.py`
- `src/auditors/s3.py`
- `src/auditors/lambda_.py`
- `src/auditors/nat_gateway.py`
- `src/auditors/cloudwatch.py`
- `src/report/pdf_generator.py`
- `src/utils/aws_helpers.py`
- `src/utils/pricing.py`
- `requirements.txt`
- `tests/test_auditors.py`

---

---

## Fixes Applied

The following fixes have been implemented as part of this security review:

### ✅ HIGH-001: Credential Handling (Partially Fixed)
**File:** `src/main.py`
- Added `create_session()` function supporting multiple credential methods
- CLI credentials are now optional (not required)
- Added support for `--profile` and `--session-token` arguments
- Added security warning when CLI credentials are used
- Updated help text with security recommendations

### ✅ HIGH-002: Dependencies Pinned
**File:** `requirements.txt`
- All dependencies now pinned to exact versions

### ✅ MEDIUM-001: Error Message Sanitization
**File:** `src/auditors/base.py`
- Added `_sanitize_error_message()` static method
- Removes account IDs, ARNs, access keys, and secrets from error messages
- Applied to all error handling in `safe_api_call()`

### ✅ MEDIUM-002: Report File Permissions
**File:** `src/report/pdf_generator.py`
- Reports now set to owner-read/write only (0600) after generation

### ✅ MEDIUM-003: Bug Fix (resource_type)
**File:** `src/report/pdf_generator.py`
- Fixed all references from `finding.service` to `finding.resource_type`

### ✅ MEDIUM-004: Verbose Mode Warning
**File:** `src/main.py`
- Added security warning when verbose mode is enabled

---

*This security review was conducted as part of pre-deployment due diligence. Findings should be addressed according to priority before production use.*
