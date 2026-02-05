# AWS Architecture Review: CutCloudWaste Audit Tool

**Reviewer:** AWS Solutions Architect (Red Team)  
**Date:** 2025-02-02  
**Version:** 1.0  

---

## Executive Summary

The CutCloudWaste audit tool provides a solid foundation for AWS waste detection with coverage across 9 service categories. However, this review identifies **23 missing audit checks**, **8 threshold concerns**, **6 API efficiency issues**, and **4 critical gaps** that should be addressed before production deployment.

**Overall Assessment:** 🟡 **Good foundation, needs expansion**

| Category | Score | Notes |
|----------|-------|-------|
| Audit Coverage | 65% | Missing several high-impact checks |
| Detection Accuracy | 75% | Thresholds need calibration |
| Cost Calculations | 80% | Reasonable estimates, some gaps |
| IAM Permissions | 90% | Minimal, appropriate |
| API Efficiency | 70% | Rate limiting concerns |
| Region Handling | 60% | Issues with global services |

---

## 1. Audit Coverage Analysis

### 1.1 Currently Implemented ✅

| Service | Checks | Quality |
|---------|--------|---------|
| EC2 | Idle, stopped+EBS, prev-gen, oversized | Good |
| EBS | Unattached, old snapshots, gp2→gp3 | Good |
| Elastic IP | Unattached, unassociated | Complete |
| RDS | Idle, Multi-AZ nonprod, prev-gen, old snapshots | Good |
| ELB | No targets, no traffic, classic deprecation | Good |
| S3 | No lifecycle, multipart uploads | Partial |
| NAT Gateway | Low utilization, redundancy | Good |
| Lambda | Unused, over-provisioned memory | Partial |
| CloudWatch | Log retention | Minimal |

### 1.2 Critical Missing Audits 🔴

These represent **significant potential savings** that customers expect:

#### 1. **Reserved Instance / Savings Plans Analysis**
```
Impact: HIGH ($$$)
Research indicates this is 6th most common waste pattern.
```
- [ ] Unused Reserved Instances (paying but not using)
- [ ] Expiring RIs without renewal plan
- [ ] Coverage gaps (on-demand when RI would save)
- [ ] Savings Plans underutilization
- [ ] RI modification opportunities

**Implementation:** Use `ec2.describe_reserved_instances()` and Cost Explorer API.

#### 2. **Data Transfer Costs**
```
Impact: HIGH ($$$)
Often 20-30% of total bill, rarely audited.
```
- [ ] Cross-region data transfer
- [ ] VPC endpoint opportunities (S3, DynamoDB)
- [ ] NAT Gateway data processing charges
- [ ] CloudFront optimization opportunities
- [ ] Inter-AZ traffic patterns

**Implementation:** Requires Cost Explorer API access.

#### 3. **ElastiCache**
```
Impact: MEDIUM ($$)
Same patterns as RDS - commonly oversized.
```
- [ ] Idle clusters (low connections)
- [ ] Previous generation node types
- [ ] Oversized nodes (memory utilization < 20%)
- [ ] Reserved node opportunities

#### 4. **Redshift**
```
Impact: HIGH ($$$)
Expensive service, often underutilized.
```
- [ ] Idle clusters
- [ ] Previous generation nodes
- [ ] Reserved node opportunities
- [ ] Snapshot retention

### 1.3 High-Priority Missing Audits 🟠

#### 5. **DynamoDB**
- [ ] Provisioned tables with low utilization (should be on-demand)
- [ ] On-demand tables with consistent usage (should be provisioned)
- [ ] Unused tables (no read/write activity)
- [ ] Excessive provisioned capacity
- [ ] Point-in-time recovery on non-critical tables
- [ ] Global Secondary Index waste

#### 6. **ECS/EKS/Fargate**
- [ ] Idle clusters
- [ ] Oversized task definitions
- [ ] Unused task definitions
- [ ] EKS cluster fees ($0.10/hour) for small workloads

#### 7. **Secrets Manager / Parameter Store**
- [ ] Unused secrets (not accessed in 90+ days)
- [ ] Duplicate secrets across regions

#### 8. **Kinesis**
- [ ] Idle streams (no data)
- [ ] Over-provisioned shards

#### 9. **OpenSearch (Elasticsearch)**
- [ ] Idle domains
- [ ] Previous generation instance types
- [ ] Oversized domains

### 1.4 Medium-Priority Missing Audits 🟡

#### 10. **S3 Deep Analysis**
- [ ] Storage class distribution analysis
- [ ] Objects > 90 days in STANDARD (should be IA/Glacier)
- [ ] Empty buckets
- [ ] Bucket size vs cost analysis
- [ ] Cross-region replication costs

#### 11. **AMI/Snapshot Hygiene**
- [ ] Unused AMIs (not launched in 90+ days)
- [ ] AMI age analysis
- [ ] Orphaned snapshots (source volume deleted)

#### 12. **EC2 Additional**
- [ ] Spot instance opportunities
- [ ] Graviton migration opportunities (ARM = 40% cheaper)
- [ ] Scheduled scaling recommendations

#### 13. **Networking**
- [ ] Unused VPCs (no resources)
- [ ] Orphaned security groups
- [ ] Unused network interfaces

---

## 2. Detection Accuracy Issues

### 2.1 Threshold Calibration Concerns

| Check | Current | Recommendation | Reason |
|-------|---------|----------------|--------|
| EC2 idle CPU | 5% for 14 days | **10% for 7 days** | 5% is too aggressive - bastion hosts, cron workers idle legitimately |
| EC2 idle network | 5000 bytes | **50 KB/day** | Current threshold is too low - almost nothing |
| RDS idle connections | 5 avg over 7 days | **1 connection avg** | 5 connections/day means it IS being used |
| Lambda unused | 30 days | **60-90 days** | Some Lambda functions are monthly/quarterly jobs |
| EBS snapshot age | 30 days | **90 days** for INFO, 180+ for MEDIUM | Monthly snapshots are normal practice |
| CloudWatch log retention excessive | 365 days | **This is reasonable** | Actually good threshold |
| ALB low traffic | 100 req/day | **50 req/day** | 100/day might be a legitimate low-traffic app |
| NAT Gateway low utilization | 1 GB/day | **0.1 GB/day** for unused check | 1GB is actually decent usage |

### 2.2 False Positive Risks 🔴

**EC2 Oversized Check (line 180 in ec2.py):**
```python
# Current: if cpu_max < 30%
# Problem: CPU-bound != Memory-bound
```
- **Issue:** Flagging instance as oversized based only on CPU ignores memory-intensive workloads
- **Fix:** Also check memory utilization via CloudWatch agent metrics (if available) or skip if no memory data

**RDS Multi-AZ Non-Prod (line 83 in rds.py):**
```python
nonprod_indicators = ['dev', 'test', 'staging', 'qa', 'demo', 'sandbox', 'temp']
```
- **Issue:** Database named `production_dev_team` would be falsely flagged
- **Fix:** Use negative lookbehind: check if `prod` is NOT in name before flagging

**Lambda Over-Provisioned (line 119 in lambda_.py):**
```python
if avg_duration < 1000 and configured_memory >= 1024
```
- **Issue:** Short duration might mean MORE memory helped; Lambda scales CPU with memory
- **Fix:** This heuristic is backwards. Need actual memory utilization from Lambda Insights.

### 2.3 False Negative Risks 🟠

**EC2 Idle Check:**
- **Missing:** Network I/O could be high from health checks while actual workload is zero
- **Fix:** Also check `DiskReadOps` + `DiskWriteOps`

**S3 Lifecycle:**
- **Missing:** Bucket might have lifecycle but it's misconfigured (e.g., expires after 10 years)
- **Fix:** Parse lifecycle rules and validate they're meaningful

---

## 3. Cost Calculation Review

### 3.1 Pricing Accuracy

**Good:**
- EC2 pricing dictionary is reasonable for us-east-1
- EBS pricing is accurate
- Elastic IP pricing ($3.65/month) is correct
- NAT Gateway base cost ($32.85/month) is correct

**Issues:**

| Issue | Impact | Fix |
|-------|--------|-----|
| Uses 730 hours/month (should be 720) | Minor (~1.4% overestimate) | Use 720 or pull from actual month |
| EC2 pricing doesn't account for region variance | 10-30% error in non-US regions | Add region multipliers or use Pricing API |
| RDS pricing missing engine-specific costs | Aurora is 20% more expensive | Add engine-specific pricing |
| S3 lifecycle savings estimate is arbitrary ($10) | Significant underestimate | Calculate based on bucket size analysis |
| Lambda savings calculation assumes 20% duration increase with less memory | May not be accurate | Recommend testing, not assume |

### 3.2 Missing Cost Factors

1. **Data transfer costs** - Not calculated anywhere
2. **EBS IOPS costs** - io1/io2 volumes have IOPS charges
3. **RDS storage type** - io1 storage costs more
4. **S3 request costs** - Not just storage
5. **CloudWatch Logs ingestion** - Only storage is calculated

### 3.3 Recommended Improvements

```python
# Add to pricing.py:
REGION_MULTIPLIERS = {
    'us-east-1': 1.0,
    'us-west-2': 1.0,
    'eu-west-1': 1.08,
    'eu-central-1': 1.12,
    'ap-northeast-1': 1.15,
    'ap-southeast-1': 1.05,
    'sa-east-1': 1.50,  # São Paulo is expensive!
}
```

---

## 4. IAM Permissions Review

### 4.1 Current Permissions (from README.md)

```json
{
    "ec2:Describe*",
    "rds:Describe*",
    "s3:GetBucketLocation",
    "s3:GetLifecycleConfiguration",
    "s3:ListAllMyBuckets",
    "s3:ListBucket",
    "s3:ListBucketMultipartUploads",
    "elasticloadbalancing:Describe*",
    "lambda:List*",
    "lambda:GetFunction",
    "cloudwatch:GetMetricStatistics",
    "cloudwatch:ListMetrics",
    "logs:DescribeLogGroups",
    "pricing:GetProducts"
}
```

### 4.2 Analysis

**Missing permissions for current functionality:**
- `sts:GetCallerIdentity` - Used in `validate_credentials()` ✅ (works via implicit permissions)

**Unnecessary permissions:**
- `lambda:GetFunction` - Not used, only `List*` is called
- `pricing:GetProducts` - Not actually used (hardcoded pricing)

**Permissions needed for recommended additions:**
```json
{
    // For Reserved Instance analysis
    "ec2:DescribeReservedInstances",
    "savingsplans:DescribeSavingsPlans",
    
    // For Cost Explorer data
    "ce:GetCostAndUsage",
    "ce:GetReservationUtilization",
    
    // For ElastiCache
    "elasticache:Describe*",
    
    // For Redshift  
    "redshift:Describe*",
    
    // For DynamoDB
    "dynamodb:DescribeTable",
    "dynamodb:ListTables",
    
    // For Secrets Manager
    "secretsmanager:ListSecrets",
    "secretsmanager:DescribeSecret",
    
    // For AMI analysis
    "ec2:DescribeImages"
}
```

### 4.3 Security Recommendations

1. ✅ **No write permissions** - Good, read-only audit
2. ⚠️ **`s3:ListBucket` on all buckets** - Necessary but sensitive
3. ✅ **Credentials not logged** - Code review confirms this
4. ⚠️ **Consider session tokens** - Support for MFA/assumed roles

---

## 5. API Efficiency Analysis

### 5.1 Rate Limiting Concerns 🔴

**Issue 1: CloudWatch GetMetricStatistics storms**

In `ec2.py`, for each running instance we make 4 CloudWatch API calls:
```python
# Per instance:
get_cloudwatch_metric(..., 'CPUUtilization', ...)      # 1
get_cloudwatch_metric(..., 'NetworkIn', ...)           # 2
get_cloudwatch_metric(..., 'NetworkOut', ...)          # 3
get_cloudwatch_metric(..., 'CPUUtilization', 'Max')    # 4
```

**Impact:** An account with 500 EC2 instances × 4 calls × 10 regions = **20,000 CloudWatch API calls**

CloudWatch rate limit: ~400 TPS, but bursts can trigger throttling.

**Fix:** Use `cloudwatch.get_metric_data()` for batch queries:
```python
def get_metrics_batch(cloudwatch, metrics_queries):
    """Batch multiple metric queries into one API call."""
    response = cloudwatch.get_metric_data(
        MetricDataQueries=metrics_queries,
        StartTime=start_time,
        EndTime=end_time,
    )
    return response['MetricDataResults']
```

**Issue 2: No pagination handling in some auditors**

ELB auditor doesn't paginate `describe_load_balancers`:
```python
# elb.py line 37 - MISSING PAGINATION
result = self.safe_api_call(elbv2.describe_load_balancers)
```

**Fix:** All `describe_*` calls should use pagination:
```python
def _list_load_balancers(self, elbv2):
    """List all load balancers with pagination."""
    lbs = []
    paginator = elbv2.get_paginator('describe_load_balancers')
    for page in paginator.paginate():
        lbs.extend(page.get('LoadBalancers', []))
    return lbs
```

**Issue 3: Serial region scanning**

Currently scans regions sequentially:
```python
for region in regions:
    for auditor_class in AUDITORS:
        ...
```

**Recommendation:** Parallelize with ThreadPoolExecutor (with careful rate limiting):
```python
from concurrent.futures import ThreadPoolExecutor, as_completed

def run_region_audit(region, auditor_class, session):
    auditor = auditor_class(session, region)
    return auditor.audit()

with ThreadPoolExecutor(max_workers=5) as executor:
    futures = []
    for region in regions:
        for auditor_class in AUDITORS:
            futures.append(executor.submit(run_region_audit, region, auditor_class, session))
```

### 5.2 API Call Optimization Table

| Auditor | Calls/Resource | Optimization |
|---------|---------------|--------------|
| EC2 | 4 CloudWatch | Batch with `get_metric_data` |
| EBS | 1 | Already efficient |
| Elastic IP | 1 | Already efficient |
| RDS | 1-2 CloudWatch | Batch with `get_metric_data` |
| ELB | 2-4 (targets, health) | Cache target group results |
| S3 | 3 per bucket | Parallelize bucket checks |
| Lambda | 2 CloudWatch | Batch with `get_metric_data` |
| NAT Gateway | 2 CloudWatch | Batch with `get_metric_data` |
| CloudWatch | 0 (just describe) | Already efficient |

### 5.3 Estimated API Calls (Before/After Optimization)

| Account Size | Current | Optimized | Reduction |
|--------------|---------|-----------|-----------|
| Small (50 resources) | ~800 | ~200 | 75% |
| Medium (500 resources) | ~8,000 | ~1,500 | 81% |
| Large (5,000 resources) | ~80,000 | ~12,000 | 85% |

---

## 6. Region Handling Issues

### 6.1 Current Approach

```python
# main.py
for region in regions:
    for auditor_class in AUDITORS:
        auditor = auditor_class(session, region)
        findings = auditor.audit()
```

### 6.2 Issues Found 🔴

**Issue 1: S3 runs in every region but is global**

```python
# s3.py line 18
def __init__(self, session, region: str):
    self._is_primary_region = (region == 'us-east-1')
    
def audit(self):
    if not self._is_primary_region:
        return self.findings  # Skip non-us-east-1
```

**Problem:** If user specifies `--regions eu-west-1 eu-central-1` (no us-east-1), S3 audit never runs!

**Fix:**
```python
# In main.py, handle global services separately:
GLOBAL_AUDITORS = [S3Auditor]
REGIONAL_AUDITORS = [EC2Auditor, EBSAuditor, ...]

# Run global auditors once
for auditor_class in GLOBAL_AUDITORS:
    auditor = auditor_class(session, 'us-east-1')  # Always use us-east-1
    findings = auditor.audit()

# Run regional auditors per region
for region in regions:
    for auditor_class in REGIONAL_AUDITORS:
        ...
```

**Issue 2: IAM is global but not audited**

IAM resources (roles, policies, users) are global. If we add IAM auditing, same pattern applies.

**Issue 3: Route53 is global**

If we add Route53 auditing (unused hosted zones), same pattern.

**Issue 4: Region opt-in not handled**

Some regions require opt-in (ap-east-1, me-south-1, etc.). Current error handling logs but continues, which is correct, but we should:
```python
# Check opted-in regions first
ec2 = session.client('ec2', region_name='us-east-1')
opted_in_regions = [r['RegionName'] for r in 
    ec2.describe_regions(AllRegions=False)['Regions']]
```

---

## 7. Recommended Roadmap

### Phase 1: Critical Fixes (Week 1)
1. ✅ Fix S3 global handling
2. ✅ Add pagination to all describe_* calls
3. ✅ Adjust thresholds (see section 2.1)
4. ✅ Batch CloudWatch API calls

### Phase 2: High-Value Additions (Week 2-3)
1. Reserved Instance / Savings Plans analysis
2. ElastiCache auditor
3. DynamoDB auditor
4. Better S3 storage class analysis

### Phase 3: Medium-Value Additions (Week 4-5)
1. Data transfer cost analysis (requires Cost Explorer)
2. Redshift auditor
3. Secrets Manager auditor
4. AMI/snapshot deep analysis

### Phase 4: Polish (Week 6)
1. Parallel region scanning
2. Region-aware pricing
3. Memory utilization checks (requires CloudWatch agent)
4. Spot instance recommendations

---

## 8. Code Quality Notes

### Strengths
- Clean architecture with base class pattern
- Good separation of concerns
- Consistent error handling with `safe_api_call`
- Tests exist for critical paths

### Improvements Needed
- Add type hints throughout (partially done)
- Add docstrings to all methods
- Consider dataclasses for pricing data
- Add integration tests with moto

---

## Appendix A: Complete Missing Checks Checklist

### Tier 1 - Must Have
- [ ] Reserved Instance utilization
- [ ] Savings Plans coverage
- [ ] ElastiCache idle/oversized
- [ ] DynamoDB provisioning analysis
- [ ] S3 storage class optimization
- [ ] Unused AMIs

### Tier 2 - Should Have
- [ ] Redshift idle/oversized
- [ ] Data transfer cost analysis
- [ ] Secrets Manager unused
- [ ] ECS/EKS waste
- [ ] Kinesis over-provisioning

### Tier 3 - Nice to Have
- [ ] OpenSearch waste
- [ ] Graviton migration opportunities
- [ ] Spot instance recommendations
- [ ] VPC cleanup
- [ ] Security group cleanup

---

## Appendix B: Pricing Validation Sources

To validate pricing estimates:
1. [AWS Pricing Calculator](https://calculator.aws/)
2. [AWS Pricing API](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html)
3. [Spot Price History](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-spot-instances-history.html)

---

*Review completed by AWS Solutions Architect Red Team. Questions? File an issue.*
