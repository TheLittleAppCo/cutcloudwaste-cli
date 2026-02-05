"""AWS Helper Functions"""

import time
import logging
import threading
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError

logger = logging.getLogger(__name__)


class CloudWatchRateLimiter:
    """
    Simple rate limiter for CloudWatch API calls.
    
    CloudWatch GetMetricStatistics has a default limit of 400 TPS,
    but in practice we hit throttling earlier. This limiter helps
    prevent rate limit errors by spacing out calls.
    """
    
    def __init__(self, calls_per_second: float = 50):
        """
        Initialize the rate limiter.
        
        Args:
            calls_per_second: Maximum calls per second (default 50 to be safe)
        """
        self.calls_per_second = calls_per_second
        self.min_interval = 1.0 / calls_per_second
        self.lock = threading.Lock()
        self.last_call = 0.0
    
    def wait(self):
        """Wait if needed to respect rate limit."""
        with self.lock:
            now = time.time()
            elapsed = now - self.last_call
            if elapsed < self.min_interval:
                sleep_time = self.min_interval - elapsed
                time.sleep(sleep_time)
            self.last_call = time.time()


# Global rate limiter for CloudWatch calls
_cloudwatch_limiter = CloudWatchRateLimiter(calls_per_second=50)


def handle_rate_limit(func):
    """Decorator to handle AWS rate limiting with exponential backoff."""
    def wrapper(*args, **kwargs):
        max_retries = 5
        base_delay = 1
        
        for attempt in range(max_retries):
            try:
                return func(*args, **kwargs)
            except ClientError as e:
                error_code = e.response.get('Error', {}).get('Code', '')
                if error_code in ['Throttling', 'RequestLimitExceeded', 'TooManyRequestsException']:
                    if attempt < max_retries - 1:
                        delay = base_delay * (2 ** attempt)
                        logger.warning(f"Rate limited, retrying in {delay}s (attempt {attempt + 1}/{max_retries})")
                        time.sleep(delay)
                    else:
                        raise
                else:
                    raise
            except EndpointConnectionError as e:
                if attempt < max_retries - 1:
                    delay = base_delay * (2 ** attempt)
                    logger.warning(f"Connection error, retrying in {delay}s")
                    time.sleep(delay)
                else:
                    raise
        return None
    return wrapper


def get_cloudwatch_metric(
    cloudwatch_client,
    namespace: str,
    metric_name: str,
    dimensions: List[Dict[str, str]],
    days: int = 14,
    statistic: str = 'Average',
    period: int = 3600
) -> Optional[float]:
    """
    Get CloudWatch metric average over specified period.
    
    Args:
        cloudwatch_client: boto3 CloudWatch client
        namespace: CloudWatch namespace (e.g., 'AWS/EC2')
        metric_name: Name of the metric (e.g., 'CPUUtilization')
        dimensions: List of dimension dicts [{'Name': 'InstanceId', 'Value': 'i-xxx'}]
        days: Number of days to look back
        statistic: Statistic type ('Average', 'Sum', 'Maximum', 'Minimum')
        period: Period in seconds (default 1 hour)
    
    Returns:
        Average value over the period, or None if no data
    """
    # Apply rate limiting to avoid throttling
    _cloudwatch_limiter.wait()
    
    try:
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(days=days)
        
        response = cloudwatch_client.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=start_time,
            EndTime=end_time,
            Period=period,
            Statistics=[statistic]
        )
        
        datapoints = response.get('Datapoints', [])
        if not datapoints:
            return None
        
        # Calculate average of all datapoints
        values = [dp[statistic] for dp in datapoints if statistic in dp]
        if values:
            return sum(values) / len(values)
        return None
        
    except ClientError as e:
        error_code = e.response.get('Error', {}).get('Code', '')
        if error_code in ['Throttling', 'RequestLimitExceeded']:
            logger.warning(f"CloudWatch rate limited, backing off...")
            time.sleep(2)  # Back off on throttle
        else:
            logger.debug(f"CloudWatch metric fetch failed: {e}")
        return None


def get_metric_sum(
    cloudwatch_client,
    namespace: str,
    metric_name: str,
    dimensions: List[Dict[str, str]],
    days: int = 7
) -> Optional[float]:
    """Get sum of a CloudWatch metric over specified days."""
    return get_cloudwatch_metric(
        cloudwatch_client, namespace, metric_name, dimensions,
        days=days, statistic='Sum', period=86400  # Daily
    )


def paginate_results(client, method: str, key: str, **kwargs) -> List[Any]:
    """
    Generic paginator for AWS API calls.
    
    Args:
        client: boto3 client
        method: Method name to call
        key: Key in response containing the results
        **kwargs: Additional arguments to pass to the method
    
    Returns:
        List of all results across pages
    """
    results = []
    paginator = client.get_paginator(method)
    
    try:
        for page in paginator.paginate(**kwargs):
            if key in page:
                results.extend(page[key])
    except ClientError as e:
        logger.warning(f"Pagination failed for {method}: {e}")
    
    return results


def format_bytes(bytes_value: int) -> str:
    """Format bytes to human readable string."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024:
            return f"{bytes_value:.2f} {unit}"
        bytes_value /= 1024
    return f"{bytes_value:.2f} PB"


def get_resource_tags(tags: List[Dict]) -> Dict[str, str]:
    """Convert AWS tag list to dictionary."""
    if not tags:
        return {}
    return {tag['Key']: tag['Value'] for tag in tags}


def get_tag_value(tags: List[Dict], key: str, default: str = '') -> str:
    """Get a specific tag value from tags list."""
    tags_dict = get_resource_tags(tags)
    return tags_dict.get(key, default)


def is_protected_resource(tags: List[Dict]) -> bool:
    """
    Check if a resource has tags indicating it should not be flagged for deletion.
    
    Protected patterns (case-insensitive) in tag keys or values:
    - backup, back-up
    - retain, retention
    - do-not-delete, donotdelete, do_not_delete
    - keep, preserve
    - production, prod (in certain contexts)
    - critical, important
    - protected
    
    Args:
        tags: AWS resource tags list
    
    Returns:
        True if resource appears to be intentionally kept/protected
    """
    if not tags:
        return False
    
    # Patterns that indicate resource should be kept
    protected_patterns = [
        'backup', 'back-up', 'back_up',
        'retain', 'retention',
        'do-not-delete', 'donotdelete', 'do_not_delete', 'dont-delete', 'dontdelete',
        'keep', 'preserve',
        'protected',
        'critical',
        'important',
        'manual-snapshot',  # Common for intentional snapshots
        'golden',  # Golden images/snapshots
    ]
    
    # Check both keys and values
    for tag in tags:
        key = tag.get('Key', '').lower()
        value = tag.get('Value', '').lower()
        
        # Check if any protected pattern appears in key or value
        for pattern in protected_patterns:
            if pattern in key or pattern in value:
                return True
        
        # Also check for explicit "delete" or "terminate" protection tags
        if key in ['delete', 'terminate', 'deletion', 'termination']:
            if value in ['no', 'false', 'disabled', 'protected', '0']:
                return True
        
        # Check for AWS backup tags
        if key.startswith('aws:backup:'):
            return True
    
    return False
