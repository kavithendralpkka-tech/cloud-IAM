# =============================================================================
# HELPER FUNCTIONS
# =============================================================================
# Common utility functions used across the application.
# Keep functions small, focused, and well-documented.
# =============================================================================

import re
import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any


def generate_unique_id(prefix: str = '') -> str:
    """
    Generate a unique identifier with optional prefix.
    
    Args:
        prefix: Optional prefix for the ID (e.g., 'proj', 'scan')
        
    Returns:
        str: Unique identifier string
        
    Example:
        >>> generate_unique_id('proj')
        'proj-a1b2c3d4-e5f6-7890-abcd-ef1234567890'
    """
    unique_id = str(uuid.uuid4())
    if prefix:
        return f"{prefix}-{unique_id}"
    return unique_id


def get_current_timestamp() -> str:
    """
    Get current UTC timestamp in ISO format.
    
    Returns:
        str: ISO formatted timestamp
        
    Example:
        >>> get_current_timestamp()
        '2026-02-06T12:00:00Z'
    """
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def validate_aws_region(region: str) -> bool:
    """
    Validate AWS region format.
    
    Valid formats: us-east-1, eu-west-2, ap-south-1, etc.
    
    Args:
        region: Region string to validate
        
    Returns:
        bool: True if valid, False otherwise
        
    Example:
        >>> validate_aws_region('us-east-1')
        True
        >>> validate_aws_region('invalid')
        False
    """
    pattern = r'^[a-z]{2}-[a-z]+-\d+$'
    return bool(re.match(pattern, region))


def validate_aws_access_key(access_key: str) -> bool:
    """
    Validate AWS access key ID format.
    
    AWS access key IDs typically start with 'AKIA' and are 20 characters.
    
    Args:
        access_key: Access key ID to validate
        
    Returns:
        bool: True if valid format, False otherwise
    """
    if not access_key:
        return False
    # Basic length check (AWS access keys are typically 20 characters)
    return len(access_key) >= 16 and len(access_key) <= 128


def mask_secret(secret: str, visible_chars: int = 4) -> str:
    """
    Mask a secret string, showing only the first few characters.
    
    Args:
        secret: The secret string to mask
        visible_chars: Number of characters to show at the start
        
    Returns:
        str: Masked string
        
    Example:
        >>> mask_secret('AKIAIOSFODNN7EXAMPLE')
        'AKIA****************'
    """
    if not secret or len(secret) <= visible_chars:
        return '*' * len(secret) if secret else ''
    return secret[:visible_chars] + '*' * (len(secret) - visible_chars)


def calculate_compliance_score(findings: list) -> int:
    """
    Calculate compliance score based on findings.
    
    Score = (compliant_count / total_count) * 100
    
    Args:
        findings: List of finding dicts with 'risk_level' key
        
    Returns:
        int: Compliance score (0-100)
        
    Example:
        >>> findings = [
        ...     {'risk_level': 'compliant'},
        ...     {'risk_level': 'critical'},
        ...     {'risk_level': 'compliant'}
        ... ]
        >>> calculate_compliance_score(findings)
        67
    """
    if not findings:
        return 100  # No findings = fully compliant
    
    compliant_count = sum(1 for f in findings if f.get('risk_level') == 'compliant')
    total_count = len(findings)
    
    return int((compliant_count / total_count) * 100)


def summarize_findings(findings: list) -> Dict[str, int]:
    """
    Summarize findings by risk level.
    
    Args:
        findings: List of finding dicts with 'risk_level' key
        
    Returns:
        dict: Risk level counts
        
    Example:
        >>> summarize_findings([
        ...     {'risk_level': 'critical'},
        ...     {'risk_level': 'high'},
        ...     {'risk_level': 'critical'}
        ... ])
        {'critical': 2, 'high': 1, 'medium': 0, 'low': 0, 'compliant': 0}
    """
    summary = {
        'critical': 0,
        'high': 0,
        'medium': 0,
        'low': 0,
        'compliant': 0,
    }
    
    for finding in findings:
        risk_level = finding.get('risk_level', 'low')
        if risk_level in summary:
            summary[risk_level] += 1
    
    return summary


def format_datetime_for_display(dt: datetime) -> str:
    """
    Format datetime for user-friendly display.
    
    Args:
        dt: Datetime object
        
    Returns:
        str: Formatted date string
        
    Example:
        >>> format_datetime_for_display(datetime(2026, 2, 6, 12, 0, 0))
        'Feb 6, 2026 at 12:00 PM'
    """
    return dt.strftime('%b %d, %Y at %I:%M %p')


def safe_get(dictionary: Dict, *keys, default: Any = None) -> Any:
    """
    Safely get nested dictionary values.
    
    Args:
        dictionary: The dictionary to search
        *keys: Keys to traverse
        default: Default value if key not found
        
    Returns:
        Value at the nested key path, or default
        
    Example:
        >>> data = {'a': {'b': {'c': 123}}}
        >>> safe_get(data, 'a', 'b', 'c')
        123
        >>> safe_get(data, 'a', 'x', default='not found')
        'not found'
    """
    result = dictionary
    for key in keys:
        if isinstance(result, dict) and key in result:
            result = result[key]
        else:
            return default
    return result
