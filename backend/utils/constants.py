# =============================================================================
# APPLICATION CONSTANTS
# =============================================================================
# Centralized constants used across the application.
# Avoids magic strings and provides single source of truth.
# =============================================================================


# =============================================================================
# CLOUD PROVIDER CONSTANTS
# =============================================================================

CLOUD_PROVIDERS = {
    'aws': {
        'name': 'Amazon Web Services',
        'code': 'aws',
        'enabled': True,
    },
    'azure': {
        'name': 'Microsoft Azure',
        'code': 'azure',
        'enabled': False,  # Coming in future phases
    },
    'gcp': {
        'name': 'Google Cloud Platform',
        'code': 'gcp',
        'enabled': False,  # Coming in future phases
    },
}

CLOUD_PROVIDER_CHOICES = [
    ('aws', 'Amazon Web Services'),
    ('azure', 'Microsoft Azure'),
    ('gcp', 'Google Cloud Platform'),
]


# =============================================================================
# CONNECTION STATUS CONSTANTS
# =============================================================================

CONNECTION_STATUS = {
    'disconnected': 'Disconnected',
    'connecting': 'Connecting',
    'connected': 'Connected',
    'failed': 'Failed',
}

CONNECTION_STATUS_CHOICES = [
    ('disconnected', 'Disconnected'),
    ('connecting', 'Connecting'),
    ('connected', 'Connected'),
    ('failed', 'Failed'),
]


# =============================================================================
# SCAN STATUS CONSTANTS
# =============================================================================

SCAN_STATUS = {
    'idle': 'Idle',
    'running': 'Running',
    'completed': 'Completed',
    'failed': 'Failed',
}

SCAN_STATUS_CHOICES = [
    ('idle', 'Idle'),
    ('running', 'Running'),
    ('completed', 'Completed'),
    ('failed', 'Failed'),
]


# =============================================================================
# RISK LEVEL CONSTANTS
# =============================================================================

RISK_LEVELS = {
    'critical': {
        'name': 'Critical',
        'priority': 1,
        'color': '#ef4444',
    },
    'high': {
        'name': 'High',
        'priority': 2,
        'color': '#f97316',
    },
    'medium': {
        'name': 'Medium',
        'priority': 3,
        'color': '#eab308',
    },
    'low': {
        'name': 'Low',
        'priority': 4,
        'color': '#0ea5e9',
    },
    'compliant': {
        'name': 'Compliant',
        'priority': 5,
        'color': '#22c55e',
    },
}

RISK_LEVEL_CHOICES = [
    ('critical', 'Critical'),
    ('high', 'High'),
    ('medium', 'Medium'),
    ('low', 'Low'),
    ('compliant', 'Compliant'),
]


# =============================================================================
# ENTITY TYPE CONSTANTS
# =============================================================================

ENTITY_TYPES = {
    'user': 'IAM User',
    'role': 'IAM Role',
    'policy': 'IAM Policy',
    'group': 'IAM Group',
}

ENTITY_TYPE_CHOICES = [
    ('user', 'IAM User'),
    ('role', 'IAM Role'),
    ('policy', 'IAM Policy'),
    ('group', 'IAM Group'),
]


# =============================================================================
# AWS REGION CONSTANTS
# =============================================================================

AWS_REGIONS = [
    ('us-east-1', 'US East (N. Virginia)'),
    ('us-east-2', 'US East (Ohio)'),
    ('us-west-1', 'US West (N. California)'),
    ('us-west-2', 'US West (Oregon)'),
    ('eu-west-1', 'Europe (Ireland)'),
    ('eu-west-2', 'Europe (London)'),
    ('eu-west-3', 'Europe (Paris)'),
    ('eu-central-1', 'Europe (Frankfurt)'),
    ('ap-south-1', 'Asia Pacific (Mumbai)'),
    ('ap-southeast-1', 'Asia Pacific (Singapore)'),
    ('ap-southeast-2', 'Asia Pacific (Sydney)'),
    ('ap-northeast-1', 'Asia Pacific (Tokyo)'),
    ('ap-northeast-2', 'Asia Pacific (Seoul)'),
    ('sa-east-1', 'South America (São Paulo)'),
]


# =============================================================================
# API VERSION
# =============================================================================

API_VERSION = '1.0.0'
API_PHASE = 'Phase 1 - Foundation'


# =============================================================================
# PAGINATION DEFAULTS
# =============================================================================

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
