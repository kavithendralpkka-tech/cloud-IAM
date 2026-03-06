"""
====================================
Scan App - Models
====================================
Phase-4: Full implementation with IAM scanning

Models:
    - ScanResult: Stores scan metadata and summary
    - ComplianceFinding: Individual compliance issues found
"""

from django.db import models
from django.utils import timezone


# ====================================
# SCAN RESULT MODEL
# ====================================

class ScanResult(models.Model):
    """
    IAM Scan result model.
    
    Stores:
        - Scan configuration
        - Execution timestamps
        - Summary statistics
        - Link to project
    """
    STATUS_CHOICES = [
        ('idle', 'Idle'),
        ('running', 'Running'),
        ('completed', 'Completed'),
        ('failed', 'Failed'),
    ]
    
    project = models.ForeignKey(
        'projects.Project',
        on_delete=models.CASCADE,
        related_name='scans'
    )
    
    # Scan configuration
    scan_users = models.BooleanField(default=True)
    scan_roles = models.BooleanField(default=True)
    scan_policies = models.BooleanField(default=True)
    scan_groups = models.BooleanField(default=True)
    
    # Status
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='idle'
    )
    error_message = models.TextField(blank=True, null=True)
    
    # Results summary
    total_entities = models.IntegerField(default=0)
    total_roles = models.IntegerField(default=0)
    total_users = models.IntegerField(default=0)
    total_policies = models.IntegerField(default=0)
    total_groups = models.IntegerField(default=0)
    
    # Risk counts
    critical_count = models.IntegerField(default=0)
    high_count = models.IntegerField(default=0)
    medium_count = models.IntegerField(default=0)
    low_count = models.IntegerField(default=0)
    compliant_count = models.IntegerField(default=0)
    
    # Timestamps
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        verbose_name = 'Scan Result'
        verbose_name_plural = 'Scan Results'
        ordering = ['-started_at']
    
    def __str__(self):
        return f"Scan {self.id} - {self.project.name} ({self.status})"
    
    @property
    def risky_roles(self):
        """Count of high and critical risk findings."""
        return self.critical_count + self.high_count
    
    @property
    def risk_level(self):
        """Overall risk level based on findings."""
        if self.critical_count > 0:
            return 'critical'
        elif self.high_count > 0:
            return 'high'
        elif self.medium_count > 0:
            return 'medium'
        elif self.low_count > 0:
            return 'low'
        return 'compliant'
    
    def mark_completed(self):
        """Mark scan as completed."""
        self.status = 'completed'
        self.completed_at = timezone.now()
        self.save()
    
    def mark_failed(self, error_message: str):
        """Mark scan as failed."""
        self.status = 'failed'
        self.error_message = error_message
        self.completed_at = timezone.now()
        self.save()


# ====================================
# COMPLIANCE FINDING MODEL
# ====================================

class ComplianceFinding(models.Model):
    """
    Individual compliance finding from a scan.
    
    Stores:
        - Entity information
        - Risk level and details
        - Remediation recommendations
    """
    RISK_CHOICES = [
        ('critical', 'Critical'),
        ('high', 'High'),
        ('medium', 'Medium'),
        ('low', 'Low'),
        ('compliant', 'Compliant'),
        ('unknown', 'Unknown'),
    ]
    
    ENTITY_TYPE_CHOICES = [
        ('user', 'User'),
        ('role', 'Role'),
        ('policy', 'Policy'),
        ('group', 'Group'),
    ]
    
    scan = models.ForeignKey(
        ScanResult,
        on_delete=models.CASCADE,
        related_name='findings'
    )
    
    # Entity info
    entity_id = models.CharField(max_length=256)
    entity_name = models.CharField(max_length=256)
    entity_type = models.CharField(max_length=20, choices=ENTITY_TYPE_CHOICES)
    entity_arn = models.CharField(max_length=512, blank=True, null=True)
    
    # Finding details
    excess_permission = models.CharField(max_length=256)
    risk_level = models.CharField(max_length=20, choices=RISK_CHOICES)
    description = models.TextField()
    recommendation = models.TextField(blank=True, null=True)
    issue_detected = models.TextField(blank=True, null=True)  # NEW: stores the specific issue
    affected_resources = models.JSONField(default=list)
    
    # Policy details (for context)
    policy_name = models.CharField(max_length=256, blank=True, null=True)
    policy_document = models.JSONField(blank=True, null=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        verbose_name = 'Compliance Finding'
        verbose_name_plural = 'Compliance Findings'
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.entity_name} - {self.risk_level} ({self.excess_permission})"
