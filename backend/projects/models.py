"""
====================================
Projects App - Models
====================================
Phase-2: Project model implementation

This module defines the Project model for organizing IAM compliance checks.
Each project represents a cloud environment being analyzed.
"""

from django.db import models
from django.contrib.auth.models import User
from utils.constants import CLOUD_PROVIDER_CHOICES


# ====================================
# PROJECT MODEL
# ====================================

class Project(models.Model):
    """
    Project model for organizing IAM compliance checks.
    
    A project represents a single cloud environment being analyzed.
    Each project can have multiple scans and reports associated with it.
    
    Attributes:
        name (str): Project display name (required, max 100 chars)
        description (str): Optional project description
        cloud_provider (str): Cloud provider type (aws, azure, gcp)
        is_active (bool): Whether the project is active
        created_at (datetime): When the project was created
        updated_at (datetime): When the project was last modified
    
    Example:
        >>> project = Project.objects.create(
        ...     name="Production AWS",
        ...     cloud_provider="aws",
        ...     description="Production environment IAM audit"
        ... )
    """
    
    # ==========================================================================
    # FIELDS
    # ==========================================================================
    
    name = models.CharField(
        max_length=100,
        help_text="Project display name"
    )
    
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='projects',
        null=True,
        blank=True,
        help_text="Owner of the project"
    )
    
    description = models.TextField(
        blank=True,
        null=True,
        help_text="Optional project description"
    )
    
    cloud_provider = models.CharField(
        max_length=10,
        choices=CLOUD_PROVIDER_CHOICES,
        default='aws',
        help_text="Cloud provider type"
    )
    
    is_active = models.BooleanField(
        default=True,
        help_text="Whether the project is active"
    )
    
    # ==========================================================================
    # TIMESTAMPS
    # ==========================================================================
    
    created_at = models.DateTimeField(
        auto_now_add=True,
        help_text="When the project was created"
    )
    
    updated_at = models.DateTimeField(
        auto_now=True,
        help_text="When the project was last modified"
    )
    
    # ==========================================================================
    # META OPTIONS
    # ==========================================================================
    
    class Meta:
        verbose_name = 'Project'
        verbose_name_plural = 'Projects'
        ordering = ['-created_at']  # Newest first
    
    # ==========================================================================
    # STRING REPRESENTATION
    # ==========================================================================
    
    def __str__(self):
        """Return project name as string representation."""
        return f"{self.name} ({self.cloud_provider.upper()})"
    
    # ==========================================================================
    # PROPERTIES
    # ==========================================================================
    
    @property
    def provider_display(self):
        """Get human-readable provider name."""
        return dict(CLOUD_PROVIDER_CHOICES).get(self.cloud_provider, self.cloud_provider)

#         ordering = ['-created_at']
#     
#     def __str__(self):
#         return self.name
