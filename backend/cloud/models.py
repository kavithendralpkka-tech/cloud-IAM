"""
====================================
Cloud App - Models
====================================
Phase-1: Empty placeholder
Phase-2+: CloudConnection model for storing connection info

Future Models:
    - CloudConnection: Stores provider credentials (encrypted)
    - ConnectionStatus: Tracks connection health
"""

from django.db import models
from projects.models import Project
from utils.constants import CLOUD_PROVIDER_CHOICES


# ====================================
# PHASE-3 MODELS
# ====================================


class CloudConnection(models.Model):
    """
    Cloud provider connection configuration.
    
    Stores the validated credentials (masked) and connection status.
    """
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        related_name='cloud_connections'
    )
    provider = models.CharField(
        max_length=10,
        choices=CLOUD_PROVIDER_CHOICES,
        default='aws'
    )
    access_key = models.CharField(max_length=128)
    secret_key = models.CharField(max_length=256)
    region = models.CharField(max_length=50)
    is_valid = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Cloud Connection'
        verbose_name_plural = 'Cloud Connections'
        ordering = ['-created_at']
        unique_together = ('project', 'provider')

    def __str__(self):
        return f"{self.project.name} - {self.provider.upper()}"
    
    @classmethod
    def is_project_connected(cls, project_id: int) -> bool:
        """
        Check if a project has a valid cloud connection.
        Used to enforce workflow: scan requires valid connection.
        """
        return cls.objects.filter(
            project_id=project_id,
            is_valid=True
        ).exists()
    
    @classmethod
    def get_project_connection(cls, project_id: int):
        """
        Get the valid cloud connection for a project, if any.
        """
        try:
            return cls.objects.get(project_id=project_id, is_valid=True)
        except cls.DoesNotExist:
            return None
