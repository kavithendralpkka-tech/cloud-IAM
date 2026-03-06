"""
====================================
Cloud App Configuration
====================================
Django app configuration for cloud provider management.
"""

from django.apps import AppConfig


class CloudConfig(AppConfig):
    """Cloud app configuration."""
    
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'cloud'
    verbose_name = 'Cloud Provider Management'
    
    def ready(self):
        """
        Called when the app is ready.
        Use for signal registration in future phases.
        """
        pass
