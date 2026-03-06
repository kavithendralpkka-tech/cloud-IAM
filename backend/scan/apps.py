"""
====================================
Scan App Configuration
====================================
Django app configuration for IAM scanning.
"""

from django.apps import AppConfig


class ScanConfig(AppConfig):
    """Scan app configuration."""
    
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'scan'
    verbose_name = 'IAM Scanning'
    
    def ready(self):
        """
        Called when the app is ready.
        Use for signal registration in future phases.
        """
        pass
