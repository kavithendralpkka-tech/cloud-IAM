"""
====================================
Reports App Configuration
====================================
Django app configuration for compliance reporting.
"""

from django.apps import AppConfig


class ReportsConfig(AppConfig):
    """Reports app configuration."""
    
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'reports'
    verbose_name = 'Compliance Reports'
    
    def ready(self):
        """
        Called when the app is ready.
        Use for signal registration in future phases.
        """
        pass
