"""
====================================
Projects App Configuration
====================================
Django app configuration for project management.
"""

from django.apps import AppConfig


class ProjectsConfig(AppConfig):
    """Projects app configuration."""
    
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'projects'
    verbose_name = 'Project Management'
    
    def ready(self):
        """
        Called when the app is ready.
        Use for signal registration in future phases.
        """
        pass
