#!/usr/bin/env python
"""
====================================
Cloud IAM Compliance Checker - Backend
====================================
Django's command-line utility for administrative tasks.

Usage:
    python manage.py runserver          # Start development server
    python manage.py migrate            # Apply database migrations
    python manage.py createsuperuser    # Create admin user
    python manage.py makemigrations     # Generate migrations
"""
import os
import sys


def main():
    """Run administrative tasks."""
    # Set the default settings module for Django
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
    
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Are you sure it's installed and "
            "available on your PYTHONPATH environment variable? Did you "
            "forget to activate a virtual environment?"
        ) from exc
    
    execute_from_command_line(sys.argv)


if __name__ == '__main__':
    main()
