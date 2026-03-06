"""
====================================
Projects App - Admin Configuration
====================================
Phase-2: Admin interface for Project model

Provides Django admin panel access for managing projects.
"""

from django.contrib import admin
from .models import Project


# ====================================
# PROJECT ADMIN
# ====================================

@admin.register(Project)
class ProjectAdmin(admin.ModelAdmin):
    """
    Admin configuration for Project model.
    
    Features:
        - List view with key fields
        - Filtering by provider and status
        - Search by name and description
    """
    
    # Fields to display in list view
    list_display = [
        'id',
        'name',
        'cloud_provider',
        'is_active',
        'created_at',
    ]
    
    # Filters in sidebar
    list_filter = [
        'cloud_provider',
        'is_active',
        'created_at',
    ]
    
    # Searchable fields
    search_fields = [
        'name',
        'description',
    ]
    
    # Read-only fields
    readonly_fields = [
        'created_at',
        'updated_at',
    ]
    
    # Default ordering
    ordering = ['-created_at']
    
    # Fieldsets for detail view
    fieldsets = (
        ('Project Information', {
            'fields': ('name', 'description', 'cloud_provider', 'is_active')
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
#             'fields': ('created_at', 'updated_at'),
#             'classes': ('collapse',)
#         }),
#     )
