"""
====================================
Projects App - Serializers
====================================
Phase-2: Serializers for project CRUD operations

This module defines serializers for validating and transforming
Project data between JSON and Python objects.
"""

from rest_framework import serializers
from .models import Project


# ====================================
# PROJECT SERIALIZER (Read/List)
# ====================================

class ProjectSerializer(serializers.ModelSerializer):
    """
    Serializer for reading/listing Project instances.
    
    Used for:
        - GET /api/projects/ (list)
        - GET /api/projects/{id}/ (detail)
    
    Returns all project fields including computed properties.
    """
    
    # Add computed field for provider display name
    provider_display = serializers.CharField(read_only=True)
    
    class Meta:
        model = Project
        fields = [
            'id',
            'name',
            'description',
            'cloud_provider',
            'provider_display',
            'is_active',
            'created_at',
            'updated_at',
        ]
        read_only_fields = [
            'id',
            'provider_display',
            'created_at',
            'updated_at',
        ]


# ====================================
# PROJECT CREATE SERIALIZER
# ====================================

class ProjectCreateSerializer(serializers.ModelSerializer):
    """
    Serializer for creating new Project instances.
    
    Used for:
        - POST /api/projects/
    
    Accepts:
        - name (required): Project name
        - description (optional): Project description
        - cloud_provider (optional): Defaults to 'aws'
    
    Example Request:
        {
            "name": "My AWS Project",
            "description": "Production IAM audit",
            "cloud_provider": "aws"
        }
    """
    
    class Meta:
        model = Project
        fields = [
            'name',
            'description',
            'cloud_provider',
        ]
    
    def validate_name(self, value):
        """
        Validate project name.
        
        Rules:
            - Cannot be empty or whitespace only
            - Max 100 characters (enforced by model)
        """
        if not value or not value.strip():
            raise serializers.ValidationError("Project name cannot be empty.")
        return value.strip()
    
    def validate_cloud_provider(self, value):
        """
        Validate cloud provider.
        
        Rules:
            - Must be 'aws' for Phase-2 (azure, gcp not yet supported)
        """
        if value and value != 'aws':
            raise serializers.ValidationError(
                f"'{value}' is not supported yet. Only 'aws' is available."
            )
        return value or 'aws'
    
    def create(self, validated_data):
        """
        Create and return a new Project instance.
        """
        return Project.objects.create(**validated_data)


# ====================================
# PROJECT LIST SERIALIZER (Lightweight)
# ====================================

class ProjectListSerializer(serializers.ModelSerializer):
    """
    Lightweight serializer for listing projects.
    
    Returns minimal fields for performance in list views.
    """
    
    class Meta:
        model = Project
        fields = [
            'id',
            'name',
            'cloud_provider',
            'is_active',
            'created_at',
        ]

#             raise serializers.ValidationError('Project name cannot be empty.')
#         return value.strip()
