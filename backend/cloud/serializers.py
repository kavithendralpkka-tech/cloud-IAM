"""
====================================
Cloud App - Serializers
====================================
Phase-3: Serializers for cloud connection data

DRF Serializers handle:
    - Data validation
    - JSON serialization/deserialization
    - Field-level validation
"""

from rest_framework import serializers
from .models import CloudConnection


class CloudConnectSerializer(serializers.Serializer):
    """
    Serializer for validating cloud credentials input.
    
    Used for POST /api/cloud/connect/
    """
    project_id = serializers.IntegerField(required=True)
    access_key = serializers.CharField(max_length=128, required=True)
    secret_key = serializers.CharField(max_length=256, required=True, write_only=True)
    region = serializers.CharField(max_length=50, required=True)
    
    def validate_region(self, value):
        """Validate region format for AWS."""
        import re
        value = value.strip()
        pattern = r'^[a-z]{2}-[a-z]+-\d+$'
        if not re.match(pattern, value):
            raise serializers.ValidationError(
                'Invalid region format. Example: us-east-1, eu-west-1, ap-south-1'
            )
        return value
    
    def validate_access_key(self, value):
        """Basic validation for AWS access key format."""
        value = value.strip()
        if len(value) < 16:
            raise serializers.ValidationError(
                'Access key must be at least 16 characters.'
            )
        return value
    
    def validate_secret_key(self, value):
        """Basic validation for AWS secret key."""
        value = value.strip()
        if len(value) < 20:
            raise serializers.ValidationError(
                'Secret key must be at least 20 characters.'
            )
        return value


class CloudConnectionSerializer(serializers.ModelSerializer):
    """
    Serializer for CloudConnection model.
    Used for returning connection status.
    """
    project_name = serializers.CharField(source='project.name', read_only=True)
    masked_access_key = serializers.SerializerMethodField()
    
    class Meta:
        model = CloudConnection
        fields = [
            'id', 
            'project', 
            'project_name',
            'provider', 
            'masked_access_key',
            'region', 
            'is_valid', 
            'created_at'
        ]
        read_only_fields = ['id', 'is_valid', 'created_at']
    
    def get_masked_access_key(self, obj):
        """Return masked access key for display."""
        if obj.access_key:
            return obj.access_key[:4] + '****' + obj.access_key[-4:]
        return None


class CloudStatusSerializer(serializers.Serializer):
    """
    Serializer for connection status response.
    """
    is_connected = serializers.BooleanField()
    provider = serializers.CharField(allow_null=True)
    region = serializers.CharField(allow_null=True)
    message = serializers.CharField()

