"""
====================================
Scan App - Serializers
====================================
Phase-4: Full serializers for scan configuration and results
"""

from rest_framework import serializers
from .models import ScanResult, ComplianceFinding


# ====================================
# SCAN CONFIG SERIALIZER
# ====================================

class ScanConfigSerializer(serializers.Serializer):
    """
    Serializer for scan configuration input.
    
    Validates which IAM entity types to scan.
    """
    project_id = serializers.IntegerField(required=True)
    scan_users = serializers.BooleanField(default=True)
    scan_roles = serializers.BooleanField(default=True)
    scan_policies = serializers.BooleanField(default=True)
    scan_groups = serializers.BooleanField(default=True)
    
    def validate(self, data):
        """Ensure at least one entity type is selected."""
        if not any([data.get('scan_users'), data.get('scan_roles'),
                    data.get('scan_policies'), data.get('scan_groups')]):
            raise serializers.ValidationError('Select at least one entity type to scan.')
        return data


# ====================================
# COMPLIANCE FINDING SERIALIZER
# ====================================

class ComplianceFindingSerializer(serializers.ModelSerializer):
    """Serializer for ComplianceFinding model."""
    
    class Meta:
        model = ComplianceFinding
        fields = [
            'id', 'entity_id', 'entity_name', 'entity_type', 'entity_arn',
            'excess_permission', 'risk_level', 'description',
            'recommendation', 'issue_detected', 'affected_resources', 'policy_name',
            'created_at'
        ]


# ====================================
# SCAN RESULT SERIALIZERS
# ====================================

class ScanResultListSerializer(serializers.ModelSerializer):
    """Serializer for listing scans (no findings)."""
    risk_level = serializers.CharField(read_only=True)
    risky_roles = serializers.IntegerField(read_only=True)
    
    class Meta:
        model = ScanResult
        fields = [
            'id', 'project', 'status', 'total_entities', 'total_roles',
            'total_users', 'total_policies', 'total_groups',
            'critical_count', 'high_count', 'medium_count', 'low_count',
            'compliant_count', 'risk_level', 'risky_roles',
            'started_at', 'completed_at'
        ]


class ScanResultDetailSerializer(serializers.ModelSerializer):
    """Serializer for ScanResult model with nested findings."""
    findings = ComplianceFindingSerializer(many=True, read_only=True)
    risk_level = serializers.CharField(read_only=True)
    risky_roles = serializers.IntegerField(read_only=True)
    risk_summary = serializers.SerializerMethodField()
    
    class Meta:
        model = ScanResult
        fields = [
            'id', 'project', 'status', 'error_message',
            'scan_users', 'scan_roles', 'scan_policies', 'scan_groups',
            'total_entities', 'total_roles', 'total_users', 'total_policies', 'total_groups',
            'critical_count', 'high_count', 'medium_count', 'low_count',
            'compliant_count', 'risk_level', 'risky_roles', 'risk_summary',
            'started_at', 'completed_at', 'findings'
        ]
    
    def get_risk_summary(self, obj):
        return {
            'critical': obj.critical_count,
            'high': obj.high_count,
            'medium': obj.medium_count,
            'low': obj.low_count,
            'compliant': obj.compliant_count,
        }
#     
#     class Meta:
#         model = ScanResult
#         fields = [
#             'id', 'project', 'status', 'total_entities',
#             'started_at', 'completed_at', 'findings', 'summary'
#         ]
#     
#     def get_summary(self, obj):
#         return {
#             'critical': obj.critical_count,
#             'high': obj.high_count,
#             'medium': obj.medium_count,
#             'low': obj.low_count,
#             'compliant': obj.compliant_count,
#         }
