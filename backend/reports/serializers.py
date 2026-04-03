"""
====================================
Reports App - Serializers
====================================
Phase-5: Enhanced serializers for reporting and dashboard
"""

from rest_framework import serializers
from .models import Report
from scan.serializers import ComplianceFindingSerializer


# ====================================
# REPORT SERIALIZERS
# ====================================

class ReportListSerializer(serializers.ModelSerializer):
    """Serializer for listing reports (no findings)."""
    risky_roles = serializers.IntegerField(read_only=True)
    total_findings = serializers.IntegerField(read_only=True)
    
    class Meta:
        model = Report
        fields = [
            'id', 'project', 'scan', 'total_entities', 'total_roles',
            'total_users', 'total_policies', 'total_groups',
            'compliance_score', 'risk_level', 'risky_roles', 'total_findings',
            'critical_count', 'high_count', 'medium_count', 'low_count',
            'compliant_count', 'generated_at'
        ]


class ReportDetailSerializer(serializers.ModelSerializer):
    """
    Serializer for Report model.
    
    Includes executive summary and risk breakdown with findings.
    """
    risk_summary = serializers.SerializerMethodField()
    findings = serializers.SerializerMethodField()
    risky_roles = serializers.IntegerField(read_only=True)
    total_findings = serializers.IntegerField(read_only=True)
    project_name = serializers.CharField(source='project.name', read_only=True)
    entity_breakdown = serializers.SerializerMethodField()
    
    class Meta:
        model = Report
        fields = [
            'id', 'project', 'project_name', 'scan', 
            'total_entities', 'total_roles', 'total_users', 'total_policies', 'total_groups',
            'compliance_score', 'risk_level', 'risky_roles', 'total_findings',
            'risk_summary', 'entity_breakdown', 'findings',
            'users_with_excessive_permissions', 'roles_with_excessive_permissions',
            'policies_causing_risk', 'executive_summary',
            'generated_at'
        ]
    
    def get_risk_summary(self, obj):
        return {
            'critical': obj.critical_count,
            'high': obj.high_count,
            'medium': obj.medium_count,
            'low': obj.low_count,
            'compliant': obj.compliant_count,
        }
    
    def get_entity_breakdown(self, obj):
        return {
            'users': obj.total_users,
            'roles': obj.total_roles,
            'policies': obj.total_policies,
            'groups': obj.total_groups,
        }
    
    def get_findings(self, obj):
        """Get findings from associated scan."""
        return ComplianceFindingSerializer(obj.scan.findings.all(), many=True).data


class GenerateReportSerializer(serializers.Serializer):
    """Serializer for report generation request."""
    scan_id = serializers.IntegerField(required=True)
