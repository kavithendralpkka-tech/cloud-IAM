"""
====================================
Reports App - Views
====================================
Phase-4: Full API views for report operations

Endpoints:
    POST /api/reports/generate/     - Generate report from scan
    GET  /api/reports/{id}/         - Get report details
    GET  /api/reports/project/{id}/ - List reports for project
    GET  /api/report/               - Get latest report (for frontend)
"""

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated

from .models import Report
from .serializers import (
    ReportListSerializer,
    ReportDetailSerializer,
    GenerateReportSerializer,
)
from scan.models import ScanResult
from projects.models import Project
from utils.responses import (
    success_response,
    created_response,
    not_found_response,
    validation_error_response,
    error_response,
)


# ====================================
# GENERATE REPORT VIEW
# ====================================

class GenerateReportView(APIView):
    """
    POST /api/reports/generate/
    
    Generate a compliance report from scan results.
    
    Request Body:
        {
            "scan_id": 123
        }
    
    Response:
        {
            "success": true,
            "message": "Report generated successfully",
            "data": { ... report details ... }
        }
    """
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        serializer = GenerateReportSerializer(data=request.data)
        
        if not serializer.is_valid():
            return validation_error_response(serializer.errors)
        
        scan_id = serializer.validated_data['scan_id']
        
        # Verify scan exists and belongs to user
        try:
            scan = ScanResult.objects.get(
                id=scan_id,
                project__user=request.user
            )
        except ScanResult.DoesNotExist:
            return not_found_response("Scan")
        
        # Check scan is completed
        if scan.status != 'completed':
            return error_response(
                message="Cannot generate report for incomplete scan",
                code="SCAN_NOT_COMPLETE",
                status_code=400
            )
        
        # Check if report already exists
        existing = Report.objects.filter(scan=scan).first()
        if existing:
            return success_response(
                data=ReportDetailSerializer(existing).data,
                message="Report already exists"
            )
        
        # Generate report
        report = Report.create_from_scan(scan)
        
        return created_response(
            data=ReportDetailSerializer(report).data,
            message="Report generated successfully"
        )


# ====================================
# REPORT DETAIL VIEW
# ====================================

class ReportDetailView(APIView):
    """
    GET /api/reports/{report_id}/
    
    Get full report details including findings.
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, report_id):
        try:
            report = Report.objects.get(
                id=report_id,
                project__user=request.user
            )
        except Report.DoesNotExist:
            return not_found_response("Report")
        
        serializer = ReportDetailSerializer(report)
        return success_response(data=serializer.data)


# ====================================
# PROJECT REPORTS VIEW
# ====================================

class ProjectReportsView(APIView):
    """
    GET /api/reports/project/{project_id}/
    
    List all reports for a project.
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, project_id):
        # Verify project belongs to user
        try:
            project = Project.objects.get(id=project_id, user=request.user, is_active=True)
        except Project.DoesNotExist:
            return not_found_response("Project")
        
        reports = Report.objects.filter(project=project)
        serializer = ReportListSerializer(reports, many=True)
        return success_response(data=serializer.data)


# ====================================
# LATEST REPORT VIEW (for frontend)
# ====================================

class LatestReportView(APIView):
    """
    GET /api/report/
    
    Get the latest report for the authenticated user.
    Returns the most recent report across all projects.
    
    Query params:
        project_id: Optional - filter by project
    
    Response format matches frontend expectations:
        {
            "success": true,
            "data": {
                "totalRoles": 10,
                "riskyRoles": 3,
                "riskLevel": "high",
                "findings": [...]
            }
        }
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        project_id = request.query_params.get('project_id')
        
        if project_id:
            # Get latest report for specific project
            try:
                project = Project.objects.get(id=project_id, user=request.user, is_active=True)
                report = Report.objects.filter(project=project).first()
            except Project.DoesNotExist:
                return not_found_response("Project")
        else:
            # Get latest report across all user's projects
            report = Report.objects.filter(
                project__user=request.user
            ).first()
        
        if not report:
            return not_found_response("Report")
        
        # Format response for frontend
        findings = []
        for finding in report.scan.findings.all():
            findings.append({
                'id': str(finding.id),
                'entityId': finding.entity_id,
                'entityName': finding.entity_name,
                'entityType': finding.entity_type,
                'excessPermission': finding.excess_permission,
                'riskLevel': finding.risk_level,
                'description': finding.description,
                'recommendation': finding.recommendation,
                'affectedResources': finding.affected_resources,
            })
        
        return success_response(data={
            'id': report.id,
            'totalRoles': report.total_roles,
            'totalEntities': report.total_entities,
            'riskyRoles': report.risky_roles,
            'riskLevel': report.risk_level,
            'complianceScore': report.compliance_score,
            'riskSummary': {
                'critical': report.critical_count,
                'high': report.high_count,
                'medium': report.medium_count,
                'low': report.low_count,
                'compliant': report.compliant_count,
            },
            'findings': findings,
            'generatedAt': report.generated_at.isoformat(),
        })
