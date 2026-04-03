"""
====================================
Reports App - Views
====================================
Phase-5: Enhanced reporting and dashboard visualization

Endpoints:
    POST /api/reports/generate/         - Generate report from scan
    GET  /api/reports/{id}/             - Get report details
    GET  /api/reports/project/{id}/     - List reports for project
    GET  /api/report/                   - Get latest report (for frontend)
    GET  /api/reports/dashboard/{id}/   - Get project dashboard stats
    GET  /api/reports/history/{id}/     - Get scan history for project
"""

import logging
from django.db.models import Sum, Avg, Count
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


# ====================================
# PHASE 5: PROJECT DASHBOARD VIEW
# ====================================

logger = logging.getLogger(__name__)


class ProjectDashboardView(APIView):
    """
    GET /api/reports/dashboard/{project_id}/
    
    Get aggregated dashboard statistics for a project.
    Includes:
        - Total scans performed
        - Latest compliance score
        - Risk distribution over time
        - Entity breakdown
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, project_id):
        # Verify project belongs to user
        try:
            project = Project.objects.get(id=project_id, user=request.user, is_active=True)
        except Project.DoesNotExist:
            return not_found_response("Project")
        
        # Get all reports for the project
        reports = Report.objects.filter(project=project).order_by('-generated_at')
        scans = ScanResult.objects.filter(project=project).order_by('-started_at')
        
        # Get latest report stats
        latest_report = reports.first()
        
        if not latest_report:
            return success_response(data={
                'hasData': False,
                'totalScans': 0,
                'totalEntities': 0,
                'complianceScore': 100.0,
                'riskDistribution': {
                    'critical': 0,
                    'high': 0,
                    'medium': 0,
                    'low': 0,
                    'compliant': 0,
                },
                'entityBreakdown': {
                    'users': 0,
                    'roles': 0,
                    'policies': 0,
                    'groups': 0,
                },
                'scanHistory': [],
                'complianceTrend': [],
            })
        
        # Calculate compliance trend (last 10 reports)
        compliance_trend = []
        for report in reports[:10]:
            compliance_trend.append({
                'date': report.generated_at.strftime('%Y-%m-%d'),
                'score': report.compliance_score,
                'findings': report.critical_count + report.high_count + report.medium_count + report.low_count,
            })
        compliance_trend.reverse()  # Oldest first for charts
        
        # Build scan history summary
        scan_history = []
        for scan in scans[:10]:
            scan_report = reports.filter(scan=scan).first()
            scan_history.append({
                'id': scan.id,
                'date': scan.started_at.strftime('%Y-%m-%d %H:%M'),
                'status': scan.status,
                'totalEntities': scan.total_entities,
                'findingsCount': scan.critical_count + scan.high_count + scan.medium_count + scan.low_count,
                'complianceScore': scan_report.compliance_score if scan_report else 0,
                'riskLevel': scan.risk_level,
            })
        
        # Get top risky policies
        risky_policies = latest_report.policies_causing_risk[:5] if latest_report.policies_causing_risk else []
        
        return success_response(data={
            'hasData': True,
            'totalScans': scans.count(),
            'totalEntities': latest_report.total_entities,
            'complianceScore': latest_report.compliance_score,
            'riskDistribution': {
                'critical': latest_report.critical_count,
                'high': latest_report.high_count,
                'medium': latest_report.medium_count,
                'low': latest_report.low_count,
                'compliant': latest_report.compliant_count,
            },
            'entityBreakdown': {
                'users': latest_report.total_users,
                'roles': latest_report.total_roles,
                'policies': latest_report.total_policies,
                'groups': latest_report.total_groups,
            },
            'usersWithExcessivePermissions': latest_report.users_with_excessive_permissions,
            'rolesWithExcessivePermissions': latest_report.roles_with_excessive_permissions,
            'riskyPolicies': risky_policies,
            'executiveSummary': latest_report.executive_summary,
            'scanHistory': scan_history,
            'complianceTrend': compliance_trend,
            'lastScanDate': latest_report.generated_at.isoformat(),
        })


# ====================================
# PHASE 5: SCAN HISTORY VIEW
# ====================================

class ScanHistoryView(APIView):
    """
    GET /api/reports/history/{project_id}/
    
    Get paginated scan history for a project.
    
    Query params:
        page: Page number (default: 1)
        page_size: Items per page (default: 10)
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, project_id):
        # Verify project belongs to user
        try:
            project = Project.objects.get(id=project_id, user=request.user, is_active=True)
        except Project.DoesNotExist:
            return not_found_response("Project")
        
        # Pagination params
        page = int(request.query_params.get('page', 1))
        page_size = int(request.query_params.get('page_size', 10))
        
        # Get scans with pagination
        scans = ScanResult.objects.filter(project=project).order_by('-started_at')
        total_count = scans.count()
        
        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        paginated_scans = scans[start_idx:end_idx]
        
        # Build response with findings details
        history = []
        for scan in paginated_scans:
            report = Report.objects.filter(scan=scan).first()
            
            # Get top 3 findings for summary
            top_findings = []
            for finding in scan.findings.filter(risk_level__in=['critical', 'high'])[:3]:
                top_findings.append({
                    'entityName': finding.entity_name,
                    'entityType': finding.entity_type,
                    'riskLevel': finding.risk_level,
                    'issue': finding.issue_detected or finding.excess_permission,
                })
            
            history.append({
                'id': scan.id,
                'startedAt': scan.started_at.isoformat(),
                'completedAt': scan.completed_at.isoformat() if scan.completed_at else None,
                'status': scan.status,
                'scanConfig': {
                    'users': scan.scan_users,
                    'roles': scan.scan_roles,
                    'policies': scan.scan_policies,
                    'groups': scan.scan_groups,
                },
                'summary': {
                    'totalEntities': scan.total_entities,
                    'users': scan.total_users,
                    'roles': scan.total_roles,
                    'policies': scan.total_policies,
                    'groups': scan.total_groups,
                },
                'riskSummary': {
                    'critical': scan.critical_count,
                    'high': scan.high_count,
                    'medium': scan.medium_count,
                    'low': scan.low_count,
                    'compliant': scan.compliant_count,
                },
                'complianceScore': report.compliance_score if report else 0,
                'riskLevel': scan.risk_level,
                'topFindings': top_findings,
                'reportId': report.id if report else None,
            })
        
        return success_response(data={
            'history': history,
            'pagination': {
                'page': page,
                'pageSize': page_size,
                'totalCount': total_count,
                'totalPages': (total_count + page_size - 1) // page_size,
            },
        })
