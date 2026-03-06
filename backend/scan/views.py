"""
====================================
Scan App - Views
====================================
Phase-4: Full API views for scan operations

Endpoints:
    POST /api/scan/start/           - Start new scan
    GET  /api/scan/{id}/            - Get scan details
    GET  /api/scan/{id}/status/     - Get scan status
    GET  /api/scan/project/{id}/    - List scans for project
"""

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated

from .models import ScanResult, ComplianceFinding
from .serializers import (
    ScanConfigSerializer,
    ScanResultListSerializer,
    ScanResultDetailSerializer,
    ComplianceFindingSerializer,
)
from .iam_scanner import IAMScanner
from cloud.models import CloudConnection
from projects.models import Project
from reports.models import Report
from utils.responses import (
    success_response,
    created_response,
    not_found_response,
    validation_error_response,
    error_response,
)


# ====================================
# START SCAN VIEW
# ====================================

class StartScanView(APIView):
    """
    POST /api/scan/start/
    
    Start a new IAM compliance scan.
    
    Request Body:
        {
            "project_id": 1,
            "scan_users": true,
            "scan_roles": true,
            "scan_policies": true,
            "scan_groups": true
        }
    
    Response:
        {
            "success": true,
            "message": "Scan completed successfully",
            "data": {
                "scan_id": 123,
                "report_id": 456,
                "status": "completed",
                "total_roles": 10,
                "risky_roles": 3,
                "risk_level": "high",
                "findings": [...]
            }
        }
    """
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        serializer = ScanConfigSerializer(data=request.data)
        
        if not serializer.is_valid():
            return validation_error_response(serializer.errors)
        
        project_id = serializer.validated_data['project_id']
        
        # Verify project exists and belongs to user
        try:
            project = Project.objects.get(id=project_id, user=request.user, is_active=True)
        except Project.DoesNotExist:
            return not_found_response("Project")
        
        # Verify cloud connection exists
        connection = CloudConnection.get_project_connection(project_id)
        if not connection:
            return error_response(
                message="No valid cloud connection found. Please connect to AWS first.",
                code="NO_CONNECTION",
                status_code=400
            )
        
        # Create scan record
        scan = ScanResult.objects.create(
            project=project,
            status='running',
            scan_users=serializer.validated_data['scan_users'],
            scan_roles=serializer.validated_data['scan_roles'],
            scan_policies=serializer.validated_data['scan_policies'],
            scan_groups=serializer.validated_data['scan_groups'],
        )
        
        try:
            # Initialize scanner with credentials
            scanner = IAMScanner(
                access_key=connection.access_key,
                secret_key=connection.secret_key,
                region=connection.region
            )
            
            # Execute scan
            summary = scanner.scan(
                scan_users=scan.scan_users,
                scan_roles=scan.scan_roles,
                scan_policies=scan.scan_policies,
                scan_groups=scan.scan_groups,
            )
            
            if summary.error:
                scan.mark_failed(summary.error)
                return error_response(
                    message=f"Scan failed: {summary.error}",
                    code="SCAN_FAILED",
                    status_code=500
                )
            
            # Update scan with results
            scan.total_entities = summary.total_entities
            scan.total_roles = summary.total_roles
            scan.total_users = summary.total_users
            scan.total_policies = summary.total_policies
            scan.total_groups = summary.total_groups
            scan.critical_count = summary.critical_count
            scan.high_count = summary.high_count
            scan.medium_count = summary.medium_count
            scan.low_count = summary.low_count
            scan.compliant_count = summary.compliant_count
            scan.mark_completed()
            
            # Save findings
            for finding in summary.findings:
                ComplianceFinding.objects.create(
                    scan=scan,
                    entity_id=finding.entity_id,
                    entity_name=finding.entity_name,
                    entity_type=finding.entity_type,
                    entity_arn=finding.entity_arn,
                    excess_permission=finding.excess_permission,
                    risk_level=finding.risk_level,
                    description=finding.description,
                    recommendation=finding.recommendation,
                    issue_detected=finding.issue_detected,
                    affected_resources=finding.affected_resources,
                    policy_name=finding.policy_name,
                    policy_document=finding.policy_document,
                )
            
            # Auto-generate report
            report = Report.create_from_scan(scan)
            
            # Return findings
            response_data = ScanResultDetailSerializer(scan).data
            response_data['report_id'] = report.id
            
            return success_response(
                data=response_data,
                message="Scan completed successfully"
            )
        
        except Exception as e:
            scan.mark_failed(str(e))
            return error_response(
                message=f"Scan failed: {str(e)}",
                code="SCAN_ERROR",
                status_code=500
            )


# ====================================
# SCAN STATUS VIEW
# ====================================

class ScanStatusView(APIView):
    """
    GET /api/scan/{scan_id}/status/
    
    Get current scan status.
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, scan_id):
        try:
            scan = ScanResult.objects.get(
                id=scan_id,
                project__user=request.user
            )
        except ScanResult.DoesNotExist:
            return not_found_response("Scan")
        
        return success_response(data={
            'id': scan.id,
            'status': scan.status,
            'started_at': scan.started_at,
            'completed_at': scan.completed_at,
            'error_message': scan.error_message,
        })


# ====================================
# SCAN DETAIL VIEW
# ====================================

class ScanDetailView(APIView):
    """
    GET /api/scan/{scan_id}/
    
    Get full scan details with findings.
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, scan_id):
        try:
            scan = ScanResult.objects.get(
                id=scan_id,
                project__user=request.user
            )
        except ScanResult.DoesNotExist:
            return not_found_response("Scan")
        
        serializer = ScanResultDetailSerializer(scan)
        return success_response(data=serializer.data)


# ====================================
# PROJECT SCANS VIEW
# ====================================

class ProjectScansView(APIView):
    """
    GET /api/scan/project/{project_id}/
    
    List all scans for a project.
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, project_id):
        # Verify project belongs to user
        try:
            project = Project.objects.get(id=project_id, user=request.user, is_active=True)
        except Project.DoesNotExist:
            return not_found_response("Project")
        
        scans = ScanResult.objects.filter(project=project)
        serializer = ScanResultListSerializer(scans, many=True)
        return success_response(data=serializer.data)
