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

import logging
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

# Configure logging
logger = logging.getLogger(__name__)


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
            logger.error(f"[SCAN VIEW] No cloud connection found for project {project_id}")
            return error_response(
                message="No valid cloud connection found. Please connect to AWS first.",
                code="NO_CONNECTION",
                status_code=400
            )
        
        # Log connection info (mask sensitive data)
        logger.info(f"[SCAN VIEW] Found connection for project {project_id}")
        logger.info(f"[SCAN VIEW] Access key: {connection.access_key[:8]}...{connection.access_key[-4:] if len(connection.access_key) > 12 else ''}")
        logger.info(f"[SCAN VIEW] Secret key length: {len(connection.secret_key)} chars")
        logger.info(f"[SCAN VIEW] Secret key preview: {connection.secret_key[:4]}...{connection.secret_key[-4:] if len(connection.secret_key) > 8 else ''}")
        logger.info(f"[SCAN VIEW] Region: {connection.region}")
        
        # Validate that secret key is not masked (contains asterisks)
        if '*' in connection.secret_key:
            logger.error("[SCAN VIEW] Secret key appears to be masked! Please reconnect AWS credentials.")
            return error_response(
                message="Stored credentials are invalid (masked). Please reconnect your AWS account.",
                code="MASKED_CREDENTIALS",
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
            # Validate that credentials are not empty
            if not connection.access_key or not connection.secret_key:
                logger.error("[SCAN VIEW] AWS credentials are empty")
                scan.mark_failed("AWS credentials are empty or invalid")
                return error_response(
                    message="AWS credentials are empty or invalid. Please reconnect your AWS account.",
                    code="INVALID_CREDENTIALS",
                    status_code=400
                )
            
            # Initialize scanner with credentials
            logger.info(f"[SCAN VIEW] Initializing IAM scanner for project {project.name}")
            scanner = IAMScanner(
                access_key=connection.access_key,
                secret_key=connection.secret_key,
                region=connection.region
            )
            
            logger.info(f"[SCAN VIEW] Starting IAM scan for project {project.name}")
            
            # Execute scan
            summary = scanner.scan(
                scan_users=scan.scan_users,
                scan_roles=scan.scan_roles,
                scan_policies=scan.scan_policies,
                scan_groups=scan.scan_groups,
            )
            
            # Check for critical scan errors (credential validation failed, etc.)
            if summary.error:
                logger.error(f"[SCAN VIEW] Scan failed: {summary.error}")
                scan.mark_failed(summary.error)
                return error_response(
                    message=summary.error,
                    code="SCAN_FAILED",
                    status_code=400  # Use 400 for client-side issues (bad credentials)
                )
            
            # Handle empty data - scan succeeded but found nothing
            if summary.is_empty:
                logger.info("[SCAN VIEW] Scan completed but no IAM entities found")
                # This is not an error - just report zero entities
            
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
            
            logger.info(f"[SCAN VIEW] Scan completed: {summary.total_entities} entities, {summary.high_count} high-risk findings")
            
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
            
            # Return response with structure expected by frontend
            response_data = ScanResultDetailSerializer(scan).data
            response_data['report_id'] = report.id
            
            # Add risk_summary for frontend compatibility
            response_data['risk_summary'] = {
                'critical': summary.critical_count,
                'high': summary.high_count,
                'medium': summary.medium_count,
                'low': summary.low_count,
                'compliant': summary.compliant_count,
            }
            
            # Add scanned counts for frontend
            response_data['users_scanned'] = summary.total_users
            response_data['roles_scanned'] = summary.total_roles
            response_data['policies_scanned'] = summary.total_policies
            response_data['groups_scanned'] = summary.total_groups
            
            # Build appropriate success message
            if summary.is_empty:
                message = "Scan completed - No IAM entities found in this AWS account"
            elif summary.has_findings:
                message = f"Scan completed - Found {len(summary.findings)} compliance issues"
            else:
                message = f"Scan completed - All {summary.total_entities} entities are compliant"
            
            return success_response(
                data=response_data,
                message=message
            )
        
        except Exception as e:
            import traceback
            error_message = str(e)
            full_traceback = traceback.format_exc()
            
            logger.error(f"[SCAN VIEW] ========== SCAN ERROR ==========")
            logger.error(f"[SCAN VIEW] Error type: {type(e).__name__}")
            logger.error(f"[SCAN VIEW] Error message: {error_message}")
            logger.error(f"[SCAN VIEW] Full traceback:\n{full_traceback}")
            logger.error(f"[SCAN VIEW] ================================")
            
            scan.mark_failed(error_message)
            return error_response(
                message=f"Scan failed: {error_message}",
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
