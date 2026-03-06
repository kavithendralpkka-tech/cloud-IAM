# =============================================================================
# CUSTOM EXCEPTION HANDLER
# =============================================================================
# Centralized exception handling for consistent API error responses.
# All API errors follow a standard format for frontend consumption.
# =============================================================================

from rest_framework.views import exception_handler
from rest_framework.response import Response
from rest_framework import status
import logging

logger = logging.getLogger(__name__)


def custom_exception_handler(exc, context):
    """
    Custom exception handler for DRF.
    
    Provides consistent error response format across all API endpoints.
    
    Standard Error Response Format:
        {
            "success": false,
            "error": {
                "code": "ERROR_CODE",
                "message": "Human-readable error message",
                "details": { ... }  // Optional additional details
            }
        }
    
    Args:
        exc: The exception that was raised
        context: The context of the request (view, request, etc.)
        
    Returns:
        Response: DRF Response object with standardized error format
    """
    # Get the standard DRF response first
    response = exception_handler(exc, context)
    
    if response is not None:
        # Log the error
        logger.error(f"API Error: {exc} | View: {context.get('view', 'Unknown')}")
        
        # Standardize the error response
        error_response = {
            'success': False,
            'error': {
                'code': get_error_code(exc),
                'message': get_error_message(exc, response),
                'details': response.data if isinstance(response.data, dict) else {'raw': response.data}
            }
        }
        response.data = error_response
    
    return response


def get_error_code(exc):
    """
    Get a standardized error code from an exception.
    
    Args:
        exc: The exception
        
    Returns:
        str: Error code string
    """
    error_codes = {
        'NotAuthenticated': 'AUTH_REQUIRED',
        'AuthenticationFailed': 'AUTH_FAILED',
        'PermissionDenied': 'PERMISSION_DENIED',
        'NotFound': 'NOT_FOUND',
        'MethodNotAllowed': 'METHOD_NOT_ALLOWED',
        'ValidationError': 'VALIDATION_ERROR',
        'ParseError': 'PARSE_ERROR',
        'Throttled': 'RATE_LIMITED',
    }
    
    exc_name = exc.__class__.__name__
    return error_codes.get(exc_name, 'INTERNAL_ERROR')


def get_error_message(exc, response):
    """
    Get a human-readable error message from an exception.
    
    Args:
        exc: The exception
        response: The DRF response object
        
    Returns:
        str: Human-readable error message
    """
    # If the exception has a detail attribute, use it
    if hasattr(exc, 'detail'):
        if isinstance(exc.detail, str):
            return exc.detail
        elif isinstance(exc.detail, list):
            return exc.detail[0] if exc.detail else str(exc)
        elif isinstance(exc.detail, dict):
            # Try to get a meaningful message from the dict
            if 'detail' in exc.detail:
                return exc.detail['detail']
            # Return the first error message found
            for key, value in exc.detail.items():
                if isinstance(value, list) and value:
                    return f"{key}: {value[0]}"
                elif isinstance(value, str):
                    return f"{key}: {value}"
    
    return str(exc) or "An unexpected error occurred"


# =============================================================================
# CUSTOM EXCEPTIONS
# =============================================================================
# Define custom exceptions for specific error scenarios.
# These exceptions will be automatically handled by custom_exception_handler.

from rest_framework.exceptions import APIException


class CloudConnectionError(APIException):
    """Exception for cloud connection failures."""
    status_code = status.HTTP_400_BAD_REQUEST
    default_detail = 'Failed to connect to cloud provider.'
    default_code = 'cloud_connection_error'


class CredentialValidationError(APIException):
    """Exception for credential validation failures."""
    status_code = status.HTTP_401_UNAUTHORIZED
    default_detail = 'Invalid cloud credentials provided.'
    default_code = 'credential_validation_error'


class ScanExecutionError(APIException):
    """Exception for scan execution failures."""
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    default_detail = 'Failed to execute IAM scan.'
    default_code = 'scan_execution_error'


class ReportGenerationError(APIException):
    """Exception for report generation failures."""
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    default_detail = 'Failed to generate compliance report.'
    default_code = 'report_generation_error'


class ProjectNotFoundError(APIException):
    """Exception when project is not found."""
    status_code = status.HTTP_404_NOT_FOUND
    default_detail = 'Project not found.'
    default_code = 'project_not_found'


class WorkflowStateError(APIException):
    """Exception for workflow state violations."""
    status_code = status.HTTP_400_BAD_REQUEST
    default_detail = 'Invalid workflow state transition.'
    default_code = 'workflow_state_error'
