# =============================================================================
# STANDARD API RESPONSES
# =============================================================================
# Helper functions for consistent API response formatting.
# All successful responses follow a standard format for frontend consumption.
# =============================================================================

from rest_framework.response import Response
from rest_framework import status


def success_response(data=None, message=None, status_code=status.HTTP_200_OK):
    """
    Create a standardized success response.
    
    Standard Success Response Format:
        {
            "success": true,
            "message": "Operation completed successfully",  // Optional
            "data": { ... }  // The actual response data
        }
    
    Args:
        data: The response data (dict, list, or any serializable type)
        message: Optional success message
        status_code: HTTP status code (default: 200)
        
    Returns:
        Response: DRF Response object with standardized format
        
    Example:
        return success_response(
            data={'project_id': 123, 'name': 'My Project'},
            message='Project created successfully',
            status_code=status.HTTP_201_CREATED
        )
    """
    response_data = {
        'success': True,
    }
    
    if message:
        response_data['message'] = message
        
    if data is not None:
        response_data['data'] = data
    
    return Response(response_data, status=status_code)


def error_response(message, code=None, details=None, status_code=status.HTTP_400_BAD_REQUEST):
    """
    Create a standardized error response.
    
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
        message: Human-readable error message
        code: Error code for programmatic handling (default: 'ERROR')
        details: Optional dict with additional error details
        status_code: HTTP status code (default: 400)
        
    Returns:
        Response: DRF Response object with standardized error format
        
    Example:
        return error_response(
            message='Invalid credentials provided',
            code='INVALID_CREDENTIALS',
            details={'field': 'access_key_id'},
            status_code=status.HTTP_401_UNAUTHORIZED
        )
    """
    error_data = {
        'code': code or 'ERROR',
        'message': message,
    }
    
    if details:
        error_data['details'] = details
    
    response_data = {
        'success': False,
        'error': error_data,
    }
    
    return Response(response_data, status=status_code)


def created_response(data, message=None):
    """
    Shorthand for HTTP 201 Created response.
    
    Args:
        data: The created resource data
        message: Optional success message
        
    Returns:
        Response: DRF Response with 201 status
    """
    return success_response(data, message, status.HTTP_201_CREATED)


def no_content_response():
    """
    Shorthand for HTTP 204 No Content response.
    
    Used for successful DELETE operations.
    
    Returns:
        Response: DRF Response with 204 status and no body
    """
    return Response(status=status.HTTP_204_NO_CONTENT)


def not_found_response(resource_name='Resource'):
    """
    Shorthand for HTTP 404 Not Found response.
    
    Args:
        resource_name: Name of the resource that wasn't found
        
    Returns:
        Response: DRF Response with 404 status
    """
    return error_response(
        message=f'{resource_name} not found.',
        code='NOT_FOUND',
        status_code=status.HTTP_404_NOT_FOUND
    )


def validation_error_response(errors):
    """
    Shorthand for HTTP 400 Validation Error response.
    
    Args:
        errors: Dict of field-level validation errors
        
    Returns:
        Response: DRF Response with 400 status
    """
    return error_response(
        message='Validation failed.',
        code='VALIDATION_ERROR',
        details=errors,
        status_code=status.HTTP_400_BAD_REQUEST
    )


def unauthorized_response(message='Authentication required.'):
    """
    Shorthand for HTTP 401 Unauthorized response.
    
    Args:
        message: Error message
        
    Returns:
        Response: DRF Response with 401 status
    """
    return error_response(
        message=message,
        code='UNAUTHORIZED',
        status_code=status.HTTP_401_UNAUTHORIZED
    )


def forbidden_response(message='Permission denied.'):
    """
    Shorthand for HTTP 403 Forbidden response.
    
    Args:
        message: Error message
        
    Returns:
        Response: DRF Response with 403 status
    """
    return error_response(
        message=message,
        code='FORBIDDEN',
        status_code=status.HTTP_403_FORBIDDEN
    )
