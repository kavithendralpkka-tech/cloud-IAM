"""
====================================
Cloud IAM Compliance Checker - Root URL Configuration
====================================
Phase-1: Basic API routing structure

URL Structure:
    /api/                   - API root
    /api/health/            - Health check endpoint
    /api/cloud/             - Cloud provider endpoints (Phase-2+)
    /api/projects/          - Project management endpoints (Phase-2+)
    /api/scan/              - Scan endpoints (Phase-2+)
    /api/reports/           - Report endpoints (Phase-2+)
    /admin/                 - Django admin panel

All API endpoints are prefixed with /api/ to clearly separate
from any future frontend routes.
"""

from django.contrib import admin
from django.urls import path, include
from django.http import JsonResponse
from reports.views import LatestReportView


# ====================================
# HEALTH CHECK VIEW
# ====================================
def health_check(request):
    """
    Health check endpoint for monitoring and testing.
    
    Returns:
        JSON response with status and version info
        
    Usage:
        GET /api/health/
        
    Response:
        {
            "status": "healthy",
            "phase": "1",
            "version": "1.0.0",
            "message": "Cloud IAM Compliance Checker API is running"
        }
    """
    return JsonResponse({
        'status': 'healthy',
        'phase': '1',
        'version': '1.0.0',
        'message': 'Cloud IAM Compliance Checker API is running',
        'endpoints': {
            'health': '/api/health/',
            'auth': '/api/auth/',
            'cloud': '/api/cloud/',
            'projects': '/api/projects/',
            'scan': '/api/scan/',
            'reports': '/api/reports/',
        }
    })


# ====================================
# URL PATTERNS
# ====================================
urlpatterns = [
    # Django Admin Panel
    # Access at: http://localhost:8000/admin/
    path('admin/', admin.site.urls),
    
    # ================================
    # API ENDPOINTS
    # ================================
    # Health check - Always available
    path('api/health/', health_check, name='health-check'),
    
    # Cloud Provider APIs (Phase-2+)
    # Handles: AWS credential validation, connection status
    path('api/cloud/', include('cloud.urls')),
    
    # Project Management APIs (Phase-2+)
    # Handles: CRUD operations for projects
    path('api/projects/', include('projects.urls')),
    
    # Scan APIs (Phase-2+)
    # Handles: IAM scan execution and results
    path('api/scan/', include('scan.urls')),
    
    # Report APIs (Phase-2+)
    # Handles: Report generation and download
    path('api/reports/', include('reports.urls')),
    
    # Latest report endpoint (for frontend dashboard)
    path('api/report/', LatestReportView.as_view(), name='latest-report'),
    
    # Authentication APIs
    # Handles: Register, Login, Forgot Password
    path('api/auth/', include('authapp.urls')),
]


# ====================================
# API ROOT REDIRECT (Optional)
# ====================================
# Add a root API endpoint that lists all available endpoints
def api_root(request):
    """API root with endpoint listing."""
    return JsonResponse({
        'message': 'Cloud IAM Compliance Checker API',
        'version': '1.0.0',
        'endpoints': {
            'health': '/api/health/',
            'cloud': '/api/cloud/',
            'projects': '/api/projects/',
            'scan': '/api/scan/',
            'reports': '/api/reports/',
        }
    })

# Uncomment to add API root
# urlpatterns.insert(0, path('api/', api_root, name='api-root'))
