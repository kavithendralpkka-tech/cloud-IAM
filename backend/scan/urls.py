"""
====================================
Scan App - URL Configuration
====================================
Phase-4: Full scan endpoints

URL Structure:
    /api/scan/start/                - Start new scan
    /api/scan/{id}/                 - Get scan details
    /api/scan/{id}/status/          - Get scan status
    /api/scan/project/{id}/         - List scans for project
"""

from django.urls import path
from .views import (
    StartScanView,
    ScanStatusView,
    ScanDetailView,
    ProjectScansView,
)


# App namespace for URL reversing
app_name = 'scan'

# ====================================
# URL PATTERNS
# ====================================
urlpatterns = [
    path('start/', StartScanView.as_view(), name='start'),
    path('<int:scan_id>/', ScanDetailView.as_view(), name='detail'),
    path('<int:scan_id>/status/', ScanStatusView.as_view(), name='status'),
    path('project/<int:project_id>/', ProjectScansView.as_view(), name='project-scans'),
]
