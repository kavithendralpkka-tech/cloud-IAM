"""
====================================
Reports App - URL Configuration
====================================
Phase-5: Enhanced reporting and dashboard endpoints

URL Structure:
    /api/reports/generate/              - Generate new report
    /api/reports/{id}/                  - Get report details
    /api/reports/project/{id}/          - List reports for project
    /api/reports/dashboard/{id}/        - Get project dashboard stats
    /api/reports/history/{id}/          - Get scan history for project
    /api/report/                        - Get latest report (frontend)
"""

from django.urls import path
from .views import (
    GenerateReportView,
    ReportDetailView,
    ProjectReportsView,
    LatestReportView,
    ProjectDashboardView,
    ScanHistoryView,
)


# App namespace for URL reversing
app_name = 'reports'

# ====================================
# URL PATTERNS
# ====================================
urlpatterns = [
    path('generate/', GenerateReportView.as_view(), name='generate'),
    path('<int:report_id>/', ReportDetailView.as_view(), name='detail'),
    path('project/<int:project_id>/', ProjectReportsView.as_view(), name='project-reports'),
    # Phase 5: Dashboard and history
    path('dashboard/<int:project_id>/', ProjectDashboardView.as_view(), name='dashboard'),
    path('history/<int:project_id>/', ScanHistoryView.as_view(), name='history'),
]
