"""
====================================
Reports App - URL Configuration
====================================
Phase-4: Full report endpoints

URL Structure:
    /api/reports/generate/          - Generate new report
    /api/reports/{id}/              - Get report details
    /api/reports/project/{id}/      - List reports for project
    /api/report/                    - Get latest report (frontend)
"""

from django.urls import path
from .views import (
    GenerateReportView,
    ReportDetailView,
    ProjectReportsView,
    LatestReportView,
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
]
