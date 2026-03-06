"""
====================================
Cloud App - URL Configuration
====================================
Phase-3: Cloud connection endpoints

URL Structure:
    POST /api/cloud/connect/         - Validate and store credentials
    GET  /api/cloud/status/<id>/     - Get connection status for project
"""

from django.urls import path
from .views import CloudConnectView, CloudStatusView


# App namespace for URL reversing
app_name = 'cloud'

# ====================================
# URL PATTERNS
# ====================================
urlpatterns = [
    # POST /api/cloud/connect/ - Validate AWS credentials and store connection
    path('connect/', CloudConnectView.as_view(), name='connect'),
    
    # GET /api/cloud/status/<project_id>/ - Get connection status
    path('status/<int:project_id>/', CloudStatusView.as_view(), name='status'),
]
