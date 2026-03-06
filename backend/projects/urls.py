"""
====================================
Projects App - URL Configuration
====================================
Phase-2: RESTful CRUD endpoints for projects

URL Structure:
    GET  /api/projects/         - List all projects
    POST /api/projects/         - Create new project
    GET  /api/projects/{id}/    - Get project details
"""

from django.urls import path
from .views import ProjectListCreateView, ProjectDetailView


# App namespace for URL reversing
app_name = 'projects'


# ====================================
# URL PATTERNS
# ====================================

urlpatterns = [
    # List all projects / Create new project
    # GET  /api/projects/
    # POST /api/projects/
    path('', ProjectListCreateView.as_view(), name='list-create'),
    
    # Get project details
    # GET /api/projects/{id}/
    path('<int:project_id>/', ProjectDetailView.as_view(), name='detail'),
]
