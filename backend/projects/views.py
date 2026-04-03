"""
====================================
Projects App - Views
====================================
Phase-2: API views for project CRUD operations

This module defines the API views for managing projects.
Uses Django REST Framework's APIView for explicit control.
"""

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from django.shortcuts import get_object_or_404

from .models import Project
from .serializers import (
    ProjectSerializer,
    ProjectCreateSerializer,
    ProjectListSerializer,
)
from utils.responses import (
    success_response,
    created_response,
    not_found_response,
    validation_error_response,
)


# ====================================
# PROJECT LIST & CREATE VIEW
# ====================================

class ProjectListCreateView(APIView):
    """
    API view for listing and creating projects.
    
    Endpoints:
        GET  /api/projects/     - List all projects (user's own)
        POST /api/projects/     - Create new project (assigned to user)
    
    Authentication:
        Requires JWT Bearer token
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        """
        List current user's projects.
        
        Returns:
            200: List of user's projects
            
        Response Format:
            {
                "success": true,
                "data": [
                    {
                        "id": 1,
                        "name": "My Project",
                        "cloud_provider": "aws",
                        "is_active": true,
                        "created_at": "2026-02-06T12:00:00Z"
                    }
                ]
            }
        """
        # Filter projects by current user
        projects = Project.objects.filter(is_active=True, user=request.user)
        serializer = ProjectListSerializer(projects, many=True)
        return success_response(data=serializer.data)
    
    def post(self, request):
        """
        Create a new project.
        
        Request Body:
            {
                "name": "My AWS Project",          // Required
                "description": "Optional desc",    // Optional
                "cloud_provider": "aws"            // Optional, defaults to "aws"
            }
        
        Returns:
            201: Project created successfully
            400: Validation error
            
        Response Format:
            {
                "success": true,
                "message": "Project created successfully",
                "data": {
                    "id": 1,
                    "name": "My AWS Project",
                    "description": "Optional desc",
                    "cloud_provider": "aws",
                    "provider_display": "Amazon Web Services",
                    "is_active": true,
                    "created_at": "2026-02-06T12:00:00Z",
                    "updated_at": "2026-02-06T12:00:00Z"
                }
            }
        """
        serializer = ProjectCreateSerializer(data=request.data)
        
        if not serializer.is_valid():
            return validation_error_response(serializer.errors)
        
        # Save project with current user
        project = serializer.save(user=request.user)
        
        # Return full project details
        response_serializer = ProjectSerializer(project)
        return created_response(
            data=response_serializer.data,
            message="Project created successfully"
        )


# ====================================
# PROJECT DETAIL VIEW
# ====================================

class ProjectDetailView(APIView):
    """
    API view for retrieving a single project.
    
    Endpoints:
        GET /api/projects/{id}/    - Get project details
        DELETE /api/projects/{id}/ - Permanently delete project
    
    Authentication:
        Requires JWT Bearer token
    """
    permission_classes = [IsAuthenticated]
    
    def get(self, request, project_id):
        """
        Get project details by ID.
        
        Args:
            project_id: Project ID from URL
        
        Returns:
            200: Project details
            404: Project not found
            
        Response Format:
            {
                "success": true,
                "data": {
                    "id": 1,
                    "name": "My AWS Project",
                    "description": "Optional desc",
                    "cloud_provider": "aws",
                    "provider_display": "Amazon Web Services",
                    "is_active": true,
                    "created_at": "2026-02-06T12:00:00Z",
                    "updated_at": "2026-02-06T12:00:00Z"
                }
            }
        """
        try:
            # Only allow access to user's own projects
            project = Project.objects.get(id=project_id, is_active=True, user=request.user)
        except Project.DoesNotExist:
            return not_found_response("Project")
        
        serializer = ProjectSerializer(project)
        return success_response(data=serializer.data)

    def delete(self, request, project_id):
        """
        Permanently delete a project by ID.

        Args:
            project_id: Project ID from URL

        Returns:
            200: Project deleted successfully
            404: Project not found
        """
        try:
            # Only allow deleting user's own active projects
            project = Project.objects.get(id=project_id, is_active=True, user=request.user)
        except Project.DoesNotExist:
            return not_found_response("Project")

        project.delete()
        return success_response(message="Project deleted successfully")

