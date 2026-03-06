"""
====================================
Authentication URL Configuration
====================================
URL patterns for authentication endpoints.
All endpoints return JSON responses.
"""

from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView
from . import views

app_name = 'authapp'

urlpatterns = [
    # POST /api/auth/register/ - Register a new user
    path('register/', views.register_view, name='register'),
    
    # POST /api/auth/login/ - Authenticate user
    path('login/', views.login_view, name='login'),
    
    # POST /api/auth/forgot-password/ - Request password reset
    path('forgot-password/', views.forgot_password_view, name='forgot-password'),
    
    # POST /api/auth/token/refresh/ - Refresh access token
    path('token/refresh/', TokenRefreshView.as_view(), name='token-refresh'),
]
