"""
====================================
Authentication Views
====================================
JSON-only API views for authentication using DRF.
All views return JSON responses, never HTML.
"""

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import RegisterSerializer, LoginSerializer, ForgotPasswordSerializer


@api_view(['POST'])
@permission_classes([AllowAny])
def register_view(request):
    """
    Register a new user.
    
    POST /api/auth/register/
    
    Request Body:
        {
            "full_name": "John Doe",
            "email": "john@example.com",
            "password": "securepassword123"
        }
    
    Response (201):
        {
            "message": "User registered successfully"
        }
    
    Response (400):
        {
            "error": "Validation error message"
        }
    """
    serializer = RegisterSerializer(data=request.data)
    
    if serializer.is_valid():
        serializer.save()
        return Response(
            {"message": "User registered successfully"},
            status=status.HTTP_201_CREATED
        )
    
    # Return first validation error
    errors = serializer.errors
    first_error = next(iter(errors.values()))[0]
    return Response(
        {"error": str(first_error)},
        status=status.HTTP_400_BAD_REQUEST
    )


@api_view(['POST'])
@permission_classes([AllowAny])
def login_view(request):
    """
    Authenticate a user and return JWT tokens.
    
    POST /api/auth/login/
    
    Request Body:
        {
            "email": "john@example.com",
            "password": "securepassword123"
        }
    
    Response (200):
        {
            "message": "Login successful",
            "access": "jwt-access-token",
            "refresh": "jwt-refresh-token",
            "user": {
                "id": 1,
                "email": "john@example.com",
                "full_name": "John Doe"
            }
        }
    
    Response (401):
        {
            "error": "Invalid email or password"
        }
    """
    serializer = LoginSerializer(data=request.data)
    
    if not serializer.is_valid():
        errors = serializer.errors
        first_error = next(iter(errors.values()))[0]
        return Response(
            {"error": str(first_error)},
            status=status.HTTP_400_BAD_REQUEST
        )
    
    email = serializer.validated_data['email']
    password = serializer.validated_data['password']
    
    # Authenticate using email as username
    user = authenticate(username=email, password=password)
    
    if user is not None:
        # Generate JWT tokens
        refresh = RefreshToken.for_user(user)
        
        # Build full name from first_name and last_name
        full_name = f"{user.first_name} {user.last_name}".strip()
        if not full_name:
            full_name = user.email
        
        return Response({
            "message": "Login successful",
            "access": str(refresh.access_token),
            "refresh": str(refresh),
            "user": {
                "id": user.id,
                "email": user.email,
                "full_name": full_name
            }
        }, status=status.HTTP_200_OK)
    
    return Response(
        {"error": "Invalid email or password"},
        status=status.HTTP_401_UNAUTHORIZED
    )


@api_view(['POST'])
@permission_classes([AllowAny])
def forgot_password_view(request):
    """
    Handle forgot password request.
    
    POST /api/auth/forgot-password/
    
    Request Body:
        {
            "email": "john@example.com"
        }
    
    Response (200):
        {
            "message": "Password reset instructions sent to your email"
        }
    
    Response (400):
        {
            "error": "No user found with this email address"
        }
    """
    serializer = ForgotPasswordSerializer(data=request.data)
    
    if serializer.is_valid():
        # In a real application, send password reset email here
        # For now, just return success message
        return Response({
            "message": "Password reset instructions sent to your email"
        }, status=status.HTTP_200_OK)
    
    # Return first validation error
    errors = serializer.errors
    first_error = next(iter(errors.values()))[0]
    return Response(
        {"error": str(first_error)},
        status=status.HTTP_400_BAD_REQUEST
    )
