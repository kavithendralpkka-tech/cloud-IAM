"""
====================================
Cloud IAM Compliance Checker - Django Settings
====================================
Phase-1: Basic configuration for development

This module contains all Django and DRF settings.
SQLite is used as the database for simplicity.

For production deployment, update:
    - DEBUG = False
    - ALLOWED_HOSTS
    - SECRET_KEY (use environment variable)
    - DATABASE (PostgreSQL recommended)
"""

from pathlib import Path

# ====================================
# BASE DIRECTORY
# ====================================
# Build paths inside the project like: BASE_DIR / 'subdir'
BASE_DIR = Path(__file__).resolve().parent.parent


# ====================================
# SECURITY SETTINGS
# ====================================
# SECURITY WARNING: keep the secret key used in production secret!
# TODO: Move to environment variable in production
SECRET_KEY = 'django-insecure-phase1-development-key-change-in-production'

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

# Hosts allowed to access this Django application
# Add your domain/IP in production
ALLOWED_HOSTS = [
    'localhost',
    '127.0.0.1',
]


# ====================================
# APPLICATION DEFINITION
# ====================================
# Django apps and third-party apps
INSTALLED_APPS = [
    # Django built-in apps
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    
    # Third-party apps
    'rest_framework',           # Django REST Framework
    'corsheaders',              # CORS support for frontend
    
    # Project apps (Phase-1: Empty structure)
    'cloud.apps.CloudConfig',           # Cloud provider connections
    'projects.apps.ProjectsConfig',     # Project management
    'scan.apps.ScanConfig',             # IAM scanning
    'reports.apps.ReportsConfig',       # Compliance reports
    'authapp.apps.AuthappConfig',       # Authentication
]


# ====================================
# MIDDLEWARE
# ====================================
# Request/Response processing pipeline
MIDDLEWARE = [
    # CORS must be as high as possible (before CommonMiddleware)
    'corsheaders.middleware.CorsMiddleware',
    
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]


# ====================================
# URL CONFIGURATION
# ====================================
ROOT_URLCONF = 'core.urls'


# ====================================
# TEMPLATES (Admin panel only)
# ====================================
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]


# ====================================
# WSGI APPLICATION
# ====================================
WSGI_APPLICATION = 'core.wsgi.application'


# ====================================
# DATABASE CONFIGURATION
# ====================================
# Phase-1: SQLite for development simplicity
# https://docs.djangoproject.com/en/4.2/ref/settings/#databases
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}


# ====================================
# PASSWORD VALIDATION
# ====================================
# https://docs.djangoproject.com/en/4.2/ref/settings/#auth-password-validators
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


# ====================================
# INTERNATIONALIZATION
# ====================================
# https://docs.djangoproject.com/en/4.2/topics/i18n/
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True


# ====================================
# STATIC FILES
# ====================================
# https://docs.djangoproject.com/en/4.2/howto/static-files/
STATIC_URL = 'static/'


# ====================================
# DEFAULT PRIMARY KEY
# ====================================
# https://docs.djangoproject.com/en/4.2/ref/settings/#default-auto-field
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# ====================================
# DJANGO REST FRAMEWORK CONFIGURATION
# ====================================
# https://www.django-rest-framework.org/api-guide/settings/
REST_FRAMEWORK = {
    # Default authentication: JWT
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ],
    
    # Default permission: Require authentication
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
    
    # Default renderer: JSON only (API-only backend)
    'DEFAULT_RENDERER_CLASSES': [
        'rest_framework.renderers.JSONRenderer',
    ],
    
    # Default parser: JSON
    'DEFAULT_PARSER_CLASSES': [
        'rest_framework.parsers.JSONParser',
    ],
    
    # Exception handling (custom handler from utils)
    'EXCEPTION_HANDLER': 'utils.exceptions.custom_exception_handler',
    
    # Pagination (can be overridden per-view)
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 20,
    
    # Date/Time format
    'DATETIME_FORMAT': '%Y-%m-%dT%H:%M:%SZ',
}


# ====================================
# JWT CONFIGURATION
# ====================================
from datetime import timedelta

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(hours=1),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=7),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': False,
    'AUTH_HEADER_TYPES': ('Bearer',),
}


# ====================================
# CORS CONFIGURATION
# ====================================
# Allow frontend to communicate with backend
# https://github.com/adamchainz/django-cors-headers

# Explicitly specify allowed origins
CORS_ALLOWED_ORIGINS = [
    "http://localhost:5173",      # Vite dev server
    "http://localhost:3000",      # Alternative frontend port
    "http://localhost:8080",      # Frontend port
    "http://localhost:8081",      # Alternative frontend port
    "http://127.0.0.1:5173",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:8080",
    "http://127.0.0.1:8081",
]

# Allow credentials (cookies, auth headers)
CORS_ALLOW_CREDENTIALS = True

# Allowed HTTP methods
CORS_ALLOW_METHODS = [
    'DELETE',
    'GET',
    'OPTIONS',
    'PATCH',
    'POST',
    'PUT',
]

# Allowed headers
CORS_ALLOW_HEADERS = [
    'accept',
    'accept-encoding',
    'authorization',
    'content-type',
    'dnt',
    'origin',
    'user-agent',
    'x-csrftoken',
    'x-requested-with',
]


# ====================================
# LOGGING CONFIGURATION
# ====================================
# Basic logging for development
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
        'simple': {
            'format': '{levelname} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'simple',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'INFO',
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'scan': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'scan.iam_scanner': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}
