# Cloud IAM Compliance Checker - Backend

> **Phase-1: Foundation Architecture**  
> Django REST Framework API Backend

---

## Overview

This is the backend API for the Cloud IAM Compliance Checker - a Final Year Project designed to scan and analyze AWS IAM configurations for compliance issues.

### Phase-1 Scope
- ✅ Clean Django project structure
- ✅ Django REST Framework configuration
- ✅ SQLite database setup
- ✅ CORS configuration for frontend communication
- ✅ Basic health check endpoint
- ✅ Modular app architecture
- ❌ No business logic (coming in Phase-2+)
- ❌ No AWS integration (coming in Phase-2+)

---

## Project Structure

```
backend/
├── core/                   # Main Django project
│   ├── __init__.py
│   ├── settings.py         # Django & DRF configuration
│   ├── urls.py             # Root URL routing
│   ├── wsgi.py             # WSGI application
│   └── asgi.py             # ASGI application
│
├── cloud/                  # Cloud provider app (Phase-2+)
│   ├── models.py           # CloudConnection model
│   ├── views.py            # API views
│   ├── serializers.py      # Request/Response serializers
│   ├── urls.py             # URL routing
│   └── apps.py             # App configuration
│
├── projects/               # Project management app (Phase-2+)
│   ├── models.py           # Project model
│   ├── views.py            # CRUD views
│   ├── serializers.py      # Serializers
│   ├── urls.py             # URL routing
│   └── apps.py             # App configuration
│
├── scan/                   # IAM scanning app (Phase-2+)
│   ├── models.py           # Scan, Finding models
│   ├── views.py            # Scan execution views
│   ├── serializers.py      # Serializers
│   ├── urls.py             # URL routing
│   └── apps.py             # App configuration
│
├── reports/                # Compliance reports app (Phase-2+)
│   ├── models.py           # Report model
│   ├── views.py            # Report generation views
│   ├── serializers.py      # Serializers
│   ├── urls.py             # URL routing
│   └── apps.py             # App configuration
│
├── utils/                  # Shared utilities
│   ├── __init__.py
│   ├── constants.py        # Application constants
│   ├── exceptions.py       # Custom exceptions
│   ├── responses.py        # Standard response helpers
│   └── helpers.py          # Utility functions
│
├── manage.py               # Django CLI
├── requirements.txt        # Python dependencies
├── db.sqlite3              # SQLite database (auto-created)
└── README.md               # This file
```

---

## Quick Start

### 1. Prerequisites
- Python 3.10+
- pip (Python package manager)

### 2. Setup Virtual Environment

```bash
# Navigate to backend directory
cd backend

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Initialize Database

```bash
# Create database tables
python manage.py migrate

# (Optional) Create admin superuser
python manage.py createsuperuser
```

### 5. Run Development Server

```bash
python manage.py runserver
```

Server runs at: `http://localhost:8000`

---

## API Endpoints

### Phase-1 Available Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health/` | Health check - verify API is running |
| GET | `/admin/` | Django admin panel |

### Phase-2+ Planned Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/cloud/validate/` | Validate cloud credentials |
| GET | `/api/cloud/status/` | Get connection status |
| GET | `/api/projects/` | List all projects |
| POST | `/api/projects/` | Create new project |
| GET | `/api/projects/{id}/` | Get project details |
| PUT | `/api/projects/{id}/` | Update project |
| DELETE | `/api/projects/{id}/` | Delete project |
| POST | `/api/scan/start/` | Start IAM scan |
| GET | `/api/scan/{id}/status/` | Get scan status |
| GET | `/api/scan/{id}/results/` | Get scan results |
| POST | `/api/reports/generate/` | Generate report |
| GET | `/api/reports/{id}/` | Get report |
| GET | `/api/reports/{id}/download/` | Download report |

---

## Testing the API

### Health Check

```bash
curl http://localhost:8000/api/health/
```

Expected Response:
```json
{
    "status": "healthy",
    "phase": "1",
    "version": "1.0.0",
    "message": "Cloud IAM Compliance Checker API is running",
    "endpoints": {
        "health": "/api/health/",
        "cloud": "/api/cloud/",
        "projects": "/api/projects/",
        "scan": "/api/scan/",
        "reports": "/api/reports/"
    }
}
```

---

## Configuration

### Key Settings (core/settings.py)

| Setting | Value | Description |
|---------|-------|-------------|
| `DEBUG` | `True` | Development mode |
| `ALLOWED_HOSTS` | `['localhost', '127.0.0.1']` | Allowed hosts |
| `CORS_ALLOW_ALL_ORIGINS` | `True` | Allow frontend CORS |
| `DATABASE` | SQLite | Development database |

### REST Framework Settings

- **Permissions**: `AllowAny` (Phase-1)
- **Renderer**: JSON only
- **Parser**: JSON only
- **Pagination**: 20 items per page

---

## Development Notes

### Adding New Endpoints

1. Define model in `app/models.py`
2. Create serializer in `app/serializers.py`
3. Create view in `app/views.py`
4. Register URL in `app/urls.py`
5. Run migrations: `python manage.py makemigrations && python manage.py migrate`

### Standard Response Format

**Success Response:**
```json
{
    "success": true,
    "message": "Operation completed",
    "data": { ... }
}
```

**Error Response:**
```json
{
    "success": false,
    "error": {
        "code": "ERROR_CODE",
        "message": "Human-readable message",
        "details": { ... }
    }
}
```

---

## Future Phases

| Phase | Features |
|-------|----------|
| Phase-2 | Project CRUD, Cloud connection |
| Phase-3 | IAM scanning with AWS SDK |
| Phase-4 | Report generation |
| Phase-5 | Authentication & Authorization |

---

## License

Final Year Project - Educational Use

---

*Last Updated: February 2026*
