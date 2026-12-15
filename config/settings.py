"""
SecureLearn settings.

Every security-related setting has a comment that names the lecture it belongs to.
Secrets (SECRET_KEY, database password, encryption keys) are read from the .env file,
never written in this file (Lecture 6 - key management).
"""
import os
from pathlib import Path

from dotenv import load_dotenv
from django.utils.csp import CSP

from config.secure_logging import gunicorn_log_config, json_file_handler

BASE_DIR = Path(__file__).resolve().parent.parent

# Load variables from SecureLearn/.env into os.environ (the .env file is never committed to Git).
load_dotenv(BASE_DIR / ".env")


def env_bool(name, default):
    """Read a true/false value from the environment."""
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes")


# --------------------------------------------------------------------------
# Core settings
# --------------------------------------------------------------------------
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]          # crash early if missing: no insecure default
DEBUG = env_bool("DJANGO_DEBUG", False)                # L3: DEBUG=False hides stack traces from users
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    # django.contrib.admin is deliberately NOT installed (L5: attack surface reduction).
    "accounts",                               # takes precedence for createsuperuser
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "courses",
    "assignments",
    "security",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",            # L8: HSTS, nosniff, HTTPS redirect
    "django.middleware.csp.ContentSecurityPolicyMiddleware",    # L8: Content Security Policy
    "django.middleware.clickjacking.XFrameOptionsMiddleware",   # L8: anti-clickjacking
    # Apply security headers to early rejections. Check size before sessions, CSRF and views.
    "security.middleware.RequestSizeLimitMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",               # serves /static/ files (CSS, JS) only
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",                # L8: anti-CSRF tokens
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "security.middleware.NoStoreForLoggedInUsersMiddleware",    # L8: no browser caching of private pages
    # must come AFTER MessageMiddleware: it shows a "session expired" message (bug VULN-01, fixed)
    "security.middleware.AbsoluteSessionTimeoutMiddleware",     # L6: 8-hour absolute session limit
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": False,
        "OPTIONS": {
            # autoescape is ON by default: every {{ variable }} is HTML-encoded (L8: XSS).
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# --------------------------------------------------------------------------
# Database (PostgreSQL)
# --------------------------------------------------------------------------
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("DB_NAME", "securelearn"),
        "USER": os.environ.get("DB_USER", "securelearn_app"),   # L7: non-superuser role
        "PASSWORD": os.environ.get("DB_PASSWORD", ""),
        "HOST": os.environ.get("DB_HOST", "localhost"),
        "PORT": os.environ.get("DB_PORT", "5432"),
        "CONN_MAX_AGE": 60,            # L9: reuse connections for 60 s instead of opening one per request
        "CONN_HEALTH_CHECKS": True,    # L9: drop broken connections instead of failing requests
        "OPTIONS": {
            # L9: PostgreSQL stops any single query that runs longer than 5 seconds.
            "options": "-c statement_timeout=5000",
        },
    }
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --------------------------------------------------------------------------
# Authentication and passwords (Lecture 6)
# --------------------------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"
LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "accounts:dashboard"
LOGOUT_REDIRECT_URL = "public:home"

# PBKDF2-SHA256 with a random salt per user (Django default, listed first = used for new hashes).
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "accounts.validators.LetterAndDigitValidator"},
]

# Brute-force protection (our own code in accounts/lockout.py)
LOGIN_FAILURE_LIMIT = 5          # failures per username + IP
LOGIN_IP_FAILURE_LIMIT = 20      # failures per IP (credential stuffing across many usernames)
LOGIN_ACCOUNT_FAILURE_LIMIT = 30 # M4-LOCK-02: failures per account from ALL IPs (distributed guessing)
LOGIN_LOCKOUT_MINUTES = 15

# MFA (TOTP). The login must be finished within 5 minutes of the password step.
MFA_PENDING_SECONDS = 300
MFA_ISSUER_NAME = "SecureLearn"

# --------------------------------------------------------------------------
# Sessions and cookies (Lectures 6 and 8)
# --------------------------------------------------------------------------
SESSION_COOKIE_AGE = 30 * 60             # idle timeout: 30 minutes ...
SESSION_SAVE_EVERY_REQUEST = True        # ... counted from the LAST request
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60   # absolute timeout: 8 hours after login (our middleware)
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_SECURE = True             # cookie only sent over HTTPS
SESSION_COOKIE_HTTPONLY = True           # JavaScript cannot read the session cookie (XSS theft)
SESSION_COOKIE_SAMESITE = "Lax"          # not sent with cross-site POSTs (CSRF)
SESSION_COOKIE_NAME = "securelearn_session"

CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "security.views.csrf_failure"   # logs the event, shows a generic 403 page

# --------------------------------------------------------------------------
# HTTPS and security headers (Lecture 8)
# --------------------------------------------------------------------------
SECURE_SSL_REDIRECT = env_bool("USE_HTTPS_REDIRECT", True)   # http:// -> https://
SECURE_HSTS_SECONDS = 31536000                              # browser must use HTTPS for 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_CONTENT_TYPE_NOSNIFF = True                          # X-Content-Type-Options: nosniff
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# Content Security Policy: only our own scripts, styles and images may load.
# No inline <script> is allowed, so an injected script tag would not run.
SECURE_CSP = {
    "default-src": [CSP.SELF],
    "script-src": [CSP.SELF],
    "style-src": [CSP.SELF],
    "img-src": [CSP.SELF, "data:"],      # data: is needed for the MFA QR code image
    "object-src": [CSP.NONE],
    "base-uri": [CSP.SELF],
    "form-action": [CSP.SELF],
    "frame-ancestors": [CSP.NONE],
}

# --------------------------------------------------------------------------
# Request size limits (Lectures 4 and 9)
# --------------------------------------------------------------------------
MAX_REQUEST_BYTES = 11 * 1024 * 1024          # multipart material/submission request: 11 MiB
MAX_UPLOAD_BYTES = 10 * 1024 * 1024           # one uploaded file: 10 MB
DATA_UPLOAD_MAX_MEMORY_SIZE = 1 * 1024 * 1024 # other request bodies and multipart form data excluding files: 1 MiB
DATA_UPLOAD_MAX_NUMBER_FIELDS = 200
DATA_UPLOAD_MAX_NUMBER_FILES = 1
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024 # bigger uploads are spooled to a private temp folder

# --------------------------------------------------------------------------
# Private file storage (Lecture 7)
# --------------------------------------------------------------------------
# Outside STATIC/MEDIA URLs: nothing here can be reached by URL, only through our download views.
PRIVATE_STORAGE_ROOT = Path(os.environ.get("PRIVATE_STORAGE_ROOT", BASE_DIR / "private_storage"))
FILE_UPLOAD_TEMP_DIR = PRIVATE_STORAGE_ROOT / "tmp"
FILE_UPLOAD_HANDLERS = [
    "django.core.files.uploadhandler.MemoryFileUploadHandler",
    "security.upload_handlers.PrivateTemporaryUploadHandler",
]
FILE_UPLOAD_PERMISSIONS = 0o600
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o700

# Malware scanning (Lecture 9). The EICAR-only paths require explicit demo mode.
MALWARE_SCAN_MODE = os.environ.get("MALWARE_SCAN_MODE", "production")
CLAMSCAN_PATH = os.environ.get("CLAMSCAN_PATH", "")
CLAMSCAN_DATABASE = os.environ.get("CLAMSCAN_DATABASE", "")
CLAMSCAN_TIMEOUT_SECONDS = 15  # Gunicorn: 30 s; PDF worker: up to 5 s

# --------------------------------------------------------------------------
# Field encryption keys (Lecture 6). Format: "version:base64key,version:base64key"
# The FIRST key encrypts new data; the others are only used to read old data.
# --------------------------------------------------------------------------
FIELD_ENCRYPTION_KEYS = os.environ["FIELD_ENCRYPTION_KEYS"]
NATIONAL_ID_BLIND_INDEX_KEY = os.environ.get("NATIONAL_ID_BLIND_INDEX_KEY", "")

# Demo helper commands. Must be False on a real server.
DEMO_TOOLS_ENABLED = env_bool("DEMO_TOOLS_ENABLED", False)
SECURELEARN_DEPLOYMENT_MODE = os.environ.get("SECURELEARN_DEPLOYMENT_MODE", "production")
SECURELEARN_PROXY_SOCKET = os.environ.get("SECURELEARN_PROXY_SOCKET", "")

# --------------------------------------------------------------------------
# Django REST Framework (Lecture 8: API authentication, authorization, rate limiting)
# --------------------------------------------------------------------------
REST_FRAMEWORK = {
    # Session authentication: same login as the website, and DRF enforces CSRF for it.
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.SessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {"anon": "20/minute", "user": "60/minute"},
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 20,
    "EXCEPTION_HANDLER": "security.api_errors.logging_exception_handler",
}

CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}

# --------------------------------------------------------------------------
# Static files, language, time
# --------------------------------------------------------------------------
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
# WhiteNoise adds "Access-Control-Allow-Origin: *" to static files by default; we do not need
# cross-origin access, so it is switched off (found by OWASP ZAP, VULN-04).
WHITENOISE_ALLOW_ALL_ORIGINS = False

LANGUAGE_CODE = "en-us"
TIME_ZONE = "Africa/Cairo"
USE_I18N = True
USE_TZ = True

# Deliver local password resets to the private demo outbox, outside application logs.
EMAIL_BACKEND = "accounts.mail.PrivateOutboxBackend"
DEFAULT_FROM_EMAIL = "no-reply@securelearn.local"

# --------------------------------------------------------------------------
# Metadata-only operational logging. External logrotate manages retention.
# --------------------------------------------------------------------------
LOG_DIR = Path(os.environ.get("SECURELEARN_LOG_DIR", BASE_DIR / "logs"))
LOG_DIR.mkdir(mode=0o700, exist_ok=True)
_gunicorn_logs = gunicorn_log_config(LOG_DIR)
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "config.secure_logging.SecurityJSONFormatter"}},
    "filters": {"operational": {"()": "config.secure_logging.OperationalLogFilter"}},
    "handlers": {"file": json_file_handler(LOG_DIR / "app.log"), **_gunicorn_logs["handlers"]},
    "root": {"handlers": ["file"], "level": "WARNING"},
    "loggers": {
        **_gunicorn_logs["loggers"],
        "django": {"handlers": ["file"], "level": "WARNING", "propagate": False},
        "django.request": {"handlers": ["file"], "level": "ERROR", "propagate": False},
        "django.server": {"handlers": ["file"], "level": "INFO", "propagate": False},
        "securelearn": {"handlers": ["file"], "level": "INFO", "propagate": False},
    },
}
