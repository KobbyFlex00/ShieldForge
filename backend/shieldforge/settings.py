"""ShieldForge settings. All secrets come from the environment (see .env.example)."""
import os
from datetime import timedelta
from pathlib import Path

import dj_database_url

BASE_DIR = Path(__file__).resolve().parent.parent


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def env_list(name, default=""):
    return [v.strip() for v in os.environ.get(name, default).split(",") if v.strip()]


DEBUG = env_bool("DJANGO_DEBUG", False)
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-insecure-key-do-not-use-in-production"
    else:
        raise RuntimeError("DJANGO_SECRET_KEY must be set when DJANGO_DEBUG is false.")

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "corsheaders",
    "rest_framework",
    "rest_framework_simplejwt.token_blacklist",
    "drf_spectacular",
    "apps.accounts",
    "apps.projects",
    "apps.scans",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "shieldforge.urls"
WSGI_APPLICATION = "shieldforge.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]

DATABASES = {
    "default": dj_database_url.config(
        default="postgres://shieldforge:shieldforge@localhost:5432/shieldforge",
        conn_max_age=600,
        ssl_require=env_bool("DB_SSL_REQUIRE", False),
    )
}

AUTH_USER_MODEL = "accounts.User"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 10}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True
STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework_simplejwt.authentication.JWTAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_PAGINATION_CLASS": "shieldforge.pagination.StandardPagination",
    "PAGE_SIZE": 50,
    "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.UserRateThrottle"],
    "DEFAULT_THROTTLE_RATES": {"user": "600/min", "login": "10/min", "refresh": "60/min",
                               "scan_trigger": "10/min", "source_upload": "10/min",
                               "report": "30/min"},
    # How many reverse proxies in front of the API append to X-Forwarded-For. 0 = ignore the header and use
    # REMOTE_ADDR. DRF's default (None) trusts the client-supplied header, which lets anyone dodge rate limits.
    "NUM_PROXIES": int(os.environ.get("TRUSTED_PROXY_COUNT", "0")),
}
TRUSTED_PROXY_COUNT = REST_FRAMEWORK["NUM_PROXIES"]

# Throttle counters must be shared by all API processes (gunicorn workers), so use Redis when available.
REDIS_URL = os.environ.get("REDIS_URL", "")
CACHES = {
    "default": (
        {"BACKEND": "django.core.cache.backends.redis.RedisCache", "LOCATION": REDIS_URL, "KEY_PREFIX": "sf"}
        if REDIS_URL
        else {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}
    )
}

SPECTACULAR_SETTINGS = {
    "TITLE": "ShieldForge API",
    "DESCRIPTION": "Unified web application security platform (Doc 05 contract).",
    "VERSION": "1.1.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "ENUM_NAME_OVERRIDES": {"ScheduleOutcomeEnum": "apps.scans.models.ScanSchedule.Outcome"},
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=15),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
    "ROTATE_REFRESH_TOKENS": False,  # rotation + blacklist is done explicitly in accounts.views.RefreshView
    "BLACKLIST_AFTER_ROTATION": False,
    "AUTH_HEADER_TYPES": ("Bearer",),
}

# Refresh cookie (HttpOnly, SameSite=Strict). The Next.js app proxies /api/* so the browser sees one site.
REFRESH_COOKIE_NAME = "sf_refresh"
REFRESH_COOKIE_SECURE = env_bool("REFRESH_COOKIE_SECURE", not DEBUG)
REFRESH_COOKIE_PATH = "/api/v1/auth/"

# OWASP ZAP (DAST). Defaults keep a scan of a small app to roughly 10 minutes and stay polite to the target.
ZAP_URL = os.environ.get("ZAP_URL", "http://zap:8080")
ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "")
ZAP_SPIDER_MINUTES = int(os.environ.get("ZAP_SPIDER_MINUTES", "2"))
ZAP_ASCAN_MINUTES = int(os.environ.get("ZAP_ASCAN_MINUTES", "8"))
ZAP_MAX_RPS = int(os.environ.get("ZAP_MAX_RPS", "25"))  # requests per second to the target
ZAP_THREADS_PER_HOST = int(os.environ.get("ZAP_THREADS_PER_HOST", "2"))
ZAP_SCAN_POLICY = os.environ.get("ZAP_SCAN_POLICY", "")  # empty = ZAP's Default Policy

# Source intake: only these Git hosts may be cloned (Doc 02, Section 8).
GIT_HOST_ALLOWLIST = env_list("GIT_HOST_ALLOWLIST", "github.com,gitlab.com,bitbucket.org")
SOURCE_ROOT = os.environ.get("SOURCE_ROOT", str(BASE_DIR / "var" / "sources"))  # Docker: the `sources` volume
ZIP_MAX_BYTES = 50 * 1024 * 1024        # upload size (Doc 02, Section 8)
SOURCE_MAX_FILES = int(os.environ.get("SOURCE_MAX_FILES", "20000"))
SOURCE_MAX_BYTES = int(os.environ.get("SOURCE_MAX_MB", "300")) * 1024 * 1024  # expanded / cloned size
GIT_CLONE_TIMEOUT = int(os.environ.get("GIT_CLONE_TIMEOUT", "120"))
SEMGREP_URL = os.environ.get("SEMGREP_URL", "http://semgrep:8090")
NMAP_URL = os.environ.get("NMAP_URL", "http://nmap-ctl:8091")
# Common web/mail/file ports plus every "risky" admin/database port from Doc 02 (the target's own port is
# always added). An explicit list, so the risky ports are always covered.
_DEFAULT_NMAP_PORTS = ("21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,2049,2375,2376,"
                       "3000,3306,3389,5000,5432,5900,5984,6379,8000,8008,8080,8081,8443,8888,9000,9090,9200,9300,"
                       "11211,27017")
NMAP_PORTS = [int(p) for p in (os.environ.get("NMAP_PORTS") or _DEFAULT_NMAP_PORTS).split(",") if p.strip()]
NMAP_MAX_RATE = int(os.environ.get("NMAP_MAX_RATE", "100"))    # packets per second

CORS_ALLOWED_ORIGINS = env_list("CORS_ALLOWED_ORIGINS", "")
CORS_ALLOW_CREDENTIALS = False

CELERY_BROKER_URL = REDIS_URL or "redis://localhost:6379/0"
CELERY_RESULT_BACKEND = CELERY_BROKER_URL
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_TIME_LIMIT = 60 * 30
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1  # scans are long; don't let one worker hoard queued jobs
CELERY_BEAT_SCHEDULE = {  # the `beat` service; scheduled scans themselves run on the normal worker
    "dispatch-due-schedules": {"task": "apps.scans.tasks.dispatch_due_schedules", "schedule": 60.0},
}

# Alert email. Locally this is Mailpit, a test inbox (web UI http://localhost:8025) that never delivers
# mail anywhere. With EMAIL_HOST unset, emails are printed to the log instead.
EMAIL_HOST = os.environ.get("EMAIL_HOST", "")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "1025"))
EMAIL_BACKEND = ("django.core.mail.backends.smtp.EmailBackend" if EMAIL_HOST
                 else "django.core.mail.backends.console.EmailBackend")
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "ShieldForge <alerts@shieldforge.local>")
FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://localhost:3000")  # for links in alert emails

if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = env_bool("SECURE_SSL_REDIRECT", True)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_CONTENT_TYPE_NOSNIFF = True
CSRF_TRUSTED_ORIGINS = env_list("CSRF_TRUSTED_ORIGINS", "")
