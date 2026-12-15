"""
Gunicorn settings: HTTPS + resource limits (Lectures 6 and 9).
Start with:  gunicorn -c gunicorn.conf.py config.wsgi
"""
import os
from pathlib import Path

from config.secure_logging import gunicorn_log_config

proxy_socket = os.environ.get("SECURELEARN_PROXY_SOCKET", "")
if proxy_socket:
    bind = f"unix:{proxy_socket}"
    certfile = keyfile = None  # TLS terminates at the peer on the protected socket.
    secure_scheme_headers = {"X-FORWARDED-PROTO": "https"}
else:
    bind = "127.0.0.1:8443"
    certfile = "certs/localhost.crt"
    keyfile = "certs/localhost.key"
    secure_scheme_headers = {}
forwarded_allow_ips = ""
forwarder_headers = ""


workers = 3                  # fixed number of worker processes: bounded CPU and memory
timeout = 30                 # 15 s ClamAV + up to 5 s PDF validation + app/DB work
graceful_timeout = 10
keepalive = 5                # applies only to workers supporting persistent connections
max_requests = 1000          # recycle workers regularly: limits the effect of any memory leak
max_requests_jitter = 100
limit_request_line = 4094    # maximum URL length (bytes)
limit_request_fields = 100   # maximum number of headers
limit_request_field_size = 8190
umask = 0o077                # files created by the app are private (600 / 700)
log_dir = Path(os.environ.get("SECURELEARN_LOG_DIR", Path(__file__).resolve().parent / "logs"))
log_dir.mkdir(mode=0o700, exist_ok=True)
accesslog = "-"
errorlog = "-"
logger_class = "config.secure_logging.MetadataGunicornLogger"
access_log_format = "status=%(s)s bytes=%(B)s duration_us=%(D)s"
logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "config.secure_logging.SecurityJSONFormatter"}},
    "filters": {"operational": {"()": "config.secure_logging.OperationalLogFilter"}},
    "root": {"handlers": ["gunicorn_error"], "level": "WARNING"},
    **gunicorn_log_config(log_dir),
}


def on_starting(server):
    from config.startup import StartupRejected, validate_startup

    try:
        validate_startup(server.cfg)
    except StartupRejected as error:
        server.log.critical(str(error), extra={"event_type": "startup_rejected", "category": "security"})
        raise SystemExit(1) from None
