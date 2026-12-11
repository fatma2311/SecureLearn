"""
Gunicorn settings: HTTPS + resource limits (Lectures 6 and 9).
Start with:  gunicorn -c gunicorn.conf.py config.wsgi
"""
import os
from pathlib import Path

from config.secure_logging import gunicorn_log_config

bind = "127.0.0.1:8443"
certfile = "certs/localhost.crt"      # self-signed certificate (see README.txt)
keyfile = "certs/localhost.key"

workers = 3                  # fixed number of worker processes: bounded CPU and memory
timeout = 30                 # a request that takes longer than 30 s is killed (execution timeout)
graceful_timeout = 10
keepalive = 5                # idle keep-alive connections are closed after 5 s (slow-client / Slowloris)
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
