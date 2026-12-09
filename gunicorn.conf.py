"""
Gunicorn settings: HTTPS + resource limits (Lectures 6 and 9).
Start with:  gunicorn -c gunicorn.conf.py config.wsgi
"""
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
accesslog = "logs/access.log"
errorlog = "logs/gunicorn.log"
