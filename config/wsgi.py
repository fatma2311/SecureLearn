"""
WSGI entry point used by Gunicorn.

os.umask(0o077) makes every file and folder this process creates private to the
service account: files become 600 and folders 700 (Lecture 7 - least privilege).
"""
import os

from django.core.wsgi import get_wsgi_application

os.umask(0o077)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

application = get_wsgi_application()
