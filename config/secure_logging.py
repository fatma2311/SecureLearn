"""Metadata-only JSON logs and Linux file delivery compatible with logrotate."""

import fcntl
import json
import logging
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from logging.handlers import WatchedFileHandler
from pathlib import Path
from threading import Lock
from time import monotonic

from gunicorn.glogging import Logger

_failure_lock = Lock()
_next_failure_notice = 0.0


def report_logging_failure():
    """Report sink failure without formatting the failed record or recursing."""
    global _next_failure_notice
    with _failure_lock:
        now = monotonic()
        if now < _next_failure_notice:
            return
        _next_failure_notice = now + 60
    try:
        sys.stderr.write('{"level":"ERROR","event_type":"log_sink_failed"}\n')
        sys.stderr.flush()
    except Exception:
        pass


class RejectionLogBudget:
    """Fixed per-process budgets. Callers supply keys from a finite allow list."""

    def __init__(self):
        self.lock = Lock()
        self.windows = {}

    def take(self, key):
        with self.lock:
            now = monotonic()
            start, written, suppressed = self.windows.get(key, (now, 0, 0))
            if now - start >= 60:
                previous = suppressed
                start, written, suppressed = now, 0, 0
            else:
                previous = 0
            keep = written < 20
            if keep:
                written += 1
            else:
                suppressed = min(suppressed + 1, 2**31 - 1)
            self.windows[key] = start, written, suppressed
            return keep, previous


class OperationalLogFilter(logging.Filter):
    """Bound access-log bursts and skip Django copies of already-audited events."""

    def __init__(self):
        super().__init__()
        self.budget = RejectionLogBudget()

    def filter(self, record):
        if record.name in {
            "django.security.csrf",
            "django.security.RequestDataTooBig",
            "django.security.CourseworkFileTooLarge",
            "django.security.TooManyFieldsSent",
            "django.security.TooManyFilesSent",
        }:
            return False
        if record.name == "gunicorn.access" and isinstance(record.args, dict):
            status = _number(record.args.get("s"))
            if status in (413, 429):
                keep, previous = self.budget.take(status)
                if keep and previous:
                    record.suppressed = previous
                return keep
        return True


def _number(value):
    if type(value) is int and 0 <= value < 10**19:
        return value
    if isinstance(value, str) and len(value) <= 19 and value.isascii() and value.isdecimal():
        return int(value)
    return None


class SecurityJSONFormatter(logging.Formatter):
    def format(self, record):
        data = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname[:16],
            "logger": record.name[:80],
            "source": record.funcName[:80] if record.funcName else "",
        }
        if record.exc_info and record.exc_info[0]:
            data["exception"] = record.exc_info[0].__name__[:80]
        for key in ("event_id", "actor_id", "suppressed", "status_code"):
            value = _number(getattr(record, key, None))
            if value is not None:
                data[key] = value
        for key in ("event_type", "category"):
            value = getattr(record, key, None)
            if isinstance(value, str) and len(value) <= 40 and value.isascii() and value.replace("_", "").isalnum():
                data[key] = value
        persisted = getattr(record, "persisted", None)
        if type(persisted) is bool:
            data["persisted"] = persisted

        if record.name == "gunicorn.access" and isinstance(record.args, dict):
            for atom, key in (("s", "status_code"), ("B", "response_bytes"), ("D", "duration_us")):
                value = _number(record.args.get(atom))
                if value is not None:
                    data[key] = value
        return json.dumps(data, separators=(",", ":"))


class MetadataGunicornLogger(Logger):
    def atoms(self, resp, req, environ, request_time):
        """Build the access record without reading a URL, environment, or headers."""
        status = resp.status
        return {
            "s": status.partition(" ")[0] if isinstance(status, str) else status,
            "B": getattr(resp, "sent", None),
            "D": request_time // timedelta(microseconds=1),
        }


class PrivateWatchedFileHandler(WatchedFileHandler):
    """Open private log files and serialize each line across workers."""

    _stream_pid = None

    def _open(self):
        path = Path(self.baseFilename)
        directory = os.open(path.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise PermissionError("Unsafe log directory")
            fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=directory)
        finally:
            os.close(directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError("Unsafe log file")
            stream = os.fdopen(fd, self.mode, encoding=self.encoding, errors=self.errors)
            self._stream_pid = os.getpid()
            return stream
        except BaseException:
            os.close(fd)
            raise

    def emit(self, record):
        try:
            if self.stream is not None and self._stream_pid != os.getpid():
                # Workers must not share the master's open file description and flock.
                self.stream.close()
                self.stream = None
            self.reopenIfNeeded()
            if self.stream is None:
                self.stream = self._open()
                self._statstream()
            fd = self.stream.fileno()
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                self.stream.write(self.format(record) + self.terminator)
                self.stream.flush()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except Exception:
            self.handleError(record)

    def handleError(self, record):
        report_logging_failure()


def json_file_handler(path):
    return {"class": "config.secure_logging.PrivateWatchedFileHandler",
            "filename": path, "encoding": "utf-8", "delay": True, "formatter": "json", "filters": ["operational"]}


def gunicorn_log_config(log_dir):
    """Keep the same named Gunicorn sinks when Django applies dictConfig."""
    return {
        "handlers": {
            "gunicorn_access": json_file_handler(log_dir / "access.log"),
            "gunicorn_error": json_file_handler(log_dir / "gunicorn.log"),
        },
        "loggers": {
            "gunicorn.access": {"handlers": ["gunicorn_access"], "level": "INFO", "propagate": False},
            "gunicorn.error": {"handlers": ["gunicorn_error"], "level": "INFO", "propagate": False},
        },
    }
