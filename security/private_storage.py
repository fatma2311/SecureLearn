"""Descriptor-relative storage for the Linux service account."""

import fcntl
import logging
import os
import re
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from django.conf import settings

logger = logging.getLogger("security.files")

STORED_NAME_PATTERN = re.compile(r"[0-9a-f]{32}\.(pdf|png|jpg|jpeg)")
STAGED_NAME_PATTERN = re.compile(r"tmp[a-z0-9_]+\.part")
FINAL_STORAGE_FOLDERS = ("materials", "submissions")
STORAGE_FOLDERS = ("tmp", "mail-outbox", "demo-credentials", *FINAL_STORAGE_FOLDERS)
_locked_root = ContextVar("private_storage_locked_root", default=None)

_REQUIRED_DIR_FD = (os.open, os.mkdir, os.stat, os.unlink, os.link)
_LINUX_STORAGE_SUPPORTED = (
    all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY", "O_PATH"))
    and set(_REQUIRED_DIR_FD) <= os.supports_dir_fd
    and os.listdir in os.supports_fd and os.link in os.supports_follow_symlinks
)


class UnsafeStorage(OSError):
    """Private storage cannot be accessed safely."""


def _unsafe(reason):
    return UnsafeStorage(
        f"{reason} Use an absolute path on a Linux filesystem with trusted parents. "
        "Have an operator verify service-account ownership, directory mode 0700, "
        "and regular single-link file mode 0600 before retrying."
    )


def fd_path(fd):
    return f"/proc/self/fd/{fd}"


def _root_path():
    path = Path(settings.PRIVATE_STORAGE_ROOT)
    if path.anchor != "/" or path == Path("/") or ".." in path.parts:
        raise _unsafe("Invalid PRIVATE_STORAGE_ROOT.")
    if Path(settings.FILE_UPLOAD_TEMP_DIR) != path / "tmp":
        raise _unsafe("FILE_UPLOAD_TEMP_DIR must be the tmp directory under PRIVATE_STORAGE_ROOT.")
    public_roots = [settings.STATIC_ROOT, settings.MEDIA_ROOT, getattr(settings, "WHITENOISE_ROOT", None)]
    public_roots.extend(entry[1] if isinstance(entry, (list, tuple)) else entry
                        for entry in settings.STATICFILES_DIRS)
    for public_root in filter(None, public_roots):
        try:
            public_path = Path(public_root).resolve()
        except (OSError, RuntimeError) as error:
            raise _unsafe("Cannot verify the configured public file directories.") from error
        if path.is_relative_to(public_path) or public_path.is_relative_to(path):
            raise _unsafe("PRIVATE_STORAGE_ROOT overlaps a configured static or media directory.")
    return path


def verify_directory(fd, *, private):
    info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    if private:
        valid = info.st_uid == os.geteuid() and mode == 0o700
    else:
        # Root-owned sticky directories such as /tmp protect service-owned entries.
        valid = info.st_uid in (0, os.geteuid()) and (
            not mode & 0o022 or (info.st_uid == 0 and mode & stat.S_ISVTX)
        )
    if not stat.S_ISDIR(info.st_mode) or not valid:
        raise _unsafe("Unsafe private storage directory owner or permissions.")
    return info


def _open_directory(parent, name, *, private, create=False):
    try:
        try:
            if create:
                os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise _unsafe("Cannot safely open a private storage directory component.") from error
    try:
        verify_directory(fd, private=private)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def open_configured_root(*, create=False):
    path = _root_path()
    if not _LINUX_STORAGE_SUPPORTED or not Path("/proc/self/fd").is_dir():
        raise _unsafe("Required Linux filesystem operations are unavailable.")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        verify_directory(fd, private=False)
        for name in path.parts[1:-1]:
            try:
                next_fd = _open_directory(fd, name, private=False)
            except FileNotFoundError as error:
                raise _unsafe("A parent of PRIVATE_STORAGE_ROOT is missing. Provision it first.") from error
            os.close(fd)
            fd = next_fd
        root = _open_directory(fd, path.name, private=True, create=create)
        try:
            if not os.path.samestat(os.fstat(root), os.stat(fd_path(root))):
                raise _unsafe("Cannot verify the private storage descriptor through /proc/self/fd.")
            yield root
        finally:
            os.close(root)
    finally:
        os.close(fd)


@contextmanager
def storage_root(*, create=False):
    locked = _locked_root.get()
    if locked is None:
        with open_configured_root(create=create) as root:
            yield root
    else:
        path, root = locked
        if path != _root_path():
            raise _unsafe("Private storage settings changed while a storage lock was held.")
        verify_directory(root, private=True)
        yield root


@contextmanager
def storage_directory(section, *, create=False):
    if section not in STORAGE_FOLDERS:
        raise ValueError("Unknown private storage directory")
    with storage_root(create=create) as root:
        fd = _open_directory(root, section, private=True, create=create)
        try:
            if os.fstat(fd).st_dev != os.fstat(root).st_dev:
                raise _unsafe("Private storage directories must share a filesystem.")
            yield fd
        finally:
            os.close(fd)


def verify_current_directory(section, fd):
    verify_directory(fd, private=True)
    try:
        with open_configured_root() as root:
            current = os.stat(section, dir_fd=root, follow_symlinks=False)
    except FileNotFoundError:
        raise _unsafe("A private storage directory disappeared during use.") from None
    if not os.path.samestat(os.fstat(fd), current):
        raise _unsafe("A private storage directory was replaced during use.")


def is_private_file(info, *, links=1):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == links)


def _check_file(fd):
    if not is_private_file(os.fstat(fd)):
        raise _unsafe("Unsafe private storage file type, owner, link count, or permissions.")


def open_private_file(directory, name, flags, *, create=False):
    try:
        if create:
            try:
                fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            except FileExistsError:
                if flags & os.O_EXCL:
                    raise
            else:
                try:
                    _check_file(fd)
                except BaseException:
                    os.close(fd)
                    raise
                return fd

        # O_PATH pins the inode without opening a FIFO or device for data access.
        pinned = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
        try:
            _check_file(pinned)
            return os.open(fd_path(pinned), flags)
        finally:
            os.close(pinned)
    except (FileNotFoundError, FileExistsError, UnsafeStorage):
        raise
    except OSError as error:
        raise _unsafe("Cannot safely open a private storage file.") from error


def unlink_file(directory, name, *, expected=None, links=1):
    """Unlink an owned entry after checking its type and, when known, identity."""
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not is_private_file(info, links=links) or (
            expected is not None and not os.path.samestat(expected, info)
        ):
            raise _unsafe("Refusing to remove an unsafe or replaced private storage file.")
        os.unlink(name, dir_fd=directory)
    except FileNotFoundError:
        return False
    return True


@contextmanager
def private_storage_lock(*, exclusive=False):
    """Keep the verified root pinned for the lifetime of the existing writer lock."""
    if _locked_root.get() is not None:
        if exclusive:
            raise BlockingIOError("Private storage writers are still active.")
        with storage_root():
            yield
        return

    with open_configured_root(create=True) as root:
        fd = open_private_file(root, ".write.lock", os.O_RDWR, create=True)
        try:
            mode = fcntl.LOCK_EX | fcntl.LOCK_NB if exclusive else fcntl.LOCK_SH
            fcntl.flock(fd, mode)
            if not os.path.samestat(os.fstat(fd), os.stat(".write.lock", dir_fd=root, follow_symlinks=False)):
                raise _unsafe("The private storage writer lock was replaced.")
            token = _locked_root.set((_root_path(), root))
            try:
                yield
            finally:
                _locked_root.reset(token)
        finally:
            os.close(fd)
