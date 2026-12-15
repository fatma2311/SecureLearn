"""Limit coursework uploads and spool large files into verified private files."""

import os
import tempfile

from django.conf import settings
from django.core.exceptions import RequestDataTooBig, SuspiciousOperation
from django.core.files.uploadedfile import UploadedFile
from django.core.files.uploadhandler import FileUploadHandler

from security.private_storage import UnsafeStorage, fd_path, is_private_file, logger, storage_directory


class CourseworkFileTooLarge(RequestDataTooBig):
    """A coursework file exceeded the allowed decoded byte count."""


class CourseworkFileLimitHandler(FileUploadHandler):
    """Reject oversized file chunks before the memory or disk handler sees them."""

    def receive_data_chunk(self, raw_data, start):
        if start + len(raw_data) > settings.MAX_UPLOAD_BYTES:
            self.request.coursework_file_too_large = True
            raise CourseworkFileTooLarge("Coursework file exceeded the byte limit.")
        return raw_data

    def file_complete(self, file_size):
        return None


class PrivateTemporaryUploadHandler(FileUploadHandler):
    def new_file(self, *args, **kwargs):
        super().new_file(*args, **kwargs)
        try:
            with storage_directory("tmp", create=True) as directory:
                stream = tempfile.TemporaryFile(dir=fd_path(directory))
                try:
                    if not is_private_file(os.fstat(stream.fileno()), links=0):
                        raise UnsafeStorage("Private request spool is not an owned, unnamed mode-0600 file.")
                except BaseException:
                    stream.close()
                    raise
        except OSError as error:
            logger.error("Private upload spooling failed: %s", error)
            raise SuspiciousOperation("Private upload storage is unavailable.") from None
        self.file = UploadedFile(stream, self.file_name, self.content_type, 0,
                                 self.charset, self.content_type_extra)

    def receive_data_chunk(self, raw_data, start):
        self.file.write(raw_data)

    def file_complete(self, file_size):
        self.file.seek(0)
        self.file.size = file_size
        return self.file

    def upload_interrupted(self):
        if hasattr(self, "file"):
            self.file.close()
