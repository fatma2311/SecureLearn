"""Save local demo mail privately instead of printing reset links to logs."""

import os
from uuid import uuid4

from django.core.mail.backends.base import BaseEmailBackend

from security.private_storage import open_private_file, storage_directory, unlink_file


class PrivateOutboxBackend(BaseEmailBackend):
    def send_messages(self, email_messages):
        sent = 0
        if not email_messages:
            return sent
        with storage_directory("mail-outbox", create=True) as directory:
            for message in email_messages:
                name = f"{uuid4().hex}.eml"
                fd = open_private_file(directory, name, os.O_WRONLY | os.O_EXCL, create=True)
                try:
                    with os.fdopen(fd, "wb") as output:
                        output.write(message.message().as_bytes())
                except Exception:
                    unlink_file(directory, name)
                    if not self.fail_silently:
                        raise
                else:
                    sent += 1
        return sent
