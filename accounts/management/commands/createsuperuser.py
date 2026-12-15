from django.contrib.auth.management.commands.createsuperuser import Command as DjangoCommand
from django.core.management.base import CommandError
from django.db import IntegrityError

from accounts.identity import identity_conflict


class Command(DjangoCommand):
    def handle(self, *args, **options):
        try:
            return super().handle(*args, **options)
        except IntegrityError as error:
            conflict = identity_conflict(error)
            if conflict is None:
                raise
            field, message = conflict
            raise CommandError(f"{field}: {message}") from None
