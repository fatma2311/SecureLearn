import re
import stat
import time
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, connection, transaction

from assignments.models import Submission
from courses.models import Material
from security.files import STORED_NAME_PATTERN, private_storage_lock


STAGED_NAME_PATTERN = re.compile(r"tmp[a-z0-9_]+\.part")


def inventory(folder, pattern):
    """Inventory managed regular files without following symlinks."""
    if folder.is_symlink():
        raise CommandError("Refusing to reconcile a symlinked storage folder.")
    if not folder.exists():
        return {}
    result = {}
    for path in folder.iterdir():
        if not pattern.fullmatch(path.name):
            continue
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            result[path.name] = (path, info.st_mtime)
    return result


class Command(BaseCommand):
    help = (
        "Report private file inconsistencies. Applying requires an exclusive storage lock "
        "and database write locks on both reference tables. Stop uncoordinated writers first."
    )

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Remove old staged and unreferenced files.")
        parser.add_argument("--min-age", type=int, default=3600, help="Minimum file age in seconds.")

    def handle(self, *args, **options):
        age = options["min_age"]
        if age < 1:
            raise CommandError("Minimum age must be at least one second.")
        if not options["apply"]:
            self.reconcile(age, apply=False)
            return
        try:
            with private_storage_lock(exclusive=True), transaction.atomic(durable=True):
                tables = ", ".join(connection.ops.quote_name(model._meta.db_table)
                                   for model in (Submission, Material))
                with connection.cursor() as cursor:
                    cursor.execute(f"LOCK TABLE {tables} IN SHARE MODE NOWAIT")
                self.reconcile(age, apply=True)
        except ValueError as error:
            raise CommandError(str(error)) from None
        except BlockingIOError:
            raise CommandError("Private storage writers are still active.") from None
        except DatabaseError as error:
            if getattr(error.__cause__, "sqlstate", None) != "55P03":
                raise
            raise CommandError("File reference tables are still being written.") from None

    def reconcile(self, age, *, apply):
        root = Path(settings.PRIVATE_STORAGE_ROOT)
        if root.is_symlink():
            raise CommandError("Refusing to reconcile a symlinked storage root.")
        cutoff = time.time() - age
        staging = inventory(Path(settings.FILE_UPLOAD_TEMP_DIR), STAGED_NAME_PATTERN)
        stale = [path for path, changed in staging.values() if changed <= cutoff]
        orphans = []
        for folder, model in (("materials", Material), ("submissions", Submission)):
            present = inventory(root / folder, STORED_NAME_PATTERN)
            referenced = set(model.objects.values_list("stored_name", flat=True).iterator())
            unreferenced = present.keys() - referenced
            eligible = [present[name][0] for name in unreferenced if present[name][1] <= cutoff]
            orphans.extend(eligible)
            self.stdout.write(
                f"{folder}: {len(unreferenced)} unreferenced, {len(eligible)} old enough to remove, "
                f"{len(referenced - present.keys())} missing referenced files."
            )
        self.stdout.write(f"Stale staged files: {len(stale)}.")
        if apply:
            failures = 0
            for path in stale + orphans:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    failures += 1
            if failures:
                raise CommandError(f"Failed to remove {failures} files. Run reconciliation again.")
            self.stdout.write(f"Removed {len(stale) + len(orphans)} eligible files.")
        else:
            self.stdout.write("Dry run. No files removed.")
