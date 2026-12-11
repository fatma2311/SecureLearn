import os
import time
from contextlib import ExitStack

from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, connection, transaction
from psycopg import sql

from assignments.models import Submission
from courses.models import Material
from security.private_storage import (
    STAGED_NAME_PATTERN, STORED_NAME_PATTERN, UnsafeStorage, is_private_file,
    private_storage_lock, storage_directory, unlink_file, verify_current_directory,
)


def inventory(directory, pattern):
    """Collect only owned regular entries, preserving their identities for cleanup."""
    result = {}
    unsafe = 0
    if directory is not None:
        for name in os.listdir(directory):
            if pattern.fullmatch(name):
                try:
                    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if is_private_file(info):
                    result[name] = info
                else:
                    unsafe += 1
    return result, unsafe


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
        try:
            if not options["apply"]:
                self.reconcile(age, apply=False)
                return
            with private_storage_lock(exclusive=True), transaction.atomic(durable=True):
                tables = sql.SQL(", ").join(
                    sql.Identifier(model._meta.db_table) for model in (Submission, Material)
                )
                lock = sql.SQL("LOCK TABLE {} IN SHARE MODE NOWAIT").format(tables)
                with connection.cursor() as cursor:
                    cursor.execute(lock)
                self.reconcile(age, apply=True)
        except UnsafeStorage as error:
            raise CommandError(str(error)) from None
        except BlockingIOError:
            raise CommandError("Private storage writers are still active.") from None
        except DatabaseError as error:
            if getattr(error.__cause__, "sqlstate", None) != "55P03":
                raise
            raise CommandError("File reference tables are still being written.") from None

    def reconcile(self, age, *, apply):
        with ExitStack() as stack:
            directories = {}
            for section in ("tmp", "materials", "submissions"):
                try:
                    directories[section] = stack.enter_context(storage_directory(section))
                except FileNotFoundError:
                    directories[section] = None

            cutoff = time.time() - age
            staging, unsafe = inventory(directories["tmp"], STAGED_NAME_PATTERN)
            stale = [(name, info) for name, info in staging.items() if info.st_mtime <= cutoff]
            eligible = {"tmp": stale}
            for folder, model in (("materials", Material), ("submissions", Submission)):
                present, unsafe_here = inventory(directories[folder], STORED_NAME_PATTERN)
                unsafe += unsafe_here
                referenced = set(model.objects.values_list("stored_name", flat=True).iterator())
                unreferenced = present.keys() - referenced
                eligible[folder] = [(name, present[name]) for name in unreferenced if present[name].st_mtime <= cutoff]
                self.stdout.write(
                    f"{folder}: {len(unreferenced)} unreferenced, {len(eligible[folder])} old enough to remove, "
                    f"{len(referenced - present.keys())} missing referenced files."
                )
            self.stdout.write(f"Stale staged files: {len(stale)}.")
            if unsafe:
                self.stdout.write(
                    f"Skipped {unsafe} unsafe storage entries. Review type, ownership, permissions, and links."
                )
            if not apply:
                self.stdout.write("Dry run. No files removed.")
                return

            for section, directory in directories.items():
                if directory is not None:
                    verify_current_directory(section, directory)
            removed = failures = 0
            for section, files in eligible.items():
                for name, info in files:
                    try:
                        removed += unlink_file(directories[section], name, expected=info)
                    except OSError:
                        failures += 1
            if failures:
                raise CommandError(f"Failed to remove {failures} files. Run reconciliation again.")
            self.stdout.write(f"Removed {removed} eligible files.")
