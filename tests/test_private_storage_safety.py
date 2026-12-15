"""M3-14 checks against disposable storage and fictional uploads."""

import hashlib
import os
import stat
import time
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import nullcontext
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TransactionTestCase
from django.urls import reverse

from courses.models import Material
from security.checks import private_storage_check
from security.files import delete_stored, read_verified, store_upload
from security.private_storage import UnsafeStorage, is_private_file, private_storage_lock, verify_current_directory
from security.upload_handlers import PrivateTemporaryUploadHandler

from .base import pdf_upload
from .test_submission_concurrency import SubmissionFixtures


class StorageFilesystemTests(SimpleTestCase):
    def setUp(self):
        super().setUp()
        parent = Path(self.enterContext(TemporaryDirectory(prefix="securelearn-storage-safety-")))
        self.root = parent / "private"
        self.root.mkdir(mode=0o700)
        self.tmp = self.root / "tmp"
        self.tmp.mkdir(mode=0o700)
        self.materials = self.root / "materials"
        self.materials.mkdir(mode=0o700)
        self.other = parent / "other"
        self.other.mkdir(mode=0o700)
        self.enterContext(self.settings(PRIVATE_STORAGE_ROOT=self.root, FILE_UPLOAD_TEMP_DIR=self.tmp))

    def test_unsafe_modes_are_reported_without_changing_permissions(self):
        for directory, mode in ((self.root.parent, 0o777), (self.root, 0o750),
                                (self.tmp, 0o755), (self.materials, 0o770)):
            with self.subTest(directory=directory.name):
                directory.chmod(mode)
                try:
                    with self.assertRaisesMessage(UnsafeStorage, "owner or permissions"):
                        store_upload(pdf_upload(), "materials")
                    self.assertEqual(private_storage_check(None)[0].id, "security.E001")
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), mode)
                    self.assertFalse(list(self.tmp.iterdir()))
                finally:
                    directory.chmod(0o700)

    def test_private_storage_cannot_overlap_public_file_roots(self):
        alias = self.root.parent / "public-alias"
        alias.symlink_to(self.root.parent, target_is_directory=True)
        for options in ({"STATIC_ROOT": alias}, {"MEDIA_ROOT": self.materials},
                        {"STATICFILES_DIRS": [("prefix", self.root)]}):
            with self.subTest(setting=next(iter(options))), self.settings(**options):
                with self.assertRaisesMessage(UnsafeStorage, "overlaps"):
                    store_upload(pdf_upload(), "materials")
                self.assertEqual(private_storage_check(None)[0].id, "security.E001")
                self.assertFalse(list(self.tmp.iterdir()))

    def test_wrong_owner_and_missing_platform_guarantees_fail_closed(self):
        owner = os.geteuid()
        real_fstat = os.fstat

        def foreign_owner(fd):
            info = real_fstat(fd)
            if info.st_ino != self.root.stat().st_ino or info.st_dev != self.root.stat().st_dev:
                return info
            fields = list(info)
            fields[4] = owner + 1
            return os.stat_result(fields)

        with patch("security.private_storage.os.fstat", side_effect=foreign_owner):
            with self.assertRaisesMessage(UnsafeStorage, "owner or permissions"):
                with private_storage_lock():
                    self.fail("Unsafe owner was accepted")
        with patch("security.private_storage._LINUX_STORAGE_SUPPORTED", False):
            with self.assertRaisesMessage(UnsafeStorage, "unavailable"):
                store_upload(pdf_upload(), "materials")

    def test_symlinked_root_ancestor_temp_and_target_directories_are_refused(self):
        original = self.other.parent / "alias"
        original.symlink_to(self.root.parent, target_is_directory=True)
        for alias in (original, self.other.parent / "root-link"):
            if alias != original:
                alias.symlink_to(self.root, target_is_directory=True)
            root = alias / self.root.name if alias == original else alias
            with self.subTest(root=root.name), self.settings(PRIVATE_STORAGE_ROOT=root,
                                                              FILE_UPLOAD_TEMP_DIR=root / "tmp"):
                with self.assertRaises(UnsafeStorage):
                    store_upload(pdf_upload(), "materials")
        for folder in (self.tmp, self.materials):
            folder.rmdir()
            folder.symlink_to(self.other, target_is_directory=True)
            try:
                with self.assertRaises(UnsafeStorage):
                    store_upload(pdf_upload(), "materials")
                self.assertFalse(list(self.other.iterdir()))
            finally:
                folder.unlink()
                folder.mkdir(mode=0o700)

    def test_files_must_be_owned_private_regular_and_unaliased(self):
        name = "a" * 32 + ".pdf"
        original = self.other / "fictional.pdf"
        original.touch(mode=0o600)
        original.write_bytes(b"fictional bytes")
        digest = hashlib.sha256(original.read_bytes()).hexdigest()
        path = self.materials / name
        for kind in ("symlink", "hardlink", "fifo", "readable", "foreign-owner"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    path.symlink_to(original)
                elif kind == "hardlink":
                    os.link(original, path)
                elif kind == "fifo":
                    os.mkfifo(path, 0o600)
                else:
                    path.touch(mode=0o600)
                    path.write_bytes(original.read_bytes())
                def check_owner(info, **kwargs):
                    return info.st_ino != path.lstat().st_ino and is_private_file(info, **kwargs)

                owner_check = patch("security.private_storage.is_private_file", side_effect=check_owner)
                try:
                    if kind == "readable":
                        path.chmod(0o644)
                    with owner_check if kind == "foreign-owner" else nullcontext():
                        with self.assertRaises(UnsafeStorage):
                            read_verified("materials", name, digest)
                        with self.assertRaises(UnsafeStorage):
                            delete_stored("materials", name)
                    self.assertTrue(os.path.lexists(path))
                    self.assertEqual(original.read_bytes(), b"fictional bytes")
                finally:
                    path.unlink()

    def test_directory_replacement_during_promotion_cannot_redirect_the_upload(self):
        displaced = self.root / "displaced"
        link = os.link

        def replace_target(*args, **kwargs):
            self.materials.rename(displaced)
            self.materials.symlink_to(self.other, target_is_directory=True)
            return link(*args, **kwargs)

        with patch("security.files.os.link", side_effect=replace_target):
            with self.assertRaisesMessage(UnsafeStorage, "replaced during use"):
                store_upload(pdf_upload(), "materials")
        self.assertFalse(list(self.other.iterdir()))
        self.assertFalse(list(displaced.iterdir()))
        self.assertFalse(list(self.tmp.iterdir()))

    def test_spool_file_is_private_and_closed_after_interruption(self):
        handler = PrivateTemporaryUploadHandler()
        handler.new_file("file", "fixture.pdf", "application/pdf", None, None)
        handler.receive_data_chunk(b"fictional bytes", 0)
        info = os.fstat(handler.file.fileno())
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_nlink, 0)
        handler.upload_interrupted()
        self.assertTrue(handler.file.closed)
        self.assertFalse(list(self.tmp.iterdir()))


class StorageRequestTests(SubmissionFixtures, TransactionTestCase):
    def test_large_upload_handler_never_spools_into_a_symlink(self):
        tmp = self.root / "tmp"
        other = self.root / "redirect"
        other.mkdir(mode=0o700)
        tmp.rmdir()
        tmp.symlink_to(other, target_is_directory=True)
        client = self.client_for(self.teacher)
        url = reverse("courses:material_upload", args=[self.course.pk])
        with self.settings(FILE_UPLOAD_MAX_MEMORY_SIZE=1), self.assertLogs("security.files", "ERROR"):
            response = client.post(url, {"title": "Fictional", "file": pdf_upload()})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(Material.objects.exists())
        self.assertFalse(list(other.iterdir()))

        tmp.unlink()
        tmp.mkdir(mode=0o700)
        with self.settings(FILE_UPLOAD_MAX_MEMORY_SIZE=1):
            response = client.post(url, {"title": "Fictional", "file": pdf_upload()})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Material.objects.filter(title="Fictional").exists())
        self.assertFalse(list(tmp.iterdir()))

    def test_reconciliation_refuses_unsafe_directories_in_both_modes(self):
        metadata = store_upload(pdf_upload(), "materials")
        orphan = self.root / "materials" / metadata["stored_name"]
        old = time.time() - 7200
        os.utime(orphan, (old, old))
        submissions = self.root / "submissions"
        submissions.mkdir(mode=0o750)
        submissions.chmod(0o750)
        for apply in (False, True):
            with self.subTest(apply=apply):
                with self.assertRaisesMessage(CommandError, "owner or permissions"):
                    call_command("reconcile_private_files", apply=apply, stdout=StringIO())
                self.assertTrue(orphan.exists())

    def test_reconciliation_never_removes_a_replaced_candidate(self):
        metadata = store_upload(pdf_upload(), "materials")
        candidate = self.root / "materials" / metadata["stored_name"]
        moved = candidate.with_suffix(".keep")
        old = time.time() - 7200
        os.utime(candidate, (old, old))

        def swap_after_inventory(folder, directory):
            verify_current_directory(folder, directory)
            if folder == "materials":
                candidate.rename(moved)
                candidate.touch(mode=0o600)
                candidate.write_bytes(b"fictional replacement")

        with patch("security.management.commands.reconcile_private_files.verify_current_directory",
                   side_effect=swap_after_inventory):
            with self.assertRaisesMessage(CommandError, "Failed to remove 1 files"):
                call_command("reconcile_private_files", apply=True, stdout=StringIO())
        self.assertEqual(candidate.read_bytes(), b"fictional replacement")
        self.assertTrue(moved.exists())
