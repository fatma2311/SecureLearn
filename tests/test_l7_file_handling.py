"""Lecture 7 - Secure File Handling and OS Security (TC-22 .. TC-25)."""
import os
import re
import stat

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from courses.models import Material
from security.files import FileRejected, check_original_name, read_verified, store_upload

from .base import TEST_STORAGE, SecureLearnTestCase, pdf_upload


class FileHandlingTests(SecureLearnTestCase):

    def upload_material(self, uploaded_file, title="Upload test"):
        self.login_as(self.sara)
        return self.client.post(reverse("courses:material_upload", args=[self.css404.id]),
                                {"title": title, "file": uploaded_file})

    def test_tc22_content_must_match_extension(self):
        """TC-22: a PHP web shell renamed to .pdf is rejected by the magic-number check."""
        files_before = set(os.listdir(TEST_STORAGE / "materials"))
        shell = SimpleUploadedFile("notes.pdf", b"<?php system($_GET['c']); ?>", content_type="application/pdf")
        response = self.upload_material(shell, title="Shell")
        self.assertIn("does not match its extension", str(response.context["form"].errors["file"]))
        self.assertFalse(Material.objects.filter(title="Shell").exists())
        self.assertEqual(set(os.listdir(TEST_STORAGE / "materials")), files_before)   # nothing kept
        self.assertTrue(self.events("upload_rejected").exists())

        for name in ["run.exe", "script.py", "page.html", "archive.zip", "noextension"]:
            response = self.upload_material(SimpleUploadedFile(name, b"%PDF-1.4 fake"), title="Bad type")
            self.assertIn("Only PDF, PNG and JPG", str(response.context["form"].errors["file"]), name)

        active = SimpleUploadedFile("macro.pdf", b"%PDF-1.4\n1 0 obj << /OpenAction << /JS (app.alert(1)) >> >>")
        response = self.upload_material(active, title="Active PDF")
        self.assertIn("scripts", str(response.context["form"].errors["file"]))

    def test_tc23_path_traversal(self):
        """TC-23: '../' in upload names and in stored names can never reach files outside storage."""
        attacks = ["../../etc/passwd.pdf", "..\\..\\win.ini.pdf", "/etc/passwd.pdf", "a/../../b.pdf", "..pdf"]
        for name in attacks:
            with self.assertRaises(FileRejected):
                check_original_name(name)                  # our own name check
        for name in attacks[:4]:
            try:                                           # end to end: Django strips folders first
                stored = store_upload(pdf_upload(name), "materials")
            except FileRejected:
                continue
            self.assertRegex(stored["stored_name"], r"^[0-9a-f]{32}\.pdf$")
            self.assertNotIn("/", stored["original_name"])
        self.assertFalse(os.path.exists("/etc/passwd.pdf"))

        with self.settings(PRIVATE_STORAGE_ROOT=TEST_STORAGE):
            for bad_stored in ["../../../etc/passwd", "../" + self.material.stored_name, "/etc/passwd",
                               self.material.stored_name + "/../../x"]:
                with self.assertRaises(FileNotFoundError):
                    read_verified("materials", bad_stored, self.material.sha256)

        # even if an attacker changed the database value, the download refuses it
        Material.objects.filter(pk=self.material.pk).update(stored_name="../../../../etc/passwd")
        self.login_as(self.mona)
        response = self.client.get(reverse("courses:material_download", args=[self.material.id]))
        self.assertEqual(response.status_code, 302)
        self.assertNotIn(b"root:", response.content)

    def test_tc24_download_requires_authorization(self):
        """TC-24: only enrolled students, the owner instructor or an admin may download."""
        url = reverse("courses:material_download", args=[self.material.id])
        self.login_as(self.karim)                                  # not enrolled in CSS404
        self.assertEqual(self.client.get(url).status_code, 404)
        self.login_as(self.omar)                                   # instructor of another course
        self.assertEqual(self.client.get(url).status_code, 404)
        self.login_as(self.mona)                                   # enrolled
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response["Content-Disposition"].startswith("attachment"))
        self.assertTrue(response.content.startswith(b"%PDF-"))
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 302)    # anonymous -> login

    def test_tc25_safe_naming_permissions_and_storage(self):
        """TC-25: random UUID names, mode 600 files / 700 folder, no leftover temp files, not URL-reachable."""
        stored = self.material.stored_name
        self.assertRegex(stored, r"^[0-9a-f]{32}\.pdf$")
        self.assertNotEqual(stored, "lecture3.pdf")
        path = TEST_STORAGE / "materials" / stored
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(TEST_STORAGE / "materials").st_mode), 0o700)
        self.assertEqual([n for n in os.listdir(TEST_STORAGE / "tmp") if n.endswith(".part")], [])

        # the real storage folder is outside the static files and has no URL
        real_root = os.path.realpath(settings.PRIVATE_STORAGE_ROOT)
        self.assertFalse(real_root.startswith(os.path.realpath(settings.STATIC_ROOT)))
        self.login_as(self.mona)
        for url in [f"/private_storage/materials/{stored}", f"/static/../private_storage/materials/{stored}",
                    f"/materials/{stored}"]:
            self.assertEqual(self.client.get(url).status_code, 404, url)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", self.material.sha256))
