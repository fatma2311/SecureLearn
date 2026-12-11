"""
Lecture 4 - Buffer Overflow and Memory Safety (TC-05 .. TC-10).

TC-05..07 test the memory-safety controls inside the Python application.
TC-08..10 build and run the C exercise (c_exercise/) and check the results automatically.
"""
import shutil
import struct
import subprocess
import unittest
import zlib
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from courses.models import Course, Material
from security.validators import MaxBytesValidator

from .base import SecureLearnTestCase

C_DIR = Path(__file__).resolve().parent.parent / "c_exercise"


def png_with_size(width, height, *, valid=False):
    """Make a PNG with actual raster data only when the caller requests it."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    pixels = b"\x00" * (height * (1 + 3 * width) if valid else 16)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


class AppMemorySafetyTests(SecureLearnTestCase):

    def test_tc05_byte_length_limit(self):
        """TC-05: the title limit counts UTF-8 bytes, not characters (Arabic = 2 bytes per letter)."""
        arabic_title = "أمن" * 40                         # 120 characters, 240 bytes
        self.assertEqual(len(arabic_title), 120)
        self.assertEqual(len(arabic_title.encode("utf-8")), 240)
        with self.assertRaises(ValidationError):
            MaxBytesValidator(200)(arabic_title)

        self.login_as(self.sara)
        response = self.client.post(reverse("courses:course_create"),
                                    {"code": "ARB101", "title": arabic_title, "max_students": 10})
        self.assertIn("title", response.context["form"].errors)
        self.assertIn("bytes", str(response.context["form"].errors["title"]))
        self.assertFalse(Course.objects.filter(code="ARB101").exists())

        response = self.client.post(reverse("courses:course_create"),
                                    {"code": "ARB101", "title": "أمن البرمجيات", "max_students": 10})
        self.assertEqual(response.status_code, 302)       # short Arabic title is fine

    def test_tc06_index_boundary_pagination(self):
        """TC-06: page numbers outside 1..last_page never crash the app."""
        for number in range(30):
            Course.objects.create(code=f"TST{number:03d}", title=f"Test course {number}", instructor=self.sara)
        self.login_as(self.mona)
        expected = {"-1": 1, "0": 1, "abc": 1, "99999": 4, "9" * 50: 1, "2": 2,
                    "²": 1, "٢": 1, "999999": 4, "1000000": 1}
        for raw, page in expected.items():
            response = self.client.get(reverse("courses:catalog"), {"page": raw})
            self.assertEqual(response.status_code, 200, raw)
            self.assertEqual(response.context["page"].number, page, raw)

    def test_tc07_image_dimension_limit(self):
        """TC-07: a PNG declaring 65535 x 65535 pixels is rejected before any pixels are decoded."""
        self.login_as(self.sara)
        url = reverse("courses:material_upload", args=[self.css404.id])
        bomb = SimpleUploadedFile("diagram.png", png_with_size(65535, 65535), content_type="image/png")
        response = self.client.post(url, {"title": "Big image", "file": bomb})
        self.assertEqual(response.status_code, 200)
        self.assertIn("dimensions", str(response.context["form"].errors["file"]))
        self.assertFalse(Material.objects.filter(title="Big image").exists())
        self.assertTrue(self.events("upload_rejected").exists())

        normal = SimpleUploadedFile("diagram.png", png_with_size(64, 64, valid=True), content_type="image/png")
        response = self.client.post(url, {"title": "Small image", "file": normal})
        self.assertEqual(response.status_code, 302)


@unittest.skipUnless(shutil.which("gcc") and shutil.which("make"), "gcc/make not installed")
class CExerciseTests(unittest.TestCase):
    """Builds the C exercise once and checks every attack input against both versions."""

    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "-s", "-C", str(C_DIR)], check=True, capture_output=True, timeout=120)

    def run_program(self, program, input_name):
        result = subprocess.run([str(C_DIR / program), str(C_DIR / "inputs" / input_name)],
                                capture_output=True, text=True, timeout=20)
        return result.returncode, result.stdout + result.stderr

    def assert_secure_clean(self, input_name, expected_text):
        code, output = self.run_program("secure_asan", input_name)
        self.assertNotIn("AddressSanitizer", output)
        self.assertNotIn("runtime error", output)          # UndefinedBehaviorSanitizer
        self.assertIn(expected_text, output)
        self.assertIn(code, (0, 1))                        # 1 = input rejected by our checks

    def test_tc08_buffer_overflow(self):
        """TC-08: long name / long line overflow the vulnerable buffers; the secure version rejects them."""
        code, output = self.run_program("vulnerable_asan", "02_long_name.txt")
        self.assertIn("stack-buffer-overflow", output)
        code, output = self.run_program("vulnerable_canary", "03_long_line.txt")
        self.assertIn("stack smashing detected", output)
        self.assert_secure_clean("02_long_name.txt", "Rejected: id or name too long")
        self.assert_secure_clean("03_long_line.txt", "Rejected: line longer than 63 characters")

    def test_tc09_integer_overflow(self):
        """TC-09: COUNT wraps the 32-bit size to 4 bytes; grade 250+10 wraps to 4; secure rejects both."""
        code, output = self.run_program("vulnerable_asan", "04_integer_overflow.txt")
        self.assertIn("heap-buffer-overflow", output)
        self.assertIn("4-byte region", output)
        code, output = self.run_program("vulnerable_noprotect", "05_grade_wrap.txt")
        self.assertIn("grade 4", output)
        self.assert_secure_clean("04_integer_overflow.txt", "Rejected: first line must be COUNT")
        self.assert_secure_clean("05_grade_wrap.txt", "Rejected: grade must be 0..100")

    def test_tc10_index_overread_uaf_and_leaks(self):
        """TC-10: out-of-bounds index, Heartbleed-style over-read, use-after-free and leaks."""
        code, output = self.run_program("vulnerable_asan", "06_index_out_of_bounds.txt")
        self.assertIn("AddressSanitizer", output)
        code, output = self.run_program("vulnerable_asan", "08_use_after_free.txt")
        self.assertIn("heap-use-after-free", output)
        code, output = self.run_program("vulnerable_asan", "01_valid.txt")
        self.assertIn("LeakSanitizer: detected memory leaks", output)

        self.assert_secure_clean("06_index_out_of_bounds.txt", "Rejected: SHOW index out of range")
        self.assert_secure_clean("07_over_read.txt", "Rejected: ECHO length larger than the text")
        self.assert_secure_clean("08_use_after_free.txt", "Rejected: bad record line")
        self.assert_secure_clean("01_valid.txt", "3 records processed")   # LeakSanitizer silent = no leaks
