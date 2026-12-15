"""
Lecture 4 - Buffer Overflow and Memory Safety (TC-05 .. TC-10).

TC-05..07 test the memory-safety controls inside the Python application.
TC-08..10 and the M2-C* cases rebuild and run the C exercise (c_exercise/) and check the results
automatically. Set SECURELEARN_REQUIRE_C_TESTS=1 (e.g. in CI) so that missing tools fail instead of skip.
"""
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import tag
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


REQUIRE_C_TESTS = os.environ.get("SECURELEARN_REQUIRE_C_TESTS", "").lower() in ("1", "true", "yes")
C_TOOLS_PRESENT = bool(shutil.which("gcc") and shutil.which("make"))

# Exit status of the secure parser (c_exercise/README.md, "Error handling and exit status")
EXIT_OK, EXIT_FATAL, EXIT_REJECTED = 0, 1, 2
SANITIZER_MARKERS = ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer", "runtime error:")


class CExerciseToolsTest(unittest.TestCase):
    """M2-L4-13: in CI (SECURELEARN_REQUIRE_C_TESTS=1) missing gcc/make is a failure, not a skip."""

    def test_c_tools_available_when_required(self):
        if not REQUIRE_C_TESTS:
            self.skipTest("set SECURELEARN_REQUIRE_C_TESTS=1 to make missing C tools a failure")
        self.assertTrue(C_TOOLS_PRESENT, "gcc and make are required for the Lecture 4 C tests")


@unittest.skipUnless(C_TOOLS_PRESENT, "gcc/make not installed")
class CExerciseTests(unittest.TestCase):
    """Rebuilds the C exercise from source and checks every attack input against both versions."""

    @classmethod
    def setUpClass(cls):
        # M2-L4-01: -B rebuilds every program from the current source even if old binaries exist
        # (plain `make` may say "Nothing to be done"). Unlike `make clean` it keeps results/.
        build = subprocess.run(["make", "-B", "-C", str(C_DIR), "all"],
                               capture_output=True, text=True, timeout=180)
        if build.returncode != 0:
            raise AssertionError("C build failed:\n" + build.stdout + build.stderr)
        cls.build_output = build.stdout + build.stderr

    def run_program(self, program, input_path):
        """Returns (exit code, combined output). A timeout is a test failure, never a pass."""
        path = Path(input_path)
        if not path.is_absolute():
            path = C_DIR / "inputs" / input_path
        try:
            result = subprocess.run([str(C_DIR / program), str(path)], capture_output=True,
                                    timeout=20, env={**os.environ, "ASAN_OPTIONS": "detect_leaks=1"})
        except subprocess.TimeoutExpired:
            self.fail(f"{program} {path.name}: timed out")
        output = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        return result.returncode, output

    def assert_secure(self, input_name, exit_code, records=None, *texts, absent=()):
        """Secure build AND secure build under ASan+UBSan: exact exit status, messages, accepted
        record count, no sanitizer report, no crash (negative return code = killed by a signal)."""
        for program in ("secure", "secure_asan"):
            with self.subTest(program=program, input=str(input_name)):
                code, output = self.run_program(program, input_name)
                self.assertGreaterEqual(code, 0, f"killed by signal {-code}\n{output}")
                for marker in SANITIZER_MARKERS:
                    self.assertNotIn(marker, output)
                self.assertEqual(code, exit_code, output)
                if records is not None:
                    self.assertIn(f"\n{records} records processed\n", "\n" + output)
                for text in texts:
                    self.assertIn(text, output)
                for text in absent:
                    self.assertNotIn(text, output)

    def assert_asan_error(self, program, input_name, *kinds):
        """The vulnerable ASan build must stop with an ASan report of one of the expected kinds.
        ASan exits with status 1 after a report. A missing "SUMMARY" line means ASan itself did
        not run correctly, which is reported separately from "no error found"."""
        code, output = self.run_program(program, input_name)
        self.assertNotEqual(code, 0, output)
        summary = next((line for line in output.splitlines() if line.startswith("SUMMARY: ")), None)
        self.assertIsNotNone(summary, "no sanitizer SUMMARY line - ASan did not report or did not start:\n"
                             + output[-2000:])
        self.assertTrue(any(kind in summary for kind in kinds), f"unexpected diagnostic: {summary}")
        return output

    # ---- TC-08 .. TC-10 (existing cases, stronger assertions) -----------------------------
    def test_tc08_buffer_overflow(self):
        """TC-08: long name / long line overflow the vulnerable buffers; the secure version rejects them."""
        self.assert_asan_error("vulnerable_asan", "02_long_name.txt", "AddressSanitizer: stack-buffer-overflow")
        code, output = self.run_program("vulnerable_canary", "03_long_line.txt")
        self.assertIn("stack smashing detected", output)
        self.assertEqual(code, -6)                                     # SIGABRT from the canary check
        self.assert_secure("02_long_name.txt", EXIT_REJECTED, 0, "Rejected: id or name too long")
        self.assert_secure("03_long_line.txt", EXIT_REJECTED, 0, "Rejected: line longer than 63 characters")

    def test_tc09_integer_overflow(self):
        """TC-09: COUNT wraps the 32-bit size to 4 bytes; grade 250+10 wraps to 4; secure rejects both."""
        output = self.assert_asan_error("vulnerable_asan", "04_integer_overflow.txt",
                                        "AddressSanitizer: heap-buffer-overflow")
        self.assertIn("4-byte region", output)
        code, output = self.run_program("vulnerable_noprotect", "05_grade_wrap.txt")
        self.assertIn("grade 4", output)
        self.assert_secure("04_integer_overflow.txt", EXIT_FATAL, None, "Rejected: first line must be COUNT",
                           absent=("Allocated",))
        self.assert_secure("05_grade_wrap.txt", EXIT_REJECTED, 0, "Rejected: grade must be 0..100",
                           absent=("Added",))

    def test_tc10_index_overread_uaf_and_leaks(self):
        """TC-10: out-of-bounds index, Heartbleed-style over-read, use-after-free and leaks."""
        self.assert_asan_error("vulnerable_asan", "06_index_out_of_bounds.txt",
                               "AddressSanitizer: SEGV", "buffer-overflow")
        # M2-L4-10: the over-read fixture now also runs against the vulnerable build. memcpy of
        # 500 bytes from a 2-byte text is reported by ASan; the exact kind (memcpy-param-overlap,
        # stack-buffer-overflow, ...) depends on the stack layout chosen by the compiler.
        self.assert_asan_error("vulnerable_asan", "07_over_read.txt",
                               "memcpy-param-overlap", "buffer-overflow", "SEGV")
        self.assert_asan_error("vulnerable_asan", "08_use_after_free.txt", "AddressSanitizer: heap-use-after-free")
        code, output = self.run_program("vulnerable_asan", "01_valid.txt")
        self.assertIn("LeakSanitizer: detected memory leaks", output)

        self.assert_secure("06_index_out_of_bounds.txt", EXIT_REJECTED, 1, "Rejected: SHOW index out of range",
                           absent=("Record 50000",))
        code, output = self.run_program("secure", "07_over_read.txt")   # nothing after "Hi" is printed
        self.assertNotIn("Hi", output.replace("Rejected", ""))
        self.assert_secure("07_over_read.txt", EXIT_REJECTED, 1, "Rejected: ECHO length larger than the text")
        self.assert_secure("08_use_after_free.txt", EXIT_REJECTED, 2, "Rejected: bad record line")
        self.assert_secure("01_valid.txt", EXIT_OK, 3, "0 lines rejected")   # LeakSanitizer silent = no leaks

    # ---- M2 additions -------------------------------------------------------------------
    def test_m2_c_clean_build_without_warnings(self):
        """M2-L4-01: the secure build is compiled from source with -Werror and prints no warning."""
        self.assertIn("parser_secure.c", self.build_output)
        self.assertNotIn("warning:", self.build_output)

    def test_m2_c16_c17_strict_record_fields(self):
        """M2-C16/C17: exactly three non-empty fields; an extra field is rejected (strtok_r accepted it)."""
        self.assert_secure("09_strict_record_fields.txt", EXIT_REJECTED, 1, "5 lines rejected",
                           "Added Layla Mostafa (STU0005)",
                           absent=("STU0001", "STU0002", "STU0004", "grade must be"))
        code, output = self.run_program("secure", "09_strict_record_fields.txt")
        self.assertEqual(output.count("Rejected: bad record line"), 5, output)

    def test_m2_c02_c07_string_and_line_boundaries(self):
        """M2-C02..C07: ID 7/8 bytes, name 31/32 bytes, line 63/64 bytes."""
        self.assert_secure("10_id_boundary.txt", EXIT_REJECTED, 1, "Added Seven byte id (STU1234)",
                           "Rejected: id or name too long")
        self.assert_secure("11_name_boundary.txt", EXIT_REJECTED, 1, "Added " + "N" * 31 + " (S1)",
                           "Rejected: id or name too long", absent=("N" * 32,))
        self.assert_secure("12_line_length_boundary.txt", EXIT_REJECTED, 1, "x" * 55 + "\n",
                           "Rejected: line longer than 63 characters", absent=("x" * 56,))

    def test_m2_c08_c13_count_and_grade_boundaries(self):
        """M2-C08..C13: COUNT 0/1/1000/1001/negative/huge and grades 0/90/100/101/negative."""
        for name in ("15_count_zero.txt", "16_count_1001.txt", "17_count_negative.txt", "18_count_huge.txt"):
            self.assert_secure(name, EXIT_FATAL, None, "Rejected: first line must be COUNT 1..1000",
                               absent=("Allocated",))
        self.assert_secure("19_count_one.txt", EXIT_OK, 1, "Allocated 41 bytes for 1 records")
        self.assert_secure("13_grade_boundary.txt", EXIT_REJECTED, 3, "Added Zero (S1) grade 10",
                           "Added Ninety (S2) grade 100", "Added Hundred (S3) grade 100", "4 lines rejected")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "count_1000.txt"
            lines = ["COUNT 1000"] + [f"S{i:04d}:Student {i}:{i % 101}" for i in range(1, 1001)]
            path.write_text("\n".join(lines + ["SHOW 999", "SHOW 1000", "STU9999:One too many:50"]) + "\n")
            self.assert_secure(path, EXIT_REJECTED, 1000, "Allocated 41000 bytes for 1000 records",
                               "Record 999: S1000", "Rejected: SHOW index out of range",
                               "Rejected: more records than COUNT")

    def test_m2_c14_c15_show_and_echo_boundaries(self):
        """M2-C14/C15: SHOW 0..stored-1 only; ECHO length up to the real text length only."""
        self.assert_secure("14_show_echo_boundary.txt", EXIT_REJECTED, 2, "Record 0: STU0001",
                           "Record 1: STU0002", "\nHello\n", "3 lines rejected", absent=("Record 2", "Record -1"))

    def test_m2_c18_c21_nul_bytes_errors_and_total_limit(self):
        """M2-C18..C21: NUL byte, missing file, read error and oversized input stop safely (exit 1)."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "nul.txt").write_bytes(b"COUNT 1\nSTU0001:Mo\x00na:80\n")
            self.assert_secure(tmp / "nul.txt", EXIT_FATAL, None, "Fatal: input contains a NUL byte",
                               absent=("Added",))
            self.assert_secure(tmp / "missing.txt", EXIT_FATAL, None, "open: No such file or directory")
            self.assert_secure(tmp, EXIT_FATAL, None, "Fatal: read error on the input file")  # directory
            (tmp / "max_lines.txt").write_text("COUNT 1\n" + "ECHO 1 x\n" * 4095)
            self.assert_secure(tmp / "max_lines.txt", EXIT_OK, 0)
            (tmp / "too_many_lines.txt").write_text("COUNT 1\n" + "ECHO 1 x\n" * 4096)
            self.assert_secure(tmp / "too_many_lines.txt", EXIT_FATAL, None, "Fatal: input larger than 4096 lines")
            (tmp / "too_many_bytes.txt").write_text("COUNT 1\n" + ("0" * 200 + "\n") * 2000)
            self.assert_secure(tmp / "too_many_bytes.txt", EXIT_FATAL, None, "Fatal: input larger than")

    def test_m2_c25_malformed_then_valid_input(self):
        """M2-C25: documented policy - bad lines are rejected and the following valid lines still count."""
        self.assert_secure("20_malformed_then_valid.txt", EXIT_REJECTED, 2,
                           "Record 1: STU0002 Karim Hassan 82", "2 lines rejected")
        self.assert_secure("21_crlf_line_endings.txt", EXIT_OK, 1, "Record 0: STU0001 Mona Adel 90")

    @unittest.skipUnless(shutil.which("valgrind") or REQUIRE_C_TESTS, "valgrind not installed")
    def test_m2_c24_valgrind_secure_parser(self):
        """M2-C24 / M2-L4-08: no memory error and no definite/indirect leak on success AND failure paths."""
        self.assertTrue(shutil.which("valgrind"), "valgrind is required")
        for name in ("01_valid.txt", "02_long_name.txt", "04_integer_overflow.txt",
                     "08_use_after_free.txt", "09_strict_record_fields.txt", "14_show_echo_boundary.txt"):
            with self.subTest(input=name):
                result = subprocess.run(
                    ["valgrind", "--leak-check=full", "--show-leak-kinds=all",
                     "--errors-for-leak-kinds=definite,indirect", "--error-exitcode=99",
                     str(C_DIR / "secure"), str(C_DIR / "inputs" / name)],
                    capture_output=True, text=True, timeout=60)
                self.assertNotEqual(result.returncode, 99, result.stderr)
                self.assertIn("ERROR SUMMARY: 0 errors", result.stderr)
                self.assertIn("All heap blocks were freed -- no leaks are possible", result.stderr)

    @tag("standalone_c_harness")
    def test_m2_c_test_runner_passes(self):
        """M2-L4-07: run_tests.sh returns 0 only if every secure assertion passed."""
        result = subprocess.run([str(C_DIR / "run_tests.sh")], capture_output=True, text=True, timeout=600)
        self.assertEqual(result.returncode, 0, result.stdout[-3000:])
        self.assertRegex(result.stdout, r"Summary: \d+ passed, 0 failed")
