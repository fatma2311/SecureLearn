"""M3-07 regressions for bounded still-image validation."""
import struct
import zlib
from io import BytesIO
from unittest.mock import patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from PIL import Image, PngImagePlugin

from courses.models import Material
from security.files import FileRejected, store_upload

from .base import SecureLearnTestCase
from .test_l4_memory_safety import png_with_size


def image_bytes(format, size=(16, 16), mode="RGB", **options):
    with Image.new(mode, size) as image, BytesIO() as output:
        image.save(output, format=format, **options)
        return output.getvalue()


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


class FileContentValidationTests(SecureLearnTestCase):
    def upload(self, filename, data):
        return SimpleUploadedFile(filename, data, content_type="application/octet-stream")

    def test_still_png_and_jpeg_use_validated_mime(self):
        for filename, format in (("still.png", "PNG"), ("still.jpg", "JPEG"), ("still.jpeg", "JPEG")):
            with self.subTest(filename=filename):
                stored = store_upload(self.upload(filename, image_bytes(format)), "materials")
                self.assertEqual(stored["content_type"], "image/" + format.lower())
        with self.assertRaisesMessage(FileRejected, "does not match"):
            store_upload(self.upload("wrong.jpg", image_bytes("PNG")), "materials")

    def test_truncated_and_corrupt_images_leave_no_material_or_staged_file(self):
        png, jpg = image_bytes("PNG"), image_bytes("JPEG")
        corrupt_png = bytearray(png)
        corrupt_png[png.index(b"IDAT") + 4] ^= 1
        self.login_as(self.sara)
        for filename, data in (
            ("short.png", png[:-12]), ("corrupt.png", bytes(corrupt_png)),
            ("incomplete-raster.png", png_with_size(64, 64)), ("short.jpg", jpg[:-8]),
        ):
            with self.subTest(filename=filename):
                response = self.client.post(reverse("courses:material_upload", args=[self.css404.pk]), {
                    "title": "Invalid raster", "file": self.upload(filename, data),
                })
                self.assertEqual(response.status_code, 200)
                self.assertIn("file", response.context["form"].errors)
        self.assertFalse(Material.objects.filter(title="Invalid raster").exists())
        self.assertEqual(self.events("upload_rejected").count(), 4)

    def test_png_checks_complete_zlib_stream_and_exact_scanline_length(self):
        png = image_bytes("PNG")
        start = png.index(b"IDAT") - 4
        size = struct.unpack(">I", png[start:start + 4])[0]
        end = start + size + 12
        compressed = png[start + 8:end - 4]
        scanlines = zlib.decompress(compressed)
        self.login_as(self.sara)
        final_files = set((settings.PRIVATE_STORAGE_ROOT / "materials").iterdir())
        for name, payload in (
            ("missing-zlib-trailer", compressed[:-4]),
            ("bad-zlib-checksum", compressed[:-1] + bytes([compressed[-1] ^ 1])),
            ("short-scanlines", zlib.compress(scanlines[:-1])),
            ("extra-scanlines", zlib.compress(scanlines + b"\x00")),
        ):
            with self.subTest(name=name):
                # Valid IDAT chunk CRC and IEND, even for an incomplete zlib stream.
                data = png[:start] + png_chunk(b"IDAT", payload) + png[end:]
                response = self.client.post(reverse("courses:material_upload", args=[self.css404.pk]), {
                    "title": "Invalid PNG stream", "file": self.upload(name + ".png", data),
                })
                self.assertEqual(response.status_code, 200)
                self.assertIn("Image file is damaged or incomplete.", response.context["form"].errors["file"])
        self.assertFalse(Material.objects.filter(title="Invalid PNG stream").exists())
        self.assertEqual(set((settings.PRIVATE_STORAGE_ROOT / "materials").iterdir()), final_files)
        self.assertFalse(list(settings.FILE_UPLOAD_TEMP_DIR.glob("*.part")))
        self.assertEqual(self.events("upload_rejected").count(), 4)

    def test_interlaced_png_accepts_split_idat_and_final_chunk_padding(self):
        # A 3x3, 1-bit grayscale Adam7 PNG has six scanlines across its nonempty passes.
        header = struct.pack(">IIBBBBB", 3, 3, 1, 0, 0, 0, 1)
        compressed = zlib.compress(b"\x00" * 12)
        data = (
            b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", header)
            + png_chunk(b"IDAT", compressed[:-2])
            + png_chunk(b"IDAT", compressed[-2:] + b"\x00\x00")
            + png_chunk(b"IEND", b"")
        )
        self.assertEqual(store_upload(self.upload("interlaced.png", data), "materials")["content_type"], "image/png")

    def test_animated_png_is_rejected(self):
        with Image.new("RGB", (8, 8), "blue") as frame:
            data = image_bytes("PNG", size=(8, 8), save_all=True, append_images=[frame])
        with self.assertRaisesMessage(FileRejected, "single-frame"):
            store_upload(self.upload("animated.png", data), "materials")

    def test_raster_budget_is_inclusive_and_rejects_oversize_before_decode(self):
        at_limit = image_bytes("PNG", size=(4096, 2048))
        self.assertEqual(store_upload(self.upload("limit.png", at_limit), "materials")["content_type"], "image/png")
        with patch.object(PngImagePlugin.PngImageFile, "load", side_effect=AssertionError("decoded oversized raster")):
            with self.assertRaisesMessage(FileRejected, "32 MiB"):
                store_upload(self.upload("above.png", png_with_size(4096, 2049)), "materials")

    def test_grayscale_uses_its_smaller_raster_budget(self):
        data = image_bytes("PNG", size=(4096, 4096), mode="L")
        self.assertEqual(store_upload(self.upload("gray.png", data), "materials")["content_type"], "image/png")
