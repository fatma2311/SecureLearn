"""
Secure file upload and download (Lectures 4, 7 and 9).

store_upload() runs these checks IN ORDER. Any failure raises FileRejected and nothing is kept.

 1. Original filename: no folders, no "..", allow-listed characters      (L7 path traversal)
 2. Extension must be on the allow list                                   (L7)
 3. Declared size checked BEFORE reading                                  (L4/L9)
 4. Copy bounded chunks to an exclusively created private file and calculate SHA-256.
 5. Check content magic, inspect the file, and scan the same inode for malware.
 6. Publish that inode under a new name without overwriting an existing file.
"""
import errno
import hashlib
import logging
import os
import re
import secrets
import struct
import subprocess
import uuid
import zlib
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass

from django.conf import settings
from django.db import transaction
from PIL import Image

from security.pdf_validation import PdfResult, inspect_pdf
from security.private_storage import (
    FINAL_STORAGE_FOLDERS, STORED_NAME_PATTERN, UnsafeStorage, fd_path, is_private_file, open_private_file,
    private_storage_lock, storage_directory, unlink_file, verify_current_directory,
)

logger = logging.getLogger(__name__)

# extension -> list of accepted "magic numbers" (the first bytes of a real file of that type)
ALLOWED_TYPES = {
    ".pdf": [b"%PDF-"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
}
CONTENT_TYPES = {".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}

ORIGINAL_NAME_PATTERN = re.compile(r"^[\w\- ().]{1,100}$")       # display name only, never used on disk

MAX_IMAGE_SIDE = 4096                  # pixels (Lecture 4 image dimension example)
MAX_IMAGE_PIXELS = 4096 * 4096
MAX_IMAGE_RASTER_BYTES = 32 * 1024 * 1024
# Pillow uses four-byte storage for RGB and LA, even though they have fewer bands.
IMAGE_MODE_BYTES = {"1": 1, "L": 1, "P": 1, "I;16": 2, "I": 4,
                    "LA": 4, "RGB": 4, "RGBA": 4, "CMYK": 4}
IMAGE_END_MARKERS = {
    "PNG": bytes.fromhex("0000000049454e44ae426082"),
    "JPEG": bytes.fromhex("ffd9"),
}
# The EICAR test string: a harmless file that every antivirus treats as a virus, used for testing.
EICAR_SIGNATURE = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
CHUNK_SIZE = 64 * 1024

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS   # Pillow raises an error for "decompression bomb" images


class FileRejected(Exception):
    """The upload failed a check. str(error) is a safe message to show the user."""

    def __init__(self, message, malware=False):
        super().__init__(message)
        self.malware = malware


class IntegrityFailure(Exception):
    """A stored file no longer matches the SHA-256 recorded at upload time."""


def check_original_name(original_name):
    """Step 1 + 2: reject paths and odd names; return the lower-case extension."""
    if "/" in original_name or "\\" in original_name or ".." in original_name:
        raise FileRejected("File names may not contain folders or '..'.")
    if not ORIGINAL_NAME_PATTERN.fullmatch(original_name):
        raise FileRejected("File name contains characters that are not allowed.")
    extension = os.path.splitext(original_name)[1].lower()
    if extension not in ALLOWED_TYPES:
        raise FileRejected("Only PDF, PNG and JPG files are allowed.")
    return extension


def copy_upload(uploaded_file, temp_file):
    sha256 = hashlib.sha256()
    total = 0
    first_bytes = b""
    for chunk in uploaded_file.chunks(CHUNK_SIZE):
        total += len(chunk)
        if total > settings.MAX_UPLOAD_BYTES:
            raise FileRejected("File is larger than the 10 MB limit.")
        if len(first_bytes) < 16:
            first_bytes += chunk[:16 - len(first_bytes)]
        sha256.update(chunk)
        temp_file.write(chunk)
    return sha256.hexdigest(), total, first_bytes


def check_magic_number(extension, first_bytes):
    """Step 5: the file must really be what its extension says."""
    if not any(first_bytes.startswith(magic) for magic in ALLOWED_TYPES[extension]):
        raise FileRejected("File content does not match its extension.")


def inspect_content(extension, temp_path, *, pass_fds=()):
    """Step 6: content inspection for PDFs and images."""
    if extension == ".pdf":
        result = inspect_pdf(temp_path, pass_fds=pass_fds)
        if result == PdfResult.ACTIVE_CONTENT:
            raise FileRejected("PDF files with scripts, launch actions or embedded files are not allowed.")
        if result == PdfResult.ENCRYPTED:
            raise FileRejected("Encrypted PDF files are not allowed.")
        if result == PdfResult.INVALID:
            raise FileRejected("PDF file is malformed, incomplete or exceeds validation limits.")
        if result == PdfResult.UNAVAILABLE:
            raise FileRejected("PDF validation could not be completed. Please try another document.")
        return

    image_format = "PNG" if extension == ".png" else "JPEG"
    try:
        with Image.open(temp_path, formats=[image_format]) as image:
            check_image_raster(image, image_format)
            image.verify()

        # Some Pillow plugins accept a missing or damaged terminal marker.
        marker = IMAGE_END_MARKERS[image_format]
        with open(temp_path, "rb") as image_file:
            image_file.seek(-len(marker), os.SEEK_END)
            if image_file.read() != marker:
                raise FileRejected("Image file is damaged or incomplete.")

        if image_format == "PNG":
            check_png_image_data(temp_path)

        # verify() invalidates the first object and does not decode its raster.
        with Image.open(temp_path, formats=[image_format]) as image:
            check_image_raster(image, image_format)
            image.load()
    except Image.DecompressionBombError:
        raise FileRejected("Image dimensions are too large (maximum 4096 x 4096).") from None
    except (OSError, SyntaxError, ValueError, EOFError, struct.error, zlib.error):
        raise FileRejected("Image file is damaged or incomplete.") from None


def check_image_raster(image, image_format):
    if image.format != image_format:
        raise FileRejected("Image format does not match its extension.")
    width, height = image.size
    pixels = width * height
    if not (1 <= width <= MAX_IMAGE_SIDE and 1 <= height <= MAX_IMAGE_SIDE and pixels <= MAX_IMAGE_PIXELS):
        raise FileRejected("Image dimensions are too large (maximum 4096 x 4096).")
    if getattr(image, "n_frames", 1) != 1 or image.get_format_mimetype() == "image/apng":
        raise FileRejected("Only single-frame PNG and JPEG images are allowed.")
    bytes_per_pixel = IMAGE_MODE_BYTES.get(image.mode)
    if bytes_per_pixel is None:
        raise FileRejected("Image pixel format is not supported.")
    if pixels * bytes_per_pixel > MAX_IMAGE_RASTER_BYTES:
        raise FileRejected("Decoded image exceeds the 32 MiB raster limit.")


def _png_scanline_bytes(header):
    width, height, depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", header)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in channels or interlace not in (0, 1):
        raise ValueError("Invalid PNG header")

    # Adam7 describes seven subimages by their origin and horizontal/vertical stride.
    passes = ((0, 0, 1, 1),) if interlace == 0 else (
        (0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
        (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2),
    )
    bits_per_pixel = depth * channels[color_type]
    total = 0
    for x, y, x_step, y_step in passes:
        if width > x and height > y:
            columns = (width - x + x_step - 1) // x_step
            rows = (height - y + y_step - 1) // y_step
            total += rows * (1 + (columns * bits_per_pixel + 7) // 8)
    return total


def check_png_image_data(temp_path):
    """Check the full zlib stream without retaining the inflated scanlines."""
    decoder = zlib.decompressobj()
    with open(temp_path, "rb") as png:
        # Pillow has already checked the PNG header and chunk CRCs.
        png.seek(8)
        if png.read(8) != b"\x00\x00\x00\x0dIHDR":
            raise ValueError("Invalid PNG header")
        remaining = _png_scanline_bytes(png.read(13))
        png.seek(4, os.SEEK_CUR)  # IHDR CRC

        seen_data = False
        data_ended = False
        padded_data_chunk = False
        while True:
            size, kind = struct.unpack(">I4s", png.read(8))
            if kind == b"IEND":
                if (size != 0 or not decoder.eof or remaining
                        or png.read(4) != IMAGE_END_MARKERS["PNG"][-4:] or png.read(1)):
                    raise ValueError("Invalid PNG image data")
                return
            if kind != b"IDAT":
                data_ended = seen_data
                png.seek(size + 4, os.SEEK_CUR)
                continue
            if data_ended or padded_data_chunk:
                raise ValueError("Invalid PNG image data order")
            seen_data = True
            while size:
                block = png.read(min(size, CHUNK_SIZE))
                if not block:
                    raise ValueError("Incomplete PNG image data")
                size -= len(block)
                while True:
                    limit = min(CHUNK_SIZE, remaining + 1)
                    output = decoder.decompress(block, limit)
                    remaining -= len(output)
                    if remaining < 0:
                        raise ValueError("Too many PNG scanline bytes")
                    if decoder.unused_data:
                        # PNG permits unused padding at the end of the final IDAT.
                        padded_data_chunk = True
                        png.seek(size, os.SEEK_CUR)
                        size = 0
                        break
                    block = decoder.unconsumed_tail
                    if not block and (decoder.eof or len(output) < limit):
                        break
            png.seek(4, os.SEEK_CUR)  # IDAT CRC


def scan_for_malware(temp_path, *, pass_fds=()):
    """
    Step 7 (Lecture 9).
      - If ClamAV is configured (CLAMSCAN_PATH), the file is scanned by ClamAV.
      - Otherwise a simple built-in signature check looks for the EICAR test string,
        so the protection can still be demonstrated on a machine without ClamAV.
    Lecture 8 (OS command injection): the command is a LIST of arguments, shell=False,
    and the only variable part is OUR random temp path - never the user's filename.
    """
    if not settings.CLAMSCAN_PATH:
        with open(temp_path, "rb") as scanned_file:
            if EICAR_SIGNATURE in scanned_file.read():
                raise FileRejected("The file was identified as malware and was rejected.", malware=True)
        return

    command = [settings.CLAMSCAN_PATH, "--no-summary", "--infected"]
    if settings.CLAMSCAN_DATABASE:
        command.append("--database=" + settings.CLAMSCAN_DATABASE)
    command.append(temp_path)
    try:
        result = subprocess.run(command, shell=False, capture_output=True, pass_fds=pass_fds,
                                timeout=settings.CLAMSCAN_TIMEOUT_SECONDS)   # L9: execution timeout
    except (subprocess.TimeoutExpired, OSError):
        raise FileRejected("The file could not be scanned. Please try again later.")
    if result.returncode == 1:                     # ClamAV: 1 = virus found
        raise FileRejected("The file was identified as malware and was rejected.", malware=True)
    if result.returncode != 0:                     # 2 = scanner error (e.g. no signature database)
        # fail closed: if the scanner breaks, we do not accept unscanned files
        raise FileRejected("The file could not be scanned. Please try again later.")


def _cleanup_file(directory, name, expected, *, links=1):
    try:
        unlink_file(directory, name, expected=expected, links=links)
    except OSError:
        logger.warning("Could not clean up private upload; reconciliation is required.")


@dataclass
class StagedUpload:
    directory: int
    name: str
    source_fd: int
    subfolder: str
    metadata: dict
    stack: ExitStack
    final_directory: int | None = None

    def promote(self):
        if self.final_directory is not None:
            raise RuntimeError("Upload is already promoted.")
        verify_current_directory("tmp", self.directory)
        final = self.stack.enter_context(storage_directory(self.subfolder, create=True))
        verify_current_directory(self.subfolder, final)
        name = self.metadata["stored_name"]
        source = os.fstat(self.source_fd)
        if not is_private_file(source):
            raise UnsafeStorage("Staged upload no longer has safe file metadata.")
        # linkat follows the proc descriptor to the exact validated inode. It also
        # atomically refuses an existing name, including links and special files.
        try:
            os.link(fd_path(self.source_fd), name, dst_dir_fd=final, follow_symlinks=True)
        except OSError as error:
            if error.errno in (errno.EXDEV, errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM):
                raise UnsafeStorage(
                    "Cannot publish the validated inode. Use a Linux storage filesystem that supports "
                    "hard links through /proc/self/fd, with staging and final directories on the same filesystem."
                ) from error
            raise
        try:
            unlink_file(self.directory, self.name, expected=source, links=2)
            if not is_private_file(os.fstat(self.source_fd)):
                raise UnsafeStorage("Promoted upload does not have safe file metadata.")
            verify_current_directory(self.subfolder, final)
        except BaseException:
            _cleanup_file(final, name, source, links=os.fstat(self.source_fd).st_nlink)
            raise
        self.final_directory = final
        return self.metadata

    def discard_promoted(self):
        if self.final_directory is not None:
            _cleanup_file(self.final_directory, self.metadata["stored_name"], os.fstat(self.source_fd))


@contextmanager
def staged_upload(uploaded_file, subfolder):
    """Keep an owned staging inode open through validation, publication and rollback."""
    if subfolder not in FINAL_STORAGE_FOLDERS:
        raise ValueError("Unknown private storage destination")
    original_name = uploaded_file.name or ""
    extension = check_original_name(original_name)

    if uploaded_file.size is None or uploaded_file.size > settings.MAX_UPLOAD_BYTES:
        raise FileRejected("File is larger than the 10 MB limit.")
    if uploaded_file.size == 0:
        raise FileRejected("The file is empty.")

    with ExitStack() as stack:
        directory = stack.enter_context(storage_directory("tmp", create=True))
        name = "tmp" + secrets.token_hex(16) + ".part"
        fd = open_private_file(directory, name, os.O_WRONLY | os.O_EXCL, create=True)
        source = os.fstat(fd)
        stack.callback(_cleanup_file, directory, name, source)
        with os.fdopen(fd, "wb") as temp_file:
            sha256_hex, size, first_bytes = copy_upload(uploaded_file, temp_file)
            temp_file.flush()
            read_fd = open_private_file(directory, name, os.O_RDONLY)
            stack.callback(os.close, read_fd)
            if not os.path.samestat(source, os.fstat(read_fd)):
                raise UnsafeStorage("The staged upload was replaced before validation.")

        check_magic_number(extension, first_bytes)
        inspect_content(extension, fd_path(read_fd), pass_fds=(read_fd,))
        scan_for_malware(fd_path(read_fd), pass_fds=(read_fd,))

        yield StagedUpload(directory, name, read_fd, subfolder, {
            "stored_name": uuid.uuid4().hex + extension,
            "original_name": original_name,
            "content_type": CONTENT_TYPES[extension],
            "size_bytes": size,
            "sha256": sha256_hex,
        }, stack)


def store_upload(uploaded_file, subfolder):
    """Run all checks, publish privately, and return the existing metadata dict."""
    with private_storage_lock(), staged_upload(uploaded_file, subfolder) as staged:
        return staged.promote()


@contextmanager
def file_write(staged=None):
    """Own the outer transaction so rollback cleanup cannot race a later commit."""
    reached_commit = False
    try:
        with transaction.atomic(durable=True):
            yield
            reached_commit = not transaction.get_rollback()
    except BaseException as error:
        sqlstate = getattr(error.__cause__, "sqlstate", "") or ""
        # A connection failure during COMMIT can leave the outcome unknown.
        # Only delete a promoted file if PostgreSQL explicitly rejected the commit.
        known_rollback = not reached_commit or sqlstate.startswith("23") or sqlstate in {"40001", "40P01"}
        if staged is not None and known_rollback:
            staged.discard_promoted()
        raise
    if staged is not None and not reached_commit:
        staged.discard_promoted()


def delete_files_on_commit(references):
    """Schedule cleanup only after the rows no longer reference these names."""
    references = tuple(references)

    def cleanup():
        for subfolder, name in references:
            try:
                delete_stored(subfolder, name)
            except Exception:
                logger.warning("Could not remove a retired private file; reconciliation is required.")

    transaction.on_commit(cleanup, robust=True)


def read_verified(subfolder, stored_name, expected_sha256):
    """Hash and return the same bounded bytes from a verified regular file."""
    if not STORED_NAME_PATTERN.fullmatch(stored_name):
        raise FileNotFoundError("Invalid stored file name")
    if subfolder not in FINAL_STORAGE_FOLDERS:
        raise ValueError("Unknown private storage destination")
    with storage_directory(subfolder) as directory:
        fd = open_private_file(directory, stored_name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stored_file:
            data = stored_file.read(settings.MAX_UPLOAD_BYTES + 1)
    if len(data) > settings.MAX_UPLOAD_BYTES or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise IntegrityFailure(stored_name)
    return data


def delete_stored(subfolder, stored_name):
    """Delete only an owned regular file in the verified private directory."""
    if not STORED_NAME_PATTERN.fullmatch(stored_name):
        return
    if subfolder not in FINAL_STORAGE_FOLDERS:
        raise ValueError("Unknown private storage destination")
    try:
        with storage_directory(subfolder) as directory:
            unlink_file(directory, stored_name)
    except FileNotFoundError:
        pass
