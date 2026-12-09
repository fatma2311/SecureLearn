"""
Secure file upload and download (Lectures 4, 7 and 9).

store_upload() runs these checks IN ORDER. Any failure raises FileRejected and nothing is kept.

 1. Original filename: no folders, no "..", allow-listed characters      (L7 path traversal)
 2. Extension must be on the allow list                                   (L7)
 3. Declared size checked BEFORE reading                                  (L4/L9)
 4. Content copied in chunks into a private temp file made by mkstemp:
    random name, created with O_EXCL, permissions 600                     (L7 temp files, TOCTOU)
    - running byte total stops the copy past the limit                    (L9 bounded reading)
    - SHA-256 calculated while copying                                    (L9 integrity)
 5. Magic number (first bytes) must match the extension                   (L7 content validation)
 6. Content inspection: PDFs with active content and oversized images
    are rejected                                                          (L4 image limits, L9)
 7. Malware check: EICAR signature + ClamAV if installed                  (L9)
 8. The SAME temp file we checked is renamed (atomic os.replace) to a
    random UUID name inside the private storage folder                    (L7 naming, TOCTOU)

The file we validate is the exact file we keep: we never re-open the upload by its
original name after checking it, so it cannot be swapped between check and use (TOCTOU).
"""
import hashlib
import os
import re
import subprocess
import tempfile
import uuid
from pathlib import Path

from django.conf import settings
from PIL import Image

# extension -> list of accepted "magic numbers" (the first bytes of a real file of that type)
ALLOWED_TYPES = {
    ".pdf": [b"%PDF-"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
}
CONTENT_TYPES = {".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}

ORIGINAL_NAME_PATTERN = re.compile(r"^[\w\- ().]{1,100}$")       # display name only, never used on disk
STORED_NAME_PATTERN = re.compile(r"^[0-9a-f]{32}\.(pdf|png|jpg|jpeg)$")

MAX_IMAGE_SIDE = 4096                  # pixels (Lecture 4 image dimension example)
MAX_IMAGE_PIXELS = 4096 * 4096
# PDF features that can run code or launch programs when opened (Lecture 9)
PDF_ACTIVE_CONTENT = [b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/OpenAction"]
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


def private_folder(subfolder):
    """Private storage folder (created with permissions 700). subfolder is chosen by our code, not the user."""
    if subfolder not in ("materials", "submissions"):
        raise ValueError("Unknown storage folder")
    folder = Path(settings.PRIVATE_STORAGE_ROOT) / subfolder
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return folder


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


def copy_to_private_temp(uploaded_file, max_bytes):
    """
    Step 4: copy the upload into a new private temp file, chunk by chunk.
    Returns (temp_path, sha256_hex, size, first_bytes).
    """
    temp_dir = Path(settings.FILE_UPLOAD_TEMP_DIR)
    temp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    # mkstemp = random name + O_CREAT|O_EXCL + mode 600: it cannot follow a planted symlink.
    file_descriptor, temp_path = tempfile.mkstemp(dir=temp_dir, suffix=".part")
    sha256 = hashlib.sha256()
    total = 0
    first_bytes = b""
    try:
        with os.fdopen(file_descriptor, "wb") as temp_file:
            for chunk in uploaded_file.chunks(CHUNK_SIZE):
                total += len(chunk)
                if total > max_bytes:                         # stop before using more disk/memory
                    raise FileRejected("File is larger than the 10 MB limit.")
                if len(first_bytes) < 16:
                    first_bytes += chunk[: 16 - len(first_bytes)]
                sha256.update(chunk)
                temp_file.write(chunk)
    except Exception:
        os.remove(temp_path)
        raise
    return temp_path, sha256.hexdigest(), total, first_bytes


def check_magic_number(extension, first_bytes):
    """Step 5: the file must really be what its extension says."""
    if not any(first_bytes.startswith(magic) for magic in ALLOWED_TYPES[extension]):
        raise FileRejected("File content does not match its extension.")


def inspect_content(extension, temp_path):
    """Step 6: content inspection for PDFs and images."""
    if extension == ".pdf":
        with open(temp_path, "rb") as pdf_file:
            data = pdf_file.read()          # at most 10 MB, already enforced
        for marker in PDF_ACTIVE_CONTENT:
            if marker in data:
                raise FileRejected("PDF files with scripts, launch actions or embedded files are not allowed.")
    else:
        try:
            with Image.open(temp_path) as image:     # reads only the header, not the pixels
                width, height = image.size
                if not (1 <= width <= MAX_IMAGE_SIDE and 1 <= height <= MAX_IMAGE_SIDE):
                    raise FileRejected("Image dimensions are too large (maximum 4096 x 4096).")
                image.verify()                         # checks the file structure without decoding
        except FileRejected:
            raise
        except Image.DecompressionBombError:
            # Pillow refuses images with more than 2 x MAX_IMAGE_PIXELS before decoding them
            raise FileRejected("Image dimensions are too large (maximum 4096 x 4096).")
        except Exception:
            raise FileRejected("Image file is damaged or not a real image.")


def scan_for_malware(temp_path):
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
        result = subprocess.run(command, shell=False, capture_output=True,
                                timeout=settings.CLAMSCAN_TIMEOUT_SECONDS)   # L9: execution timeout
    except (subprocess.TimeoutExpired, OSError):
        raise FileRejected("The file could not be scanned. Please try again later.")
    if result.returncode == 1:                     # ClamAV: 1 = virus found
        raise FileRejected("The file was identified as malware and was rejected.", malware=True)
    if result.returncode != 0:                     # 2 = scanner error (e.g. no signature database)
        # fail closed: if the scanner breaks, we do not accept unscanned files
        raise FileRejected("The file could not be scanned. Please try again later.")


def store_upload(uploaded_file, subfolder):
    """
    Run all checks and save the file privately.
    Returns a dict with stored_name, original_name, content_type, size_bytes, sha256.
    """
    # Django already strips folders from uploaded names (basename); we check the name again
    # anyway, so this function is also safe if it is ever called with another source.
    original_name = uploaded_file.name or ""
    extension = check_original_name(original_name)

    if uploaded_file.size is None or uploaded_file.size > settings.MAX_UPLOAD_BYTES:
        raise FileRejected("File is larger than the 10 MB limit.")
    if uploaded_file.size == 0:
        raise FileRejected("The file is empty.")

    temp_path, sha256_hex, size, first_bytes = copy_to_private_temp(uploaded_file, settings.MAX_UPLOAD_BYTES)
    try:
        check_magic_number(extension, first_bytes)
        inspect_content(extension, temp_path)
        scan_for_malware(temp_path)

        stored_name = uuid.uuid4().hex + extension          # random name: no collisions, nothing to guess
        final_path = private_folder(subfolder) / stored_name
        os.chmod(temp_path, 0o600)                          # owner read/write only, never executable
        os.replace(temp_path, final_path)                   # atomic rename of the file we checked
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise

    return {
        "stored_name": stored_name,
        "original_name": original_name,
        "content_type": CONTENT_TYPES[extension],
        "size_bytes": size,
        "sha256": sha256_hex,
    }


def safe_private_path(subfolder, stored_name):
    """
    Build the full path of a stored file and prove it is inside the storage folder (Lecture 7).
    Even though stored_name comes from our database, we still:
      - check it against the strict UUID pattern (allow list), and
      - resolve the real path (follows symlinks, removes "..") and check it stays inside the base folder.
    """
    if not STORED_NAME_PATTERN.fullmatch(stored_name):
        raise FileNotFoundError("Invalid stored file name")
    base = os.path.realpath(private_folder(subfolder))
    full_path = os.path.realpath(os.path.join(base, stored_name))
    if os.path.commonpath([base, full_path]) != base:
        raise FileNotFoundError("Path is outside the storage folder")
    return full_path


def read_verified(subfolder, stored_name, expected_sha256):
    """
    Read a stored file and check its SHA-256 (Lecture 9 integrity verification).
    The file is read once into memory (max 10 MB) and the SAME bytes are hashed and sent,
    so the file cannot change between the check and the download.
    """
    full_path = safe_private_path(subfolder, stored_name)
    with open(full_path, "rb") as stored_file:
        data = stored_file.read(settings.MAX_UPLOAD_BYTES + 1)
    if len(data) > settings.MAX_UPLOAD_BYTES or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise IntegrityFailure(stored_name)
    return data


def delete_stored(subfolder, stored_name):
    """Delete a stored file (used when a material/submission is deleted or replaced)."""
    try:
        os.remove(safe_private_path(subfolder, stored_name))
    except FileNotFoundError:
        pass
