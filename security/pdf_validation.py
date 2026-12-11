"""Read-only PDF inspection in a separately limited Linux worker."""

import logging
import os
import signal
import subprocess
import sys
from enum import IntEnum
from io import BytesIO
from pathlib import Path

logger = logging.getLogger(__name__)

PDF_ACTIVE_CONTENT = ("/JavaScript", "/JS", "/Launch", "/EmbeddedFile", "/OpenAction")
PDF_WHITESPACE = b"\x00\x09\x0a\x0c\x0d\x20"
WORKER_MEMORY_BYTES = 256 * 1024 * 1024
WORKER_CPU_SECONDS = 2
WORKER_TIMEOUT_SECONDS = 5
MAX_PDF_OBJECTS = 50_000
MAX_PDF_TREE_ENTRIES = 5_000
MAX_DECODED_STREAM_BYTES = 32 * 1024 * 1024


class PdfResult(IntEnum):
    VALID = 0
    INVALID = 10
    ENCRYPTED = 11
    ACTIVE_CONTENT = 12
    UNAVAILABLE = 13


def inspect_pdf(path, *, pass_fds=()):
    try:
        result = subprocess.run(
            [sys.executable, "-IB", str(Path(__file__).resolve()), os.path.abspath(path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={}, pass_fds=pass_fds, timeout=WORKER_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired:
        # subprocess.run kills and reaps the timed-out child before raising.
        return PdfResult.INVALID
    except OSError:
        logger.error("Could not start the PDF validation worker.")
        return PdfResult.UNAVAILABLE

    if result.returncode == -signal.SIGXCPU:
        return PdfResult.INVALID
    try:
        status = PdfResult(result.returncode)
    except ValueError:
        status = PdfResult.UNAVAILABLE
    if status == PdfResult.UNAVAILABLE:
        logger.error("PDF validation worker failed with exit status %s.", result.returncode)
    return status


class _ParserWarnings(logging.Handler):
    """Fail strict validation when pypdf otherwise accepts a repaired structure."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.seen = False

    def emit(self, record):
        self.seen = True


def _inspect_objects(trailer):
    from pypdf.errors import PdfReadError
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject

    pending = [trailer]
    visited = set()
    inspected = 0
    while pending:
        obj = pending.pop()
        inspected += 1
        if inspected > MAX_PDF_OBJECTS:
            raise PdfReadError("PDF object limit exceeded")

        if isinstance(obj, IndirectObject):
            if obj in visited:
                continue
            visited.add(obj)
            resolved = obj.get_object()
            if resolved is None:
                raise PdfReadError("Unresolved PDF reference")
            pending.append(resolved)
        elif isinstance(obj, DictionaryObject):
            if any(name in obj for name in PDF_ACTIVE_CONTENT):
                return PdfResult.ACTIVE_CONTENT
            pending.extend(obj.values())
        elif isinstance(obj, ArrayObject):
            pending.extend(obj)
        elif isinstance(obj, NameObject) and obj in PDF_ACTIVE_CONTENT:
            return PdfResult.ACTIVE_CONTENT
    return PdfResult.VALID


def _validate_document(path):
    import re

    from pypdf import PdfReader, apply_configuration
    from pypdf.errors import DependencyError, PdfReadError
    from pypdf.generic import DictionaryObject, NumberObject

    warnings = _ParserWarnings()
    logging.getLogger("pypdf").addHandler(warnings)
    try:
        with open(path, "rb") as source:
            data = source.read()  # Upload staging enforces the input byte limit first.
        if any(name.encode("ascii") in data for name in PDF_ACTIVE_CONTENT):
            return PdfResult.ACTIVE_CONTENT
        if not re.match(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]", data):
            return PdfResult.INVALID
        if not data.rstrip(PDF_WHITESPACE).endswith(b"%%EOF"):
            return PdfResult.INVALID
        with apply_configuration(
            page_tree_maximum_entries=MAX_PDF_TREE_ENTRIES,
            page_tree_maximum_page_entries=MAX_PDF_TREE_ENTRIES,
            maximum_declared_stream_length=MAX_DECODED_STREAM_BYTES,
            array_based_stream_maximum_output_length=MAX_DECODED_STREAM_BYTES,
            zlib_maximum_output_length=MAX_DECODED_STREAM_BYTES,
            zlib_maximum_recovery_input_length=0,
            jbig2dec_binary=None,
        ):
            reader = PdfReader(
                # Parse the bytes already read, so malformed seeks cannot raise filesystem I/O errors.
                BytesIO(data), strict=True, root_object_recovery_limit=0,
                xref_stream_maximum_entries=MAX_PDF_OBJECTS, xref_rebuild_maximum_entries=0,
            )
            if reader.is_encrypted:
                return PdfResult.ENCRYPTED
            root = reader.trailer["/Root"]
            if not isinstance(root, DictionaryObject) or root.get("/Type") != "/Catalog":
                return PdfResult.INVALID
            page_tree = root["/Pages"]
            if not isinstance(page_tree, DictionaryObject) or page_tree.get("/Type") != "/Pages":
                return PdfResult.INVALID
            page_count = page_tree.get("/Count")
            if not isinstance(page_count, NumberObject) or not 1 <= page_count <= MAX_PDF_TREE_ENTRIES:
                return PdfResult.INVALID
            status = _inspect_objects(reader.trailer)
            if status != PdfResult.VALID:
                return status

            actual_pages = 0
            for page in reader.pages:
                if page.get("/Type") != "/Page":
                    return PdfResult.INVALID
                contents = page.get_contents()
                if contents is not None:
                    # Force parsing of PDF operators and operands in page streams.
                    _ = contents.operations
                actual_pages += 1
            if actual_pages != page_count or warnings.seen:
                return PdfResult.INVALID
    except DependencyError:
        # An optional decoder unavailable for this document is an unsupported input.
        return PdfResult.INVALID
    except (PdfReadError, KeyError, TypeError, ValueError, EOFError, OverflowError, RecursionError, MemoryError):
        return PdfResult.INVALID
    finally:
        logging.getLogger("pypdf").removeHandler(warnings)
    return PdfResult.VALID


def _worker(path):
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (WORKER_MEMORY_BYTES, WORKER_MEMORY_BYTES))
        resource.setrlimit(resource.RLIMIT_CPU, (WORKER_CPU_SECONDS, WORKER_CPU_SECONDS + 1))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return _validate_document(path)
    except (ImportError, OSError, ValueError):
        return PdfResult.UNAVAILABLE


if __name__ == "__main__":
    raise SystemExit(_worker(sys.argv[1]))
