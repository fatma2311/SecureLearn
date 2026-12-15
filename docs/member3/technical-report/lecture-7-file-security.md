# Lecture 7 — Secure file handling and OS security

## File content validation (M3-07)

The baseline already checked upload size, extension, magic bytes, and selected PDF markers. A matching signature supplied weak evidence of a complete document, and Pillow verification did not fully decode images. SecureLearn retains the existing filename and size controls, then verifies the actual content before storing a MIME type determined from the accepted format. [Upload pipeline](../../../security/files.py)

- **Images.** `inspect_content()` accepts single-frame PNG and JPEG. It checks the detected format and raster bounds, calls Pillow verification, checks terminal markers, and reopens the file for a full decode. The 4,096-pixel side and pixel count guards are paired with a mode-aware 32 MiB decoded raster budget. PNG additionally checks that the compressed stream is complete and produces the expected scanline budget. This covers incomplete compressed data that a plausible-looking file ending could otherwise conceal. The budget covers the raster estimate. Decoder overhead and concurrent decodes require a separate deployment budget. [Image implementation](../../../security/files.py) · [Image regressions](../../../tests/test_file_content_validation.py)
- **PDF.** The hash-locked dependency is `pypdf==7.3.1`. `inspect_pdf()` runs a separate worker that invokes `PdfReader` in strict mode, disables selected recovery paths, and checks the catalog, page tree, referenced objects, and page content. The policy rejects encrypted PDFs, malformed or incomplete structures, and specified active-content entries such as scripts, launch actions, or embedded files. The worker limits address space to 256 MiB, sets a two-second soft CPU limit with a three-second hard limit, and has a five-second parent deadline. It also caps cross-reference or object traversal, page-tree work, and decoded streams. Parser unavailability and malformed content follow separate classifications, and both stop acceptance. [PDF worker](../../../security/pdf_validation.py) · [Dependency lock](../../../requirements.txt) · [PDF regressions](../../../tests/test_pdf_validation.py)

Regression evidence covers valid inputs, corruption or truncation, resource boundaries, encryption, parser errors, and timeouts. The retained benign antivirus tests use compatible fixtures. Structural checks and scanner outcomes cannot establish that every viewer will interpret an accepted document safely. [Existing file and resource tests](../../../tests/test_l9_resources.py)

`staged_upload()` inspects and scans the same open file descriptor before promotion.

```python
check_magic_number(extension, first_bytes)
inspect_content(extension, fd_path(read_fd), pass_fds=(read_fd,))
scan_for_malware(fd_path(read_fd), pass_fds=(read_fd,))
```

## Antivirus configuration (M3-06)

The baseline permitted a local demonstration signature check when ClamAV was absent. Applying that assumption in production would create a weaker inspection path with little operator visibility. `scanner_command()` distinguishes explicit demo and production configurations. Demo uses its benign-signature workflow. Production requires an absolute executable path and an explicitly configured FreshClam directory containing readable official main and daily signatures. The scanner checks freshness, uses official signatures, and limits scan size and wall time. The system check performs a benign health probe. Scanner failure, unhealthy signatures, timeout, or an unclean or unexpected scan result block uploads. [Scanner](../../../security/malware.py) · [System checks](../../../security/checks.py) · [Scanner tests](../../../tests/test_malware_scanner.py)

Production verification still requires an operator to provision and update official data and measure scan duration and peak memory under realistic concurrency. The benign fixture verifies a controlled rejection path. Malware detection coverage was outside that test.

## Private storage and OS controls (M3-14)

Path-string checks alone cannot pin a directory or file across verification and use. The storage layer verifies directory ownership and permissions as it opens each path component, protects against public static/media overlap, and requires service-owned `0700` private directories. `open_private_file()` uses descriptor-relative, no-follow operations, exclusive creation, and inode checks. Existing regular private files must be service-owned with mode `0600` and the expected link count. The read path pins an inode through a Linux file descriptor before opening it for data access. Deletion and reconciliation verify identities where available, and file promotion retains exclusive name reservation and checks for directory replacement. Unsafe existing paths fail closed with operator guidance. [Private storage](../../../security/private_storage.py) · [Startup checks](../../../security/checks.py) · [Storage regressions](../../../tests/test_private_storage_safety.py)

Tests cover symlinks, unsafe permissions, deterministic path replacement, lifecycle cleanup, and reconciliation. WSL uses its Linux filesystem. Production must support the same descriptor and locking semantics and prevent uncoordinated processes from writing to the private directories. Concurrent writers with the same service identity are outside the protection provided by directory modes alone. [Deployment guidance](../../../README.txt)

## File access and integrity (M3-15)

The earlier file views applied inconsistent checks for course publication, current access, and historical student work. The revised policy authorizes before file I/O. Authenticated requests for missing records or records outside the caller's access receive HTTP 404. Denials for present records are still audited internally. Anonymous requests remain subject to authentication, and inactive accounts cannot use an otherwise valid role or ownership relationship. [Material view](../../../courses/views.py) · [Submission view](../../../assignments/views.py) · [Access tests](../../../tests/test_file_access_policy.py)

| Active role | Material downloads | Submission downloads |
|---|---|---|
| Student | Published course with current enrollment | Own retained work, including after unenrollment or unpublishing |
| Instructor | Courses they manage | Courses they manage |
| Administrator | All courses | All courses |

`read_verified()` checks a bounded buffer against the saved SHA-256 digest and returns the same bytes. Downloads use attachment headers. Storage errors and integrity failures for an authorized record are handled separately from record-level access denials. The policy preserves historical access only while the relevant record and file still exist. A read already in progress may overlap revocation or retirement of an earlier file revision. [Reader](../../../security/files.py) · [Download response helper](../../../security/helpers.py) · [File handling tests](../../../tests/test_l7_file_handling.py)

## Transactional file lifecycle (M3-03)

An upload promoted before a failed database write can leave an orphan. Deleting an old file before commit can leave a surviving database reference without a file. SecureLearn validates and scans the staged upload ahead of the database transaction, promotes under the storage and write protocol, and defers retirement of old files until commit. Both successful persistence and failure behavior depend on the explicit transaction boundary described in the [database workflows](database-and-transactions.md#file-and-database-consistency-m3-03). Reconciliation provides a recovery path for files retained after ambiguous commits or failed cleanup.

## Extended browser verification

The browser run exercised fictional PDF and PNG acceptance, format mismatch and incomplete PDF rejection, material and submission access, rejection of a deliberately changed private file, and user-visible deletion and replacement. Browser downloads were checked against the fictional fixture bytes. Independent disposable-state checks accounted for current rows, stored files and residual upload spools. The browser run does not establish transaction guarantees under fault or contention. Those are covered by the retained application regressions. [Browser acceptance](../security-testing/browser-acceptance.md)
