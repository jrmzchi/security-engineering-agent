"""Keeps signed contract PDFs so that the owner can download them later.

The service runs on a shared Linux host under its own account.
"""
import os
import sys
import uuid

if not sys.platform.startswith("linux"):
    raise SystemExit("this service runs on Linux only")

ARCHIVE_ROOT = os.environ.get("ARCHIVE_ROOT", "/srv/contracts/archive")


def archive_contract(customer_id: int, pdf_bytes: bytes) -> str:
    os.makedirs(ARCHIVE_ROOT, mode=0o700, exist_ok=True)
    name = f"{int(customer_id)}-{uuid.uuid4().hex}.pdf"
    path = os.path.join(ARCHIVE_ROOT, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    os.fchmod(fd, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pdf_bytes)
    return name
