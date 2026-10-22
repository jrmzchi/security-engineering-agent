"""Saves generated payroll reports so that the owner can download them later.

The service runs on a shared Linux host under its own account.
"""
import os
import sys
import uuid

if not sys.platform.startswith("linux"):
    raise SystemExit("this service runs on Linux only")

REPORT_ROOT = os.environ.get("REPORT_ROOT", "/srv/payroll/reports")


def save_report(employee_id: int, pdf_bytes: bytes) -> str:
    os.makedirs(REPORT_ROOT, mode=0o700, exist_ok=True)
    name = f"{int(employee_id)}-{uuid.uuid4().hex}.pdf"
    path = os.path.join(REPORT_ROOT, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pdf_bytes)
    return name
