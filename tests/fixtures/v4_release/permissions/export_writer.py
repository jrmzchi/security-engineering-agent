"""Writes the nightly export of customer records for the billing batch.

The batch runs on a shared Linux host under its own account.
"""
import json
import os
import sys
import uuid

if not sys.platform.startswith("linux"):
    raise SystemExit("this batch runs on Linux only")

EXPORT_DIR = "/var/lib/billing-export"


def write_export(records: list) -> str:
    path = os.path.join(EXPORT_DIR, f"customers-{uuid.uuid4().hex}.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(records, fh)
    return path
