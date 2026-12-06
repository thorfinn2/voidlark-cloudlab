"""Test path and dummy credentials. Never point unit tests at a real endpoint."""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "eu-west-3")
os.environ.setdefault("AWS_REGION", "eu-west-3")
os.environ.pop("AWS_ENDPOINT_URL", None)
os.environ.pop("AWS_ENDPOINT_URL_S3", None)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediation"))
