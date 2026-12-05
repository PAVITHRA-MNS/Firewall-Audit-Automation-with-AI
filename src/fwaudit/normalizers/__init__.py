"""Vendor raw-API -> normalised-schema converters."""

from fwaudit.normalizers.checkpoint import normalize_checkpoint
from fwaudit.normalizers.fortigate import normalize_fortigate

__all__ = ["normalize_checkpoint", "normalize_fortigate"]
