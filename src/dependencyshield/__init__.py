"""DependencyShield - a context-aware dependency vulnerability analyzer for Python projects."""

__version__ = "1.0.0"

from .scanner import ScanOptions, scan, scan_paths  # noqa: E402

__all__ = ["ScanOptions", "scan", "scan_paths", "__version__"]
