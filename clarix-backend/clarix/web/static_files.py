"""Resolve the sibling plain-HTML frontend without depending on a web framework."""
from __future__ import annotations

import os
from pathlib import Path


def frontend_root() -> Path:
    configured = os.environ.get("CLARIX_FRONTEND_DIR")
    return Path(configured).expanduser().resolve() if configured else (Path(__file__).resolve().parents[3] / "frontend").resolve()


SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def resolve_static_file(root: Path, url_path: str) -> Path | None:
    """Return a file below root, or None for traversal/missing paths."""
    relative = "index.html" if url_path in ("", "/") else url_path.lstrip("/")
    base = root.resolve()
    target = (base / relative).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        return None
    if target.is_dir():
        target = target / "index.html"
    return target if target.is_file() else None
