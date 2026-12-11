#!/usr/bin/env python3
"""Validate all C/C++ modules under packages/*/ and generate index.json + index.conf."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGES_DIR = ROOT / "packages"
ID_RE = re.compile(r"^[a-z0-9_-]{1,24}$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="Fail on any validation warning")
    ap.parse_args()

    packages = []
    seen_ids = set()
    for pkg_dir in sorted(PACKAGES_DIR.iterdir()):
        if not pkg_dir.is_dir():
            continue
        manifest_path = pkg_dir / "manifest.json"
        cfg_path = pkg_dir / "config.conf"
        if not manifest_path.exists():
            print(f"ERROR: {pkg_dir.name} missing manifest.json", file=sys.stderr)
            return 1

        meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        pid = meta["id"]
        if not ID_RE.match(pid) or pid != pkg_dir.name:
            print(f"ERROR: invalid package id {pid!r} in {pkg_dir}", file=sys.stderr)
            return 1

        src_rel = meta.get("src", "")
        src_path = pkg_dir / src_rel if src_rel else None
        if not src_path or not src_path.exists() or src_path.suffix not in (".c", ".cpp"):
            print(f"ERROR: {pid} missing valid C/C++ src file ({src_rel!r})", file=sys.stderr)
            return 1

        src_bytes = src_path.read_bytes()
        if b"pixel_module_init" not in src_bytes or b"pixel_module_describe" not in src_bytes:
            print(f"ERROR: {pid} missing required ABI entrypoints", file=sys.stderr)
            return 1

        cfg = cfg_path.read_text(encoding="utf-8").strip() if cfg_path.exists() else ""
        digest = hashlib.sha256(src_bytes).hexdigest()
        seen_ids.add(pid)
        packages.append({
            "id": pid,
            "version": meta["version"],
            "category": meta.get("category", "system"),
            "description": meta.get("description", ""),
            "depends": meta.get("depends", []),
            "src": src_rel,
            "src_bytes": len(src_bytes),
            "default_config": cfg,
            "sha256": digest,
            "portable_dir": f"/opt/modules/{pid}",
        })

    for p in packages:
        for dep in p["depends"]:
            if dep not in seen_ids:
                print(f"ERROR: {p['id']} depends on unknown package {dep!r}", file=sys.stderr)
                return 1

    index_obj = {
        "schemaVersion": 3,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "abi": 3,
        "arch": "aarch64",
        "packages": packages,
    }
    (ROOT / "index.json").write_text(json.dumps(index_obj, indent=2) + "\n", encoding="utf-8")

    lines = ["# Pixel OS pxpkg repository index v3 (auto-generated)"]
    for p in packages:
        deps = ",".join(p["depends"]) if p["depends"] else "-"
        cfg_inline = p["default_config"].replace("\n", ";")
        lines.append(
            f"pkg|{p['id']}|{p['version']}|{p['category']}|0|"
            f"{deps}|{p['description']}|{p['src']}|{cfg_inline}"
        )
    (ROOT / "index.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Built repository index for {len(packages)} C/C++ packages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
