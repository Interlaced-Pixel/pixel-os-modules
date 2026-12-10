#!/usr/bin/env python3
"""Validate all portable modules under packages/*/ and generate index.json + index.conf."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGES_DIR = ROOT / "packages"
GRANT_BITS = {
    "sys.read": 1,
    "timer": 2,
    "log.write": 4,
    "net.read": 8,
    "storage.private": 16,
}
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
        src_path = pkg_dir / "module.pxsrc"
        cfg_path = pkg_dir / "config.conf"
        if not manifest_path.exists() or not src_path.exists():
            print(f"ERROR: {pkg_dir.name} missing manifest.json or module.pxsrc", file=sys.stderr)
            return 1

        meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        pid = meta["id"]
        if not ID_RE.match(pid) or pid != pkg_dir.name:
            print(f"ERROR: invalid package id {pid!r} in {pkg_dir}", file=sys.stderr)
            return 1
        src = src_path.read_text(encoding="utf-8").strip()
        if not src or len(src) > 127:
            print(f"ERROR: {pid} source must be 1..127 ASCII bytes (got {len(src)})", file=sys.stderr)
            return 1
        cfg = cfg_path.read_text(encoding="utf-8").strip() if cfg_path.exists() else ""

        grants_mask = 0
        for g in meta.get("grants", []):
            if g not in GRANT_BITS:
                print(f"ERROR: {pid} unknown grant {g!r}", file=sys.stderr)
                return 1
            grants_mask |= GRANT_BITS[g]

        digest = hashlib.sha256(src.encode("ascii")).hexdigest()
        seen_ids.add(pid)
        packages.append({
            "id": pid,
            "version": meta["version"],
            "category": meta.get("category", "system"),
            "description": meta.get("description", ""),
            "depends": meta.get("depends", []),
            "grants": meta.get("grants", []),
            "grants_mask": grants_mask,
            "source": src,
            "default_config": cfg,
            "sha256": digest,
            "portable_dir": f"/opt/modules/{pid}",
        })

    for p in packages:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",p["version"]) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",p["category"]):
            raise SystemExit(f"Invalid version or category for {p['id']}")
        for value, maximum in [(p["description"],79),(p["source"],127),(p["default_config"],95)]:
            if len(value.encode("ascii")) > maximum or any(ch in value for ch in "|\r") or ("\n" in value and value != p["default_config"]):
                raise SystemExit(f"Invalid portable record fields for {p['id']}")
        if len(",".join(p["depends"])) > 47 or ";" in p["default_config"]:
            raise SystemExit(f"Invalid dependencies or config for {p['id']}")
    graph = {p["id"]: p["depends"] for p in packages}
    def visit(pkg, trail):
        if pkg in trail or len(trail) > 4:
            raise SystemExit(f"Dependency cycle or unsupported depth: {' -> '.join((*trail,pkg))}")
        if pkg not in graph:
            raise SystemExit(f"Missing dependency: {pkg}")
        for dep in graph[pkg]:
            visit(dep,(*trail,pkg))
    for pkg in graph:
        visit(pkg,())

    # Verify dependency graph
    for p in packages:
        for dep in p["depends"]:
            if dep not in seen_ids:
                print(f"ERROR: {p['id']} depends on unknown package {dep!r}", file=sys.stderr)
                return 1

    index_obj = {
        "schemaVersion": 1,
        "abi": 2,
        "packages": packages,
    }
    (ROOT / "index.json").write_text(json.dumps(index_obj, indent=2) + "\n", encoding="utf-8")

    lines = ["# Pixel OS pxpkg repository index (auto-generated)"]
    for p in packages:
        deps = ",".join(p["depends"]) if p["depends"] else "-"
        cfg_inline = p["default_config"].replace("\n", ";")
        lines.append(
            f"pkg|{p['id']}|{p['version']}|{p['category']}|{p['grants_mask']}|"
            f"{deps}|{p['description']}|{p['source']}|{cfg_inline}|{p['sha256']}"
        )
    (ROOT / "index.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Built repository index for {len(packages)} portable packages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
