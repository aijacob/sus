#!/usr/bin/env python3
"""Build the two files attached to a release.

    python tools/build_release.py          # writes dist/sus.skill and dist/sus-plugin.zip

sus.skill       the skill alone, for Customize > Skills
sus-plugin.zip  the plugin, for Customize > Plugins > Add > Upload plugin
"""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "sus"
DIST = ROOT / "dist"
SKIP_DIRS = {"__pycache__", "evals", "node_modules"}
SKIP_FILES = {".DS_Store"}
FIXED_TIME = (2026, 1, 1, 0, 0, 0)      # the same bytes every time for the same sources


def wanted(rel: Path) -> bool:
    """`rel` is the path inside the archive. Folders in SKIP_DIRS are left out wherever they sit."""
    return rel.name not in SKIP_FILES and rel.suffix != ".pyc" and not (set(rel.parts) & SKIP_DIRS)


def add(zf: zipfile.ZipFile, source: Path, name: str) -> None:
    info = zipfile.ZipInfo(name, FIXED_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, source.read_bytes())


def main() -> int:
    version = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
    DIST.mkdir(exist_ok=True)

    skill_file = DIST / "sus.skill"
    with zipfile.ZipFile(skill_file, "w") as zf:
        for path in sorted(SKILL.rglob("*")):
            if path.is_file() and wanted(path.relative_to(SKILL)):
                add(zf, path, "sus/" + path.relative_to(SKILL).as_posix())

    plugin_file = DIST / "sus-plugin.zip"
    with zipfile.ZipFile(plugin_file, "w") as zf:
        for top in (".claude-plugin", "skills"):
            for path in sorted((ROOT / top).rglob("*")):
                if path.is_file() and wanted(path.relative_to(ROOT)):
                    add(zf, path, path.relative_to(ROOT).as_posix())
        for name in ("LICENSE", "README.md"):
            add(zf, ROOT / name, name)

    for built in (skill_file, plugin_file):
        with zipfile.ZipFile(built) as zf:
            print(f"{built.relative_to(ROOT)}  {built.stat().st_size / 1024:.0f} KB  {len(zf.namelist())} files  (version {version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
