#!/usr/bin/env python3
"""Shared repository statistics collector for VibeHacking tools."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parent.parent


def collect_repo_stats(repo_root: Path | None = None) -> Dict[str, Any]:
    """Dynamically collect version, sections, chapters, labs, tracks, challenges, and simulators."""
    root = repo_root or REPO_ROOT
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    version = "2.61.0"
    try:
        import vhack
        version = getattr(vhack, "VERSION", version)
    except (ImportError, OSError, SyntaxError, AttributeError, ValueError):
        vhack_file = root / "vhack.py"
        if vhack_file.exists():
            m = re.search(
                r'^(?:APP_)?VERSION\s*=\s*"([^"]+)"',
                vhack_file.read_text(encoding="utf-8", errors="ignore"),
                re.MULTILINE,
            )
            if m:
                version = m.group(1)

    section_dirs = [
        d for d in sorted(root.iterdir())
        if d.is_dir() and re.match(r"^\d{2}_", d.name)
    ]
    sections_count = len(section_dirs)
    chapters_count = sum(
        sum(
            1 for f in sec.iterdir()
            if f.is_file() and f.suffix == ".md" and f.name.lower() != "readme.md"
        )
        for sec in section_dirs
    )

    labs_dir = root / "labs"
    labs_count = 0
    if labs_dir.is_dir():
        labs_count = sum(
            1 for p in labs_dir.iterdir()
            if p.is_dir() and re.match(r"^\d+_", p.name)
        )

    tracks_count = 0
    challenges_count = 0
    try:
        from wargame.cli import load_wargame_db
        _, tracks, challenges = load_wargame_db()
        tracks_count = len(tracks)
        challenges_count = len(challenges)
    except (ImportError, OSError, ValueError, RuntimeError):
        chall_js = root / "wargame" / "assets" / "challenges.js"
        if chall_js.exists():
            txt = chall_js.read_text(encoding="utf-8", errors="ignore")
            challenges_count = len(re.findall(r'"?id"?:\s*"t\d+_[a-zA-Z0-9_-]+"', txt))
            tracks_section = txt.split("CHALLENGES", 1)[0]
            tracks_count = len(re.findall(r'"?id"?:\s*"([a-z0-9_]+)"', tracks_section))

    sim_dir = root / "wargame" / "simulators"
    standalone_sims = len(list(sim_dir.glob("*.html"))) if sim_dir.is_dir() else 0
    simulators_count = 31 + standalone_sims

    return {
        "version": version,
        "sections_count": sections_count,
        "chapters_count": chapters_count,
        "labs_count": labs_count,
        "tracks_count": tracks_count,
        "challenges_count": challenges_count,
        "challenges_comma": f"{challenges_count:,}",
        "simulators_count": simulators_count,
    }
