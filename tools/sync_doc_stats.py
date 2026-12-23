#!/usr/bin/env python3
"""Keep count claims in the docs in sync with the repository itself.

Single source of truth: tools/repo_stats.py (collect_repo_stats()).
Run without flags to rewrite the docs, or with --check to fail when a doc
still holds a stale count (used in CI).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from repo_stats import collect_repo_stats  # noqa: E402

DOC_FILES = [
    "index.html",
    "README.md",
    "README.ko.md",
    "README.ja.md",
    "README.zh.md",
    "_navbar.md",
    "_sidebar.md",
    "wargame/README.md",
]


def _rules() -> list[tuple[str, str]]:
    s = collect_repo_stats(ROOT)
    chapters = s["chapters_count"]
    labs = s["labs_count"]
    tracks = s["tracks_count"]
    challenges = s["challenges_count"]
    sims = s["simulators_count"]
    challenge_comma = f"{challenges:,}"
    challenge_enc = challenge_comma.replace(",", "%2C")

    return [
        # challenge count
        ("3,640", challenge_comma),
        ("4%2C130", challenge_enc),
        ("4%2C235", challenge_enc),
        ("4,130", challenge_comma),
        ("4,235", challenge_comma),
        # chapter count
        ("518", str(chapters)),
        ("504", str(chapters)),
        ("492", str(chapters)),
        ("501챕터", f"{chapters}챕터"),
        # lab count
        ("106+Docker+Labs", f"{labs}+Docker+Labs"),
        ("106 Docker Labs", f"{labs} Docker Labs"),
        ("92개", f"{labs}개"),
        ("88개", f"{labs}개"),
        ("75개 랩", f"{labs}개 랩"),
        ("75 labs", f"{labs} labs"),
        ("75 Labs", f"{labs} Labs"),
        ("75 Docker-based", f"{labs} Docker-based"),
        ("75个靶场", f"{labs}个靶场"),
        ("75个Docker化", f"{labs}个Docker化"),
        ("全75ラボ", f"全{labs}ラボ"),
        ("01~75", f"01~{labs}"),
        ("01-75", f"01-{labs}"),
        ("1~89", f"1~{labs}"),
        ("Lab 01 ~ Lab 75", f"Lab 01 ~ Lab {labs}"),
        ("Lab 01 ~ Lab 110", f"Lab 01 ~ Lab {labs}"),
        ("Lab 76~110", f"Lab 76~{labs}"),
        ("mobile Docker CTF labs | 75 |", f"mobile Docker CTF labs | {labs} |"),
        ("モバイルDockerラボCTF | 75 |", f"モバイルDockerラボCTF | {labs} |"),
        ("移动Docker CTF实验 | 75 |", f"移动Docker CTF实验 | {labs} |"),
        ("도커 랩 | 🔴 | 75 |", f"도커 랩 | 🔴 | {labs} |"),
        # track count
        ("104개 트랙", f"{tracks}개 트랙"),
        ("118+Tracks", f"{tracks}+Tracks"),
        ("118개 트랙", f"{tracks}개 트랙"),
        ("118 tracks", f"{tracks} tracks"),
        # simulator count
        ("58대", f"{sims}대"),
        ("58 simulators", f"{sims} simulators"),
        ("104개 트랙", f"{tracks}개 트랙"),
    ]


def main() -> int:
    check = "--check" in sys.argv[1:]
    rules = _rules()
    changed: list[str] = []
    for name in DOC_FILES:
        path = ROOT / name
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        new = text
        for old, new_value in rules:
            if old == new_value:
                continue
            new = new.replace(old, new_value)
        if new != text:
            changed.append(name)
            if not check:
                path.write_text(new, encoding="utf-8")
    if check:
        if changed:
            print("Stale doc counts found in: " + ", ".join(changed))
            print("Run: python3 tools/sync_doc_stats.py")
            return 1
        print("Doc counts are in sync with tools/repo_stats.py")
        return 0
    if changed:
        print("Updated doc counts in: " + ", ".join(changed))
    else:
        print("Doc counts already in sync")
    return 0


if __name__ == "__main__":
    sys.exit(main())
