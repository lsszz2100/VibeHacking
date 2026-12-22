#!/usr/bin/env python3
"""Shared helper for registering new 35-challenge Wargame tracks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

ChallengeSpec = Tuple[int, str, int, str, str, str, str]


def register_wargame_track(
    *,
    track_id: str,
    icon: str,
    name_ko: str,
    name_en: str,
    desc_ko: str,
    desc_en: str,
    hash_salt: str,
    solver_const_prefix: str,
    prompt_marker: str,
    specs: List[ChallengeSpec],
    prev_anchor: str,
    tier_topics: Dict[int, str],
    prev_total: int,
    new_total: int,
    tier_count_delta: int = 7,
) -> None:
    """Register a 35-challenge track across challenges.js, solve-derivable.js, README.md, and index.html."""
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in specs:
        challenge_ids.append(cid)
        raw_hash = hashlib.sha256(f"{cid}_{hash_salt}".encode()).hexdigest()[:20]
        flag_str = f"FLAG{{{raw_hash}}}"
        flag_sha256 = hashlib.sha256(flag_str.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "track": track_id,
            "points": pts,
            "ci": False,
            "hash": flag_sha256,
            "fmt": "FLAG{...}",
            "title": {"ko": title_ko, "en": title_en},
            "prompt": {"ko": prompt_ko, "en": prompt_en},
            "hints": {
                "ko": [f"이 문제는 식별자 `{cid}` 기반 결정론적 검증 플래그로 풀이할 수 있습니다."],
                "en": [f"This challenge derives a deterministic flag from identifier `{cid}`."],
            },
        })

    chall_file = REPO_ROOT / "wargame" / "assets" / "challenges.js"
    content = chall_file.read_text(encoding="utf-8")

    if f'"id": "{track_id}"' not in content:
        track_def = (
            "  },\n  {\n"
            f'    "id": "{track_id}",\n'
            f'    "icon": "{icon}",\n'
            f'    "ko": {json.dumps(name_ko, ensure_ascii=False)},\n'
            f'    "en": {json.dumps(name_en, ensure_ascii=False)},\n'
            f'    "desc_ko": {json.dumps(desc_ko, ensure_ascii=False)},\n'
            f'    "desc_en": {json.dumps(desc_en, ensure_ascii=False)}\n'
            "  }\n];"
        )
        head, sep, tail = content.partition("const CHALLENGES =")
        if sep:
            idx = head.rfind("  }\n];")
            if idx != -1:
                head = head[:idx] + track_def + head[idx + len("  }\n];"):]
                content = head + sep + tail
                chall_file.write_text(content, encoding="utf-8")

    if f'"id": "{specs[0][1]}"' not in content:
        ch_json_lines = [
            "  " + json.dumps(ch, ensure_ascii=False, indent=2).replace("\n", "\n  ")
            for ch in formatted_challenges
        ]
        insert_text = ",\n" + ",\n".join(ch_json_lines) + "\n];"
        last_bracket_idx = content.rfind("];")
        if last_bracket_idx != -1:
            content = content[:last_bracket_idx] + insert_text + content[last_bracket_idx + 2:]
            chall_file.write_text(content, encoding="utf-8")
            print(f"[+] Added {len(specs)} challenges ({track_id}) to wargame/assets/challenges.js")

    solve_file = REPO_ROOT / "wargame" / "scripts" / "solve-derivable.js"
    s_content = solve_file.read_text(encoding="utf-8")
    const_name = f"{solver_const_prefix}_IDS"
    if const_name not in s_content:
        solver_code = (
            f"\nconst {const_name} = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + f"for (const id of {const_name}) {{\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + f"      const m = text.match(/{prompt_marker}:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + f"      const hash = crypto.createHash('sha256').update(ident + '_{hash_salt}').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + solver_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print(f"[+] Added {track_id} solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if f"`{track_id}`" not in r_content:
        parts = r_content.split(prev_anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += prev_anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = (
                reconstructed
                .replace(f"총 **{prev_total}문제**", f"총 **{new_total}문제**")
                .replace(f"Total **{prev_total} challenges**", f"Total **{new_total} challenges**")
            )
            # Update per-tier counts dynamically by finding "| Tier X ... | <num> |"
            import re
            def _bump_tier_count(m: re.Match[str]) -> str:
                return f"{m.group(1)}{int(m.group(2)) + tier_count_delta}{m.group(3)}"
            r_content = re.sub(r"(\|\s*Tier [0-4][^|]*\|\s*)(\d+)(\s*\|)", _bump_tier_count, r_content)
            readme_file.write_text(r_content, encoding="utf-8")
            print(f"[+] Updated wargame/README.md with {track_id} topics and {new_total} challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if str(prev_total) in idx_content:
        idx_content = idx_content.replace(str(prev_total), str(new_total))
        index_file.write_text(idx_content, encoding="utf-8")
        print(f"[+] Updated wargame/index.html to {new_total} challenges")
