#!/usr/bin/env python3
"""
VibeHacking Web Promotion Toolkit (홍보 자동화 도구).

Generates tailored promotion copy, one-click social share intents,
and automates webhook broadcasts to Discord/Slack security communities.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _collect_promo_stats() -> Dict[str, str]:
    """Dynamically collect repository version, labs, tracks, challenges, and chapter counts."""
    from tools.repo_stats import collect_repo_stats
    stats = collect_repo_stats(REPO_ROOT)
    return {
        "version": stats["version"],
        "labs": str(stats["labs_count"]),
        "chapters": str(stats["chapters_count"]),
        "tracks": str(stats["tracks_count"]),
        "challenges": str(stats["challenges_count"]),
        "challenges_comma": stats["challenges_comma"],
        "simulators": str(stats["simulators_count"]),
    }


_STATS = _collect_promo_stats()
VERSION = _STATS["version"]
LABS_N = _STATS["labs"]
CHAPTERS_N = _STATS["chapters"]
TRACKS_N = _STATS["tracks"]
CHALLS_FMT = _STATS["challenges_comma"]
SIMS_N = _STATS["simulators"]

SITE_URL = "https://lsszz2100.github.io/VibeHacking/"
WARGAME_URL = "https://lsszz2100.github.io/VibeHacking/wargame/"
REPO_URL = "https://github.com/lsszz2100/VibeHacking"

PROMO_TEMPLATES = {
    "geeknews": {
        "title": f"VibeHacking v{VERSION} — 실전 사이버보안 바이블 & {CHALLS_FMT}제 브라우저 터미널 워게임 + AI 에이전트 벤치마크",
        "url": SITE_URL,
        "body": f"""안녕하세요, 사이버보안 완전 정복 오픈소스 프로젝트 VibeHacking v{VERSION}을 공유합니다.

- 📖 75개 섹션 종합 바이블 ({CHAPTERS_N}개 챕터: 리버싱, 시스템해킹, EDR 우회, 제로 트러스트 MCP/RAG, 하드웨어 TEE 엔클레이브, 멀티스웜 OPA/eBPF 정책, 100랩 소버린 캡스톤, 멀티모달 RASP 가드)
- 🔬 {LABS_N}개 도커 핸즈온 실습 랩 (127.0.0.1 격리 루프백, 원클릭 환경 구성 및 자동 채점 지원)
- 🎮 브라우저 터미널 워게임 ({TRACKS_N}개 트랙, {CHALLS_FMT}개 단계별 침투 챌린지, {SIMS_N}대 인터랙티브 취약점 시뮬레이터 탑재)
- 🤖 AI 보안 에이전트 벤치마크 엔진 & 리더보드 (Pass@1 정확도, 레드/블루팀 공방전 및 KISA/NIST 컴플라이언스 다각도 평가)
- 🌐 GitHub Pages 포털: https://lsszz2100.github.io/VibeHacking/
- 💻 GitHub 저장소: https://github.com/lsszz2100/VibeHacking

설치 없이 브라우저에서 바로 즐길 수 있는 터미널 워게임과 실전 보안 교재를 무료로 이용하실 수 있습니다."""
    },
    "producthunt": {
        "name": f"VibeHacking v{VERSION}",
        "tagline": f"Open-source cybersecurity bible & {CHALLS_FMT}-challenge browser wargame + AI Security Agent Bench",
        "url": SITE_URL,
        "topics": "Developer Tools, Open Source, Education, Security, Artificial Intelligence",
        "description": f"""VibeHacking is an all-in-one open-source offensive & defensive cybersecurity mastery platform.

Features:
• 75 In-Depth Sections: Binary exploitation, reverse engineering, kernel internals, EDR telemetry evasion, cloud/Kubernetes security, AI red teaming, and Zero Trust API architectures.
• {LABS_N} Reproducible Docker Labs: Ready-to-deploy hands-on testing environments with automated validation and red/blue solvers (127.0.0.1 loopback-isolated).
• In-Browser Terminal Wargame: {TRACKS_N} tracks with {CHALLS_FMT} progressive challenges and {SIMS_N} interactive security architecture simulators (AI Agent OIDC/RAG/MCP Zero-Trust, Multimodal RASP, Century 100 Capstone, Swarm OPA/eBPF Policy, Hardware TEE, ZTNA API, BGP, OAuth2, DBShield, TLS, K8s, EDRShield, PQCMigrate, eBPFShield).
• AI Security Agent Benchmark: Interactive web leaderboard evaluating LLM security models on Pass@1 accuracy, exploit synthesis, and zero-defect remediation.
• 100% Free & Open Source under MIT License. No installation required to play.""",
        "maker_comment": f"""Hey Product Hunt community! 👋

We built VibeHacking to solve a major pain point in learning cybersecurity: the friction of heavy virtual machines, outdated tutorials, and disconnected theory.

With VibeHacking, you can open your browser, enter an authentic simulated Linux terminal, and immediately start solving progressive penetration testing challenges across {TRACKS_N} specialized tracks. Coupled with 75 complete textbook sections ({CHAPTERS_N} chapters), {LABS_N} Docker labs, {SIMS_N} interactive architecture visualizers, and our AI security agent benchmark leaderboard, it bridges the gap from zero knowledge to industry-grade offensive & defensive security.

We'd love to hear your feedback, bug reports, and challenge suggestions! Let us know what you think! 🚀"""
    },
    "reddit_netsec": {
        "title": f"VibeHacking: Open-source cybersecurity bible (75 sections, {LABS_N} labs) & browser-based terminal wargame with {CHALLS_FMT} challenges",
        "url": REPO_URL,
        "body": f"""VibeHacking is an open-source offensive & defensive cybersecurity resource hub and hands-on wargame.

Key Highlights:
* 75 Comprehensive Sections: Binary reversing, exploit development, kernel exploitation, EDR telemetry bypass, cloud/k8s security, AI security, and zero-trust API security.
* {LABS_N} Docker Hands-on Labs: Self-contained reproducible vulnerable lab environments with automated regression tests and solvers (127.0.0.1 loopback-isolated).
* In-Browser Infiltration Wargame: A full terminal simulation covering {TRACKS_N} tracks with {CHALLS_FMT} progressive challenges and {SIMS_N} interactive simulators (AgentOIDC, AgentRAGZT, AgentMCPGW, AgentRASP, Century100, AgentPolicy, AgentTEE, AgentHeal, PQC TLS 1.3, eBPF LSM, ZTNA API, BGP, OAuth2, DBShield, K8s, EDRShield, PQCMigrate, eBPFShield, HypervisorEscapeLab, TEEConfidentialLab).
* AI Agent Evaluation Engine & Portal Leaderboard: Built-in benchmark evaluating autonomous security agents on Pass@1 and zero-defect remediation.
* Live Portal: https://lsszz2100.github.io/VibeHacking/
* Interactive Wargame: https://lsszz2100.github.io/VibeHacking/wargame/
* GitHub Repository: https://github.com/lsszz2100/VibeHacking"""
    },
    "reddit_cybersecurity": {
        "title": f"A free, open-source 75-chapter cybersecurity curriculum & interactive browser terminal wargame ({CHALLS_FMT} challenges)",
        "url": SITE_URL,
        "body": f"""Hey r/cybersecurity,

Wanted to share an open-source cybersecurity education and training resource we've built: VibeHacking.

Everything is completely free and browser-accessible without needing to spin up heavy VMs just to get started:
1. Complete Curriculum (75 Sections): Covers foundations, network protocols, system internals, binary analysis, web vulnerabilities, Active Directory, cloud security, and modern AI red teaming.
2. {LABS_N} Reproducible Docker Labs: Practical vulnerable targets with automated testing scripts and defense patches.
3. Interactive Browser Terminal Wargame: {TRACKS_N} tracks and {CHALLS_FMT} progressive challenges simulating real shell environments (`connect`, `cat`, `submit`, privilege escalation).
4. Interactive Architecture Simulators: {SIMS_N} real-time visualizers for Agent Multimodal RASP, Sovereign Century 100 Capstone, Swarm OPA/eBPF Policy, Hardware TEE Enclave, Agentic ZK Audit & TEE Attestation, Agentic BFT Consensus, Immutable Audit, PQC TLS 1.3, eBPF LSM, AI MCP Agent Sandbox, Zero Trust API, OAuth2 flows, TLS handshakes, BGP hijacking, PQC lattice KEM, EDR detection bypass, AntiReversingShield, HypervisorEscapeLab, and TEE Confidential Computing.
5. AI Security Agent Benchmark: Benchmark LLM cybersecurity agents on Pass@1 and compliance alignment with an interactive web leaderboard.

* Website & Wargame: https://lsszz2100.github.io/VibeHacking/
* GitHub (MIT): https://github.com/lsszz2100/VibeHacking

Feedback and contributions are always welcome!"""
    },
    "reddit_sideproject": {
        "title": f"I built an open-source terminal wargame with {CHALLS_FMT} challenges and a 75-chapter cybersecurity guide",
        "url": SITE_URL,
        "body": f"""Hey r/SideProject,

I spent months building VibeHacking, an open-source cybersecurity learning portal with a fully functional browser-based terminal wargame.

What you can do:
- Solve {CHALLS_FMT} progressive hacking & security challenges directly in an interactive browser terminal (no local software setup needed).
- Study 75 full chapters ranging from reverse engineering to AI security.
- Explore {SIMS_N} interactive security architecture simulators (Multimodal RASP, Century 100 Capstone, Swarm OPA Policy, Hardware TEE, Agentic ZK Audit, Agentic BFT Consensus, Immutable Audit, PQC TLS 1.3, eBPF LSM, AI MCP Agent Sandbox, Zero Trust API Gateway, OAuth 2.0, TLS, K8s, EDR, PQC, eBPF, AntiReversingShield, HypervisorEscapeLab, TEE).
- Run {LABS_N} Docker hands-on labs locally.
- Benchmark AI security models using the built-in evaluation harness and portal leaderboard.

Check it out live: https://lsszz2100.github.io/VibeHacking/
Source Code: https://github.com/lsszz2100/VibeHacking

Would love to get your thoughts and feedback!"""
    },
    "twitter": {
        "text": f"""🔥 실전 사이버보안 오픈소스 바이블 & 워게임 [VibeHacking v{VERSION}]
💻 75개 섹션 보안 교재 ({CHAPTERS_N}개 챕터)
🔬 {LABS_N}개 핸즈온 실습 랩
🎮 {TRACKS_N}개 트랙 {CHALLS_FMT}제 브라우저 터미널 워게임 + {SIMS_N}대 EDR/보안 시뮬레이터
🤖 AI 보안 에이전트 벤치마크 리더보드 탑재

지금 브라우저에서 바로 침투 실습을 시작해보세요! 🚀
👉 https://lsszz2100.github.io/VibeHacking/

#보안 #해킹 #CTF #Wargame #Cybersecurity #EDR #ZeroTrust #Infosec #DevSecOps #AIAgent"""
    },
    "disquiet": {
        "title": f"설치 없이 브라우저에서 즐기는 {CHALLS_FMT}제 사이버보안 워게임 & 교재 포털",
        "url": SITE_URL,
        "body": f"""보안 공부를 시작할 때 환경 구축의 번거로움 없이, 브라우저 가짜 셸 터미널(`connect`, `cat`, `submit`)로 단계별 침투를 실습할 수 있는 VibeHacking 워게임을 소개합니다.

총 75개 섹션 교재와 {LABS_N}개 랩, {CHALLS_FMT}개 워게임 챌린지가 모두 오픈소스로 공개되어 있습니다!"""
    }
}

def get_share_intents() -> Dict[str, str]:
    """Generate one-click social share intent URLs."""
    tw_text = urllib.parse.quote(PROMO_TEMPLATES["twitter"]["text"])
    tw_url = f"https://twitter.com/intent/tweet?text={tw_text}"

    reddit_netsec_title = urllib.parse.quote(PROMO_TEMPLATES["reddit_netsec"]["title"])
    reddit_netsec_url = f"https://www.reddit.com/r/netsec/submit?url={urllib.parse.quote(REPO_URL)}&title={reddit_netsec_title}"

    reddit_cyber_title = urllib.parse.quote(PROMO_TEMPLATES["reddit_cybersecurity"]["title"])
    reddit_cyber_url = f"https://www.reddit.com/r/cybersecurity/submit?url={urllib.parse.quote(SITE_URL)}&title={reddit_cyber_title}"

    reddit_side_title = urllib.parse.quote(PROMO_TEMPLATES["reddit_sideproject"]["title"])
    reddit_side_url = f"https://www.reddit.com/r/SideProject/submit?url={urllib.parse.quote(SITE_URL)}&title={reddit_side_title}"

    ph_url = "https://www.producthunt.com/posts/new"

    linkedin_url = f"https://www.linkedin.com/sharing/share-offsite/?url={urllib.parse.quote(SITE_URL)}"

    fb_url = f"https://www.facebook.com/sharer/sharer.php?u={urllib.parse.quote(SITE_URL)}"

    return {
        "Twitter / X": tw_url,
        "Reddit (r/netsec)": reddit_netsec_url,
        "Reddit (r/cybersecurity)": reddit_cyber_url,
        "Reddit (r/SideProject)": reddit_side_url,
        "Product Hunt New Launch": ph_url,
        "LinkedIn": linkedin_url,
        "Facebook": fb_url,
    }

def broadcast_discord_webhook(webhook_url: str) -> bool:
    """Send an embed message to a Discord security/dev channel via webhook."""
    if not webhook_url.startswith("https://"):
        print("[-] Refused non-HTTPS webhook URL.")
        return False
    payload = {
        "username": "VibeHacking Broadcast",
        "avatar_url": "https://raw.githubusercontent.com/lsszz2100/VibeHacking/main/wargame/assets/og-preview.svg",
        "embeds": [
            {
                "title": f"⚡ VibeHacking v{VERSION} — 실전 사이버보안 바이블 & 워게임 공개",
                "description": f"브라우저에서 설치 없이 즐기는 {TRACKS_N}트랙 {CHALLS_FMT}제 침투 워게임과 75개 챕터 보안 바이블",
                "url": SITE_URL,
                "color": 2621323,  # #27ff8b in decimal
                "fields": [
                    {"name": "📚 종합 교재", "value": f"75개 섹션 {CHAPTERS_N}개 챕터 (리버싱, 익스플로잇, EDR, AI, TEE, PQC)", "inline": True},
                    {"name": "🔬 실습 랩", "value": f"{LABS_N}개 핸즈온 랩 (도커 기반 127.0.0.1 격리)", "inline": True},
                    {"name": "🎮 터미널 워게임", "value": f"{CHALLS_FMT}개 챌린지 + {SIMS_N}대 시뮬레이터", "inline": True},
                ],
                "footer": {"text": "VibeHacking Open Source Project"}
            }
        ]
    }
    data = json.dumps(payload).encode("utf-8")
    try:
        req = urllib.request.Request(
            webhook_url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "VibeHacking-Promo/1.0"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"[+] Discord broadcast sent successfully (HTTP {resp.status})")
            return resp.status in (200, 204)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"[-] Discord broadcast failed: {e}")
        return False

def sync_launch_files(repo_root: Path = REPO_ROOT) -> None:
    """Sync launch/producthunt/launch_brief.md and launch/reddit/reddit_post.md with current stats."""
    ph = PROMO_TEMPLATES["producthunt"]
    ph_dir = repo_root / "launch" / "producthunt"
    ph_dir.mkdir(parents=True, exist_ok=True)
    intents = get_share_intents()
    ph_md = f"""# Product Hunt Launch Package: VibeHacking v{VERSION}

## 1. Product Metadata

- **Product Name**: {ph['name']}
- **Tagline**: {ph['tagline']}
- **Target URL**: [{SITE_URL}]({SITE_URL})
- **Repository URL**: [{REPO_URL}]({REPO_URL})
- **License**: MIT License (100% Free & Open Source) / Enterprise Commercial Available
- **Topics**: `{ph['topics']}`
- **Pricing**: Free / Open Source (Community) & B2B Enterprise / Air-Gapped License

---

## 2. Product Description

{ph['description']}

---

## 3. Maker's First Comment

```markdown
{ph['maker_comment']}
```

---

## 4. Asset Specifications

- **Thumbnail / Avatar**: SVG/PNG 240x240px ([og-preview.svg](../../wargame/assets/og-preview.svg)).
- **Share Intents**:
  - X / Twitter: `{intents['Twitter / X']}`
  - LinkedIn: `{intents['LinkedIn']}`
"""
    (ph_dir / "launch_brief.md").write_text(ph_md, encoding="utf-8")

    rd_dir = repo_root / "launch" / "reddit"
    rd_dir.mkdir(parents=True, exist_ok=True)
    rd_md = f"""# Reddit Launch Post Package: VibeHacking v{VERSION}

This package provides tailored, high-converting posts for cybersecurity, developer, and machine learning communities on Reddit.

---

## 1. r/netsec (Technical Architecture & Whitepaper Focus)

- **Direct Submit URL**: [{intents['Reddit (r/netsec)']}]({intents['Reddit (r/netsec)']})
- **Title**: `{PROMO_TEMPLATES['reddit_netsec']['title']}`
- **Link Target**: `{PROMO_TEMPLATES['reddit_netsec']['url']}`

### Body Text:
```markdown
{PROMO_TEMPLATES['reddit_netsec']['body']}
```

---

## 2. r/cybersecurity (Learning Platform & Hands-on Training Focus)

- **Direct Submit URL**: [{intents['Reddit (r/cybersecurity)']}]({intents['Reddit (r/cybersecurity)']})
- **Title**: `{PROMO_TEMPLATES['reddit_cybersecurity']['title']}`
- **Link Target**: `{PROMO_TEMPLATES['reddit_cybersecurity']['url']}`

### Body Text:
```markdown
{PROMO_TEMPLATES['reddit_cybersecurity']['body']}
```

---

## 3. r/SideProject (Indie Hacking & Architecture Showcase)

- **Direct Submit URL**: [{intents['Reddit (r/SideProject)']}]({intents['Reddit (r/SideProject)']})
- **Title**: `{PROMO_TEMPLATES['reddit_sideproject']['title']}`
- **Link Target**: `{PROMO_TEMPLATES['reddit_sideproject']['url']}`

### Body Text:
```markdown
{PROMO_TEMPLATES['reddit_sideproject']['body']}
```
"""
    (rd_dir / "reddit_post.md").write_text(rd_md, encoding="utf-8")
    print(f"[+] Synced launch/producthunt/launch_brief.md and launch/reddit/reddit_post.md for v{VERSION}")


def main():
    parser = argparse.ArgumentParser(description="VibeHacking Social Promotion & Broadcast Toolkit")
    parser.add_argument("--platform", choices=["all", "producthunt", "reddit", "geeknews", "twitter", "disquiet"], default="all")
    parser.add_argument("--broadcast", action="store_true", help="Broadcast to Discord webhook if DISCORD_WEBHOOK_URL env is set.")
    parser.add_argument("--print-links", action="store_true", help="Print one-click social share links.")
    parser.add_argument("--sync-launch", action="store_true", help="Sync launch/ markdown briefs with current repo stats.")
    args = parser.parse_args()

    if args.sync_launch:
        sync_launch_files(REPO_ROOT)

    print("=" * 65)
    print(" VibeHacking Promotion Automation Toolkit")
    print("=" * 65)

    intents = get_share_intents()
    print("\n[★] 원클릭 소셜 공유 URL (클릭 시 브라우저에서 즉시 공유 화면 오픈):")
    for plat, link in intents.items():
        print(f"  - {plat.ljust(25)}: {link}")

    if args.platform in ("all", "producthunt"):
        print("\n" + "=" * 30 + " Product Hunt Launch Kit " + "=" * 30)
        ph = PROMO_TEMPLATES["producthunt"]
        print(f"Product Name: {ph['name']}")
        print(f"Tagline:      {ph['tagline']}")
        print(f"Website URL:  {ph['url']}")
        print(f"Topics:       {ph['topics']}")
        print(f"\n[Description]\n{ph['description']}")
        print(f"\n[Maker First Comment]\n{ph['maker_comment']}")

    if args.platform in ("all", "reddit"):
        print("\n" + "=" * 30 + " Reddit r/netsec 포스팅 문안 " + "=" * 30)
        print(f"Title: {PROMO_TEMPLATES['reddit_netsec']['title']}")
        print(f"URL:   {PROMO_TEMPLATES['reddit_netsec']['url']}")
        print(f"\n{PROMO_TEMPLATES['reddit_netsec']['body']}")

        print("\n" + "=" * 30 + " Reddit r/cybersecurity 포스팅 문안 " + "=" * 30)
        print(f"Title: {PROMO_TEMPLATES['reddit_cybersecurity']['title']}")
        print(f"URL:   {PROMO_TEMPLATES['reddit_cybersecurity']['url']}")
        print(f"\n{PROMO_TEMPLATES['reddit_cybersecurity']['body']}")

        print("\n" + "=" * 30 + " Reddit r/SideProject 포스팅 문안 " + "=" * 30)
        print(f"Title: {PROMO_TEMPLATES['reddit_sideproject']['title']}")
        print(f"URL:   {PROMO_TEMPLATES['reddit_sideproject']['url']}")
        print(f"\n{PROMO_TEMPLATES['reddit_sideproject']['body']}")

    if args.platform in ("all", "geeknews"):
        print("\n" + "=" * 30 + " GeekNews 등록 문안 " + "=" * 30)
        print(f"제목: {PROMO_TEMPLATES['geeknews']['title']}")
        print(f"URL:  {PROMO_TEMPLATES['geeknews']['url']}")
        print(f"\n{PROMO_TEMPLATES['geeknews']['body']}")

    if args.platform in ("all", "twitter"):
        print("\n" + "=" * 30 + " X / Twitter 홍보 트윗 " + "=" * 30)
        print(PROMO_TEMPLATES["twitter"]["text"])

    if args.platform in ("all", "disquiet"):
        print("\n" + "=" * 30 + " 디스콰이엇(Disquiet) 소개글 " + "=" * 30)
        print(f"제목: {PROMO_TEMPLATES['disquiet']['title']}")
        print(f"\n{PROMO_TEMPLATES['disquiet']['body']}")

    # Webhook broadcast
    if args.broadcast:
        webhook = os.getenv("DISCORD_WEBHOOK_URL")
        if webhook:
            print("\n[*] Sending Discord broadcast...")
            broadcast_discord_webhook(webhook)
        else:
            print("\n[-] DISCORD_WEBHOOK_URL environment variable is not set. Skipped broadcast.")

    print("\n" + "=" * 65)

if __name__ == "__main__":
    main()
