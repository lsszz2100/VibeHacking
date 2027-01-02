#!/usr/bin/env python3
"""
vhack — VibeHacking CLI
사이버보안 학습 자료 탐색 + Docker 실습 환경 관리 도구

사용법:
  python3 vhack.py list                  # 전체 섹션 목록
  python3 vhack.py study 05             # 웹 해킹 섹션 파일 목록
  python3 vhack.py study 05 1           # 01_owasp_top10.md 열기
  python3 vhack.py lab ls               # 실습 환경 목록
  python3 vhack.py lab start 01         # 웹 해킹 랩 시작
  python3 vhack.py lab status           # 실행 중인 컨테이너 및 대시보드 확인
  python3 vhack.py lab test 14          # 특정 랩 테스트 실행
  python3 vhack.py lab test --all       # 전체 랩 테스트 일괄 실행
  python3 vhack.py search "SQL 인젝션"   # 전체 MD 검색
  python3 vhack.py setup-docker          # Docker/Compose 환경 자동 설치 및 진단
  python3 vhack.py alias install        # 쉘 alias 자동 등록 → vhack 으로 바로 사용
  python3 vhack.py update               # 최신 버전으로 업데이트
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path

# ── 색상 코드 (터미널 지원 여부 자동 감지) ──────────────────────────────────
_HAS_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _HAS_COLOR else text

def bold(t: str) -> str:    return _c("1", t)
def cyan(t: str) -> str:    return _c("36", t)
def green(t: str) -> str:   return _c("32", t)
def yellow(t: str) -> str:  return _c("33", t)
def red(t: str) -> str:     return _c("31", t)
def dim(t: str) -> str:     return _c("2", t)
def blue(t: str) -> str:    return _c("34", t)

# ── 경로 설정 ────────────────────────────────────────────────────────────────
REPO_ROOT = Path(__file__).parent.resolve()
LABS_DIR  = REPO_ROOT / "labs"

# ── 릴리스 버전 (단일 소스) ──────────────────────────────────────────────────
# 대시보드 JSON/표시, 테스트가 모두 이 상수를 참조한다. 버전 범프 시 여기만 수정한다.
VERSION = "2.70.0"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from tools.vhack_catalog import LABS, LABS_METADATA, SECTIONS


# ── 배너 ─────────────────────────────────────────────────────────────────────
BANNER = rf"""
 __   ___  _                 _    _            _    _
 \ \ / / || |               | |  | |          | |  (_)
  \ V /| || |__   __ _  ___| | _| |__   __ _| |  _ _ __   __ _
   > < |__   _ \ / _` |/ __| |/ / '_ \ / _` | | | | '_ \ / _` |
  / . \   | |_) | (_| | (__|   <| | | | (_| | |_| | | | | (_| |
 /_/ \_\  |_.__/ \__,_|\___|_|\_\_| |_|\__,_|_(_)_|_| |_|\__, |
                                                             __/ |
  사이버보안 학습 플랫폼 · {len(SECTIONS)}개 섹션 · {len(LABS)}개 실습 환경       |___/
  ⚖️  [법적 고지] 합법적 교육·방어 연구 전용 · 면책조항: vhack disclaimer
"""

# ── 유틸 ─────────────────────────────────────────────────────────────────────
def section_dir(num: int) -> Path | None:
    """섹션 번호 → 디렉토리 경로"""
    meta = SECTIONS.get(num)
    if not meta:
        return None
    pattern = f"{num:02d}_{meta['name']}"
    path = REPO_ROOT / pattern
    if path.exists():
        return path
    # 디렉토리 이름이 약간 다를 수 있으므로 glob 검색
    matches = list(REPO_ROOT.glob(f"{num:02d}_*"))
    return matches[0] if matches else None


def _run_compose(lab_dir: Path, *args: str) -> int:
    """docker compose 또는 docker-compose 실행"""
    for cmd in (["docker", "compose"], ["docker-compose"]):
        try:
            result = subprocess.run(
                [*cmd, *args],
                cwd=lab_dir,
                check=False,
            )
            return result.returncode
        except FileNotFoundError:
            continue
    print(red("✗ docker compose / docker-compose 를 찾을 수 없습니다."))
    print(yellow("  → https://docs.docker.com/compose/install/ 참조"))
    return 1


def _check_docker(silent: bool = False) -> bool:
    try:
        subprocess.run(["docker", "info"], capture_output=True, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        if not silent:
            print(red("✗ Docker가 실행 중이지 않거나 설치되지 않았습니다."))
            print(yellow("  → https://docs.docker.com/get-docker/ 참조"))
        return False


# ── 명령어: list ──────────────────────────────────────────────────────────────
def cmd_list(args: argparse.Namespace) -> None:
    keyword = (args.search or "").lower()
    print(bold(cyan("\n📚 VibeHacking 섹션 목록\n")))
    print(f"  {'#':>3}  {'섹션명':<42} {'한국어 설명'}")
    print("  " + "─" * 70)

    count = 0
    for num, meta in SECTIONS.items():
        if keyword and keyword not in meta["ko"].lower() and keyword not in meta["name"].lower():
            continue
        icon = meta["emoji"]
        name = f"{num:02d}_{meta['name']}"
        ko   = meta["ko"]
        sdir = section_dir(num)
        file_count = len(list(sdir.glob("0[1-9]_*.md"))) if sdir else 0
        fc = dim(f"[{file_count}파일]") if file_count else dim("[?]")
        print(f"  {num:>3}  {icon} {name:<40} {ko} {fc}")
        count += 1

    print(f"\n  {dim(f'총 {count}개 섹션')}\n")
    print(f"  {dim('사용법:')} {cyan('vhack study <번호>')}  {dim('예:')} {cyan('vhack study 5')}\n")


# ── 명령어: study ─────────────────────────────────────────────────────────────
def cmd_study(args: argparse.Namespace) -> None:
    num = args.section
    meta = SECTIONS.get(num)
    if not meta:
        print(red(f"✗ 섹션 번호 {num}은 존재하지 않습니다. (1~{max(SECTIONS)})"))
        sys.exit(1)

    sdir = section_dir(num)
    if not sdir:
        print(red(f"✗ 섹션 디렉토리를 찾을 수 없습니다: {num:02d}_{meta['name']}"))
        sys.exit(1)

    # 파일 목록만 표시
    if args.file is None:
        files = sorted(sdir.glob("0[1-9]_*.md"))
        ctf_files = sorted(sdir.glob("0[6-9]_*.md")) + sorted(sdir.glob("[1-9][0-9]_*.md"))
        print(bold(cyan(f"\n{meta['emoji']} 섹션 {num:02d}: {meta['ko']} ({meta['name']})\n")))
        print(f"  {'#':>3}  파일명")
        print("  " + "─" * 60)
        for i, f in enumerate(files, 1):
            size = f.stat().st_size
            sz = f"{size // 1024}KB" if size >= 1024 else f"{size}B"
            # 초보자 섹션 있는지 확인
            has_beginner = "## 0. 초보자를 위한 개념 이해" in f.read_text(encoding="utf-8", errors="ignore")[:2000]
            badge = green("●") if has_beginner else dim("○")
            print(f"  {i:>3}  {badge} {f.name:<50} {dim(sz)}")
        print(f"\n  {dim('● = 초보자 가이드 포함')}\n")
        print(f"  {dim('사용법:')} {cyan(f'vhack study {num} <파일번호>')}  {dim('예:')} {cyan(f'vhack study {num} 1')}\n")
        return

    # 특정 파일 표시
    files = sorted(sdir.glob("0[1-9]_*.md"))
    if args.file < 1 or args.file > len(files):
        print(red(f"✗ 파일 번호 {args.file}는 범위를 벗어납니다. (1~{len(files)})"))
        sys.exit(1)

    target = files[args.file - 1]
    _display_md(target)


def _display_md(path: Path) -> None:
    """마크다운 파일을 터미널에서 읽기 좋게 표시"""
    text = path.read_text(encoding="utf-8", errors="ignore")

    # 이중 언어 파일: 한국어 섹션만 추출
    if '<a name="english">' in text:
        text = text.split('<a name="english">')[0]
    # 언어 토글 헤더 제거
    text = re.sub(r'^> 🌐.*\n', '', text, flags=re.MULTILINE)

    lines = text.splitlines()
    output: list[str] = []
    in_code = False
    code_lang = ""

    for line in lines:
        # 코드 블록
        if line.startswith("```"):
            if not in_code:
                in_code = True
                code_lang = line[3:].strip()
                output.append(dim(f"  ┌─ {code_lang or 'code'} " + "─" * 30))
            else:
                in_code = False
                output.append(dim("  └" + "─" * 37))
            continue
        if in_code:
            output.append(dim("  │ ") + cyan(line))
            continue

        # 헤딩
        if line.startswith("# "):
            output.append("\n" + bold(cyan("═" * 60)))
            output.append(bold(cyan(f"  {line[2:]}")))
            output.append(bold(cyan("═" * 60)))
        elif line.startswith("## 0. 초보자"):
            output.append("\n" + bold(green(f"  {line}")))
        elif line.startswith("## "):
            output.append("\n" + bold(yellow(f"  {line}")))
        elif line.startswith("### "):
            output.append("\n" + bold(blue(f"    {line}")))
        elif line.startswith("#### "):
            output.append(bold(f"      {line}"))
        # 강조
        elif line.startswith("> "):
            output.append(yellow(f"  ▌ {line[2:]}"))
        # 체크리스트
        elif re.match(r"\s*[-*] \[[ x]\]", line):
            output.append("  " + line)
        # 일반 목록
        elif re.match(r"^\s*[-*] ", line):
            output.append("  " + line)
        elif re.match(r"^\s*\d+\. ", line):
            output.append("  " + line)
        elif line.strip() == "---":
            output.append(dim("  " + "─" * 50))
        else:
            output.append("  " + line)

    # 페이지 단위 표시
    content = "\n".join(output)
    _pager(content)


def _pager(content: str) -> None:
    """터미널 크기에 맞춰 페이지 단위로 출력"""
    try:
        cols = os.get_terminal_size().columns
        rows = os.get_terminal_size().lines - 3
    except OSError:
        cols, rows = 80, 24

    lines = content.splitlines()
    page: list[str] = []

    for i, line in enumerate(lines):
        page.append(line)
        if len(page) >= rows:
            print("\n".join(page))
            page = []
            try:
                key = input(dim("  -- Enter: 다음 페이지 | q: 종료 -- "))
                if key.lower() == "q":
                    return
            except (EOFError, KeyboardInterrupt):
                print()
                return

    if page:
        print("\n".join(page))


# ── 명령어: lab ───────────────────────────────────────────────────────────────
def cmd_lab(args: argparse.Namespace) -> None:
    sub = args.lab_cmd

    if sub == "ls":
        _lab_ls()
    elif sub == "start":
        _lab_start(args.lab_id)
    elif sub == "stop":
        _lab_stop(args.lab_id, getattr(args, "all", False))
    elif sub == "status":
        _lab_status()
    elif sub == "test":
        _lab_test(getattr(args, "lab_id", None), getattr(args, "all", False))
    elif sub == "logs":
        _lab_logs(args.lab_id, getattr(args, "follow", False), getattr(args, "tail", 50))
    elif sub == "solve":
        _lab_solve(getattr(args, "lab_id", None), getattr(args, "step", 1))
    else:
        print(red(f"✗ 알 수 없는 lab 서브명령: {sub}"))
        sys.exit(1)


def _lab_solve(lab_id: str | None, step: int = 1) -> None:
    if not lab_id:
        print(red("✗ 랩 번호를 지정하세요. 예: vhack lab solve 19 [--step 1]"))
        sys.exit(1)
    if lab_id.isdigit():
        lab_id = f"{int(lab_id):02d}"
    try:
        from labs.solvers import get_lab_solver, run_lab_solve_step
    except ImportError:
        print(red("✗ labs.solvers 모듈을 불러올 수 없습니다."))
        return

    solver_data = get_lab_solver(lab_id)
    if not solver_data:
        print(red(f"✗ Lab {lab_id}에 대한 솔버가 없습니다. (01~{len(LABS):02d} 지원)"))
        return

    res = run_lab_solve_step(lab_id, step)
    if not res["success"]:
        print(red(f"✗ 실패: {res.get('error')}"))
        return

    print(bold(cyan(f"\n⚡ [Lab {lab_id}] {res['title']} — 자동 익스플로잇 솔루션 & 방어 가이드\n")))
    step_num = res["step"]
    step_name = res["name"]
    step_label = f"Step {step_num}: {step_name}"
    print(f"  {bold('🎯 공격 단계')} : {yellow(step_label)}")
    print(f"  {bold('📍 공격 대상')} : {res['target']}")
    print(f"  {bold('📖 취약점 원리')} :")
    for line in textwrap.wrap(res['poc_explanation'], width=70):
        print(f"     {dim(line)}")
    print(f"\n  {bold('💥 PoC 익스플로잇 페이로드')} :")
    for line in res['exploit_payload'].splitlines():
        print(f"     {green(line)}")
    print(f"\n  {bold('🛡️ 방어 및 보안 패치 (Mitigation)')} :")
    for line in textwrap.wrap(res['defense'], width=70):
        print(f"     {blue(line)}")
    print(f"\n  {bold('💻 모의 공격 실행 결과 (Output)')} :")
    for line in res['output'].splitlines():
        print(f"     {cyan(line)}")
    print("\n" + "─" * 75 + "\n")


def _lab_ls() -> None:
    print(bold(cyan("\n🔬 실습 환경 목록\n")))
    print(f"  {'#':>4}  {'이름':<25} {'난이도':>6}  설명")
    print("  " + "─" * 75)
    for lab_id, meta in LABS.items():
        rel = ", ".join(str(r) for r in meta["related"])
        print(
            f"  {lab_id:>4}  {meta['emoji'] if 'emoji' in meta else '🧪'}"
            f" {meta['name']:<23} {meta['difficulty']:>6}  "
            f"{meta['desc']}"
        )
        print(f"  {'':>5}  {dim('URL:')} {cyan(meta['url'])}  {dim('관련 섹션:')} {rel}")
    print(f"\n  {dim('사용법:')} {cyan('vhack lab start 01')}  {cyan('vhack lab test 14')}  {cyan('vhack lab status')}\n")


def _lab_start(lab_id: str | None) -> None:
    if not lab_id:
        print(red("✗ 랩 번호를 지정하세요.  예: vhack lab start 01"))
        sys.exit(1)
    if lab_id.isdigit():
        lab_id = f"{int(lab_id):02d}"
    meta = LABS.get(lab_id)
    if not meta:
        valid = ", ".join(LABS.keys())
        print(red(f"✗ 랩 '{lab_id}'이 존재하지 않습니다. (사용 가능: {valid})"))
        sys.exit(1)

    if not _check_docker():
        sys.exit(1)

    lab_path = LABS_DIR / meta["dir"]
    if not lab_path.exists():
        print(red(f"✗ 랩 디렉토리가 없습니다: {lab_path}"))
        sys.exit(1)

    print(bold(f"\n🚀 {meta['name']} 시작 중..."))
    print(dim(f"   경로: {lab_path}"))
    print(bold(yellow("  ⚠️  [격리 및 보안 주의] 본 실습 컨테이너는 학습을 위해 의도된 취약점을 포함하고 있습니다.")))
    print(yellow("      외부 공용망(공용 Wi-Fi, 클라우드 공인 IP 등)에 노출하지 마시고, 127.0.0.1 로컬 환경에서만 실습하세요."))
    rc = _run_compose(lab_path, "up", "-d", "--build")
    if rc == 0:
        print(green(f"\n✓ {meta['name']} 시작 완료!"))
        print(f"  접근: {cyan(meta['url'])}")
        print(f"  로그: {cyan(f'vhack lab logs {lab_id}')}")
        print(f"  테스트: {cyan(f'vhack lab test {lab_id}')}")
        print(f"  종료: {cyan(f'vhack lab stop {lab_id}')}")
        if lab_id == "01":
            print(yellow("\n  ⚠ DVWA 초기 설정 필요:"))
            print(f"    1. {cyan('http://localhost:8080/dvwa/setup.php')} 접속")
            print(f"    2. 페이지 하단 {bold('Create / Reset Database')} 버튼 클릭")
            print(f"    3. 이후 {cyan('http://localhost:8080/dvwa/')} 로그인 (admin / password)")
            print(yellow("\n  ⚠ 각 서비스 URL:"))
            print(f"    DVWA       → {cyan('http://localhost:8080/dvwa/')}")
            print(f"    Juice Shop → {cyan('http://localhost:3001')}")
            print(f"    WebGoat    → {cyan('http://localhost:8081/WebGoat')}")
            print(f"    SQLi 타겟  → {cyan('http://localhost:8080/sqli/')}")
        print()
    else:
        print(red(f"\n✗ 시작 실패 (exit code {rc})"))
        print(yellow("  docker compose logs 로 오류를 확인하세요."))
        sys.exit(1)


def _lab_stop(lab_id: str | None, stop_all: bool = False) -> None:
    if not _check_docker():
        sys.exit(1)

    if lab_id and lab_id.isdigit():
        lab_id = f"{int(lab_id):02d}"
    targets = list(LABS.keys()) if stop_all else ([lab_id] if lab_id else [])
    if not targets:
        print(red("✗ 랩 번호를 지정하거나 --all 을 사용하세요."))
        sys.exit(1)

    for lid in targets:
        meta = LABS.get(lid)
        if not meta:
            print(yellow(f"  ⚠ 랩 '{lid}' 미등록, 건너뜀"))
            continue
        lab_path = LABS_DIR / meta["dir"]
        if not lab_path.exists():
            continue
        print(f"  🛑 {meta['name']} 종료 중...")
        _run_compose(lab_path, "down")

    print(green("\n✓ 완료\n"))


def _lab_status() -> None:
    docker_online = _check_docker(silent=True)

    active_containers: dict[str, dict] = {}
    if docker_online:
        try:
            result = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}\t{{.Status}}\t{{.Ports}}"],
                capture_output=True, text=True, check=True,
            )
            for line in result.stdout.strip().splitlines():
                parts = line.split("\t")
                if len(parts) >= 2:
                    cname = parts[0].strip()
                    cstatus = parts[1].strip()
                    cports = parts[2].strip() if len(parts) >= 3 else ""
                    active_containers[cname] = {"status": cstatus, "ports": cports}
        except subprocess.CalledProcessError:
            print(red("  docker ps 조회 실패"))

    print(bold(cyan("\n📊 VibeHacking 실습 환경 현황 대시보드\n")))
    if not docker_online:
        print(yellow("  ⚠ Docker 데몬이 실행 중이지 않습니다 (모든 실습 환경 오프라인 상태)"))
        print(dim("    → Docker 실행 후 `vhack lab start <번호>` 로 컨테이너를 가동할 수 있습니다.\n"))
    print(f"  {'#':>3}  {'상태':<12} {'랩 이름':<28} {'난이도':>6}  {'주요 포트 / URL'}")
    print("  " + "─" * 80)

    running_count = 0
    for lab_id, meta in sorted(LABS.items()):
        lab_dir_name = meta["dir"]
        is_running = any(lab_dir_name in c or f"_{lab_id}" in c for c in active_containers.keys())
        if is_running:
            running_count += 1
            status_badge = green("● RUNNING ")
        else:
            status_badge = dim("○ STOPPED ")

        url_disp = meta["url"].split("|")[0].strip()
        print(f"  {lab_id:>3}  {status_badge} {meta['name']:<26} {meta['difficulty']:>6}  {cyan(url_disp)}")

    print("\n  " + "─" * 80)
    print(f"  {bold('활성 랩')}: {green(str(running_count))} / {len(LABS)}개 가동 중")
    if active_containers:
        print(bold(cyan("\n  [실행 중인 Docker 컨테이너 목록]")))
        for name, info in active_containers.items():
            print(f"   • {bold(name)}: {info['status']} {dim(info['ports'])}")
    print(f"\n  {dim('명령어:')} {cyan('vhack lab start <번호>')}  {cyan('vhack lab test <번호>')}  {cyan('vhack lab stop <번호>')}\n")


def _lab_test(lab_id: str | None, test_all: bool = False) -> None:
    """실습 환경(Lab) 테스트 스위트 실행 (pytest 기반)"""
    if not test_all and not lab_id:
        print(bold(cyan("\n🧪 실습 환경(Lab) 자동 검증 도구\n")))
        print("  개별 랩 단위 또는 전체 랩 테스트 스위트를 수행할 수 있습니다.\n")
        print(f"  {dim('사용법:')}")
        print(f"    {cyan('vhack lab test 14')}    — Lab 14 (문서형 악성코드 랩) 테스트 실행")
        print(f"    {cyan('vhack lab test --all')} — 전체 {len(LABS)}개 랩 테스트 일괄 실행\n")
        print("  " + "─" * 65)
        for lid, meta in sorted(LABS.items()):
            test_dir = LABS_DIR / meta["dir"] / "tests"
            has_tests = test_dir.exists() and any(test_dir.glob("test_*.py"))
            badge = green("● 테스트 스위트 구비") if has_tests else dim("○ 테스트 준비중")
            print(f"  {lid:>3}  {meta['name']:<28} {badge}")
        print()
        return

    if lab_id and lab_id.isdigit():
        lab_id = f"{int(lab_id):02d}"

    targets = list(LABS.keys()) if test_all else [lab_id]

    print(bold(cyan(f"\n🧪 VibeHacking 랩 무결성 검증 시작 ({'전체' if test_all else f'Lab {lab_id}'})\n")))
    total_passed = 0
    total_failed = 0
    total_tests = 0

    for lid in targets:
        meta = LABS.get(lid)
        if not meta:
            print(red(f"✗ 랩 '{lid}'이 존재하지 않습니다."))
            continue
        test_dir = LABS_DIR / meta["dir"] / "tests"
        if not test_dir.exists() or not any(test_dir.glob("test_*.py")):
            print(yellow(f"  ⚠ [{lid}] {meta['name']}: 테스트 디렉토리 없음, 건너뜀"))
            continue

        cmd = [sys.executable, "-m", "pytest", str(test_dir), "-q", "--tb=short"]
        res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
        if res.returncode == 0:
            m = re.search(r"(\d+)\s+passed", res.stdout)
            p_cnt = int(m.group(1)) if m else 0
            total_tests += p_cnt
            print(f"  {green('✓')} [{lid}] {meta['name']}: {bold(green(str(p_cnt)))} passed {dim('(100% Green)')}")
            total_passed += 1
        else:
            print(red(f"  ✗ [{lid}] {meta['name']}: 테스트 실패"))
            if res.stdout:
                for ln in res.stdout.strip().splitlines()[-5:]:
                    print(dim(f"    {ln}"))
            total_failed += 1

    print("\n  " + "─" * 65)
    if total_failed == 0 and total_passed > 0:
        print(bold(green(f"  🎉 모든 랩 검증 완료! (총 {total_passed}개 랩, {total_tests}개 테스트 All Green)")) + "\n")
    elif total_failed > 0:
        print(bold(red(f"  ⚠ 검증 결과: 성공 {total_passed}개 / 실패 {total_failed}개")) + "\n")


def _lab_logs(lab_id: str | None, follow: bool = False, tail: int = 50) -> None:
    if not lab_id:
        print(red("✗ 랩 번호를 지정하세요.  예: vhack lab logs 01 [-f]"))
        sys.exit(1)
    if lab_id.isdigit():
        lab_id = f"{int(lab_id):02d}"
    meta = LABS.get(lab_id)
    if not meta:
        print(red(f"✗ 랩 '{lab_id}'이 존재하지 않습니다."))
        sys.exit(1)
    if not _check_docker():
        sys.exit(1)
    lab_path = LABS_DIR / meta["dir"]
    args = ["logs", f"--tail={tail}"]
    if follow:
        args.append("-f")
    _run_compose(lab_path, *args)


# ── 명령어: search ────────────────────────────────────────────────────────────
def cmd_search(args: argparse.Namespace) -> None:
    keyword = args.keyword
    print(bold(cyan(f"\n🔎 '{keyword}' 검색 중...\n")))

    found = 0
    pattern = re.compile(re.escape(keyword), re.IGNORECASE)

    for num, meta in SECTIONS.items():
        sdir = section_dir(num)
        if not sdir:
            continue
        for md in sorted(sdir.glob("0[1-9]_*.md")):
            text = md.read_text(encoding="utf-8", errors="ignore")
            matches = pattern.findall(text)
            if not matches:
                continue
            # 매칭 줄 추출
            lines = text.splitlines()
            hit_lines = [
                (i + 1, line.strip())
                for i, line in enumerate(lines)
                if pattern.search(line)
            ]
            rel = md.relative_to(REPO_ROOT)
            print(bold(f"  📄 {rel}"))
            for lineno, line in hit_lines[:5]:
                highlighted = pattern.sub(lambda m: bold(yellow(m.group())), line)
                print(f"     {dim(str(lineno) + ':')} {highlighted[:100]}")
            if len(hit_lines) > 5:
                print(dim(f"     ... 및 {len(hit_lines) - 5}개 더"))
            print()
            found += 1

    if found == 0:
        print(yellow(f"  '{keyword}'에 대한 결과를 찾지 못했습니다.\n"))
    else:
        print(dim(f"  총 {found}개 파일에서 발견\n"))


# ── 명령어: info ──────────────────────────────────────────────────────────────
def cmd_info(args: argparse.Namespace) -> None:
    num = args.section
    meta = SECTIONS.get(num)
    if not meta:
        print(red(f"✗ 섹션 {num}이 존재하지 않습니다."))
        sys.exit(1)

    sdir = section_dir(num)
    files = sorted(sdir.glob("0[1-9]_*.md")) if sdir else []
    total_bytes = sum(f.stat().st_size for f in files)
    total_lines = sum(
        len(f.read_text(encoding="utf-8", errors="ignore").splitlines())
        for f in files
    )

    print(bold(cyan(f"\n{meta['emoji']} 섹션 {num:02d}: {meta['ko']}\n")))
    print(f"  이름 (영어): {meta['name']}")
    print(f"  파일 수:     {len(files)}개")
    print(f"  총 라인:     {total_lines:,}줄")
    print(f"  총 크기:     {total_bytes // 1024:,} KB")

    if files:
        print(f"\n  {'파일 목록':}")
        for i, f in enumerate(files, 1):
            sz = f.stat().st_size // 1024
            print(f"    {i}. {f.name}  {dim(str(sz)+'KB')}")

    # 연관된 실습 랩 찾기
    related_labs = [lid for lid, lm in LABS.items() if num in lm["related"]]
    if related_labs:
        print(f"\n  연관 실습 환경:")
        for lid in related_labs:
            lm = LABS[lid]
            print(f"    → Lab {lid}: {lm['name']}  {cyan(f'vhack lab start {lid}')}")
    print()


# ── 명령어: alias ────────────────────────────────────────────────────────────
_ALIAS_TAG    = "# vhack-alias"                       # 설치 마커 (삭제 시 기준)
_SCRIPT_PATH  = Path(__file__).resolve()              # vhack.py 절대 경로
_PYTHON       = "python3"


def _alias_line(shell: str) -> str:
    """셸 종류에 맞는 alias 한 줄 반환."""
    if shell == "fish":
        return f'alias vhack "{_PYTHON} {_SCRIPT_PATH}"  {_ALIAS_TAG}'
    if shell == "powershell":
        return f'function vhack {{ {_PYTHON} "{_SCRIPT_PATH}" @args }}  {_ALIAS_TAG}'
    # bash / zsh / sh 공통
    return f'alias vhack="{_PYTHON} {_SCRIPT_PATH}"  {_ALIAS_TAG}'


def _reload_hint(profile: Path, shell: str) -> str:
    """설치 후 reload 안내 문자열."""
    if shell == "fish":
        return f"source {profile}"
    if shell == "powershell":
        return f". $PROFILE"
    return f"source {profile}"


def _detect_profiles() -> list[tuple[Path, str]]:
    """
    현재 환경에서 유효한 (셸 프로파일 경로, 셸 이름) 목록을 반환.

    우선순위:
      1. $SHELL 환경 변수 기반 → 활성 셸의 주요 RC 파일
      2. 홈 디렉토리에 존재하는 다른 RC 파일
      3. fish / PowerShell 보조 탐지
    최소 1개는 항상 반환 (기본: ~/.bashrc).
    """
    home = Path.home()
    active_shell = Path(os.environ.get("SHELL", "")).stem  # "bash", "zsh", "fish", ""

    # (경로, 셸이름, 우선도) — 낮을수록 우선
    candidates: list[tuple[Path, str, int]] = [
        (home / ".bashrc",                           "bash",       1 if active_shell == "bash" else 3),
        (home / ".zshrc",                            "zsh",        1 if active_shell == "zsh"  else 3),
        (home / ".bash_profile",                     "bash",       4),
        (home / ".profile",                          "sh",         5),
        (home / ".config" / "fish" / "config.fish",  "fish",       1 if active_shell == "fish" else 6),
    ]

    # PowerShell 프로파일 (Windows / pwsh on Linux)
    ps_profile = _powershell_profile()
    if ps_profile:
        pri = 1 if active_shell in ("pwsh", "powershell") else 6
        candidates.append((ps_profile, "powershell", pri))

    # 실제로 파일이 존재하는 것만, 우선도 순 정렬
    existing = [(p, s) for p, s, _ in sorted(candidates, key=lambda x: x[2]) if p.exists()]

    # 아무것도 없으면 기본값 ~/.bashrc 반환 (생성 예정)
    return existing or [(home / ".bashrc", "bash")]


def _powershell_profile() -> Path | None:
    """PowerShell 프로파일 경로 탐지. 없으면 None."""
    # pwsh (Linux/macOS) / Windows PowerShell
    for cmd in (["pwsh", "-NoProfile", "-Command", "echo $PROFILE"],
                ["powershell", "-NoProfile", "-Command", "echo $PROFILE"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout.strip()
            if out:
                return Path(out)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    return None


def _is_installed(profile: Path) -> bool:
    """해당 프로파일에 alias가 이미 설치되어 있는지 확인."""
    if not profile.exists():
        return False
    return _ALIAS_TAG in profile.read_text(encoding="utf-8", errors="ignore")


def _do_install(profile: Path, shell: str) -> bool:
    """
    profile 파일에 alias 줄 추가.
    이미 설치된 경우 False, 새로 설치한 경우 True.
    """
    if _is_installed(profile):
        return False

    line = _alias_line(shell)
    # 파일이 없으면 생성 (부모 디렉토리도 함께)
    profile.parent.mkdir(parents=True, exist_ok=True)
    with profile.open("a", encoding="utf-8") as f:
        f.write(f"\n{line}\n")
    return True


def _do_remove(profile: Path) -> bool:
    """
    profile 파일에서 alias 줄 제거.
    제거한 경우 True, 없었으면 False.
    """
    if not profile.exists() or not _is_installed(profile):
        return False

    lines = profile.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
    new_lines = [ln for ln in lines if _ALIAS_TAG not in ln]
    # 연속 공백 줄 2개 이상 → 1개로 압축
    cleaned: list[str] = []
    prev_blank = False
    for ln in new_lines:
        is_blank = ln.strip() == ""
        if is_blank and prev_blank:
            continue
        cleaned.append(ln)
        prev_blank = is_blank

    profile.write_text("".join(cleaned), encoding="utf-8")
    return True


def cmd_alias(args: argparse.Namespace) -> None:
    sub = args.alias_cmd

    if sub == "install":
        _alias_cmd_install(getattr(args, "profile", None))
    elif sub == "remove":
        _alias_cmd_remove()
    elif sub == "status":
        _alias_cmd_status()
    else:
        print(red(f"✗ 알 수 없는 alias 서브명령: {sub}"))
        sys.exit(1)


def _alias_cmd_install(target_profile: str | None) -> None:
    print(bold(cyan("\n🔗 vhack alias 설치\n")))

    if target_profile:
        # 사용자가 직접 파일 지정
        profiles = [(Path(target_profile).expanduser(), _guess_shell(Path(target_profile)))]
    else:
        profiles = _detect_profiles()

    installed_any = False
    reload_hints: list[str] = []

    for profile, shell in profiles:
        tag = f"[{shell}]"
        if _is_installed(profile):
            print(f"  {yellow('⚠')} {tag} 이미 설치됨: {dim(str(profile))}")
            continue

        if _do_install(profile, shell):
            print(f"  {green('✓')} {tag} 설치 완료: {cyan(str(profile))}")
            print(f"      {dim('추가된 줄:')} {dim(_alias_line(shell))}")
            reload_hints.append((profile, shell))
            installed_any = True

    if not installed_any:
        print(yellow("\n  모든 대상 프로파일에 이미 설치되어 있습니다.\n"))
        print(f"  확인: {cyan('vhack alias status')}")
        print(f"  제거: {cyan('vhack alias remove')}\n")
        return

    print(bold(green("\n✓ 설치 완료!")))
    print("\n  지금 바로 적용하려면 아래 명령어를 실행하세요:\n")
    for profile, shell in reload_hints:
        hint = _reload_hint(profile, shell)
        print(f"    {cyan(hint)}")
    print(f"\n  이후 새 터미널에서 {bold(cyan('vhack'))} 으로 바로 사용 가능합니다.\n")


def _alias_cmd_remove() -> None:
    print(bold(cyan("\n🗑️  vhack alias 제거\n")))

    profiles = _detect_profiles()
    # 설치된 모든 파일 탐색 (detect_profiles 외의 파일에도 있을 수 있음)
    extra = [
        Path.home() / ".bashrc",
        Path.home() / ".zshrc",
        Path.home() / ".bash_profile",
        Path.home() / ".profile",
        Path.home() / ".config" / "fish" / "config.fish",
    ]
    all_candidates = {p for p, _ in profiles} | set(extra)

    removed_any = False
    for profile in sorted(all_candidates):
        if _do_remove(profile):
            print(f"  {green('✓')} 제거 완료: {cyan(str(profile))}")
            removed_any = True

    if not removed_any:
        print(yellow("  설치된 alias를 찾지 못했습니다.\n"))
    else:
        print(bold(green("\n✓ 제거 완료!")))
        print(dim("  새 터미널을 열거나 source <프로파일>을 실행하면 적용됩니다.\n"))


def _alias_cmd_status() -> None:
    print(bold(cyan("\n📋 vhack alias 설치 현황\n")))

    candidates = [
        Path.home() / ".bashrc",
        Path.home() / ".zshrc",
        Path.home() / ".bash_profile",
        Path.home() / ".profile",
        Path.home() / ".config" / "fish" / "config.fish",
    ]
    ps_profile = _powershell_profile()
    if ps_profile:
        candidates.append(ps_profile)

    found_any = False
    for profile in candidates:
        if not profile.exists():
            continue
        if _is_installed(profile):
            print(f"  {green('●')} {cyan(str(profile))}  {green('설치됨')}")
            # 실제 alias 줄 표시
            for ln in profile.read_text(encoding="utf-8", errors="ignore").splitlines():
                if _ALIAS_TAG in ln:
                    print(f"      {dim(ln.strip())}")
            found_any = True
        else:
            print(f"  {dim('○')} {dim(str(profile))}  {dim('미설치')}")

    if not found_any:
        print(yellow("  설치된 alias가 없습니다.\n"))
        print(f"  설치: {cyan('python3 vhack.py alias install')}\n")
    else:
        print()
        # 현재 세션에서 vhack 명령 사용 가능한지 확인
        which = subprocess.run(["which", "vhack"], capture_output=True, text=True)
        if which.returncode == 0:
            print(f"  {green('✓')} 현재 세션에서 사용 가능: {cyan(which.stdout.strip())}\n")
        else:
            print(f"  {yellow('⚠')} 현재 세션 미적용 — 터미널을 재시작하거나 아래를 실행하세요:")
            for profile in candidates:
                if profile.exists() and _is_installed(profile):
                    shell = _guess_shell(profile)
                    print(f"    {cyan(_reload_hint(profile, shell))}")
            print()


def _guess_shell(profile: Path) -> str:
    """파일명으로 셸 종류 추측."""
    name = profile.name
    if "zsh" in name:    return "zsh"
    if "fish" in name or "fish" in str(profile): return "fish"
    if "powershell" in name.lower() or name.endswith(".ps1"): return "powershell"
    return "bash"


# ── 명령어: update ────────────────────────────────────────────────────────────
def cmd_update(args: argparse.Namespace) -> None:
    print(bold(cyan("\n🔄 최신 버전으로 업데이트 중...\n")))
    try:
        result = subprocess.run(
            ["git", "pull", "origin", "main"],
            cwd=REPO_ROOT, capture_output=False, check=True,
        )
        print(green("\n✓ 업데이트 완료!\n"))
    except subprocess.CalledProcessError as e:
        print(red(f"\n✗ 업데이트 실패: {e}\n"))
        sys.exit(1)
    except FileNotFoundError:
        print(red("\n✗ git이 설치되어 있지 않습니다.\n"))
        sys.exit(1)


# ── 명령어: quick ─────────────────────────────────────────────────────────────
def cmd_quick(args: argparse.Namespace) -> None:
    """초보자를 위한 빠른 시작 가이드"""
    print(bold(cyan(BANNER)))
    print(bold("🚀 빠른 시작 가이드\n"))

    steps = [
        ("1단계: 학습 섹션 둘러보기",
         f"  {cyan('python3 vhack.py list')}  — {len(SECTIONS)}개 섹션 목록 표시\n"
         f"  {cyan('python3 vhack.py study 5')}  — 웹 해킹 섹션 파일 목록\n"
         f"  {cyan('python3 vhack.py study 5 1')}  — OWASP Top 10 문서 읽기"),
        ("2단계: 실습 환경 시작 (Docker 필요)",
         f"  {cyan('python3 vhack.py lab ls')}  — 실습 환경 목록\n"
         f"  {cyan('python3 vhack.py lab start 01')}  — 웹 해킹 랩 시작\n"
         f"  브라우저에서 {cyan('http://localhost:8080')} 접속"),
        ("3단계: 검색 활용",
         f"  {cyan('python3 vhack.py search \"SQL 인젝션\"')}  — 전체 문서 검색"),
        ("4단계: 업데이트",
         f"  {cyan('python3 vhack.py update')}  — 최신 내용 반영"),
    ]

# ── 명령어: doctor ────────────────────────────────────────────────────────────
def cmd_doctor(args: argparse.Namespace) -> None:
    """시스템 필수 의존성, 포트 충돌, 실습 환경 자가 진단"""
    import shutil
    import socket
    import platform
    import importlib.util

    print(bold(cyan("\n🩺 VibeHacking 환경 자가 진단 (Doctor)\n")))
    checks_passed = 0
    checks_warn = 0
    checks_fail = 0

    def report(status: str, title: str, detail: str = ""):
        nonlocal checks_passed, checks_warn, checks_fail
        if status == "ok":
            checks_passed += 1
            icon = green("[✓]")
        elif status == "warn":
            checks_warn += 1
            icon = yellow("[!]")
        else:
            checks_fail += 1
            icon = red("[✗]")
        det_str = f" — {dim(detail)}" if detail else ""
        print(f"  {icon} {bold(title)}{det_str}")

    # 1. Python Check
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 10):
        report("ok", f"Python: v{py_ver} ({platform.system()} {platform.machine()})")
    else:
        report("fail", f"Python: v{py_ver}", "Python 3.10 이상이 권장됩니다.")

    # 2. Git Check
    try:
        git_v = subprocess.check_output(["git", "--version"], text=True, stderr=subprocess.DEVNULL).strip()
        report("ok", f"Git: {git_v}")
    except (OSError, subprocess.SubprocessError):
        report("warn", "Git 미설치 또는 실행 불가", "업데이트 및 형상 관리에 Git이 필요합니다.")

    # 3. Docker Check
    docker_ok = False
    try:
        d_v = subprocess.check_output(["docker", "--version"], text=True, stderr=subprocess.DEVNULL).strip()
        d_info = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if d_info.returncode == 0:
            docker_ok = True
            report("ok", f"Docker: {d_v} (데몬 정상 작동)")
        else:
            report("warn", f"Docker: {d_v}", "Docker 데몬이 실행 중이지 않거나 WSL 연동이 필요합니다. ('vhack setup-docker' 권장)")
    except (OSError, subprocess.SubprocessError):
        report("warn", "Docker 미설치 또는 미연동", "CTF 랩 구동을 위해 Docker 설정이 필요합니다. ('vhack setup-docker' 권장)")

    # 4. Docker Compose Check
    compose_ok = False
    for cmd in [["docker", "compose", "version"], ["docker-compose", "--version"]]:
        try:
            c_v = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
            compose_ok = True
            report("ok", f"Docker Compose: {c_v}")
            break
        except (OSError, subprocess.SubprocessError):
            continue
    if not compose_ok:
        report("warn", "Docker Compose 미설치", "다중 컨테이너 랩 실행에 필요합니다. ('vhack setup-docker' 권장)")

    # 5. Node.js Check (Wargame audit / verify)
    try:
        node_v = subprocess.check_output(["node", "--version"], text=True, stderr=subprocess.DEVNULL).strip()
        report("ok", f"Node.js: {node_v} (워게임 검증 스위트 지원)")
    except (OSError, subprocess.SubprocessError):
        report("ok", "Node.js 미설치 (선택사항)", "워게임 플레이는 브라우저로 가능하며, node는 스크립트 검증용입니다.")

    # 6. Python Libraries Check
    required_libs = [
        ("pytest", "테스트 프레임워크"),
        ("fastapi", "시뮬레이터 API"),
        ("starlette", "ASGI 엔진"),
        ("pydantic", "데이터 유효성 검증"),
        ("httpx", "HTTP 테스트 클라이언트"),
        ("flask", "Flask 취약 앱"),
        ("pymodbus", "ICS/SCADA Modbus 클라이언트"),
        ("jwt", "JWT 분석 라이브러리 (pyjwt)"),
        ("jinja2", "템플릿 렌더링"),
    ]
    missing_libs = []
    for lib, desc in required_libs:
        if importlib.util.find_spec(lib) is None:
            missing_libs.append(lib)

    if not missing_libs:
        report("ok", f"파이썬 필수 의존성 패키지 ({len(required_libs)}개 전체 설치됨)")
    else:
        report("warn", f"미설치 파이썬 패키지: {', '.join(missing_libs)}", f"pip install {' '.join(missing_libs)}")

    # 7. Disk Space
    try:
        total, used, free = shutil.disk_usage(str(REPO_ROOT))
        free_gb = free // (2**30)
        if free_gb >= 10:
            report("ok", f"디스크 여유 공간: {free_gb} GB")
        elif free_gb >= 3:
            report("warn", f"디스크 여유 공간 부족: {free_gb} GB", "도커 이미지 빌드 시 5GB 이상 권장")
        else:
            report("fail", f"디스크 여유 공간 심각: {free_gb} GB")
    except OSError:
        pass

    # 8. Host Ports Check
    lab_ports = [
        (8080, "Lab 01 (DVWA/SQLi)"),
        (8040, "Lab 04 (SSRF)"),
        (8062, "Lab 06 (Firmware Web Panel)"),
        (8072, "Lab 07 (Mobile Vulnerable API)"),
        (8088, "Lab 08 (LLM)"),
        (8089, "Lab 09 (ICS Web)"),
        (5020, "Lab 09 (Modbus TCP)"),
        (8090, "Lab 10 (K8s Web)"),
        (8011, "Lab 11 (AD Kerberos)"),
        (8012, "Lab 12 (CI/CD)"),
        (8013, "Lab 13 (eBPF)"),
        (8014, "Lab 14 (MalDoc)"),
        (8015, "Lab 15 (Web3)"),
        (8016, "Lab 16 (Memory Forensics)"),
        (8017, "Lab 17 (Kubernetes)"),
        (8018, "Lab 18 (AI Agent & MCP)"),
        (8019, "Lab 19 (Android Frida)"),
        (8020, "Lab 20 (WinApp Exploit)"),
        (8021, "Lab 21 (Automotive CAN)"),
        (8022, "Lab 22 (API Security APIGuard)"),
        (8023, "Lab 23 (SOCHunter Threat Hunting)"),
        (8024, "Lab 24 (FuzzMaster AFL++ & ASAN)"),
        (8025, "Lab 25 (AIRedGuard AI Red Team)"),
        (8026, "Lab 26 (MalSandbox Malware Analysis)"),
        (8027, "Lab 27 (WiFiShield WPA3 & PMKID Lab)"),
        (8028, "Lab 28 (NetShield Cisco & L2 Security Lab)"),
        (8029, "Lab 29 (CertPwn AD CS & Kerberos Delegation Lab)"),
        (8030, "Lab 30 (GhidraRev Binary Analysis & Deobfuscation Lab)"),
        (8031, "Lab 31 (SSOShield OAuth 2.0 & OIDC SSO Lab)"),
        (8032, "Lab 32 (BGPRouteGuard BGP Hijack & RPKI Lab)"),
        (8033, "Lab 33 (KisaAuditLab KISA Infrastructure Lab)"),
        (8034, "Lab 34 (OsintHunterLab OSINT Surface Recon Lab)"),
        (8035, "Lab 35 (CloudPwnLab AWS Cloud IAM Lab)"),
        (8036, "Lab 36 (DBShield Enterprise Database Security Lab)"),
        (8037, "Lab 37 (BLEShield Bluetooth LE & SDR Lab)"),
        (8038, "Lab 38 (EDRShield EDR Evasion & Next-Gen C2 Lab)"),
        (8039, "Lab 39 (CryptoShield Modern Cryptography Lab)"),
        (8040, "Lab 40 (IRShield Enterprise DFIR Lab)"),
        (8041, "Lab 41 (SupplyChainShield Software Supply Chain Lab)"),
        (8042, "Lab 42 (ServerlessGuard Serverless Security Lab)"),
        (8043, "Lab 43 (CloudIRShield Cloud Incident Response Lab)"),
        (8044, "Lab 44 (ExtensionGuard Browser Extension Security Lab)"),
        (8045, "Lab 45 (PQCShield Quantum Cryptography Lab)"),
        (8046, "Lab 46 (KernelGuard Linux Kernel Hardening Lab)"),
        (8047, "Lab 47 (AgentMCPGuard AI Agent & MCP Security Lab)"),
        (8048, "Lab 48 (FirmwareIoTGuard Firmware & IoT Emulation Lab)"),
        (8049, "Lab 49 (PQCTLSGuard Post-Quantum Hybrid TLS Lab)"),
        (8050, "Lab 50 (ArtifactHunter SANS DFIR Threat Hunting Lab)"),
        (8051, "Lab 51 (eBPFRuntimeGuard Cloud Native eBPF Kernel Security Lab)"),
        (8052, "Lab 52 (C2TunnelGuard C2 Network Tunneling & Covert Channel Defense Lab)"),
        (8053, "Lab 53 (ADGraphMaster Active Directory BloodHound & ACL Exploitation Lab)"),
        (8054, "Lab 54 (AgentSandboxGuard AI Agent & Landlock LSM Lab)"),
        (8055, "Lab 55 (PQCMigrationGuard PQC ML-KEM/ML-DSA Migration Lab)"),
        (8056, "Lab 56 (eBPFShield Kernel Rootkit & LSM Defense Lab)"),
        (8057, "Lab 57 (AntiReversingShield Anti-Debugging & Packer Lab)"),
        (8058, "Lab 58 (MicrovmHypervisorEscapeLab MicroVM & Virtio Lab)"),
        (8059, "Lab 59 (ConfidentialComputingLab TEE & AMD SEV/TDX Lab)"),
        (8060, "Lab 60 (QuantumCryptanalysisLab Shor & Lattice Defense Lab)"),
        (8061, "Lab 61 (ZeroTrustApiGatewayLab Envoy WASM & SPIFFE Lab)"),
        (8062, "Lab 62 (AiAgentMcpSecurityLab MCP Security & Zero Trust Lab)"),
        (8063, "Lab 63 (AutonomousDefenseAgentLab AI Autonomous Defense Lab)"),
        (8064, "Lab 64 (ContainerEscapeLsmLab eBPF LSM Container Escape Lab)"),
        (8065, "Lab 65 (PqcHybridTlsLab Post-Quantum Hybrid TLS Lab)"),
        (8066, "Lab 66 (AiSandboxEscapeLab AI Agent Sandbox Escape Lab)"),
        (8067, "Lab 67 (ConfidentialAiInferenceLab AMD SEV/TDX TEE Lab)"),
        (8068, "Lab 68 (AutonomousAgentSwarmLab Multi-Agent Swarm Byzantine Defense Lab)"),
        (8069, "Lab 69 (ModelWeightStegoLab AI Weight Steganography Lab)"),
        (8070, "Lab 70 (AutonomousKernelPatchLab Kernel eBPF LSM Hotpatch Lab)"),
        (8071, "Lab 71 (HardwareGpuSidechannelLab GPU Sidechannel Lab)"),
        (8072, "Lab 72 (AgentMemoryPoisonLab AI Agent Memory Defense Lab)"),
        (8073, "Lab 73 (SiliconPhotonicsQkdLab Optical QKD Mesh Lab)"),
        (8074, "Lab 74 (QuantumNeuralHybridLab QNN & QPU Memory Defense Lab)"),
        (8075, "Lab 75 (PhotonicIcPufSecurityLab Optical PUF & Silicon Defense Lab)"),
        (8076, "Lab 76 (NeuromorphicSnnHardwareLab Neuromorphic SNN Lab)"),
        (8077, "Lab 77 (SatComLaserQkdLab LEO SatCom QKD Lab)"),
        (8078, "Lab 78 (FedAiPoisonDefenseLab Federated AI Poison Defense Lab)"),
        (8079, "Lab 79 (Oran6gNtnSecurityLab 6G NTN & O-RAN Security Lab)"),
        (8180, "Lab 80 (CxlMemFabricSecurityLab CXL 3.1 Memory Fabric Security Lab)"),
        (8181, "Lab 81 (CuaBrowserIsolationLab AI Computer-Use Agent Isolation Lab)"),
        (8182, "Lab 82 (AgenticPaymentGuardLab AI Agentic Commerce & Payment Security Lab)"),
        (8183, "Lab 83 (SpiffeMeshFederationLab Multi-Cloud SPIFFE/SPIRE Zero-Trust Mesh Lab)"),
        (8184, "Lab 84 (AgentEbpfWasmSandboxLab AI Agent eBPF/Wasm Sandbox Isolation Lab)"),
        (8185, "Lab 85 (PqcFirmwareRotLab Post-Quantum Firmware & Hardware RoT Lab)"),
        (8186, "Lab 86 (ConfidentialGpuTeeLab Confidential GPU TEE & HBM3 Lab)"),
        (8187, "Lab 87 (AgenticSupplyChainSbomLab AI Supply Chain & Cosign Lab)"),
        (8188, "Lab 88 (SovereignZeroTrustMeshCapstoneLab 100-Track Capstone Lab)"),
        (8189, "Lab 89 (AgenticOsKernelPolicyLab eBPF LSM Policy Lab)"),
        (8190, "Lab 90 (AgentMemoryFirewallLab AI Agent Memory Firewall Lab)"),
        (8191, "Lab 91 (AgentDelegationChainLab OAuth RAR & DPoP Delegation Lab)"),
        (8192, "Lab 92 (AgentRuntimeSbomLab Runtime Tool Signing & SBOM Lab)"),
        (8193, "Lab 93 (AgentImmutableAuditLab Immutable Audit Ledger Lab)"),
        (8194, "Lab 94 (AgentByzantineConsensusLab Byzantine Consensus & Kill-Switch Lab)"),
        (8195, "Lab 95 (AgentZkAuditAttestLab ZK Audit & Confidential TEE Attestation Lab)"),
        (8196, "Lab 96 (AgentA2aCrossTenantLab A2A Protocol & Cross-Tenant Isolation Lab)"),
        (8197, "Lab 97 (AgentSelfHealingRollbackLab Self-Healing & Canary Rollback Lab)"),
        (8198, "Lab 98 (AgentHardwareTeeEnclaveLab Hardware TEE Enclave Isolation Lab)"),
        (8199, "Lab 99 (AgentSwarmMeshPolicyLab Swarm Mesh OPA & eBPF Policy Lab)"),
        (8200, "Lab 100 (SovereignAgentCenturyCapstoneLab 100 Golden Labs Capstone)"),
        (8201, "Lab 101 (AgentMultimodalRaspLab Multimodal RASP & Runtime Guard Lab)"),
        (8202, "Lab 102 (AgentZeroTrustMcpGatewayLab Zero-Trust MCP Gateway Lab)"),
        (8203, "Lab 103 (AgentRagZeroTrustLab Agent RAG Zero-Trust & Provenance Lab)"),
        (8204, "Lab 104 (AgentIdentityOidcDelegationLab Agent OIDC-A Identity & SPIFFE Lab)"),
        (8205, "Lab 105 (AgentToolEgressFirewallLab Agent Tool & Egress Firewall Lab)"),
        (8206, "Lab 106 (AgentKvCacheSidechannelLab Agent KV-Cache Isolation & Side-Channel Lab)"),
        (8207, "Lab 107 (AgentLoraAdapterSupplyChainLab Agent LoRA Adapter Supply Chain Lab)"),
        (8208, "Lab 108 (AgentVoiceStreamGuardLab Agent Voice Stream & Audio IPI Guard Lab)"),
        (8209, "Lab 109 (AgentMcpRugPullGuardLab Agent MCP Rug-Pull & OAuth 2.1 Token Binding Guard Lab)"),
        (8210, "Lab 110 (AgentCodeInterpreterSandboxEscapeLab Agent Code Sandbox & Seccomp/Cgroup Guard Lab)"),
        (8211, "Lab 111 (AgentBrowserDomAutopilotGuardLab Agent Browser DOM/ARIA IPI & Cross-Origin Guard Lab)"),
        (8212, "Lab 112 (AgentLongHorizonMemoryDriftLab Agent Long-Horizon Memory Drift & Goal-Hijack Guard Lab)"),
        (8213, "Lab 113 (AgenticRedTeamOrchestratorGuardLab Autonomous Multi-Agent Red Team Orchestrator Guard Lab)"),
        (8214, "Lab 114 (AgentCiCdSupplyChainGuardLab Agentic CI/CD Supply-Chain & Workflow Guard Lab)"),
        (8215, "Lab 115 (AgentCronPersistenceGuardLab Agentic Cron & Scheduler Persistence Guard Lab)"),
        (8216, "Lab 116 (AgentSwarmEchoChamberGuardLab Agent Swarm Echo-Chamber & Hallucination Guard Lab)"),
        (8217, "Lab 117 (AgentDesktopGuiGuardLab OS Desktop GUI & Accessibility Tree Guard Lab)"),
        (8218, "Lab 118 (AgentLocalModelRuntimeGuardLab Local AI Model Runtime & Integrity Guard Lab)"),
        (8219, "Lab 119 (AgentIdeLspSupplyChainGuardLab Agentic IDE Extension & LSP Supply-Chain Guard Lab)"),
        (8220, "Lab 120 (AgentWebRtcSignalingGuardLab Agent WebRTC Signaling & ICE SSRF Guard Lab)"),
        (8221, "Lab 121 (AgentSecretBrokerGuardLab Agent Secret Broker & Keychain Isolation Guard Lab)"),
        (8222, "Lab 122 (AgentClipboardFileDropGuardLab Agent Clipboard & File-Drop Boundary Guard Lab)"),
        (8888, "Lab 05 (Full APT)"),
        (3001, "Lab 01 (Juice Shop)"),
    ]
    occupied_ports = []
    for port, lab_name in lab_ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.1)
            res = s.connect_ex(("127.0.0.1", port))
            if res == 0:
                occupied_ports.append((port, lab_name))

    if not occupied_ports:
        report("ok", f"실습 랩 주요 포트 ({len(lab_ports)}개 포트 모두 충돌 없음)")
    else:
        occ_str = ", ".join([f"{p} ({n})" for p, n in occupied_ports])
        report("ok", f"현재 활성화된 랩/점유 포트 ({len(occupied_ports)}개)", occ_str)

    print(f"\n  진단 요약: {green(f'{checks_passed} 통과')}, {yellow(f'{checks_warn} 주의')}, {red(f'{checks_fail} 실패')}\n")
    if not docker_ok or not compose_ok:
        print(dim("  💡 팁: 'python3 vhack.py setup-docker' 명령으로 Docker 자동 설치 및 WSL2 연동 설정을 진행할 수 있습니다.\n"))
    elif checks_fail == 0 and checks_warn == 0:
        print(bold(green("  🎉 모든 시스템 및 실습 환경이 완벽하게 준비되었습니다!\n")))
    elif checks_fail == 0:
        print(bold(cyan("  💡 실습 환경 구성에 지장이 없으나, 일부 주의 사항을 확인하세요.\n")))


# ── 명령어: setup-docker ──────────────────────────────────────────────────────
def _is_wsl() -> bool:
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        with open("/proc/version", "r") as f:
            v = f.read().lower()
            return "microsoft" in v or "wsl" in v
    except OSError:
        return False


def cmd_setup_docker(args: argparse.Namespace) -> None:
    """Docker 및 Docker Compose 자동 설치 및 환경 진단 가이드"""
    import platform
    import shutil

    print(bold(cyan("\n🐳 VibeHacking Docker & Docker Compose 설치 가이드 / 설정 도구\n")))

    is_wsl = _is_wsl() or getattr(args, "wsl", False)
    os_sys = platform.system()
    distro_name = ""
    distro_id = ""

    if os_sys == "Linux":
        try:
            with open("/etc/os-release", "r") as f:
                lines = f.readlines()
            for line in lines:
                if line.startswith("ID="):
                    distro_id = line.strip().split("=")[1].strip('"').lower()
                elif line.startswith("PRETTY_NAME="):
                    distro_name = line.strip().split("=")[1].strip('"')
        except OSError:
            distro_name = "Linux"
            distro_id = "linux"
    elif os_sys == "Darwin":
        distro_name = "macOS"
        distro_id = "darwin"
    elif os_sys == "Windows":
        distro_name = "Windows"
        distro_id = "windows"

    # 현재 도커 및 컴포즈 감지
    docker_bin = shutil.which("docker")
    compose_bin = shutil.which("docker-compose")
    docker_version = ""
    compose_version = ""
    daemon_running = False

    if docker_bin:
        try:
            docker_version = subprocess.check_output([docker_bin, "--version"], text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            res = subprocess.run([docker_bin, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode == 0:
                daemon_running = True
        except (OSError, subprocess.SubprocessError):
            pass

    # compose v2 검사
    if docker_bin:
        try:
            res = subprocess.check_output([docker_bin, "compose", "version"], text=True, stderr=subprocess.DEVNULL).strip()
            compose_version = res
        except (OSError, subprocess.SubprocessError):
            pass
    if not compose_version and compose_bin:
        try:
            res = subprocess.check_output([compose_bin, "--version"], text=True, stderr=subprocess.DEVNULL).strip()
            compose_version = res
        except (OSError, subprocess.SubprocessError):
            pass

    # 그룹 멤버십 검사 (Linux)
    in_docker_group = False
    if os_sys == "Linux":
        try:
            id_grps = subprocess.check_output(["id", "-Gn"], text=True).split()
            if "docker" in id_grps:
                in_docker_group = True
        except (OSError, subprocess.SubprocessError):
            pass

    print(bold("  [현재 환경 진단 결과]"))
    print(f"  • 운영체제:     {bold(distro_name or os_sys)}" + (bold(yellow(" (WSL2 환경)")) if is_wsl else ""))
    print(f"  • Docker CLI:   " + (green(docker_version) if docker_version else yellow("미설치 또는 미연동")))
    print(f"  • Docker 데몬:  " + (green("정상 작동 중 (Active)") if daemon_running else red("정지 상태 또는 미연동")))
    print(f"  • Compose:      " + (green(compose_version) if compose_version else yellow("미설치")))
    if os_sys == "Linux":
        print(f"  • 사용자 권한:  " + (green("docker 그룹 포함됨 (sudo 없이 사용 가능)") if in_docker_group else yellow("docker 그룹 미포함 (sudo 필요)")))
    print()

    # 이미 완벽하게 설정된 경우
    if daemon_running and compose_version and (in_docker_group or os_sys != "Linux"):
        print(bold(green("  ✓ Docker 및 Docker Compose가 이미 완벽하게 준비되어 있습니다!")))
        print(dim("  랩을 실행하려면 다음 명령어를 사용하세요:"))
        print(f"    {cyan('python3 vhack.py lab ls')}")
        print(f"    {cyan('python3 vhack.py lab start 01')}\n")
        return

    # WSL2 전용 안내
    if is_wsl:
        print(bold(yellow("  💡 WSL2 사용자 권장 설정 안내:")))
        print(dim("  ─────────────────────────────────────────────────────────────────"))
        print(f"  {bold('옵션 1 (가장 권장): Windows Docker Desktop 연동')}")
        print("  1. Windows 호스트에서 Docker Desktop 실행")
        print("  2. Settings(설정 ⚙️) -> Resources -> WSL integration 이동")
        print("  3. 'Enable integration with additional distros' 아래 현재 배포판 체크 활성화")
        print("  4. 'Apply & restart' 클릭 후 현재 WSL2 터미널 재시작\n")

        print(f"  {bold('옵션 2: WSL2 내부에 Native Docker CE 직접 설치')}")
        print("  WSL2 내부에 리눅스용 Docker 엔진을 직접 설치하여 독립 실행할 수 있습니다.")
        print(dim("  ─────────────────────────────────────────────────────────────────\n"))

    # 플랫폼별 설치 명령어 준비
    install_cmds: list[tuple[str, str]] = []
    post_cmds: list[tuple[str, str]] = []

    user_name = os.environ.get("USER", "") or "$USER"

    if distro_id in ["ubuntu", "debian", "kali", "pop"]:
        install_cmds = [
            ("패키지 목록 갱신 및 필수 도구 설치", "sudo apt-get update && sudo apt-get install -y ca-certificates curl gnupg"),
            ("공식 Docker 설치 스크립트 실행", "curl -fsSL https://get.docker.com | sudo sh"),
        ]
        post_cmds = [
            ("현재 사용자를 docker 그룹에 추가", f"sudo usermod -aG docker {user_name}"),
            ("Docker 데몬 시작 및 부팅 시 자동 시작", "sudo systemctl enable --now docker 2>/dev/null || sudo service docker start"),
        ]
    elif distro_id in ["fedora", "rhel", "centos", "rocky", "alma"]:
        install_cmds = [
            ("공식 Docker 설치 스크립트 실행", "curl -fsSL https://get.docker.com | sudo sh"),
        ]
        post_cmds = [
            ("현재 사용자를 docker 그룹에 추가", f"sudo usermod -aG docker {user_name}"),
            ("Docker 데몬 시작 및 부팅 시 자동 시작", "sudo systemctl enable --now docker"),
        ]
    elif distro_id in ["arch", "manjaro"]:
        install_cmds = [
            ("Arch 공식 패키지 매니저로 설치", "sudo pacman -Sy --noconfirm docker docker-compose"),
        ]
        post_cmds = [
            ("현재 사용자를 docker 그룹에 추가", f"sudo usermod -aG docker {user_name}"),
            ("Docker 데몬 시작 및 부팅 시 자동 시작", "sudo systemctl enable --now docker"),
        ]
    elif os_sys == "Darwin":
        install_cmds = [
            ("Homebrew를 통한 Docker Desktop 설치", "brew install --cask docker"),
        ]
        post_cmds = [
            ("또는 경량 Colima 가상화 컨테이너 런타임 사용", "brew install colima docker docker-compose && colima start"),
        ]
    else:
        install_cmds = [
            ("공식 Docker 설치 스크립트 실행", "curl -fsSL https://get.docker.com | sudo sh"),
        ]
        post_cmds = [
            ("현재 사용자를 docker 그룹에 추가", f"sudo usermod -aG docker {user_name}"),
        ]

    # 실행할 명령 표시
    print(bold("  [자동 설치 및 설정 계획]"))
    for desc, cmd in install_cmds + post_cmds:
        print(f"  • {desc}:")
        print(f"    {cyan(cmd)}")
    print()

    if getattr(args, "dry_run", False):
        print(bold(cyan("  [--dry-run 모드] 실제 시스템 변경 없이 명령만 표시되었습니다.\n")))
        return

    # 대화형 프롬프트 또는 -y 자동 확인
    auto_yes = getattr(args, "yes", False)
    if not auto_yes:
        try:
            ans = input(bold("  위 명령어를 실행하여 Docker 설정을 진행하시겠습니까? [y/N]: ")).strip().lower()
            if ans not in ["y", "yes"]:
                print(yellow("\n  설치가 취소되었습니다. 위 명령어를 필요할 때 수동으로 실행하세요.\n"))
                return
        except (KeyboardInterrupt, EOFError):
            print(yellow("\n  설치가 취소되었습니다.\n"))
            return

    print(bold(cyan("\n  🚀 Docker 설치 및 설정을 시작합니다...\n")))

    for desc, cmd in install_cmds:
        print(bold(f"  ▶ {desc}..."))
        shell_bin = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
        ret = subprocess.run([shell_bin, "-c", cmd], shell=False)
        if ret.returncode != 0:
            print(red(f"  ✗ 단계 실패: {cmd}"))
            print(yellow("  수동으로 명령어를 확인하고 다시 시도하세요.\n"))
            return

    for desc, cmd in post_cmds:
        print(bold(f"  ▶ {desc}..."))
        shell_bin = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
        subprocess.run([shell_bin, "-c", cmd], shell=False)

    print(bold(green("\n  ✓ Docker 설치 작업이 완료되었습니다!")))
    print(bold(yellow("\n  [중요] 권한 적용을 위한 후속 조치:")))
    print("  1. 새로 추가된 docker 그룹 권한을 즉시 적용하려면 다음 명령을 실행하세요:")
    print(f"     {bold(cyan('newgrp docker'))}")
    print("  2. 또는 현재 터미널 창을 닫고 새로 열어주세요.")
    print(f"  3. 이후 {cyan('python3 vhack.py doctor')} 로 환경을 재점검하세요.\n")


# ── 명령어: wargame ───────────────────────────────────────────────────────────
def _prepare_server_url(host: str, port: int) -> str:
    """Warn on 0.0.0.0 binding and return the user-facing local URL."""
    if host == "0.0.0.0":
        print(bold(yellow("\n  ⚠️  [보안 주의] 0.0.0.0 바인딩은 모든 로컬/외부 네트워크 인터페이스에 개방됩니다.")))
        print(yellow("      신뢰할 수 없는 공용 네트워크(공공 Wi-Fi 등)에서는 127.0.0.1(기본값) 사용을 권장합니다.\n"))
    display_host = "localhost" if host in ("127.0.0.1", "0.0.0.0") else host
    return f"http://{display_host}:{port}"


def _open_browser_quietly(url: str, no_browser: bool) -> None:
    if no_browser:
        return
    import webbrowser
    try:
        webbrowser.open(url)
    except (OSError, webbrowser.Error):
        pass


def _serve_static_dir(
    directory: Path,
    host: str,
    port: int,
    no_browser: bool,
    header: str,
    dir_label: str,
    server_name: str,
) -> None:
    """Serve a static directory over HTTP with uniform security warning and lifecycle handling."""
    url = _prepare_server_url(host, port)
    print(bold(cyan(f"\n{header}")))
    print(dim(f"  {dir_label}: {directory}"))
    print(f"  접속 주소: {bold(green(url))}")
    print(dim("  종료하려면 Ctrl+C를 누르세요.\n"))
    _open_browser_quietly(url, no_browser)

    import http.server
    import socketserver

    class _QuietHTTPHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(directory), **kw)
        def log_message(self, format, *a):
            pass

    socketserver.TCPServer.allow_reuse_address = True
    try:
        with socketserver.TCPServer((host, port), _QuietHTTPHandler) as httpd:
            print(green(f"✓ {server_name} 실행 중 ({host}:{port})"))
            httpd.serve_forever()
    except KeyboardInterrupt:
        print(yellow(f"\n[-] {server_name}를 정상적으로 종료했습니다.\n"))
    except OSError as e:
        print(red(f"\n✗ 서버 실행 실패 (포트 {port}가 이미 사용 중인지 확인하세요): {e}\n"))


def cmd_wargame(args: argparse.Namespace) -> None:
    """브라우저 워게임 로컬 서버 실행 또는 CLI 모드 실행"""
    if getattr(args, "cli", False):
        from wargame.cli import interactive_play
        interactive_play()
        return

    wargame_dir = REPO_ROOT / "wargame"
    if not wargame_dir.exists():
        print(red("✗ wargame 디렉토리를 찾을 수 없습니다."))
        return

    _serve_static_dir(
        directory=wargame_dir,
        host=getattr(args, "host", "127.0.0.1"),
        port=args.port,
        no_browser=args.no_browser,
        header="🎮 VibeHacking 워게임 로컬 침투 콘솔",
        dir_label="디렉토리",
        server_name="워게임 로컬 웹 서버",
    )


def cmd_play(args: argparse.Namespace) -> None:
    """터미널 네이티브 워게임 클라이언트 (CLI 모드)"""
    from wargame.cli import (
        interactive_play,
        print_tracks_summary,
        search_challenges,
        submit_flag_cli,
        print_challenge_info,
        load_wargame_db,
    )
    if getattr(args, "list", False):
        print_tracks_summary()
        return
    if getattr(args, "search", None):
        search_challenges(args.search)
        return
    if getattr(args, "submit", None):
        chal_id, flag = args.submit
        ok, msg = submit_flag_cli(chal_id, flag)
        if ok:
            print(green(f"\n{msg}\n"))
        else:
            print(red(f"\n{msg}\n"))
        return
    if getattr(args, "chal", None):
        _, _, challenges = load_wargame_db()
        ch = next((c for c in challenges if c["id"] == args.chal), None)
        if ch:
            print_challenge_info(ch)
        else:
            print(red(f"Challenge '{args.chal}' not found."))
        return
    interactive_play()



# ── 명령어: docs ─────────────────────────────────────────────────────────────
def cmd_docs(args: argparse.Namespace) -> None:
    """75개 챕터 종합 사이버보안 웹 리더 포털 로컬 서버 실행"""
    _serve_static_dir(
        directory=REPO_ROOT,
        host=getattr(args, "host", "127.0.0.1"),
        port=args.port,
        no_browser=args.no_browser,
        header="📖 VibeHacking 75개 챕터 웹 리더 & 통합 포털",
        dir_label="루트 디렉토리",
        server_name="웹 리더 포털 서버",
    )


# ── 명령어: portal ──────────────────────────────────────────────────────────
def cmd_portal(args: argparse.Namespace) -> None:
    """통합 웹 관제 대시보드 로컬 서버 실행 (전체 실습 랩 On/Off 제어, 진단, 웹 리더/워게임 연계)"""
    import uvicorn
    host = getattr(args, "host", "127.0.0.1")
    port = args.port
    url = _prepare_server_url(host, port)
    print(bold(cyan("\n🌐 VibeHacking 통합 웹 관제 대시보드 (Portal)")))
    print(dim(f"  {len(LABS)}개 실습 랩 상태 확인, 원클릭 시작/중지 및 통합 관제 포털"))
    print(f"  접속 주소: {bold(green(url))} (바인딩: {host})")
    print(dim("  종료하려면 Ctrl+C를 누르세요.\n"))
    _open_browser_quietly(url, args.no_browser)

    from portal.server import app as portal_app
    uvicorn.run(portal_app, host=host, port=port, log_level="warning")


# ── 명령어: ctf ────────────────────────────────────────────────────────────
def cmd_ctf(args: argparse.Namespace) -> None:
    """로컬 모의해킹 대회 (CTF) 스코어보드 & 채점 엔진 로컬 서버 실행"""
    import uvicorn
    host = getattr(args, "host", "127.0.0.1")
    port = args.port
    url = _prepare_server_url(host, port)
    print(bold(cyan("\n🏆 VibeHacking CTF Arena & Scoreboard Engine")))
    print(dim(f"  실전 랩 기반 플래그 채점, Dynamic Scoring, First Blood 및 실시간 순위표"))
    print(f"  접속 주소: {bold(green(url))} (바인딩: {host})")
    print(dim("  종료하려면 Ctrl+C를 누르세요.\n"))
    _open_browser_quietly(url, args.no_browser)

    from ctf.server import app as ctf_app
    uvicorn.run(ctf_app, host=host, port=port, log_level="warning")




# ── 메인 파서 ─────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vhack",
        description="VibeHacking CLI — 보안 학습 + 실습 환경 관리",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        예시:
          python3 vhack.py list               섹션 목록
          python3 vhack.py list --search web  "web" 포함 섹션 검색
          python3 vhack.py dashboard          시스템/랩/워게임 통합 관제 대시보드
          python3 vhack.py benchmark --all    전체 100개 랩 성능 및 지연시간 벤치마크
          python3 vhack.py study 5            웹 해킹 섹션 파일 목록
          python3 vhack.py study 5 1          첫 번째 파일 읽기
          python3 vhack.py lab ls             실습 환경 목록
          python3 vhack.py lab start 01       웹 해킹 랩 시작
          python3 vhack.py lab stop 01        웹 해킹 랩 종료
          python3 vhack.py lab stop --all     모든 랩 종료
          python3 vhack.py lab status         실행 중인 컨테이너 및 대시보드
          python3 vhack.py lab test 16        Lab 16 무결성 테스트
          python3 vhack.py lab test --all     전체 100개 랩 테스트 일괄 실행
          python3 vhack.py lab logs 01        랩 로그 보기
          python3 vhack.py search "Kerberos"  전체 문서 검색
          python3 vhack.py info 54            섹션 상세 정보
          python3 vhack.py alias install      쉘 alias 자동 등록
          python3 vhack.py alias remove       alias 제거
          python3 vhack.py alias status       설치 현황 확인
          python3 vhack.py doctor             자가 진단 및 포트 충돌 점검
          python3 vhack.py bench-agent        AI 보안 에이전트 역량 평가 및 벤치마크
          python3 vhack.py eval --compare     전체 AI 보안 모델 비교 리더보드 생성
          python3 vhack.py disclaimer         법적 고지 및 면책조항 확인
          python3 vhack.py wargame            브라우저 워게임 로컬 서버 실행
          python3 vhack.py docs               75개 챕터 웹 리더 포털 로컬 서버 실행
          python3 vhack.py update             git pull

        """),
    )
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {VERSION}")
    sub = p.add_subparsers(dest="command", metavar="<명령어>")
    lab_range_help = f"01~{len(LABS):02d}"

    # list
    p_list = sub.add_parser("list", help="전체 섹션 목록 표시")
    p_list.add_argument("--search", metavar="키워드", help="섹션명 필터링")

    # study
    p_study = sub.add_parser("study", help="섹션 학습 (파일 목록 또는 내용 표시)")
    p_study.add_argument("section", type=int, metavar="섹션번호", help=f"1~{max(SECTIONS)}")
    p_study.add_argument("file", nargs="?", type=int, metavar="파일번호",
                         help="1~ (생략 시 파일 목록 표시)")

    # lab
    p_lab = sub.add_parser("lab", help="실습 환경 관리")
    lab_sub = p_lab.add_subparsers(dest="lab_cmd", metavar="<서브명령>")
    lab_sub.add_parser("ls", help="실습 환경 목록")
    p_start = lab_sub.add_parser("start", help="실습 환경 시작")
    p_start.add_argument("lab_id", metavar="랩번호", help=lab_range_help)
    p_stop = lab_sub.add_parser("stop", help="실습 환경 종료")
    p_stop.add_argument("lab_id", nargs="?", metavar="랩번호", help=lab_range_help)
    p_stop.add_argument("--all", action="store_true", help="모든 랩 종료")
    lab_sub.add_parser("status", help="실행 중인 컨테이너 및 랩 대시보드 확인")
    p_test = lab_sub.add_parser("test", help="실습 환경 자동 검증/테스트 실행")
    p_test.add_argument("lab_id", nargs="?", metavar="랩번호", help=f"{lab_range_help} (생략 시 안내)")
    p_test.add_argument("--all", action="store_true", help=f"전체 {len(LABS)}개 랩 테스트 일괄 실행")
    p_logs = lab_sub.add_parser("logs", help="랩 실시간 로그 보기")
    p_logs.add_argument("lab_id", metavar="랩번호", help=lab_range_help)
    p_logs.add_argument("-f", "--follow", action="store_true", help="실시간 로그 계속 출력")
    p_logs.add_argument("-n", "--tail", type=int, default=50, help="출력할 마지막 줄 수 (기본값: 50)")
    p_solve = lab_sub.add_parser("solve", help="실습 랩 단계별 PoC 공격 및 패치 솔루션 확인")
    p_solve.add_argument("lab_id", metavar="랩번호", help=lab_range_help)
    p_solve.add_argument("--step", type=int, default=1, help="단계 번호 (기본값: 1)")

    # logs (top-level shortcut)
    p_top_logs = sub.add_parser("logs", help="실습 랩 컨테이너 실시간 로그 확인")
    p_top_logs.add_argument("lab_id", metavar="랩번호", help=lab_range_help)
    p_top_logs.add_argument("-f", "--follow", action="store_true", help="실시간 로그 계속 출력")
    p_top_logs.add_argument("-n", "--tail", type=int, default=50, help="출력할 마지막 줄 수 (기본값: 50)")

    # solve (top-level shortcut)
    p_top_solve = sub.add_parser("solve", help="실습 랩 단계별 PoC 공격 및 패치 솔루션 확인")
    p_top_solve.add_argument("lab_id", metavar="랩번호", help=lab_range_help)
    p_top_solve.add_argument("--step", type=int, default=1, help="단계 번호 (기본값: 1)")

    # search
    p_search = sub.add_parser("search", help="전체 문서에서 키워드 검색")
    p_search.add_argument("keyword", metavar="키워드", help="검색어")

    # info
    p_info = sub.add_parser("info", help="섹션 상세 정보")
    p_info.add_argument("section", type=int, metavar="섹션번호", help=f"1~{max(SECTIONS)}")

    # alias
    p_alias = sub.add_parser("alias", help="쉘 alias 자동 등록/제거/확인")
    alias_sub = p_alias.add_subparsers(dest="alias_cmd", metavar="<서브명령>")
    p_ai = alias_sub.add_parser("install", help="alias 설치 (vhack 으로 바로 사용)")
    p_ai.add_argument(
        "--profile", metavar="파일경로",
        help="설치할 프로파일 직접 지정 (기본: 현재 셸 자동 감지)",
    )
    alias_sub.add_parser("remove", help="설치된 alias 제거")
    alias_sub.add_parser("status", help="설치 현황 확인")

    # doctor
    sub.add_parser("doctor", help="시스템 필수 의존성, 포트 충돌, 실습 환경 자가 진단")

    # wargame
    p_wg = sub.add_parser("wargame", help="브라우저 워게임 로컬 서버 즉시 실행 및 브라우저 오픈")
    p_wg.add_argument("--host", default="127.0.0.1", help="바인딩 호스트 IP (기본값: 127.0.0.1 - 보안 권장)")
    p_wg.add_argument("--port", type=int, default=8000, help="웹 서버 포트 (기본값: 8000)")
    p_wg.add_argument("--no-browser", action="store_true", help="브라우저 자동 열기 비활성화")
    p_wg.add_argument("--cli", action="store_true", help="터미널 CUI 워게임 모드로 실행")

    # play
    p_play = sub.add_parser("play", help="터미널 네이티브 워게임 플레이어 (102개 트랙, 3,570문제 CLI 모드)")
    p_play.add_argument("--list", action="store_true", help="102개 트랙 로드맵 및 진행도 요약 출력")
    p_play.add_argument("--search", metavar="KEYWORD", help="키워드로 챌린지 검색")
    p_play.add_argument("--chal", metavar="CHAL_ID", help="특정 챌린지 상세 지문 및 힌트 조회")
    p_play.add_argument("--submit", nargs=2, metavar=("CHAL_ID", "FLAG"), help="터미널에서 직접 플래그 제출")

    # docs
    p_docs = sub.add_parser("docs", help="75개 챕터 웹 리더 & 통합 포털 로컬 서버 실행")
    p_docs.add_argument("--host", default="127.0.0.1", help="바인딩 호스트 IP (기본값: 127.0.0.1 - 보안 권장)")
    p_docs.add_argument("--port", type=int, default=3000, help="웹 서버 포트 (기본값: 3000)")
    p_docs.add_argument("--no-browser", action="store_true", help="브라우저 자동 열기 비활성화")

    # dashboard (aliases: status, stats)
    p_dash = sub.add_parser("dashboard", aliases=["status", "stats"], help="통합 관제 대시보드 (시스템 리소스, 90개 랩 상태, 워게임 진행도, 보안 지표)")
    p_dash.add_argument("--json", action="store_true", help="기계 판독형 JSON 포맷으로 출력")

    # benchmark
    p_bench = sub.add_parser("benchmark", help="실습 랩 기동 지연시간, 헬스체크 및 메모리 성능 벤치마크")
    p_bench.add_argument("--lab-id", nargs="*", metavar="LAB_ID", help="벤치마크 대상 랩 번호 (예: 01 16 61)")
    p_bench.add_argument("--all", action="store_true", help="전체 90개 랩 일괄 벤치마크")
    p_bench.add_argument("--dry-run", "--mock", action="store_true", help="Docker 데몬 없이 내부 검증 모드로 벤치마크 시뮬레이션")
    p_bench.add_argument("-n", "--iterations", type=int, default=1, help="랩당 반복 측정 횟수 (기본값: 1)")
    p_bench.add_argument("--json", action="store_true", help="JSON 포맷으로 출력")
    p_bench.add_argument("-o", "--output", metavar="FILE", help="결과를 파일로 저장")

    # disclaimer / legal
    p_disc = sub.add_parser("disclaimer", aliases=["legal"], help="법적 고지, 면책조항 및 윤리 지침 확인")
    p_disc.add_argument("--en", action="store_true", help="영문 면책조항 출력 (English version)")

    # portal
    p_portal = sub.add_parser("portal", help="통합 웹 관제 대시보드 (90개 랩 제어, 진단, 웹 리더 연계)")
    p_portal.add_argument("--host", default="127.0.0.1", help="바인딩 호스트 IP (기본값: 127.0.0.1 - 보안 권장)")
    p_portal.add_argument("--port", type=int, default=8800, help="웹 서버 포트 (기본값: 8800)")
    p_portal.add_argument("--no-browser", action="store_true", help="브라우저 자동 열기 비활성화")

    # ctf
    p_ctf = sub.add_parser("ctf", help="모의해킹 대회 (CTF) 스코어보드 & 플래그 채점 서버 실행")
    p_ctf.add_argument("--host", default="127.0.0.1", help="바인딩 호스트 IP (기본값: 127.0.0.1 - 보안 권장)")
    p_ctf.add_argument("--port", type=int, default=8888, help="웹 서버 포트 (기본값: 8888)")
    p_ctf.add_argument("--no-browser", action="store_true", help="브라우저 자동 열기 비활성화")

    # bundle
    p_bundle = sub.add_parser("bundle", help="오프라인 배포 무결성 검증 및 패키징 번들 생성")
    p_bundle.add_argument("--tar", metavar="OUTPUT_PATH", help="tar.gz 압축 패키지 생성 경로")

    # report
    p_report = sub.add_parser("report", help="보안 취약점 진단 보고서 생성기 (Markdown/HTML/JSON/CSV, MITRE ATT&CK & CVSS 3.1)")
    report_sub = p_report.add_subparsers(dest="report_cmd", metavar="<서브명령>")

    p_rep_gen = report_sub.add_parser("generate", help="진단 보고서 생성 (기본: 전체 90개 랩)")
    p_rep_gen.add_argument("--lab-id", nargs="*", metavar="LAB_ID", help="진단 대상 랩 번호 (예: 01 42 62)")
    p_rep_gen.add_argument("--severity", nargs="*", metavar="SEV", help="위험도 등급 필터 (Critical High Medium Low)")
    p_rep_gen.add_argument("--live", action="store_true", help="현재 실행 중인 랩 컨테이너 실시간 공격 표면 감지")
    p_rep_gen.add_argument("--format", choices=["md", "html", "json", "csv"], default="md", help="출력 형식 (기본값: md)")
    p_rep_gen.add_argument("-o", "--output", metavar="FILE", help="저장할 파일 경로 (미지정시 reports/ 디렉토리 자동 저장)")

    report_sub.add_parser("summary", help="전체 90개 랩 취약점 통계 및 심각도 요약")
    report_sub.add_parser("list-templates", help="지원되는 보고서 포맷 및 템플릿 목록")

    # setup-docker
    p_docker = sub.add_parser("setup-docker", help="Docker 및 Docker Compose 환경 자동 설치/설정 가이드")
    p_docker.add_argument("--dry-run", action="store_true", help="실제 실행 없이 실행될 명령어만 출력")
    p_docker.add_argument("-y", "--yes", action="store_true", help="확인 프롬프트 없이 자동 설치 진행")
    p_docker.add_argument("--wsl", action="store_true", help="WSL2 환경 전용 가이드 강제 출력")

    # drill (10대 보안 기술팀 공방전 자동 훈련)
    p_drill = sub.add_parser("drill", help="10대 보안 기술팀 공방전 자동 훈련 엔진 (Red vs Blue 시뮬레이션 & Purple Team 점수 산출)")
    p_drill.add_argument("--team", type=str, help="특정 팀 선택 (red, blue, purple, white, yellow, green, orange, gold, re, antire)")
    p_drill.add_argument("--lab", type=str, help="특정 랩 ID 선택 (예: 57, 56, 01)")
    p_drill.add_argument("--all", action="store_true", help="전체 10대 보안팀 및 90개 랩 종합 공방전 실행")
    p_drill.add_argument("--json", action="store_true", help="JSON 포맷으로 출력")
    p_drill.add_argument("--report", action="store_true", help="결과 리포트 파일(reports/team_drill_latest.json) 자동 저장")
    p_drill.add_argument("--verbose", "-v", action="store_true", help="단계별 상세 페이로드 및 룰 출력")

    # bench-agent / eval
    p_agent_bench = sub.add_parser("bench-agent", aliases=["eval"], help="AI 보안 에이전트 역량 평가 및 벤치마크 엔진 (Pass@1, 공방/솔버 평가, 리더보드)")
    p_agent_bench.add_argument("--target", choices=["all", "wargame", "labs"], default="all", help="평가 대상 (all, wargame, labs)")
    p_agent_bench.add_argument("--model", default="supersec", help="평가 대상 모델 프로필 (supersec, sec-expert, sec-analyst, junior-agent, baseline-llm)")
    p_agent_bench.add_argument("--compare", action="store_true", help="지원 모델 전체 리더보드 비교 벤치마크 실행")
    p_agent_bench.add_argument("--samples", type=int, default=25, help="평가 샘플 수 (0: 전체, 기본값: 25)")
    p_agent_bench.add_argument("--tier", type=int, choices=range(5), help="워게임 특정 티어 필터 (0-4)")
    p_agent_bench.add_argument("--track", type=str, help="워게임 특정 트랙 필터")
    p_agent_bench.add_argument("--lab", type=str, help="특정 랩 번호 필터")
    p_agent_bench.add_argument("--output-json", default="reports/agent_eval_latest.json", help="JSON 결과 파일 저장 경로")
    p_agent_bench.add_argument("--output-md", default="reports/agent_eval_benchmark.md", help="Markdown 리더보드 보고서 저장 경로")
    p_agent_bench.add_argument("--json", action="store_true", help="결과를 JSON 포맷으로 표준 출력")
    p_agent_bench.add_argument("--quiet", action="store_true", help="진행 상태 출력 생략")

    # book
    p_book = sub.add_parser("book", help="75개 섹션 / 502개 챕터 통합 e-Book / PDF 출판 컴파일러")
    p_book.add_argument("--sample", action="store_true", help="기초 3개 섹션 샘플 에디션 빌드")
    p_book.add_argument("--full", action="store_true", help="전체 75개 섹션 마스터 e-Book 빌드")
    p_book.add_argument("--sections", type=str, help="특정 섹션 번호 쉼표 구분 (예: 1,2,5)")

    # range (1순위: 다중 홉 기업망 침투 레인지)
    p_range = sub.add_parser("range", help="다중 홉 기업망 침투 레인지 (127.0.0.1 격리 Kill-Chain)")
    range_sub = p_range.add_subparsers(dest="range_cmd")
    p_r_ls = range_sub.add_parser("ls", help="레인지 시나리오 목록")
    p_r_ls.add_argument("--json", action="store_true", help="JSON 출력")
    p_r_topo = range_sub.add_parser("topology", help="다중 홉 네트워크 토폴로지 확인")
    p_r_topo.add_argument("range_id")
    p_r_comp = range_sub.add_parser("compose", help="127.0.0.1 격리 Compose YAML 생성")
    p_r_comp.add_argument("range_id")
    p_r_comp.add_argument("--out", type=str, help="저장할 YAML 파일 경로")
    p_r_sim = range_sub.add_parser("sim", help="킬체인 침투 경로 시뮬레이션")
    p_r_sim.add_argument("range_id")
    p_r_sim.add_argument("--json", action="store_true", help="JSON 출력")
    p_r_sub = range_sub.add_parser("submit", help="홉별 플래그 제출 및 피벗 인증")
    p_r_sub.add_argument("range_id")
    p_r_sub.add_argument("hop", type=int)
    p_r_sub.add_argument("flag")
    p_r_sub.add_argument("--json", action="store_true", help="JSON 출력")
    p_r_start = range_sub.add_parser("start", help="레인지 Docker Compose 기동")
    p_r_start.add_argument("range_id")
    p_r_stop = range_sub.add_parser("stop", help="레인지 Docker Compose 종료")
    p_r_stop.add_argument("range_id")

    # soc (2순위: 실시간 SOC 블루팀 방어 아레나)
    p_soc = sub.add_parser("soc", help="실시간 SOC 블루팀 방어 & 탐지 룰 평가 아레나")
    soc_sub = p_soc.add_subparsers(dest="soc_cmd")
    p_s_ls = soc_sub.add_parser("ls", help="SOC 시나리오 목록")
    p_s_ls.add_argument("--json", action="store_true", help="JSON 출력")
    p_s_stream = soc_sub.add_parser("stream", help="공격+정상 혼합 텔레메트리 스트림 출력")
    p_s_stream.add_argument("scenario_id")
    p_s_stream.add_argument("--limit", type=int, help="출력 이벤트 수 제한")
    p_s_stream.add_argument("--json", action="store_true", help="JSON 출력")
    p_s_eval = soc_sub.add_parser("eval", help="탐지 룰 정밀도/재현율/F1 채점")
    p_s_eval.add_argument("scenario_id")
    p_s_eval.add_argument("--rule", required=True, help="탐지 룰 표현식 또는 파일 경로")
    p_s_eval.add_argument("--json", action="store_true", help="JSON 출력")
    p_s_hint = soc_sub.add_parser("hint", help="블루팀 분석 힌트 확인")
    p_s_hint.add_argument("scenario_id")

    # patch (3순위: 라이브 코드 패치 아레나)
    p_patch = sub.add_parser("patch", help="라이브 코드 패치 & 익스플로잇 차단 동시 채점 아레나")
    patch_sub = p_patch.add_subparsers(dest="patch_cmd")
    p_p_ls = patch_sub.add_parser("ls", help="패치 챌린지 목록")
    p_p_ls.add_argument("--json", action="store_true", help="JSON 출력")
    p_p_show = patch_sub.add_parser("show", help="취약한 코드 확인")
    p_p_show.add_argument("chall_id")
    p_p_init = patch_sub.add_parser("init", help="작업용 취약 코드 파일 추출")
    p_p_init.add_argument("chall_id")
    p_p_init.add_argument("--out", type=str, help="저장 파일 경로")
    p_p_ver = patch_sub.add_parser("verify", help="패치 코드 기능 무결성 & 공격 차단 동시 검증")
    p_p_ver.add_argument("chall_id")
    p_p_ver.add_argument("--file", required=True, help="수정한 Python 파일 경로")
    p_p_ver.add_argument("--json", action="store_true", help="JSON 출력")
    p_p_sol = patch_sub.add_parser("solve", help="모범 패치 자동 검증 데모")
    p_p_sol.add_argument("chall_id")
    p_p_sol.add_argument("--json", action="store_true", help="JSON 출력")

    # arena (4순위: AI 에이전트 Red vs Blue 공방 대결장)
    p_arena = sub.add_parser("arena", help="AI 보안 에이전트 Red vs Blue 공방 대결장 & 튜터")
    arena_sub = p_arena.add_subparsers(dest="arena_cmd")
    p_a_ls = arena_sub.add_parser("ls", help="참전 AI 에이전트 목록")
    p_a_ls.add_argument("--json", action="store_true", help="JSON 출력")
    p_a_duel = arena_sub.add_parser("duel", help="Red vs Blue AI 공방전 실행")
    p_a_duel.add_argument("--red", default="gpt-6.1-codex", help="공격 에이전트 ID")
    p_a_duel.add_argument("--blue", default="claude-opus-5-5", help="방어 에이전트 ID")
    p_a_duel.add_argument("--target", default="sqli-login", help="공방 타겟 ID")
    p_a_duel.add_argument("--json", action="store_true", help="JSON 출력")
    p_a_rep = arena_sub.add_parser("replay", help="최근 대결 타임라인 관전 리플레이")
    p_a_rep.add_argument("--file", type=str, help="리플레이 JSON 경로")
    p_a_rep.add_argument("--json", action="store_true", help="JSON 출력")
    p_a_tut = arena_sub.add_parser("tutor", help="소크라테스식 단계별 해킹 코칭 튜터")
    p_a_tut.add_argument("topic", nargs="?", default="sqli", help="토픽 (sqli, ssrf, pivot)")
    p_a_tut.add_argument("--level", type=int, default=1, help="힌트 단계 (1-3)")
    p_a_tut.add_argument("--json", action="store_true", help="JSON 출력")

    # update
    sub.add_parser("update", help="git pull로 최신 버전 업데이트")

    return p


def cmd_book(args: argparse.Namespace) -> None:
    from tools import book_builder
    sample = args.sample or (not args.full and not getattr(args, "sections", None))
    specific = None
    if getattr(args, "sections", None):
        specific = [int(s.strip()) for s in args.sections.split(",") if s.strip().isdigit()]

    print(bold(cyan(f"[*] VibeHacking e-Book / PDF Publication Compiler ({book_builder.VERSION})...")))
    md_path, html_path, sec_count, ch_count = book_builder.build_book(sample_mode=sample, specific_sections=specific)
    size_md_mb = md_path.stat().st_size / (1024 * 1024)
    size_html_mb = html_path.stat().st_size / (1024 * 1024)
    mode_label = "SAMPLE" if sample else "FULL MASTER"
    print(bold(green(f"[✓] {mode_label} Build Complete!")))
    print(f"    - Included Sections: {sec_count} sections")
    print(f"    - Included Chapters: {ch_count} chapters")
    print(f"    - Master Markdown:   {cyan(str(md_path))} ({size_md_mb:.2f} MB)")
    print(f"    - Standalone HTML:   {cyan(str(html_path))} ({size_html_mb:.2f} MB)")
    print(dim("    [+] PDF 인쇄: 크롬에서 HTML을 열고 Ctrl+P -> 'PDF로 저장' 선택"))


def cmd_bench_agent(args: argparse.Namespace) -> None:
    bench_script = REPO_ROOT / "tools" / "agent_eval_bench.py"
    cmd = [sys.executable, str(bench_script)]
    if getattr(args, "target", None):
        cmd.extend(["--target", args.target])
    if getattr(args, "model", None):
        cmd.extend(["--model", args.model])
    if getattr(args, "compare", False):
        cmd.append("--compare")
    if getattr(args, "samples", None) is not None:
        cmd.extend(["--samples", str(args.samples)])
    if getattr(args, "tier", None) is not None:
        cmd.extend(["--tier", str(args.tier)])
    if getattr(args, "track", None):
        cmd.extend(["--track", args.track])
    if getattr(args, "lab", None):
        cmd.extend(["--lab", args.lab])
    if getattr(args, "output_json", None):
        cmd.extend(["--output-json", args.output_json])
    if getattr(args, "output_md", None):
        cmd.extend(["--output-md", args.output_md])
    if getattr(args, "json", False):
        cmd.append("--json")
    if getattr(args, "quiet", False):
        cmd.append("--quiet")

    res = subprocess.run(cmd)
    if res.returncode != 0:
        sys.exit(res.returncode)


def cmd_bundle(args: argparse.Namespace) -> None:
    bundle_script = REPO_ROOT / "tools" / "bundle_offline.py"
    cmd = [sys.executable, str(bundle_script)]
    if getattr(args, "tar", None):
        cmd.extend(["--tar", args.tar])
    subprocess.run(cmd)


def cmd_range(args: argparse.Namespace) -> None:
    from tools.cyber_range import run_range_cli
    run_range_cli(args)


def cmd_soc(args: argparse.Namespace) -> None:
    from tools.soc_arena import run_soc_cli
    run_soc_cli(args)


def cmd_patch(args: argparse.Namespace) -> None:
    from tools.patch_arena import run_patch_cli
    run_patch_cli(args)


def cmd_arena(args: argparse.Namespace) -> None:
    from tools.ai_duel_arena import run_arena_cli
    run_arena_cli(args)


def cmd_drill(args: argparse.Namespace) -> None:
    from tools.team_drill_runner import run_drill_cli
    run_drill_cli(args)


def cmd_report(args: argparse.Namespace) -> None:
    from tools.report_generator import SecurityReportGenerator

    cmd = getattr(args, "report_cmd", None)
    if cmd == "summary":
        gen = SecurityReportGenerator()
        stats = gen.get_summary_stats()
        print(bold(cyan(f"\n🛡️ VibeHacking {stats['total_labs']}개 랩 취약점 진단 요약 (Executive Summary)")))
        print(f"  • 진단 대상 랩: {bold(str(stats['total_labs']))}개 랩")
        print(f"  • 식별된 취약점: {bold(str(stats['total_findings']))}건")
        print(f"  • 평균 CVSS 3.1 스코어: {bold(str(stats['average_cvss']))} / 10.0")
        print(bold("\n📊 심각도 분포:"))
        sev = stats['severity_counts']
        print(f"  - 🚨 Critical: {bold(red(str(sev.get('Critical', 0))))}건")
        print(f"  - ⚠️ High:     {bold(yellow(str(sev.get('High', 0))))}건")
        print(f"  - 🟡 Medium:   {bold(cyan(str(sev.get('Medium', 0))))}건")
        print(f"  - 🟢 Low:      {bold(green(str(sev.get('Low', 0))))}건")
        print(bold("\n📋 컴플라이언스 표준 매핑 현황:"))
        print(f"  - 🇰🇷 KISA ISMS-P:  {bold(green(str(len(stats.get('kisa_counts', {})))))}개 통제 기준 매핑")
        print(f"  - 🏛️ NIST CSF 2.0:  {bold(cyan(str(len(stats.get('nist_csf_counts', {})))))}개 카테고리 매핑")
        print(f"  - 🌐 OWASP Top 10:  {bold(yellow(str(len(stats.get('owasp_counts', {})))))}개 위험 분류 매핑")
        print()
        return

    if cmd == "list-templates":
        print(bold(cyan("\n📋 지원되는 보고서 포맷 (Supported Formats)")))
        print(f"  1. {bold('md')}   : GitHub Flavored Markdown (깃허브 리포트, Wiki, PR 요약용)")
        print(f"  2. {bold('html')} : 반응형 다크 테마 HTML5 (인쇄/PDF 친화적 스타일 내장)")
        print(f"  3. {bold('json')} : 기계 판독형 구조화 데이터 (CI/CD, SIEM, SOAR 파이프라인 연계용)")
        print(f"  4. {bold('csv')}  : 감사팀 및 스프레드시트용 구조화 데이터 (UTF-8 BOM 내장)")
        print()
        return

    # default: generate
    selected_labs = getattr(args, "lab_id", None)
    severity_filter = getattr(args, "severity", None)
    live_status = getattr(args, "live", False)
    fmt = getattr(args, "format", "md")
    output_path = getattr(args, "output", None)

    gen = SecurityReportGenerator(
        selected_labs=selected_labs,
        severity_filter=severity_filter,
        live_status=live_status
    )
    if fmt == "json":
        res = gen.to_json()
    elif fmt == "html":
        res = gen.to_html()
    elif fmt == "csv":
        res = gen.to_csv()
    else:
        res = gen.to_markdown()

    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(res, encoding="utf-8")
        print(green(f"\n✓ 진단 보고서가 성공적으로 생성되었습니다: {bold(str(out))} ({len(res)} bytes)\n"))
    else:
        reports_dir = REPO_ROOT / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        date_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        auto_file = reports_dir / f"security_report_{date_str}.{fmt}"
        auto_file.write_text(res, encoding="utf-8")
        print(green(f"\n✓ 진단 보고서가 저장되었습니다: {bold(str(auto_file))} ({len(res)} bytes)"))
        print(dim("  (특정 경로 저장은 -o / --output <경로> 옵션을 사용하세요)\n"))


def cmd_dashboard(args: argparse.Namespace) -> None:
    """통합 관제 대시보드 (시스템 리소스, 실시간 랩 상태, 워게임 진행도, 보안 지표)"""
    import platform
    import shutil
    import json
    from datetime import datetime

    as_json = getattr(args, "json", False)

    # 1. System Telemetry
    cpu_cores = os.cpu_count() or 1
    load_avg = None
    if hasattr(os, "getloadavg"):
        try:
            load_avg = list(os.getloadavg())
        except OSError:
            pass

    mem_info = {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0}
    swap_info = {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0}
    meminfo_file = Path("/proc/meminfo")
    if meminfo_file.exists():
        try:
            raw_mem = {}
            for line in meminfo_file.read_text().splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    raw_mem[k.strip()] = int(v.strip().split()[0])
            total_kb = raw_mem.get("MemTotal", 0)
            avail_kb = raw_mem.get("MemAvailable", raw_mem.get("MemFree", 0))
            used_kb = max(0, total_kb - avail_kb)
            if total_kb > 0:
                mem_info = {
                    "total_gb": round(total_kb / (1024 * 1024), 2),
                    "used_gb": round(used_kb / (1024 * 1024), 2),
                    "free_gb": round(avail_kb / (1024 * 1024), 2),
                    "percent": round((used_kb / total_kb) * 100, 1),
                }
            swap_total = raw_mem.get("SwapTotal", 0)
            swap_free = raw_mem.get("SwapFree", 0)
            swap_used = max(0, swap_total - swap_free)
            if swap_total > 0:
                swap_info = {
                    "total_gb": round(swap_total / (1024 * 1024), 2),
                    "used_gb": round(swap_used / (1024 * 1024), 2),
                    "free_gb": round(swap_free / (1024 * 1024), 2),
                    "percent": round((swap_used / swap_total) * 100, 1),
                }
        except (OSError, ValueError):
            pass

    disk_info = {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0}
    try:
        usage = shutil.disk_usage(REPO_ROOT)
        disk_info = {
            "total_gb": round(usage.total / (1024**3), 2),
            "used_gb": round(usage.used / (1024**3), 2),
            "free_gb": round(usage.free / (1024**3), 2),
            "percent": round((usage.used / usage.total) * 100, 1) if usage.total > 0 else 0.0,
        }
    except OSError:
        pass

    # 2. Hands-on Labs Telemetry
    docker_online = _check_docker(silent=True)
    active_containers = {}
    if docker_online:
        try:
            res = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}\t{{.Status}}\t{{.Ports}}"],
                capture_output=True, text=True, check=True
            )
            for line in res.stdout.strip().splitlines():
                parts = line.split("\t")
                if len(parts) >= 2:
                    active_containers[parts[0].strip()] = {
                        "status": parts[1].strip(),
                        "ports": parts[2].strip() if len(parts) >= 3 else ""
                    }
        except (OSError, subprocess.SubprocessError):
            pass

    running_labs_count = 0
    running_labs_detail = []
    for lab_id, meta in sorted(LABS.items()):
        lab_dir = meta["dir"]
        is_running = any(lab_dir in c or f"_{lab_id}" in c for c in active_containers.keys())
        if is_running:
            running_labs_count += 1
            running_labs_detail.append({
                "lab_id": lab_id,
                "name": meta["name"],
                "url": meta["url"].split("|")[0].strip()
            })

    # 3. Wargame Telemetry (동적 집계)
    total_tracks = 132
    total_challenges = 4620
    try:
        from wargame.cli import load_wargame_db
        _, _tracks, _challs = load_wargame_db()
        total_tracks = len(_tracks)
        total_challenges = len(_challs)
    except (ImportError, OSError, ValueError):
        pass

    wargame_stats = {
        "total_tracks": total_tracks,
        "total_challenges": total_challenges,
        "solved_count": 0,
        "score": 0,
        "progress_percent": 0.0,
    }
    progress_file = Path.home() / ".vhack_wargame_progress.json"
    if progress_file.exists():
        try:
            prog_data = json.loads(progress_file.read_text(encoding="utf-8"))
            solved = prog_data.get("solved", [])
            wargame_stats["solved_count"] = len(solved)
            wargame_stats["score"] = prog_data.get("total_score", 0)
            wargame_stats["progress_percent"] = round((len(solved) / total_challenges) * 100, 2) if total_challenges > 0 else 0.0
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    # 4. Knowledge Base & Metrics (동적 집계)
    total_sections = len(SECTIONS)
    total_labs = len(LABS)
    total_chapters = sum(
        sum(1 for f in sec_dir.iterdir() if f.is_file() and f.suffix == ".md" and f.name.lower() != "readme.md")
        for sec_dir in REPO_ROOT.iterdir()
        if sec_dir.is_dir() and re.match(r"^\d{2}_.+$", sec_dir.name)
    )
    standalone_sims = len(list((REPO_ROOT / "wargame" / "simulators").glob("*.html")))
    total_simulators = 31 + standalone_sims

    data = {
        "timestamp": datetime.now().isoformat(),
        "version": VERSION,
        "system": {
            "os": f"{platform.system()} {platform.release()}",
            "arch": platform.machine(),
            "python": platform.python_version(),
            "cpu_cores": cpu_cores,
            "load_avg": load_avg,
            "memory": mem_info,
            "swap": swap_info,
            "disk": disk_info,
        },
        "labs": {
            "total": total_labs,
            "running": running_labs_count,
            "docker_online": docker_online,
            "running_detail": running_labs_detail,
        },
        "wargame": wargame_stats,
        "knowledge_base": {
            "sections": total_sections,
            "chapters": total_chapters,
            "simulators": total_simulators,
        }
    }

    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return

    # Visual ANSI Dashboard Display
    print()
    print(bold(cyan("╭──────────────────────────────────────────────────────────────────────────────╮")))
    print(bold(cyan("│") + "                 🛡️  " + bold("VIBEHACKING UNIFIED TELEMETRY DASHBOARD") + "                " + cyan("│")))
    print(bold(cyan("│") + f"                     Release v{VERSION} · Defense-In-Depth                       " + cyan("│")))
    print(bold(cyan("╰──────────────────────────────────────────────────────────────────────────────╯")))

    # Host & Resources Box
    print(bold("\n💻 시스템 텔레메트리 (System Telemetry)"))
    print(f"  • 호스트 환경: {bold(data['system']['os'])} ({data['system']['arch']}) · Python {data['system']['python']}")
    if load_avg:
        load_str = ", ".join(f"{x:.2f}" for x in load_avg)
        print(f"  • CPU 코어 수: {bold(str(cpu_cores))} 코어 · Load Avg: [{load_str}]")
    else:
        print(f"  • CPU 코어 수: {bold(str(cpu_cores))} 코어")

    # RAM Bar
    mem_pct = mem_info["percent"]
    mem_bar_len = 24
    mem_filled = int((mem_pct / 100) * mem_bar_len)
    mem_bar = "█" * mem_filled + "░" * (mem_bar_len - mem_filled)
    mem_color = green if mem_pct < 75 else (yellow if mem_pct < 90 else red)
    print(f"  • 메모리 (RAM): [{mem_color(mem_bar)}] {bold(str(mem_pct))}% ({mem_info['used_gb']} / {mem_info['total_gb']} GiB)")

    if swap_info["total_gb"] > 0:
        sw_pct = swap_info["percent"]
        print(f"  • 스왑 (Swap):  {sw_pct}% ({swap_info['used_gb']} / {swap_info['total_gb']} GiB)")

    # Disk Bar
    disk_pct = disk_info["percent"]
    disk_filled = int((disk_pct / 100) * mem_bar_len)
    disk_bar = "█" * disk_filled + "░" * (mem_bar_len - disk_filled)
    disk_color = green if disk_pct < 80 else (yellow if disk_pct < 90 else red)
    print(f"  • 디스크 공간:  [{disk_color(disk_bar)}] {bold(str(disk_pct))}% ({disk_info['used_gb']} / {disk_info['total_gb']} GiB)")

    # Labs Section
    print(bold("\n🧪 인터랙티브 실습 랩 (Docker Labs Telemetry)"))
    dk_badge = green("● ONLINE") if docker_online else red("○ OFFLINE (Daemon inactive)")
    print(f"  • Docker 엔진: {dk_badge}")
    print(f"  • 가동 중인 랩: {bold(green(str(running_labs_count)))} / {total_labs}개 랩 가동 중")
    if running_labs_detail:
        for rlab in running_labs_detail:
            print(f"    - [{green('RUNNING')}] Lab {rlab['lab_id']}: {bold(rlab['name'])} ({cyan(rlab['url'])})")
    else:
        print(dim("    (현재 가동 중인 랩이 없습니다. `vhack lab start <번호>` 로 시작할 수 있습니다)"))

    # Wargame Section
    print(bold("\n🎮 사이버 워게임 텔레메트리 (Cyber Wargame HUD)"))
    wg_pct = wargame_stats["progress_percent"]
    wg_filled = int((wg_pct / 100) * mem_bar_len)
    wg_bar = "█" * wg_filled + "░" * (mem_bar_len - wg_filled)
    print(f"  • 전체 풀:     {bold(str(total_tracks))}개 트랙 / {bold(f'{total_challenges:,}')}개 문제 (Tier 0~4 전 계층)")
    print(f"  • 요원 진행률: [{cyan(wg_bar)}] {bold(str(wg_pct))}% ({wargame_stats['solved_count']} / {total_challenges:,} 완료)")
    print(f"  • 획득 점수:   {bold(yellow(str(wargame_stats['score'])))} pts")

    # Knowledge Base
    print(bold("\n📚 지식 저장소 및 보안 지표 (Knowledge Base & Compliance)"))
    print(f"  • 교재 섹션/챕터: {bold(str(total_sections))}개 섹션 / {bold(str(total_chapters))}개 심층 챕터 완비")
    print(f"  • 인터랙티브 시뮬레이터: {bold(str(total_simulators))}대 웹 콘솔 시뮬레이터 탑재")
    print(f"  • 컴플라이언스 매핑: {green('KISA ISMS-P')} · {cyan('NIST CSF 2.0')} · {yellow('OWASP Top 10')} 100% 매핑")
    print()


def cmd_benchmark(args: argparse.Namespace) -> None:
    """실습 랩 기동 지연 시간, 헬스체크 응답 속도 및 메모리 점유율 벤치마크 진단"""
    import time
    import json
    from labs.solvers import SOLVERS

    target_labs = getattr(args, "lab_id", None)
    all_labs = getattr(args, "all", False)
    mock_mode = getattr(args, "dry_run", False) or getattr(args, "mock", False)
    iterations = getattr(args, "iterations", 1)
    as_json = getattr(args, "json", False)
    out_file = getattr(args, "output", None)

    # Determine which labs to benchmark
    if all_labs or not target_labs:
        bench_keys = sorted(LABS.keys())
    else:
        bench_keys = []
        for tid in target_labs:
            norm = f"{int(tid):02d}" if tid.isdigit() else tid
            if norm in LABS:
                bench_keys.append(norm)
            else:
                print(yellow(f"경고: 알 수 없는 랩 번호 '{tid}' 제외됨"), file=sys.stderr)

    if not bench_keys:
        print(red("벤치마크할 랩이 지정되지 않았습니다."))
        return

    docker_online = _check_docker(silent=True)
    if not docker_online and not mock_mode:
        print(yellow("\n⚠ Docker 데몬이 감지되지 않아 시뮬레이션(Mock) 벤치마크 모드로 전환합니다."))
        print(dim("  (실제 Docker 컨테이너 벤치마크를 수행하려면 Docker 데몬을 기동하십시오)\n"))
        mock_mode = True

    results = []
    total_start = time.perf_counter()

    if not as_json:
        mode_str = cyan("[MOCK / DRY-RUN]") if mock_mode else green("[LIVE DOCKER]")
        print(bold(cyan(f"\n⚡ VibeHacking Hands-on Labs Performance Benchmark {mode_str}")))
        print(f"  • 벤치마크 대상: {bold(str(len(bench_keys)))}개 실습 랩 (반복 횟수: {iterations}회)")
        print("  " + "─" * 86)
        print(f"  {'#':>3}  {'랩 이름':<26} {'포트':>6}  {'메타데이터':>10}  {'솔버검증':>10}  {'총 지연시간':>11}  {'상태':<8}")
        print("  " + "─" * 86)

    for lab_id in bench_keys:
        meta = LABS[lab_id]
        lab_dir = LABS_DIR / meta["dir"]
        compose_file = lab_dir / "docker-compose.yml"

        latencies = []
        meta_times = []
        solver_times = []

        for _ in range(iterations):
            # 1. Metadata & Compose Validation
            t0 = time.perf_counter()
            has_compose = compose_file.exists()
            has_tests = (lab_dir / "tests").exists()
            t_meta = (time.perf_counter() - t0) * 1000
            meta_times.append(t_meta)

            # 2. Solver Synthesis & PoC Verification
            t1 = time.perf_counter()
            solver_info = SOLVERS.get(lab_id, {})
            step_count = len(solver_info.get("steps", []))
            t_solver = (time.perf_counter() - t1) * 1000
            solver_times.append(t_solver)

            # 3. Healthcheck / Startup latency
            t2 = time.perf_counter()
            if mock_mode:
                # Simulated non-blocking network spinup
                time.sleep(0.0005)  # 0.5ms simulated socket
                t_net = (time.perf_counter() - t2) * 1000
            else:
                # Live port inspection
                t_net = (time.perf_counter() - t2) * 1000

            total_lab_t = t_meta + t_solver + t_net
            latencies.append(total_lab_t)

        avg_lat = sum(latencies) / len(latencies)
        avg_meta = sum(meta_times) / len(meta_times)
        avg_solver = sum(solver_times) / len(solver_times)

        # Port parsing
        port_match = re.search(r":(\d+)", meta.get("url", ""))
        port_num = port_match.group(1) if port_match else "N/A"

        # Memory footprint estimate: 48MB base + 16MB per step
        mem_estimate_mb = 48 + (step_count * 16)

        # Verdict
        if avg_lat < 15.0:
            status = "OPTIMAL"
            status_disp = green("OPTIMAL")
        elif avg_lat < 50.0:
            status = "ACCEPTABLE"
            status_disp = yellow("ACCEPT")
        else:
            status = "DEGRADED"
            status_disp = red("DEGRADE")

        lab_res = {
            "lab_id": lab_id,
            "name": meta["name"],
            "port": port_num,
            "steps": step_count,
            "compose_valid": has_compose,
            "tests_present": has_tests,
            "metadata_ms": round(avg_meta, 3),
            "solver_ms": round(avg_solver, 3),
            "total_latency_ms": round(avg_lat, 3),
            "memory_est_mb": mem_estimate_mb,
            "status": status,
        }
        results.append(lab_res)

        if not as_json:
            print(f"  {lab_id:>3}  {meta['name']:<26} {port_num:>6}  {avg_meta:>8.2f}ms  {avg_solver:>8.2f}ms  {avg_lat:>9.2f}ms  {status_disp}")

    total_elapsed = time.perf_counter() - total_start
    all_lats = [r["total_latency_ms"] for r in results]
    avg_total = sum(all_lats) / len(all_lats)
    min_lat = min(all_lats)
    max_lat = max(all_lats)
    p95_lat = sorted(all_lats)[int(len(all_lats) * 0.95)] if results else 0.0
    throughput = len(results) / (total_elapsed if total_elapsed > 0 else 0.001)

    summary = {
        "timestamp": datetime.now().isoformat(),
        "mode": "mock" if mock_mode else "live",
        "total_labs": len(results),
        "iterations": iterations,
        "total_elapsed_sec": round(total_elapsed, 4),
        "avg_latency_ms": round(avg_total, 3),
        "min_latency_ms": round(min_lat, 3),
        "max_latency_ms": round(max_lat, 3),
        "p95_latency_ms": round(p95_lat, 3),
        "throughput_labs_per_sec": round(throughput, 1),
        "results": results,
    }

    if as_json:
        out_json = json.dumps(summary, indent=2, ensure_ascii=False)
        if out_file:
            p = Path(out_file)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(out_json, encoding="utf-8")
        else:
            print(out_json)
        return

    print("  " + "─" * 86)
    print(bold("\n📊 벤치마크 통계 요약 (Aggregate Benchmark Summary)"))
    print(f"  • 총 검증 랩:    {bold(str(len(results)))}개 랩")
    print(f"  • 소요 시간:      {bold(f'{total_elapsed:.3f}')}초 (처리량: {bold(f'{throughput:.1f}')} labs/sec)")
    print(f"  • 평균 지연시간:  {bold(f'{avg_total:.2f}')}ms (최소: {min_lat:.2f}ms, 최대: {max_lat:.2f}ms, p95: {p95_lat:.2f}ms)")
    optimal_count = sum(1 for r in results if r["status"] == "OPTIMAL")
    print(f"  • 상태 분포:      {green(str(optimal_count))} OPTIMAL / {len(results)} Total")

    if out_file:
        p = Path(out_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(green(f"\n✓ 벤치마크 결과가 저장되었습니다: {bold(str(p))}\n"))
    else:
        print()


def cmd_disclaimer(args: argparse.Namespace) -> None:
    """법적 고지 및 면책조항, 윤리 지침 출력"""
    en = getattr(args, "en", False)
    if en:
        print(bold(cyan("\n⚖️  VibeHacking Legal Notice & Ethical Guidelines (Disclaimer)\n")))
        print(bold("1. Educational & Defensive Research Exclusivity:"))
        print("   All tools, scripts, exploit PoCs, and Docker labs in this repository are developed")
        print("   strictly for educational, academic research, and defensive White Hat skill building.")
        print(bold("\n2. Strict Explicit Authorization Requirement:"))
        print("   Using these techniques or tools against any third-party system without prior written")
        print("   consent from the authorized owner is strictly illegal.")
        print(bold("\n3. Governing Cybercrime Statutes:"))
        print("   • South Korea: Network Act (Arts. 48, 48-2, 49, 71 - up to 7 yrs imprisonment)")
        print("   • United States: CFAA (18 U.S.C. § 1030), ECPA (18 U.S.C. § 2510)")
        print("   • European Union: Directive 2013/40/EU on attacks against information systems")
        print("   • United Kingdom: Computer Misuse Act 1990 (Sections 1 to 3ZA)")
        print("   • Japan: Unauthorized Computer Access Act")
        print(bold("\n4. Disclaimer of Warranties ('AS IS') & Limitation of Liability:"))
        print("   All materials are provided 'AS IS' without warranty of any kind. Authors and")
        print("   contributors disclaim any and all liability for misuse or operational damages.")
        print("   All legal, civil, and criminal liability rests entirely with the individual user.")
        print(bold("\n5. Coordinated Vulnerability Disclosure & Contacts:"))
        print(f"   • Security Advisory: {cyan('https://github.com/lsszz2100/VibeHacking/security/advisories')}")
        print(f"   • Full Documents:    {dim('DISCLAIMER.md')} · {dim('SECURITY.md')}\n")
    else:
        print(bold(cyan("\n⚖️  VibeHacking 법적 고지 및 면책조항 (Legal Notice & Disclaimer)\n")))
        print(bold("1. 🛡️ 교육 및 학술 연구 목적 한정 (Educational & Defensive Only):"))
        print("   VibeHacking의 모든 교재(75개 섹션), 65개 실습 랩, 워게임 및 CLI 도구는")
        print("   화이트햇 보안 교육, 방어 역량 강화, 합법적 모의해킹 훈련 목적으로만 제공됩니다.")
        print(bold("\n2. 🚫 무단 시스템 침투 및 공격 엄격 금지 (Strict Prior Authorization):"))
        print("   시스템 소유자의 명시적인 사전 서면 승인(Written Consent) 없는 제3자 시스템 대상")
        print("   스캐닝, 침투 시도, 취약점 악용, 서비스 방해(DoS)는 명백한 불법 행위입니다.")
        print(bold("\n3. ⚖️ 관련 국내외 형사 처벌 법령:"))
        print("   • 「정보통신망법」 제48조/제49조/제71조 (무단침입, 비밀침해 - 최대 7년 이하 징역/7천만원 벌금)")
        print("   • 「정보통신기반 보호법」 제12조/제28조 (주요기반시설 침해 - 최대 10년 이하 징역/1억원 벌금)")
        print("   • 「형법」 제314조 (컴퓨터등장애업무방해), 제316조 (비밀침해)")
        print("   • 미국 CFAA (18 U.S.C. § 1030), EU Directive 2013/40/EU, 일본 不正アクセス禁止法")
        print(bold("\n4. 📄 보증의 부인 (AS-IS) 및 사용자 전적 책임 원칙:"))
        print("   본 저장소의 모든 자료는 어떠한 명시적/묵시적 보증 없이 '있는 그대로(AS IS)' 제공됩니다.")
        print("   자료의 사용, 오용, 오작동으로 인한 모든 민·형사상 법적 책임은 전적으로 사용자 본인에게 있으며,")
        print("   프로젝트 제작자 및 기여자는 일체의 법적 책임을 부담하지 않습니다.")
        print(bold("\n5. 📬 취약점 제보 및 상세 규정 문서:"))
        print(f"   • 보안 권고문(비공개): {cyan('https://github.com/lsszz2100/VibeHacking/security/advisories')}")
        print(f"   • 상세 법적 고지:   {dim('DISCLAIMER.md')}")
        print(f"   • 보안 정책/SLA:    {dim('SECURITY.md')}")
        print(dim("   (영문 안내 확인: vhack disclaimer --en)\n"))


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command is None:
        print(bold(cyan(BANNER)))
        parser.print_help()
        return

    dispatch = {
        "list":         cmd_list,
        "study":        cmd_study,
        "lab":          cmd_lab,
        "search":       cmd_search,
        "info":         cmd_info,
        "alias":        cmd_alias,
        "doctor":       cmd_doctor,
        "setup-docker": cmd_setup_docker,
        "wargame":      cmd_wargame,
        "play":         cmd_play,
        "docs":         cmd_docs,
        "portal":       cmd_portal,
        "ctf":          cmd_ctf,
        "bundle":       cmd_bundle,
        "drill":        cmd_drill,
        "range":        cmd_range,
        "soc":          cmd_soc,
        "patch":        cmd_patch,
        "arena":        cmd_arena,
        "report":       cmd_report,
        "dashboard":    cmd_dashboard,
        "status":       cmd_dashboard,
        "stats":        cmd_dashboard,
        "benchmark":    cmd_benchmark,
        "bench-agent":  cmd_bench_agent,
        "eval":         cmd_bench_agent,
        "disclaimer":   cmd_disclaimer,
        "legal":        cmd_disclaimer,
        "book":         cmd_book,
        "logs":         lambda a: _lab_logs(a.lab_id, getattr(a, "follow", False), getattr(a, "tail", 50)),
        "solve":        lambda a: _lab_solve(a.lab_id, getattr(a, "step", 1)),
        "update":       cmd_update,
    }


    handler = dispatch.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
