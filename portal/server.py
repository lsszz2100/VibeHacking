"""VibeHacking Unified Web Portal & Management Server (FastAPI)."""

import os
import sys
import subprocess
import socket
import shutil
import re
import json
import logging
try:
    import psutil
except ImportError:
    psutil = None
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional, List, Dict
from fastapi import FastAPI, HTTPException, BackgroundTasks, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

REPO_ROOT = Path(__file__).resolve().parent.parent
LABS_DIR = REPO_ROOT / "labs"

# Import LABS & VERSION metadata from vhack.py
sys.path.insert(0, str(REPO_ROOT))
try:
    from vhack import LABS, VERSION as REPO_VERSION
except ImportError:
    LABS = {}
    REPO_VERSION = "2.64.0"

app = FastAPI(title="VibeHacking Unified Portal", version=REPO_VERSION)
logger = logging.getLogger("vhack.portal")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Apply baseline HTTP security headers across all portal responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)


def check_port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.15)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _scan_ports_parallel(ports: List[Optional[int]]) -> Dict[int, bool]:
    """Check unique TCP ports concurrently to avoid sequential socket-timeout stalls."""
    unique_ports = sorted({p for p in ports if p is not None})
    if not unique_ports:
        return {}
    if len(unique_ports) == 1:
        p = unique_ports[0]
        return {p: check_port_open(p)}
    workers = min(16, len(unique_ports))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(check_port_open, unique_ports)
        return dict(zip(unique_ports, results))


def get_lab_port(lab_id: str) -> Optional[int]:
    meta = LABS.get(lab_id, {})
    url = meta.get("url", "")
    m = re.search(r":(\d{4,5})", url)
    if m:
        return int(m.group(1))
    return None


@app.get("/api/system/status")
def get_system_status():
    """시스템 리소스 및 핵심 도구 가동 현황 진단"""
    try:
        cpu_pct = psutil.cpu_percent(interval=0.1) if psutil else 0.0
        mem = psutil.virtual_memory() if psutil else None
        disk = shutil.disk_usage(str(REPO_ROOT))
        disk_free_gb = disk.free // (1024 ** 3)
    except (OSError, RuntimeError, AttributeError):
        cpu_pct = 0.0
        mem = None
        disk_free_gb = 10

    # Check docker command
    docker_available = shutil.which("docker") is not None
    docker_running = False
    if docker_available:
        try:
            res = subprocess.run(["docker", "info"], capture_output=True, timeout=2)
            docker_running = (res.returncode == 0)
        except (OSError, subprocess.SubprocessError):
            docker_running = False

    return {
        "cpu_usage_percent": cpu_pct,
        "memory_used_mb": (mem.used // (1024 ** 2)) if mem else 0,
        "memory_total_mb": (mem.total // (1024 ** 2)) if mem else 0,
        "disk_free_gb": disk_free_gb,
        "docker_installed": docker_available,
        "docker_running": docker_running,
        "total_labs": len(LABS),
    }


LAB_CATEGORIES: Dict[str, str] = {
    "01": "web", "02": "system", "03": "web", "04": "network", "05": "web",
    "06": "system", "07": "dfir", "08": "web", "09": "iot", "10": "cloud",
    "11": "web", "12": "dfir", "13": "dfir", "14": "cloud", "15": "network",
    "16": "reversing", "17": "system", "18": "ai", "19": "mobile", "20": "system",
    "21": "automotive", "22": "web", "23": "dfir", "24": "pwn", "25": "ai",
    "26": "malware", "27": "wireless", "28": "network", "29": "ad", "30": "reversing",
    "31": "web", "32": "network", "33": "compliance", "34": "osint", "35": "cloud",
    "36": "database", "37": "wireless", "38": "endpoint", "39": "crypto",
    "40": "dfir", "41": "supplychain", "42": "cloud", "43": "cloud",
    "44": "web", "45": "crypto", "46": "endpoint",
    "47": "ai", "48": "iot", "49": "crypto", "50": "dfir", "51": "endpoint", "52": "network",
    "53": "ad", "54": "ai", "55": "crypto", "56": "endpoint", "57": "reversing", "58": "cloud", "59": "cloud", "60": "crypto", "61": "zerotrust", "62": "ai", "63": "ai", "64": "cloud", "65": "crypto", "66": "ai", "67": "confidential", "68": "ai", "69": "ai",
    "70": "endpoint", "71": "confidential", "72": "ai", "73": "crypto", "74": "crypto", "75": "iot", "76": "iot", "77": "crypto", "78": "ai", "79": "network",
    "80": "confidential", "81": "ai", "82": "ai", "83": "zerotrust", "84": "ai", "85": "crypto",
    "86": "confidential", "87": "supplychain", "88": "zerotrust", "89": "endpoint", "90": "ai", "91": "ai", "92": "supplychain", "93": "dfir",
    "94": "ai", "95": "confidential", "96": "zerotrust", "97": "ai",
    "98": "confidential", "99": "zerotrust", "100": "zerotrust", "101": "ai", "102": "zerotrust", "103": "ai", "104": "zerotrust", "105": "ai", "106": "confidential", "107": "ai", "108": "ai", "109": "ai", "110": "ai", "111": "ai", "112": "ai", "113": "ai", "114": "supplychain", "115": "ai", "116": "ai", "117": "ai", "118": "ai", "119": "supplychain", "120": "ai", "121": "ai", "122": "ai",
}


def get_lab_category(lab_id: str) -> str:
    return LAB_CATEGORIES.get(lab_id, "general")


class BatchLabRequest(BaseModel):
    category: Optional[str] = None
    lab_ids: Optional[List[str]] = None


@app.get("/api/labs/categories")
def get_lab_categories():
    """전체 등록된 실습 랩의 카테고리별 통계 및 분포 반환"""
    ports_by_lab = {lid: get_lab_port(lid) for lid in LABS}
    port_status = _scan_ports_parallel(list(ports_by_lab.values()))
    stats: Dict[str, dict] = {}
    for lid, meta in LABS.items():
        cat = get_lab_category(lid)
        if cat not in stats:
            stats[cat] = {"count": 0, "running": 0, "labs": []}
        port = ports_by_lab[lid]
        is_port_active = port_status.get(port, False) if port else False
        stats[cat]["count"] += 1
        if is_port_active:
            stats[cat]["running"] += 1
        stats[cat]["labs"].append(lid)
    return {
        "categories": stats,
        "total_categories": len(stats),
        "total_labs": len(LABS),
    }


@app.get("/api/labs")
def list_labs(category: Optional[str] = None):
    """전체 등록된 실습 랩의 최신 상태 및 카테고리 필터링 지원 메타데이터 반환"""
    result = []
    target_cat = category.strip().lower() if category else None
    filtered = [
        (lid, meta, get_lab_category(lid))
        for lid, meta in sorted(LABS.items())
        if not target_cat or get_lab_category(lid) == target_cat
    ]
    ports_by_lab = {lid: get_lab_port(lid) for lid, _, _ in filtered}
    port_status = _scan_ports_parallel(list(ports_by_lab.values()))
    for lid, meta, cat in filtered:
        port = ports_by_lab[lid]
        is_port_active = port_status.get(port, False) if port else False
        result.append({
            "id": lid,
            "name": meta["name"],
            "dir": meta["dir"],
            "desc": meta["desc"],
            "url": meta["url"],
            "port": port,
            "category": cat,
            "difficulty": meta["difficulty"],
            "related": meta["related"],
            "is_running": is_port_active,
        })
    return {"labs": result, "total": len(result), "filter_category": target_cat}


def _resolve_target_labs(req: BatchLabRequest) -> List[str]:
    if req.lab_ids:
        return [lid for lid in req.lab_ids if lid in LABS]
    if req.category:
        cat = req.category.strip().lower()
        return [lid for lid in LABS if get_lab_category(lid) == cat]
    return list(LABS.keys())


def _run_batch_compose(req: BatchLabRequest, compose_args: List[str], missing_msg: str) -> dict:
    """Execute docker compose action across resolved target labs."""
    target_ids = _resolve_target_labs(req)
    results = {}
    for lid in target_ids:
        target_dir = LABS_DIR / LABS[lid]["dir"]
        if not (target_dir / "docker-compose.yml").exists():
            results[lid] = {"status": "simulated", "message": missing_msg}
            continue
        try:
            proc = subprocess.run(["docker", "compose", *compose_args], cwd=str(target_dir), capture_output=True, text=True, timeout=30)
            results[lid] = {"status": "success" if proc.returncode == 0 else "error"}
        except (OSError, ValueError, subprocess.SubprocessError):
            logger.exception("Batch docker compose failed for lab %s", lid)
            results[lid] = {"status": "error", "error": "Docker compose execution failed"}
    return {"status": "completed", "targeted_count": len(target_ids), "results": results}


def _get_validated_lab_dir(lab_id: str) -> Path:
    """Validate lab_id and resolve its directory with path-traversal protection."""
    if lab_id not in LABS:
        raise HTTPException(status_code=404, detail="Lab ID not found")
    target_dir = (LABS_DIR / LABS[lab_id]["dir"]).resolve()
    if not target_dir.is_relative_to(LABS_DIR.resolve()) or not target_dir.exists():
        raise HTTPException(status_code=400, detail="Invalid lab directory path")
    return target_dir


def _run_single_compose(lab_id: str, compose_args: List[str], missing_msg: str) -> dict:
    """Execute docker compose action on a single validated lab."""
    target_dir = _get_validated_lab_dir(lab_id)
    if not (target_dir / "docker-compose.yml").exists():
        return {"status": "simulated", "message": missing_msg}
    try:
        proc = subprocess.run(["docker", "compose", *compose_args], cwd=str(target_dir), capture_output=True, text=True, timeout=60)
        return {
            "status": "success" if proc.returncode == 0 else "error",
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        logger.exception("Single docker compose failed for lab %s", lab_id)
        return {"status": "error", "error": "Docker compose execution failed"}


@app.post("/api/labs/batch/start")
def batch_start_labs(req: BatchLabRequest):
    """지정 카테고리 또는 랩 ID 목록 일괄 가동"""
    return _run_batch_compose(req, ["up", "-d"], "Standalone lab")


@app.post("/api/labs/batch/stop")
def batch_stop_labs(req: BatchLabRequest):
    """지정 카테고리 또는 랩 ID 목록 일괄 정지"""
    return _run_batch_compose(req, ["down"], "No compose file")


@app.post("/api/labs/{lab_id}/start")
def start_lab(lab_id: str):
    """랩 Docker 컨테이너 가동"""
    return _run_single_compose(lab_id, ["up", "-d"], f"Lab {lab_id} runs without compose or standalone.")


@app.post("/api/labs/{lab_id}/stop")
def stop_lab(lab_id: str):
    """랩 Docker 컨테이너 중지"""
    return _run_single_compose(lab_id, ["down"], f"Lab {lab_id} has no compose file.")


@app.post("/api/labs/{lab_id}/test")
def test_lab(lab_id: str):
    """지정 랩 자동 무결성 테스트 실행"""
    target_dir = _get_validated_lab_dir(lab_id)
    test_dir = target_dir / "tests"
    if not test_dir.exists():
        return {"status": "skipped", "message": "No test directory found", "passed": 0}

    cmd = [sys.executable, "-m", "pytest", str(test_dir), "-q"]
    try:
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=90)
        return {
            "status": "passed" if proc.returncode == 0 else "failed",
            "output": proc.stdout or proc.stderr,
            "success": (proc.returncode == 0),
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        logger.exception("Lab test execution failed for lab %s", lab_id)
        return {"status": "error", "error": "Lab test execution failed", "success": False}


@app.get("/api/labs/{lab_id}/logs")
def get_lab_logs(lab_id: str, tail: int = 100):
    """랩 Docker 컨테이너 실시간 로그 반환 (최대 1000줄 제한)"""
    target_dir = _get_validated_lab_dir(lab_id)

    compose_file = target_dir / "docker-compose.yml"
    if not compose_file.exists():
        return {
            "status": "simulated",
            "logs": f"[INFO] Lab {lab_id} runs in standalone mode or without compose.\n[LOG] Service initialized.\n[LOG] Ready for interactive testing."
        }
    safe_tail = max(1, min(int(tail), 1000))
    cmd = ["docker", "compose", "logs", f"--tail={safe_tail}"]
    try:
        proc = subprocess.run(cmd, cwd=str(target_dir), capture_output=True, text=True, timeout=10)
        logs = proc.stdout or proc.stderr or "[No logs available yet]"
        return {"status": "success", "logs": logs}
    except (OSError, ValueError, subprocess.SubprocessError):
        logger.exception("Failed to fetch docker logs for lab_id=%s", lab_id)
        return {"status": "error", "logs": "[ERROR] Failed to fetch docker logs"}


class ExecRequest(BaseModel):
    command: str


class DrillRequest(BaseModel):
    team_id: Optional[str] = None
    lab_id: Optional[str] = None
    all_teams: bool = False
    verbose: bool = False


DANGEROUS_PATTERNS = [
    "rm -rf /", "rm -rf /*", "mkfs", ":(){ :|:& };:",
    "> /dev/sd", "> /dev/nvme", "dd if=/dev/zero",
]

DANGEROUS_REGEXES = [
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+([/~*]|\$HOME)", re.IGNORECASE),
    re.compile(r"\brm\s+-(?:r\s+-f|f\s+-r)\s+([/~*]|\$HOME)", re.IGNORECASE),
    re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.IGNORECASE),
    re.compile(r"\bdd\s+.*(of=/dev/(sd[a-z]|nvme|hd[a-z]|vd[a-z])|if=/dev/zero)", re.IGNORECASE),
    re.compile(r">:?\s*/dev/(sd[a-z]|nvme|hd[a-z]|vd[a-z])", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:", re.IGNORECASE),
    re.compile(r"\b(shutdown|reboot|poweroff|init\s+[06])\b", re.IGNORECASE),
    re.compile(r"\bbash\s+-i\s+>&?\s*/dev/tcp/", re.IGNORECASE),
    re.compile(r"\b(curl|wget)\b.*\|\s*(ba)?sh\b", re.IGNORECASE),
    re.compile(r"\bnc(\.traditional)?\s+.*-e\b", re.IGNORECASE),
    re.compile(r"\b(sudo|su)\s+", re.IGNORECASE),
    re.compile(r"\bchmod\s+(-R\s+)?777\s+/", re.IGNORECASE),
    re.compile(r"\beval\s+", re.IGNORECASE),
    re.compile(r"\bbase64\s+(-d|--decode)\b.*\|\s*(ba)?sh\b", re.IGNORECASE),
    re.compile(r"\bpython3?\s+-c\s+.*(shutil\.rmtree|os\.system|os\.popen|os\.exec|pty\.spawn|__import__|subprocess\.|import\s+(os|subprocess|pty|socket)\b)", re.IGNORECASE),
    re.compile(r"\b(ba)?sh\s+-c\s+.*(/dev/tcp/|nc\s|curl\s|wget\s)", re.IGNORECASE),
    re.compile(r"\b(perl|ruby|node)\s+-e\s+.*(system|exec|spawn|child_process|unlink|rmdir)", re.IGNORECASE),
    re.compile(r"\bphp\s+-r\s+.*(system|exec|shell_exec|passthru|proc_open)", re.IGNORECASE),
    re.compile(r"\bfind\s+/\s+.*-exec\s+(rm|sh|bash|chmod|chown)\b", re.IGNORECASE),
    re.compile(r"\b(g?awk|mawk)\s+.*system\s*\(", re.IGNORECASE),
    re.compile(r"\bxargs\s+.*(rm|sh|bash|python3?|perl|ruby|nc)\b", re.IGNORECASE),
    re.compile(r"\benv\s+.*(sh|bash|python3?|perl)\b", re.IGNORECASE),
]


def is_dangerous_command(cmd: str) -> Optional[str]:
    """잠재적으로 시스템을 파괴하거나 탈취할 수 있는 위험 명령어 패턴 검증"""
    if "\x00" in cmd or "\r" in cmd:
        return "control character in command"
    norm_cmd = cmd.strip()
    if len(norm_cmd) > 512:
        return "command exceeds 512-byte safety limit"
    for danger in DANGEROUS_PATTERNS:
        if danger in norm_cmd:
            return danger
    for reg in DANGEROUS_REGEXES:
        m = reg.search(norm_cmd)
        if m:
            return m.group(0)
    return None


@app.post("/api/labs/{lab_id}/exec")
def exec_in_lab(lab_id: str, req: ExecRequest):
    """랩 환경 또는 컨테이너 내부 셸 명령 실행 (Web Console - 보안 필터 적용)"""
    target_dir = _get_validated_lab_dir(lab_id)

    cmd_str = req.command.strip()
    if not cmd_str:
        return {"status": "empty", "output": ""}

    # 호스트 파괴 명령어 차단
    danger = is_dangerous_command(cmd_str)
    if danger:
        return {
            "status": "blocked",
            "exit_code": 1,
            "output": f"[SECURITY ERROR] 위험한 시스템 파괴 명령어가 차단되었습니다: {danger}"
        }
    
    try:
        import shlex
        if any(op in cmd_str for op in ["|", ">", "<", "&&", "||", ";", "$(", "`", "\n"]):
            shell_bin = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
            cmd_args = [shell_bin, "-c", cmd_str]
        else:
            cmd_args = shlex.split(cmd_str)
        proc = subprocess.run(cmd_args, shell=False, cwd=str(target_dir), capture_output=True, text=True, timeout=10)
        output = proc.stdout + (("\n[STDERR]\n" + proc.stderr) if proc.stderr else "")
        return {
            "status": "success",
            "exit_code": proc.returncode,
            "output": output or "[Command produced no output]"
        }
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "output": "Command timed out after 10s"}
    except (OSError, ValueError, subprocess.SubprocessError):
        logger.exception("Lab command execution error for lab_id=%s", lab_id)
        return {"status": "error", "output": "Execution error occurred"}


@app.get("/api/labs/{lab_id}/solve")
def get_lab_solution(lab_id: str, step: int = 1):
    """실습 랩 PoC 공격 및 방어 솔루션 반환"""
    safe_step = max(1, min(int(step), 10))
    try:
        from labs.solvers import run_lab_solve_step
        res = run_lab_solve_step(lab_id, safe_step)
        if not res["success"]:
            raise HTTPException(status_code=404, detail="Lab solver not found")
        return res
    except HTTPException:
        raise
    except (ImportError, OSError, ValueError, RuntimeError, KeyError, TypeError):
        logger.exception("Failed to solve lab_id=%s step=%s", lab_id, safe_step)
        raise HTTPException(status_code=500, detail="Failed to retrieve lab solution")


@app.get("/api/teams")
def get_teams_catalog():
    """10대 보안 기술팀 목록 및 메타데이터 반환"""
    try:
        from tools.team_drill_runner import TEAMS
        team_list = []
        for tid, info in TEAMS.items():
            team_list.append({
                "id": tid,
                "name": info["name"],
                "name_en": info["name_en"],
                "mission": info["mission"],
                "labs_count": len(info["labs"]),
                "labs": info["labs"],
                "tactics": info["tactics"],
                "tools": info["tools"],
            })
        return {
            "total_teams": len(team_list),
            "teams": team_list,
        }
    except (ImportError, OSError, ValueError, KeyError, TypeError):
        logger.exception("Failed to load teams catalog")
        raise HTTPException(status_code=500, detail="Failed to load teams catalog")


@app.get("/api/teams/{team_id}/labs")
def get_team_labs_status(team_id: str):
    """특정 팀에 소속된 실습 랩 상태 조회"""
    try:
        from tools.team_drill_runner import TEAMS
        tid = team_id.lower().strip()
        if tid not in TEAMS:
            raise HTTPException(status_code=404, detail=f"Team '{team_id}' not found")
        
        team_info = TEAMS[tid]
        assigned_labs = team_info["labs"]
        ports_by_lab = {lid: get_lab_port(lid) for lid in assigned_labs}
        port_status = _scan_ports_parallel(list(ports_by_lab.values()))

        lab_items = []
        for lid in assigned_labs:
            meta = LABS.get(lid, {})
            port = ports_by_lab[lid]
            is_running = port_status.get(port, False) if port else False
            lab_items.append({
                "id": lid,
                "title": meta.get("name", meta.get("title", f"Lab {lid}")),
                "port": port,
                "running": is_running,
                "category": get_lab_category(lid),
                "url": meta.get("url", f"http://127.0.0.1:{port}" if port else None),
            })
        
        return {
            "team_id": tid,
            "team_name": team_info["name"],
            "total_labs": len(lab_items),
            "running_labs": sum(1 for l in lab_items if l["running"]),
            "labs": lab_items,
        }
    except HTTPException:
        raise
    except (ImportError, OSError, ValueError, KeyError, TypeError):
        logger.exception("Failed to get team labs status for team_id=%s", team_id)
        raise HTTPException(status_code=500, detail="Failed to load team labs status")


@app.get("/api/compliance/summary")
def get_compliance_summary():
    """전사 실습 랩 컴플라이언스(KISA/NIST/OWASP/CVSS) 요약 통계"""
    try:
        from tools.report_generator import SecurityReportGenerator
        gen = SecurityReportGenerator()
        stats = gen.get_summary_stats()
        return {
            "total_labs": stats["total_labs"],
            "total_findings": stats["total_findings"],
            "average_cvss": stats["average_cvss"],
            "severity_counts": stats["severity_counts"],
            "owasp_counts": stats["owasp_counts"],
            "kisa_mapped_count": len(stats.get("kisa_counts", {})),
            "nist_mapped_count": len(stats.get("nist_csf_counts", {})),
        }
    except (ImportError, OSError, ValueError, KeyError, TypeError):
        logger.exception("Failed to compute compliance summary")
        raise HTTPException(status_code=500, detail="Failed to generate compliance summary")


@app.get("/api/compliance/report/download")
def download_compliance_report(format: str = "html"):
    """엔터프라이즈 KISA ISMS-P, NIST CSF 2.0, OWASP Top 10 진단 보고서 다중 포맷 원클릭 다운로드"""
    fmt = format.lower().strip()
    format_specs = {
        "html": ("to_html", "text/html", "html"),
        "csv": ("to_csv", "text/csv", "csv"),
        "json": ("to_json", "application/json", "json"),
        "md": ("to_markdown", "text/markdown", "md"),
        "markdown": ("to_markdown", "text/markdown", "md"),
    }
    if fmt not in format_specs:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format '{format}'. Supported formats: html, csv, json, md"
        )
    try:
        from tools.report_generator import SecurityReportGenerator
        from fastapi.responses import Response
        gen = SecurityReportGenerator()
        method_name, media_type, ext = format_specs[fmt]
        content = getattr(gen, method_name)()
        sec_headers = {
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f"attachment; filename=vibe_hacking_v{REPO_VERSION}_enterprise_audit.{ext}",
        }
        return Response(content=content, media_type=media_type, headers=sec_headers)
    except (ImportError, OSError, ValueError, KeyError, TypeError, AttributeError):
        logger.exception("Failed to generate compliance report format=%s", fmt)
        raise HTTPException(status_code=500, detail="Failed to generate compliance report")


@app.post("/api/drill/run")
def run_team_drill_api(req: DrillRequest = DrillRequest()):
    """웹 포털에서 10대 보안팀 공방전 모의 훈련 즉시 실행"""
    try:
        from tools.team_drill_runner import run_drill
        res = run_drill(
            team_id=req.team_id,
            lab_id=req.lab_id,
            all_teams=req.all_teams or (req.team_id is None and req.lab_id is None),
            verbose=req.verbose,
        )
        return res
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except (ImportError, OSError, RuntimeError, KeyError, TypeError):
        logger.exception("Drill execution error")
        raise HTTPException(status_code=500, detail="Drill execution failed")


class AgentBenchmarkRequest(BaseModel):
    samples: int = 15
    target: str = "all"
    compare: bool = True


@app.get("/api/benchmarks/agent-eval")
def get_agent_eval_benchmark():
    """최신 AI 에이전트 다중 모델 보안 벤치마크 리더보드 데이터 반환"""
    report_json_path = REPO_ROOT / "reports" / "agent_eval_latest.json"
    report_md_path = REPO_ROOT / "reports" / "agent_eval_benchmark.md"

    if not report_json_path.exists():
        try:
            from tools.agent_eval_bench import run_comparator, export_reports
            data = run_comparator(target="all", wargame_samples=15, lab_samples=5)
            export_reports(data, report_json_path, report_md_path)
        except (ImportError, OSError, ValueError, RuntimeError):
            logger.exception("Failed to generate agent-eval benchmark")
            raise HTTPException(status_code=500, detail="Failed to generate benchmark")

    try:
        with open(report_json_path, "r", encoding="utf-8") as f:
            bench_data = json.load(f)
        md_text = ""
        if report_md_path.exists():
            with open(report_md_path, "r", encoding="utf-8") as f:
                md_text = f.read()

        if isinstance(bench_data, list):
            norm_benchmark = {"models": bench_data}
        elif isinstance(bench_data, dict) and "models" not in bench_data:
            norm_benchmark = {"models": [bench_data]}
        else:
            norm_benchmark = bench_data or {"models": []}
        return {
            "status": "success",
            "benchmark": norm_benchmark,
            "markdown": md_text
        }
    except (OSError, ValueError, json.JSONDecodeError, TypeError):
        logger.exception("Failed to read agent-eval benchmark report")
        raise HTTPException(status_code=500, detail="Failed to read benchmark report")


@app.post("/api/benchmarks/run")
def run_agent_eval_benchmark(req: AgentBenchmarkRequest = AgentBenchmarkRequest()):
    """웹 포털에서 AI 에이전트 보안 벤치마크 즉시 트리거 실행"""
    try:
        from tools.agent_eval_bench import run_comparator, export_reports
        report_json_path = REPO_ROOT / "reports" / "agent_eval_latest.json"
        report_md_path = REPO_ROOT / "reports" / "agent_eval_benchmark.md"

        w_samples = max(2, req.samples)
        l_samples = max(2, req.samples // 2) if req.target in ["all", "labs"] else 0

        leaderboard = run_comparator(
            target=req.target,
            wargame_samples=w_samples,
            lab_samples=l_samples
        )
        export_reports(leaderboard, report_json_path, report_md_path)

        return {
            "status": "success",
            "message": f"Successfully evaluated {len(leaderboard)} models on target '{req.target}'",
            "leaderboard": leaderboard
        }
    except (ImportError, OSError, ValueError, RuntimeError, TypeError):
        logger.exception("Benchmark execution failed for target=%s", req.target)
        raise HTTPException(status_code=500, detail="Benchmark execution failed")


@app.get("/")
def portal_home():
    html_file = STATIC_DIR / "index.html"
    if html_file.exists():
        return FileResponse(str(html_file))
    return HTMLResponse("<h1>VibeHacking Portal Initializing...</h1>")


class ArenaDuelRequest(BaseModel):
    red_id: str = "gpt-6.1-codex"
    blue_id: str = "claude-opus-5-5"
    target_id: str = "sqli-login"


class SocEvalRequest(BaseModel):
    scenario_id: str
    rule: str


class PatchVerifyRequest(BaseModel):
    chall_id: str
    code: str


class RangeSubmitRequest(BaseModel):
    range_id: str
    hop: int
    flag: str


@app.get("/api/arena/overview")
def get_arena_overview():
    """4대 실전 공방 아레나(Range, SOC, Patch, AI Duel) 카탈로그 및 최신 리플레이 반환"""
    from tools.cyber_range import RANGE_SCENARIOS
    from tools.soc_arena import SOC_SCENARIOS
    from tools.patch_arena import PATCH_CHALLENGES
    from tools.ai_duel_arena import AGENT_PROFILES, DEFAULT_REPLAY_PATH, run_ai_duel

    latest_duel = None
    if DEFAULT_REPLAY_PATH.exists():
        try:
            with open(DEFAULT_REPLAY_PATH, "r", encoding="utf-8") as f:
                latest_duel = json.load(f)
        except (OSError, json.JSONDecodeError):
            latest_duel = None
    if latest_duel is None:
        latest_duel = run_ai_duel()

    return {
        "status": "success",
        "ranges": [
            {"id": sc.id, "title": sc.title, "hops": len(sc.hops), "description": sc.description}
            for sc in RANGE_SCENARIOS.values()
        ],
        "soc_scenarios": [
            {"id": sc.id, "title": sc.title, "events": len(sc.events), "recommended_hint": sc.recommended_hint, "sample_rule": sc.sample_rule}
            for sc in SOC_SCENARIOS.values()
        ],
        "patch_challenges": [
            {"id": ch.id, "title": ch.title, "cwe": ch.cwe, "description": ch.description, "vulnerable_code": ch.vulnerable_code}
            for ch in PATCH_CHALLENGES.values()
        ],
        "agents": [
            {"id": ag.id, "name": ag.name, "provider": ag.provider, "specialty": ag.specialty}
            for ag in AGENT_PROFILES.values()
        ],
        "latest_duel": latest_duel,
    }


def _execute_arena_action(action_label: str, fn):
    """Execute a 4-arena action with unified ValueError -> 400 and CWE-209-safe 500 handling."""
    try:
        return fn()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except (ImportError, OSError, RuntimeError, KeyError, TypeError, json.JSONDecodeError):
        logger.exception("%s failed", action_label)
        raise HTTPException(status_code=500, detail=f"{action_label} failed")


@app.post("/api/arena/duel")
def trigger_arena_duel(req: ArenaDuelRequest = ArenaDuelRequest()):
    """Red vs Blue 3라운드 AI 공방 대결 실행 및 타임라인 리플레이 반환"""
    from tools.ai_duel_arena import run_ai_duel
    return _execute_arena_action(
        "Arena duel execution",
        lambda: {"status": "success", "duel": run_ai_duel(red_id=req.red_id, blue_id=req.blue_id, target_id=req.target_id)},
    )


@app.post("/api/arena/soc/eval")
def evaluate_arena_soc(req: SocEvalRequest):
    """웹 포털에서 실시간 SOC 탐지 룰 TP/FP/FN/F1 채점 실행"""
    from tools.soc_arena import evaluate_soc_rule
    return _execute_arena_action(
        "SOC evaluation",
        lambda: {"status": "success", "result": evaluate_soc_rule(req.scenario_id, req.rule)},
    )


@app.post("/api/arena/patch/verify")
def verify_arena_patch(req: PatchVerifyRequest):
    """웹 포털에서 라이브 시큐어 코딩 패치 기능/익스플로잇 차단 검증"""
    from tools.patch_arena import verify_patch
    return _execute_arena_action(
        "Patch verification",
        lambda: {"status": "success", "result": verify_patch(req.chall_id, req.code)},
    )


@app.get("/api/arena/range/{range_id}")
def get_arena_range_topology(range_id: str):
    """다중 홉 Cyber Range 토폴로지 및 홉 상세 반환 (플래그 미노출)"""
    from tools.cyber_range import validate_range_id, render_topology_ascii

    def _build_topology():
        sc = validate_range_id(range_id)
        return {
            "status": "success",
            "range_id": sc.id,
            "title": sc.title,
            "difficulty": sc.difficulty,
            "description": sc.description,
            "ascii_topology": render_topology_ascii(sc.id),
            "hops": [
                {
                    "hop": h.hop,
                    "zone": h.zone,
                    "service": h.service_name,
                    "lab_id": h.lab_id,
                    "ip": h.ip_addr,
                    "mitre_id": h.mitre_id,
                    "objective": h.objective,
                }
                for h in sc.hops
            ],
        }

    return _execute_arena_action("Failed to retrieve arena range topology", _build_topology)


@app.post("/api/arena/range/submit")
def submit_arena_range_flag(req: RangeSubmitRequest):
    """Cyber Range 홉별 피벗 플래그 검증 및 진행도 갱신"""
    from tools.cyber_range import submit_hop_flag
    return _execute_arena_action(
        "Failed to submit arena range flag",
        lambda: {"status": "success", "result": submit_hop_flag(req.range_id, req.hop, req.flag)},
    )


@app.get("/api/simulators")
def list_simulators():
    """wargame/simulators/*.html 인터랙티브 시뮬레이터 목록 반환"""
    sim_dir = REPO_ROOT / "wargame" / "simulators"
    sims = []
    if sim_dir.exists():
        for p in sorted(sim_dir.glob("*.html")):
            sims.append({"id": p.stem, "filename": p.name})
    return {"status": "success", "count": len(sims), "simulators": sims}
