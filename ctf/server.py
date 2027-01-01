"""VibeHacking CTF Competition & Scoreboard Engine (FastAPI)."""

import os
import sys
import time
import math
import json
import re
import secrets
import asyncio
from pathlib import Path
from typing import Dict, List, Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ctf.catalog import build_initial_challenges

app = FastAPI(title="VibeHacking CTF Arena", version="1.2.0")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Apply baseline HTTP security headers across all CTF responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


def compute_dynamic_score(
    initial_points: int = 500,
    solves_count: int = 0,
    min_points: int = 100,
    decay_rate: float = 0.85,
) -> int:
    """
    Dynamic Scoring 알고리즘:
    - 0 또는 1 solve: initial_points (기본 500pt)
    - solves_count >= 2: initial_points * (decay_rate ** (solves_count - 1))
    - 최소 보장 점수: min_points (기본 100pt)
    """
    if solves_count <= 1:
        return initial_points
    decayed = int(initial_points * (decay_rate ** (solves_count - 1)))
    return max(min_points, decayed)


class CTFState:
    def __init__(self):
        self.teams: Dict[str, dict] = {
            "Admin_RedTeam": {"name": "Admin_RedTeam", "score": 0, "solves": [], "first_bloods": [], "last_solve": 0, "unlocked_hints": {}},
            "BlueGuardians": {"name": "BlueGuardians", "score": 0, "solves": [], "first_bloods": [], "last_solve": 0, "unlocked_hints": {}},
        }
        self.challenges: Dict[str, dict] = build_initial_challenges()
        self.submissions_log: List[dict] = []
        self.first_bloods_feed: List[dict] = []
        self.score_timeline: List[dict] = []
        self.subscribers: List[asyncio.Queue] = []
        self.progressive_unlock: bool = False

        # Initialize base timeline
        t0 = int(time.time()) - 60
        self.score_timeline.append({"time": t0, "team": "Admin_RedTeam", "score": 0, "chal_id": "INIT"})
        self.score_timeline.append({"time": t0, "team": "BlueGuardians", "score": 0, "chal_id": "INIT"})

    @staticmethod
    def _append_bounded(log_list: List[dict], entry: dict, maxlen: int = 5000) -> None:
        """Append an entry while keeping bounded memory usage during long-running CTFs."""
        log_list.append(entry)
        if len(log_list) > maxlen:
            del log_list[: len(log_list) - maxlen]

    def is_unlocked(self, chal_id: str, team_name: Optional[str] = None) -> bool:
        """대회 모드(Progressive Unlock) 기준 문제 해금 여부 판정"""
        if not self.progressive_unlock:
            return True
        if not team_name:
            return True
        team = self.teams.get(team_name)
        if not team:
            return True
        chal = self.challenges.get(chal_id)
        if not chal:
            return False
        prereqs = chal.get("prerequisites") or []
        for p in prereqs:
            if p not in team["solves"]:
                return False
        return True

    def broadcast_event(self, event: dict):
        """Broadcast real-time event to all connected SSE clients"""
        for q in list(self.subscribers):
            try:
                q.put_nowait(event)
            except (asyncio.QueueFull, RuntimeError):
                pass

    def get_points(self, chal_id: str) -> int:
        """Dynamic Scoring: 다음 solve 시 획득할 점수 (solves 수가 늘어날수록 점수 차감, 최저 100점)"""
        c = self.challenges.get(chal_id)
        if not c:
            return 100
        next_solve_count = len(c["solves"]) + 1
        return compute_dynamic_score(
            initial_points=c.get("initial_points", 500),
            solves_count=next_solve_count,
            min_points=100,
            decay_rate=0.85,
        )


state = CTFState()


class TeamRegisterRequest(BaseModel):
    team_name: str


class FlagSubmitRequest(BaseModel):
    team_name: str
    chal_id: str
    flag: str


class HintUnlockRequest(BaseModel):
    team_name: str
    chal_id: str
    hint_index: int = 0


class ModeConfigRequest(BaseModel):
    progressive_unlock: bool


@app.get("/api/ctf/config")
def get_ctf_config():
    """대회 운영 모드 및 설정 조회"""
    return {
        "progressive_unlock": state.progressive_unlock,
        "total_challenges": len(state.challenges),
        "total_teams": len(state.teams),
    }


@app.post("/api/ctf/config/mode")
def set_ctf_mode(req: ModeConfigRequest):
    """대회 순차적 해금(Progressive Unlock) 모드 토글"""
    state.progressive_unlock = req.progressive_unlock
    state.broadcast_event({
        "type": "mode_changed",
        "progressive_unlock": state.progressive_unlock,
        "time": int(time.time()),
    })
    return {
        "status": "success",
        "progressive_unlock": state.progressive_unlock,
        "message": f"CTF mode updated: progressive_unlock={state.progressive_unlock}"
    }


@app.get("/api/ctf/challenges")
def get_challenges(team_name: Optional[str] = None):
    """모의해킹 대회 문제 목록 및 현재 실시간 배점 반환"""
    data = []
    for cid, c in state.challenges.items():
        is_unlocked = state.is_unlocked(cid, team_name)
        data.append({
            "id": cid,
            "title": c["title"],
            "category": c["category"],
            "initial_points": c.get("initial_points", 500),
            "current_points": state.get_points(cid),
            "solves_count": len(c["solves"]),
            "first_blood": c["first_blood"],
            "hints_count": len(c.get("hints", [])),
            "is_unlocked": is_unlocked,
            "prerequisites": c.get("prerequisites", []),
        })
    return {"challenges": data, "progressive_unlock": state.progressive_unlock}


@app.get("/api/ctf/firstbloods")
def get_firstbloods():
    """First Blood 명예의 전당 피드 반환"""
    return {"first_bloods": state.first_bloods_feed}


@app.get("/api/ctf/timeline")
def get_timeline():
    """시계열 점수 추이 데이터 반환 (차트 렌더링용)"""
    return {
        "teams": list(state.teams.keys()),
        "timeline": state.score_timeline,
    }


@app.get("/api/ctf/team/{team_name}")
def get_team_profile(team_name: str):
    """특정 팀의 세부 해결 내역 및 First Blood 뱃지 반환"""
    team = state.teams.get(team_name)
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    
    details = []
    for cid in team["solves"]:
        c = state.challenges.get(cid, {})
        details.append({
            "chal_id": cid,
            "title": c.get("title", cid),
            "category": c.get("category", "unknown"),
            "first_blood": cid in team.get("first_bloods", []),
        })
    return {
        "team": team_name,
        "score": team["score"],
        "solves_count": len(team["solves"]),
        "first_blood_count": len(team.get("first_bloods", [])),
        "solves": details,
        "unlocked_hints": team.get("unlocked_hints", {}),
    }


@app.get("/api/ctf/scoreboard")
def get_scoreboard():
    """실시간 스코어보드 순위, 점수, First Blood 뱃지 반환"""
    board = []
    for tname, t in state.teams.items():
        board.append({
            "team": tname,
            "score": t["score"],
            "solves_count": len(t["solves"]),
            "first_blood_count": len(t.get("first_bloods", [])),
            "last_solve": t["last_solve"],
        })
    # Sort by score desc, then last_solve asc
    board.sort(key=lambda x: (-x["score"], x["last_solve"]))
    for i, item in enumerate(board, 1):
        item["rank"] = i
    return {
        "scoreboard": board,
        "first_bloods": state.first_bloods_feed[-5:],
        "recent_activity": state.submissions_log[-10:],
    }


@app.get("/api/ctf/stream")
async def sse_stream(request: Request, once: bool = False):
    """실시간 점수 및 First Blood 스트리밍 (Server-Sent Events)"""
    async def event_generator():
        yield "event: handshake\ndata: {\"status\": \"connected\"}\n\n"
        if once:
            return

        queue = asyncio.Queue(maxsize=256)
        state.subscribers.append(queue)
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"event: {event.get('type', 'message')}\ndata: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    # Keep-alive heartbeat
                    yield ": ping\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            if queue in state.subscribers:
                state.subscribers.remove(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/ctf/register")
def register_team(req: TeamRegisterRequest):
    name = req.team_name.strip()
    if not name or len(name) < 2:
        raise HTTPException(status_code=400, detail="Team name too short")
    if len(name) > 32:
        raise HTTPException(status_code=400, detail="Team name too long (max 32 characters)")
    if not re.match(r"^[a-zA-Z0-9_\-\. \uac00-\ud7a3\u3040-\u30ff\u4e00-\u9fff]+$", name):
        raise HTTPException(status_code=400, detail="Team name contains invalid characters")
    if name in state.teams:
        return {"status": "exists", "message": "Team already registered", "team": name}
    now = int(time.time())
    state.teams[name] = {"name": name, "score": 0, "solves": [], "first_bloods": [], "last_solve": 0, "unlocked_hints": {}}
    state._append_bounded(state.score_timeline, {"time": now, "team": name, "score": 0, "chal_id": "REGISTER"})
    state.broadcast_event({"type": "team_registered", "team": name, "time": now})
    return {"status": "registered", "team": name}


@app.post("/api/ctf/submit")
def submit_flag(req: FlagSubmitRequest):
    """플래그 검증, First Blood 알림 및 동적 점수(Dynamic Scoring) 반영"""
    tname = req.team_name.strip()
    if tname not in state.teams:
        raise HTTPException(status_code=404, detail="Team not found. Please register first.")

    chal = state.challenges.get(req.chal_id)
    if not chal:
        raise HTTPException(status_code=404, detail="Challenge not found")

    team = state.teams[tname]
    if req.chal_id in team["solves"]:
        return {"status": "already_solved", "message": "Challenge already solved by your team."}

    if state.progressive_unlock and not state.is_unlocked(req.chal_id, tname):
        raise HTTPException(
            status_code=403,
            detail=f"Challenge {req.chal_id} is locked. Complete prerequisite challenges first."
        )

    submitted_flag = req.flag.strip()
    is_correct = secrets.compare_digest(submitted_flag, chal["flag"])

    now = int(time.time())
    state._append_bounded(state.submissions_log, {
        "time": now,
        "team": tname,
        "chal_id": req.chal_id,
        "correct": is_correct,
    })

    if not is_correct:
        return {"status": "wrong_flag", "message": "Incorrect flag! Try again."}

    # First blood check
    is_first_blood = (len(chal["solves"]) == 0)
    pts = state.get_points(req.chal_id)
    first_blood_bonus = 0

    if is_first_blood:
        first_blood_bonus = 50
        pts += first_blood_bonus
        fb_entry = {
            "chal_id": req.chal_id,
            "title": chal["title"],
            "team": tname,
            "timestamp": now,
            "bonus": first_blood_bonus,
        }
        chal["first_blood"] = fb_entry
        team["first_bloods"].append(req.chal_id)
        state.first_bloods_feed.append(fb_entry)

    chal["solves"].append(tname)
    team["solves"].append(req.chal_id)
    team["score"] += pts
    team["last_solve"] = now

    # Record score timeline progression
    state._append_bounded(state.score_timeline, {
        "time": now,
        "team": tname,
        "score": team["score"],
        "chal_id": req.chal_id,
        "pts": pts,
        "first_blood": is_first_blood,
    })

    # Broadcast event via SSE
    state.broadcast_event({
        "type": "flag_solve",
        "team": tname,
        "chal_id": req.chal_id,
        "title": chal["title"],
        "points": pts,
        "first_blood": is_first_blood,
        "bonus": first_blood_bonus,
        "time": now,
        "score": team["score"],
    })

    msg = f"Correct! Earned {pts} points."
    if is_first_blood:
        msg += f" [FIRST BLOOD! 🩸 +{first_blood_bonus}pt Bonus!]"

    return {
        "status": "correct",
        "message": msg,
        "points_awarded": pts,
        "first_blood": is_first_blood,
        "first_blood_bonus": first_blood_bonus,
        "total_score": team["score"],
    }


@app.post("/api/ctf/hints/unlock")
def unlock_hint(req: HintUnlockRequest):
    """CTF 힌트 구매 및 점수 차감 시스템"""
    tname = req.team_name.strip()
    if tname not in state.teams:
        raise HTTPException(status_code=404, detail="Team not found. Please register first.")
    
    chal = state.challenges.get(req.chal_id)
    if not chal:
        raise HTTPException(status_code=404, detail="Challenge not found")
        
    hints = chal.get("hints", [])
    if not hints or req.hint_index < 0 or req.hint_index >= len(hints):
        raise HTTPException(status_code=404, detail="Hint not available for this challenge")
        
    team = state.teams[tname]
    team.setdefault("unlocked_hints", {})
    team["unlocked_hints"].setdefault(req.chal_id, [])
    
    target_hint = hints[req.hint_index]
    
    if req.hint_index in team["unlocked_hints"][req.chal_id]:
        return {
            "status": "already_unlocked",
            "message": "Hint already unlocked",
            "hint": target_hint["text"],
            "cost": 0,
            "remaining_score": team["score"],
        }
        
    cost = target_hint.get("cost", 50)
    team["score"] = max(0, team["score"] - cost)
    team["unlocked_hints"][req.chal_id].append(req.hint_index)
    now = int(time.time())
    
    # Record penalty in timeline
    state._append_bounded(state.score_timeline, {
        "time": now,
        "team": tname,
        "score": team["score"],
        "chal_id": f"HINT_{req.chal_id}_{req.hint_index}",
        "cost": cost,
    })
    
    state.broadcast_event({
        "type": "hint_unlocked",
        "team": tname,
        "chal_id": req.chal_id,
        "hint_index": req.hint_index,
        "cost": cost,
        "score": team["score"],
        "time": now,
    })
    
    return {
        "status": "unlocked",
        "message": f"Hint unlocked! Deducted {cost} points.",
        "hint": target_hint["text"],
        "cost": cost,
        "remaining_score": team["score"],
    }


@app.get("/", response_class=HTMLResponse)
def ctf_home():
    return """
    <!DOCTYPE html>
    <html lang="ko">
    <head>
      <meta charset="UTF-8">
      <title>VibeHacking CTF Arena & Scoreboard</title>
      <style>
        :root {
          --bg: #0b0f19;
          --card: #1e293b;
          --card-border: #334155;
          --accent: #ec4899;
          --cyan: #38bdf8;
          --red: #f43f5e;
          --gold: #fbbf24;
          --green: #4ade80;
        }
        body { background: var(--bg); color: #f3f4f6; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; padding: 2rem; margin: 0; }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: var(--accent); margin-bottom: 0.5rem; display: flex; align-items: center; gap: 10px; }
        .banner { background: linear-gradient(90deg, #3730a3 0%, #1e1b4b 100%); border-left: 4px solid #818cf8; padding: 12px 16px; border-radius: 6px; margin-bottom: 1.5rem; font-size: 0.95rem; }
        .grid { display: grid; grid-template-columns: 1fr 360px; gap: 20px; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; background: #111827; border-radius: 8px; overflow: hidden; }
        th, td { padding: 12px 14px; border-bottom: 1px solid #1f2937; text-align: left; }
        th { background: #1f2937; color: var(--cyan); font-weight: 600; font-size: 0.9rem; }
        .rank-1 { color: var(--gold); font-weight: bold; background: rgba(251, 191, 36, 0.05); }
        .badge { background: var(--accent); color: white; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; font-weight: 600; }
        .badge-fb { background: #dc2626; color: white; padding: 2px 8px; border-radius: 12px; font-size: 0.8rem; font-weight: bold; }
        .card { background: var(--card); border-radius: 8px; padding: 1.25rem; margin-bottom: 1.5rem; border: 1px solid var(--card-border); }
        .input-box { background: #0f172a; border: 1px solid #475569; color: white; padding: 10px; border-radius: 6px; margin-right: 8px; font-size: 0.95rem; }
        button { background: var(--accent); color: white; border: none; padding: 10px 20px; border-radius: 6px; cursor: pointer; font-weight: bold; transition: background 0.2s; }
        button:hover { background: #db2777; }
        .fb-feed-item { padding: 8px 10px; border-bottom: 1px solid var(--card-border); font-size: 0.88rem; display: flex; align-items: center; justify-content: space-between; }
        .fb-feed-item:last-child { border-bottom: none; }
        .fb-team { color: var(--red); font-weight: bold; }
        .toast { position: fixed; top: 20px; right: 20px; background: rgba(244, 63, 94, 0.95); color: white; padding: 14px 20px; border-radius: 8px; font-weight: bold; box-shadow: 0 10px 25px rgba(0,0,0,0.5); z-index: 1000; display: none; animation: slideIn 0.3s forwards; }
        @keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
        
        /* Interactive Scoreboard Chart Canvas */
        .chart-box {
          background: #020617;
          border: 1px solid #1e293b;
          border-radius: 8px;
          padding: 1rem;
          margin-bottom: 1.5rem;
          position: relative;
        }
        canvas { width: 100%; height: 240px; display: block; }
        .live-tag { display: inline-flex; align-items: center; gap: 6px; color: var(--green); font-size: 0.85rem; font-weight: bold; }
        .live-dot { width: 8px; height: 8px; background: var(--green); border-radius: 50%; animation: blink 1.2s infinite; }
        @keyframes blink { 0% { opacity: 1; } 50% { opacity: 0.2; } 100% { opacity: 1; } }

        /* Challenges Grid & Hint Shop */
        .chal-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; margin-top: 1rem; max-height: 440px; overflow-y: auto; padding-right: 4px; }
        .chal-card { background: #0f172a; border: 1px solid var(--card-border); border-radius: 6px; padding: 12px; display: flex; flex-direction: column; justify-content: space-between; transition: border-color 0.2s, transform 0.15s; cursor: pointer; }
        .chal-card:hover { border-color: var(--cyan); transform: translateY(-2px); }
        .chal-header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 6px; }
        .chal-cat { font-size: 0.72rem; padding: 2px 6px; border-radius: 4px; background: rgba(56, 189, 248, 0.15); color: var(--cyan); font-weight: bold; text-transform: uppercase; }
        .chal-points { font-size: 0.85rem; font-weight: bold; color: var(--gold); }
        .chal-title { font-size: 0.88rem; font-weight: 600; margin-bottom: 8px; color: #f1f5f9; line-height: 1.3; }
        .chal-footer { display: flex; justify-content: space-between; align-items: center; font-size: 0.78rem; color: #94a3b8; }
        .btn-hint { background: rgba(251, 191, 36, 0.15); border: 1px solid rgba(251, 191, 36, 0.4); color: var(--gold); padding: 4px 8px; border-radius: 4px; font-size: 0.78rem; cursor: pointer; font-weight: 600; }
        .btn-hint:hover { background: rgba(251, 191, 36, 0.3); }

        /* Modal Overlay */
        .modal-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.75); backdrop-filter: blur(4px); display: none; justify-content: center; align-items: center; z-index: 2000; }
        .modal-content { background: #1e293b; border: 1px solid var(--card-border); border-radius: 10px; width: 90%; max-width: 500px; padding: 1.5rem; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.5); }
        .modal-title { font-size: 1.1rem; font-weight: bold; color: var(--cyan); margin-top: 0; display: flex; align-items: center; gap: 8px; }
        .modal-body { margin: 1rem 0; font-size: 0.95rem; line-height: 1.5; color: #cbd5e1; }
        .modal-actions { display: flex; justify-content: flex-end; gap: 10px; }
        .btn-cancel { background: #334155; color: #cbd5e1; }
        .btn-cancel:hover { background: #475569; }
        .btn-confirm { background: var(--gold); color: #0f172a; }
        .btn-confirm:hover { background: #f59e0b; }
      </style>
    </head>
    <body>
      <div id="toastBox" class="toast"></div>

      <!-- Hint Modal -->
      <div id="hintModal" class="modal-overlay">
        <div class="modal-content">
          <h3 id="modalTitle" class="modal-title">💡 힌트 상점</h3>
          <div id="modalBody" class="modal-body"></div>
          <div class="modal-actions" id="modalActions">
            <button class="btn-cancel" onclick="closeHintModal()">닫기</button>
          </div>
        </div>
      </div>

      <div class="container">
        <h1>
          🏆 VibeHacking CTF Arena
          <span class="live-tag"><span class="live-dot"></span> LIVE SSE STREAMING</span>
        </h1>
        <p style="color: #94a3b8; margin-top: 0;">25개 실습 랩 40개 플래그 채점, 실시간 Dynamic Scoring & First Blood 영예의 전당</p>

        <div class="banner">
          ⚡ <b>Dynamic Scoring Engine:</b> 문제 기본 500pt에서 해결 팀 증가에 따라 점수 자동 감쇠(최저 100pt) | <b>🩸 First Blood:</b> 문제 최초 해결 시 <b>+50pt 추가 보너스</b> 지급! | <b>💡 힌트 상점:</b> 문제별 힌트 해금 시 50pt 차감
        </div>

        <!-- Interactive Score Timeline Chart -->
        <div class="chart-box">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
            <b style="color: var(--cyan); font-size: 0.95rem;">📈 팀별 실시간 점수 추이 그래프 (Score Progression Timeline)</b>
            <span id="chartLegend" style="font-size: 0.8rem; display: flex; gap: 12px;"></span>
          </div>
          <canvas id="scoreCanvas" width="1120" height="240"></canvas>
        </div>

        <!-- Challenges & Interactive Hint Shop -->
        <div class="card">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
            <h3 style="margin: 0; color: var(--gold); display: flex; align-items: center; gap: 8px;">
              💡 챌린지 아레나 & 힌트 상점 (Challenge Arena & Hint Shop)
            </h3>
            <span style="font-size: 0.82rem; color: #94a3b8;">문제를 클릭하면 플래그 입력창에 자동 등록됩니다</span>
          </div>
          <div class="chal-grid" id="chalGrid">
            <div style="padding: 20px; color: #64748b; text-align: center; grid-column: 1 / -1;">챌린지 목록을 불러오는 중...</div>
          </div>
        </div>

        <div class="card">
          <h3 style="margin-top: 0;">🚩 플래그 제출 (Flag Submit)</h3>
          <div style="display: flex; gap: 8px; flex-wrap: wrap;">
            <input id="teamInput" class="input-box" style="flex: 1; min-width: 150px;" placeholder="팀 이름 (예: Admin_RedTeam)">
            <input id="chalInput" class="input-box" style="flex: 1; min-width: 150px;" placeholder="문제 ID (예: LAB21_CAN)">
            <input id="flagInput" class="input-box" style="flex: 2; min-width: 250px;" placeholder="FLAG{...}">
            <button onclick="submitFlag()">제출하기</button>
          </div>
          <div id="submitResult" style="margin-top: 10px; font-weight: 500;"></div>
        </div>

        <div class="grid">
          <div>
            <h2 style="color: var(--cyan); margin-bottom: 0.5rem;">📊 실시간 리더보드 (Scoreboard)</h2>
            <table>
              <thead>
                <tr>
                  <th>순위</th>
                  <th>팀 이름</th>
                  <th>점수</th>
                  <th>해결 수</th>
                  <th>First Blood</th>
                </tr>
              </thead>
              <tbody id="boardBody"></tbody>
            </table>
          </div>

          <div>
            <h2 style="color: var(--red); margin-bottom: 0.5rem;">🩸 First Blood 피드</h2>
            <div class="card" style="padding: 0.5rem;" id="fbFeed">
              <div style="padding: 12px; color: #94a3b8; text-align: center;">아직 첫 피를 흘린 자가 없습니다...</div>
            </div>
          </div>
        </div>
      </div>

      <script>
        const TEAM_COLORS = ['#ec4899', '#38bdf8', '#fbbf24', '#4ade80', '#a855f7', '#f43f5e', '#34d399', '#f97316'];
        let cachedTimeline = [];

        function esc(s) {
          return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
        }

        function showToast(msg) {
          const t = document.getElementById('toastBox');
          t.innerHTML = msg;
          t.style.display = 'block';
          setTimeout(() => { t.style.display = 'none'; }, 4500);
        }

        async function drawTimelineChart() {
          try {
            const res = await fetch('/api/ctf/timeline');
            const data = await res.json();
            cachedTimeline = data.timeline;
            const teams = data.teams;

            const canvas = document.getElementById('scoreCanvas');
            const ctx = canvas.getContext('2d');
            const W = canvas.width;
            const H = canvas.height;
            ctx.clearRect(0, 0, W, H);

            // Group events by team
            const series = {};
            teams.forEach((t, i) => {
              series[t] = { color: TEAM_COLORS[i % TEAM_COLORS.length], points: [] };
            });

            data.timeline.forEach(ev => {
              if (series[ev.team]) {
                series[ev.team].points.push({ time: ev.time, score: ev.score });
              }
            });

            // Calculate min/max time and score
            let minT = Infinity, maxT = -Infinity, maxS = 500;
            data.timeline.forEach(ev => {
              if (ev.time < minT) minT = ev.time;
              if (ev.time > maxT) maxT = ev.time;
              if (ev.score > maxS) maxS = ev.score;
            });
            if (minT === maxT) maxT = minT + 60;
            maxS = Math.ceil(maxS * 1.15);

            // Draw grid lines
            ctx.strokeStyle = '#1e293b';
            ctx.lineWidth = 1;
            for (let i = 0; i <= 4; i++) {
              const y = H - 30 - (i / 4) * (H - 50);
              ctx.beginPath();
              ctx.moveTo(40, y);
              ctx.lineTo(W - 20, y);
              ctx.stroke();

              ctx.fillStyle = '#64748b';
              ctx.font = '10px monospace';
              ctx.fillText(Math.round((i / 4) * maxS), 5, y + 3);
            }

            // Draw lines for each team
            const legendDiv = document.getElementById('chartLegend');
            legendDiv.innerHTML = teams.map((t, idx) => `
              <span style="color: ${TEAM_COLORS[idx % TEAM_COLORS.length]}; font-weight: bold;">■ ${esc(t)}</span>
            `).join('');

            teams.forEach((t) => {
              const s = series[t];
              if (!s.points.length) return;
              ctx.strokeStyle = s.color;
              ctx.lineWidth = 2.5;
              ctx.beginPath();

              s.points.forEach((pt, idx) => {
                const x = 40 + ((pt.time - minT) / (maxT - minT)) * (W - 60);
                const y = H - 30 - (pt.score / maxS) * (H - 50);
                if (idx === 0) ctx.moveTo(x, y);
                else ctx.lineTo(x, y);
              });
              ctx.stroke();

              // Draw point circles
              s.points.forEach((pt) => {
                const x = 40 + ((pt.time - minT) / (maxT - minT)) * (W - 60);
                const y = H - 30 - (pt.score / maxS) * (H - 50);
                ctx.fillStyle = s.color;
                ctx.beginPath();
                ctx.arc(x, y, 4, 0, Math.PI * 2);
                ctx.fill();
              });
            });
          } catch (e) {
            console.error('차트 렌더링 실패:', e);
          }
        }

        async function loadBoard() {
          try {
            const res = await fetch('/api/ctf/scoreboard');
            const data = await res.json();
            const tbody = document.getElementById('boardBody');
            tbody.innerHTML = '';
            data.scoreboard.forEach(item => {
              const tr = document.createElement('tr');
              if (item.rank === 1) tr.className = 'rank-1';
              const fbBadge = item.first_blood_count > 0 
                ? `<span class="badge-fb">🩸 x${item.first_blood_count}</span>` 
                : `<span style="color: #64748b;">-</span>`;
              tr.innerHTML = `<td>#${item.rank}</td><td><b>${esc(item.team)}</b></td><td><b>${item.score}</b> pts</td><td>${item.solves_count}</td><td>${fbBadge}</td>`;
              tbody.appendChild(tr);
            });

            const feedDiv = document.getElementById('fbFeed');
            if (data.first_bloods && data.first_bloods.length > 0) {
              feedDiv.innerHTML = data.first_bloods.map(fb => `
                <div class="fb-feed-item">
                  <div>
                    <span class="fb-team">${esc(fb.team)}</span>님이 <span style="color: #e2e8f0;">${esc(fb.title || fb.chal_id)}</span> 문제를 최초 해결!
                  </div>
                  <span class="badge-fb">+${fb.bonus}pt</span>
                </div>
              `).reverse().join('');
            }
          } catch (e) {
            console.error('스코어보드 로드 실패:', e);
          }
        }

        async function loadChallenges() {
          try {
            const res = await fetch('/api/ctf/challenges');
            const data = await res.json();
            const grid = document.getElementById('chalGrid');
            if (!grid) return;
            grid.innerHTML = data.challenges.map(c => `
              <div class="chal-card" onclick="selectChal('${c.id}')">
                <div>
                  <div class="chal-header">
                    <span class="chal-cat">${esc(c.category)}</span>
                    <span class="chal-points">${c.current_points}pt</span>
                  </div>
                  <div class="chal-title">${esc(c.title || c.id)}</div>
                </div>
                <div class="chal-footer">
                  <span>🚩 Solves: ${c.solves_count}</span>
                  ${c.hints_count > 0 ? `<button class="btn-hint" onclick="event.stopPropagation(); requestHint('${c.id}', '${esc((c.title || c.id).replace(/'/g, "\\'"))}')">💡 힌트 (50pt)</button>` : ''}
                </div>
              </div>
            `).join('');
          } catch (e) {
            console.error('챌린지 로드 실패:', e);
          }
        }

        function selectChal(id) {
          document.getElementById('chalInput').value = id;
          document.getElementById('flagInput').focus();
          showToast(`🎯 문제 [${esc(id)}]가 선택되었습니다.`);
        }

        function requestHint(chalId, title) {
          const team = document.getElementById('teamInput').value.trim() || 'Admin_RedTeam';
          const modal = document.getElementById('hintModal');
          const mTitle = document.getElementById('modalTitle');
          const mBody = document.getElementById('modalBody');
          const mActions = document.getElementById('modalActions');
          
          mTitle.innerHTML = `💡 힌트 상점: ${esc(chalId)}`;
          mBody.innerHTML = `
            <p style="margin-top:0;"><b>[${esc(title)}]</b> 문제의 힌트를 확인하시겠습니까?</p>
            <div style="background: rgba(251,191,36,0.1); border-left: 3px solid var(--gold); padding: 10px; margin: 10px 0; border-radius: 4px; font-size: 0.9rem;">
              ⚠️ 팀 <b>${esc(team)}</b>의 점수에서 <b>50pt</b>가 차감됩니다.<br>(이미 해금한 경우 차감 없이 무료로 재확인)
            </div>
          `;
          mActions.innerHTML = `
            <button class="btn-cancel" onclick="closeHintModal()">취소</button>
            <button class="btn-confirm" onclick="unlockHint('${chalId}')">50pt 지불 및 해금</button>
          `;
          modal.style.display = 'flex';
        }

        async function unlockHint(chalId) {
          const team = document.getElementById('teamInput').value.trim() || 'Admin_RedTeam';
          const mBody = document.getElementById('modalBody');
          const mActions = document.getElementById('modalActions');
          
          try {
            const res = await fetch('/api/ctf/hints/unlock', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({team_name: team, chal_id: chalId, hint_index: 0})
            });
            const data = await res.json();
            if (!res.ok) {
              mBody.innerHTML = `<p style="color: var(--red);">❌ 해금 실패: ${esc(data.detail || data.message)}</p>`;
              return;
            }
            
            mBody.innerHTML = `
              <div style="background: rgba(74, 222, 128, 0.1); border-left: 3px solid var(--green); padding: 12px; margin-bottom: 12px; border-radius: 4px;">
                <b style="color: var(--green);">🔓 ${data.status === 'already_unlocked' ? '기존 해금된 힌트' : '힌트 해금 완료 (-50pt)'}</b>
                <div style="margin-top: 8px; font-family: monospace; font-size: 0.95rem; color: #f1f5f9; line-height: 1.4;">${esc(data.hint)}</div>
              </div>
              <div style="font-size: 0.85rem; color: #94a3b8;">팀 ${esc(team)} 현재 점수: <b>${data.remaining_score}</b> pt</div>
            `;
            mActions.innerHTML = `<button class="btn-cancel" onclick="closeHintModal()">닫기</button>`;
            loadBoard();
            drawTimelineChart();
          } catch (e) {
            mBody.innerHTML = `<p style="color: var(--red);">오류 발생: ${esc(e.message)}</p>`;
          }
        }

        function closeHintModal() {
          document.getElementById('hintModal').style.display = 'none';
        }

        async function submitFlag() {
          const team = document.getElementById('teamInput').value;
          const chal = document.getElementById('chalInput').value;
          const flag = document.getElementById('flagInput').value;
          const resSpan = document.getElementById('submitResult');
          
          try {
            const res = await fetch('/api/ctf/submit', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({team_name: team, chal_id: chal, flag: flag})
            });
            const data = await res.json();
            resSpan.innerText = data.message || data.detail || '오류가 발생했습니다.';
            resSpan.style.color = data.status === 'correct' ? '#4ade80' : '#f87171';
            loadBoard();
            loadChallenges();
            drawTimelineChart();
          } catch (e) {
            resSpan.innerText = '오류 발생: ' + e.message;
            resSpan.style.color = '#f87171';
          }
        }

        // Connect real-time Server-Sent Events (SSE)
        function initSSE() {
          try {
            const es = new EventSource('/api/ctf/stream');
            es.addEventListener('flag_solve', (e) => {
              const ev = JSON.parse(e.data);
              if (ev.first_blood) {
                showToast(`🩸 <b>FIRST BLOOD!</b> <span style="color:#fbbf24;">${esc(ev.team)}</span>님이 <b>${esc(ev.title || ev.chal_id)}</b> 최초 해결! (+${ev.points}pt)`);
              } else {
                showToast(`🚩 <b>FLAG SOLVE!</b> <span style="color:#38bdf8;">${esc(ev.team)}</span>님이 <b>${esc(ev.title || ev.chal_id)}</b> 해결! (+${ev.points}pt)`);
              }
              loadBoard();
              loadChallenges();
              drawTimelineChart();
            });
            es.addEventListener('hint_unlocked', (e) => {
              const ev = JSON.parse(e.data);
              showToast(`💡 <b>힌트 해금!</b> <span style="color:#fbbf24;">${esc(ev.team)}</span>님이 <b>${esc(ev.chal_id)}</b> 힌트 구매 (-${ev.cost}pt)`);
              loadBoard();
              drawTimelineChart();
            });
            es.addEventListener('team_registered', (e) => {
              loadBoard();
              drawTimelineChart();
            });
            es.onerror = () => {
              // Reconnect automatically handled by browser EventSource
            };
          } catch (err) {
            console.warn('SSE 연결 실패, 폴링으로 전환:', err);
          }
        }

        loadBoard();
        loadChallenges();
        drawTimelineChart();
        initSSE();
        setInterval(() => { loadBoard(); loadChallenges(); }, 6000);
      </script>
    </body>
    </html>
    """
