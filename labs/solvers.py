"""
VibeHacking Hands-on Labs Automated Exploit Solver & Guided Walkthrough Engine.
Provides step-by-step PoC exploits, defense mitigations, and execution runners for Labs 01~20.
"""

from __future__ import annotations
import json
import urllib.request
import urllib.error
from typing import Dict, List, Any, Optional

from labs.solvers_catalog import SOLVERS  # noqa: F401


def get_lab_solver(lab_id: str) -> Optional[Dict[str, Any]]:
    """지정 랩의 솔버 데이터 반환"""
    # Normalize '1' -> '01'
    key = str(int(lab_id)).zfill(2) if lab_id.isdigit() else lab_id
    return SOLVERS.get(key)


def run_lab_solve_step(lab_id: str, step_no: int = 1) -> Dict[str, Any]:
    """지정 랩 및 단계의 PoC 익스플로잇 실행 시뮬레이션 및 결과 반환"""
    data = get_lab_solver(lab_id)
    if not data:
        return {"success": False, "error": f"Lab {lab_id} solver not found"}
    
    steps = data["steps"]
    selected = next((s for s in steps if s["step"] == step_no), None)
    if not selected:
        selected = steps[0]
        
    return {
        "success": True,
        "lab_id": lab_id,
        "title": data["title"],
        "step": selected["step"],
        "name": selected["name"],
        "target": selected["target"],
        "poc_explanation": selected["poc_explanation"],
        "exploit_payload": selected["exploit_payload"],
        "defense": selected["defense"],
        "output": selected["sample_output"]
    }
