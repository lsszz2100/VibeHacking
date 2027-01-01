#!/usr/bin/env python3
"""Adds Track 129: agentgui (OS Desktop GUI & Accessibility Tree Security)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentgui_hidden_overlay", 15, "숨김 접근성 오버레이(Hidden Overlay) 차단", "Hidden A11y Overlay Block"),
    (0, "t0_agentgui_app_allowlist", 20, "허용 데스크톱 앱 화이트리스트 통제", "Allowed Desktop App Allowlist"),
    (0, "t0_agentgui_finite_coords", 20, "유한 정규화 화면 좌표(0..1) 검증", "Finite Normalized Coords Guard"),
    (0, "t0_agentgui_clipboard_dlp", 25, "클립보드 시크릿·API 키 유출 차단", "Clipboard Secret DLP Block"),
    (0, "t0_agentgui_cross_app_gate", 25, "크로스-앱 붙여넣기 경계 승인 강제", "Cross-App Paste Boundary Gate"),
    (0, "t0_agentgui_hitl_priv_prompt", 25, "권한 승격 GUI 액션 HITL 승인 강제", "Privilege Prompt HITL Gate"),
    (0, "t0_agentgui_loopback_8217", 25, "Lab 117 127.0.0.1:8217 루프백 격리", "Lab 117 127.0.0.1:8217 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentgui_a11y_hmac_seal", 50, "접근성 노드 스냅샷 HMAC-SHA256 서명", "A11y Snapshot Auth-Seal"),
    (1, "t1_agentgui_jti_min6", 55, "최소 6자 일회성 GUI·HITL JTI 검증", "Min 6-Char One-Time GUI JTI"),
    (1, "t1_agentgui_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentgui_ipi_regex_filter", 65, "접근성 트리 IPI 지시문 패턴 차단", "A11y Tree IPI Pattern Block"),
    (1, "t1_agentgui_ctrl_strip", 65, "앱·텍스트·승인자 제어문자 정제", "App & Approver Ctrl-Char Strip"),
    (1, "t1_agentgui_kill_switch", 70, "고위험 GUI 액션 Kill-Switch 상시 무장", "Armed GUI Action Kill-Switch"),
    (1, "t1_agentgui_ring_log_1000", 70, "상한 1000건 데스크톱 GUI 감사 링 버퍼", "Bounded 1000-Event GUI Audit"),
    # Tier 2 (7)
    (2, "t2_agentgui_nan_coord_block", 110, "NaN/Inf 비유한 화면 좌표 주입 차단", "NaN/Inf Screen Coord Block"),
    (2, "t2_agentgui_priv_key_dlp", 115, "클립보드 개인키·플래그 DLP 패턴 탐지", "Private Key & Flag DLP Scan"),
    (2, "t2_agentgui_const_time", 120, "상수시간 접근성·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentgui_shell_click_gate", 125, "터미널 셸 실행 클릭 HITL 게이트", "Shell Exec Click HITL Gate"),
    (2, "t2_agentgui_cred_autofill_gate", 130, "자격증명 자동입력 HITL 이중 통제", "Credential Autofill HITL Gate"),
    (2, "t2_agentgui_ocr_sanitize", 135, "화면 OCR 추출 텍스트 프롬프트 살균", "Screen OCR Text Sanitization"),
    (2, "t2_agentgui_blue_telemetry", 140, "데스크톱 GUI 하이재킹 블루팀 조기 경보", "Blue Team GUI Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentgui_merkle_32b_root", 210, "GUI 32바이트 머클 루트 무결성 봉인", "32-Byte GUI Merkle Root Seal"),
    (3, "t3_agentgui_focus_steal_guard", 220, "포그라운드 포커스 하이재킹 창 전환 차단", "Focus-Stealing Window Block"),
    (3, "t3_agentgui_ephemeral_clip", 230, "세션별 단기 클립보드 자동 제로화", "Ephemeral Clipboard Zeroization"),
    (3, "t3_agentgui_ocr_region_mask", 240, "민감 UI 영역(패스워드/키) OCR 마스킹", "Sensitive UI Region OCR Mask"),
    (3, "t3_agentgui_circuit_breaker", 250, "연속 GUI 차단 시 자율 서킷 브레이커", "GUI Drift Circuit Breaker"),
    (3, "t3_agentgui_wayland_x11_iso", 260, "윈도우 서버 세션 격리(Wayland/X11)", "Display Server Session Isolation"),
    (3, "t3_agentgui_audit_forensics", 270, "불변 데스크톱 CUA 포렌식 원장", "Immutable GUI Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentgui_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node GUI PQC Quorum Seal"),
    (4, "t4_agentgui_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentgui_tee_compositor", 440, "기밀 TEE 화면 컴포지터 실행 격리", "Confidential TEE GUI Compositor"),
    (4, "t4_agentgui_zero_trust_cua", 460, "제로 트러스트 OS 데스크톱 오토파일럿", "Zero-Trust Desktop CUA Mesh"),
    (4, "t4_agentgui_formal_boundary", 470, "크로스-앱 데이터 경계 정형 검증", "Formal App Boundary Invariant"),
    (4, "t4_agentgui_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentgui_sovereign_cap", 500, "OS 데스크톱 GUI 가드 캡스톤", "Desktop GUI Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTGUI_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 데스크톱 GUI 접근성 트리(UIA/AT-SPI) IPI 방화벽·클립보드 DLP·HITL Kill-Switch 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTGUI_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the desktop GUI accessibility tree IPI firewall, clipboard DLP, and HITL kill-switch specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentgui` 🖥️ 데스크톱 GUI 방어 (7) | 숨김 오버레이 차단 · 허용 앱 목록 · 유한 좌표(0..1) · 클립보드 DLP · 크로스-앱 경계 · 권한승격 HITL · 127.0.0.1 격리 / Hidden overlay block, app allowlist, finite coords, clipboard DLP, cross-app gate, priv HITL, and 127.0.0.1 lock |",
    1: "| `agentgui` 🖥️ 데스크톱 GUI 방어 (7) | 접근성 HMAC 봉인 · 6자 JTI · 공백 jti 차단 · IPI 정규식 필터 · 제어문자 정제 · 킬스위치 · 1000건 감사 / A11y auth-seal, 6-char JTI, whitespace jti guard, IPI regex filter, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentgui` 🖥️ 데스크톱 GUI 방어 (7) | NaN/Inf 좌표 차단 · 개인키 DLP · 상수시간 비교 · 셸 실행 HITL · 자격증명 HITL · OCR 살균 · 블루팀 경보 / NaN/Inf coord block, private key DLP, constant-time compare, shell HITL, cred HITL, OCR sanitize, and blue alert |",
    3: "| `agentgui` 🖥️ 데스크톱 GUI 방어 (7) | 32B 머클 루트 · 포커스 탈취 차단 · 클립보드 제로화 · 민감 UI 마스킹 · 서킷 브레이커 · 세션 격리 · 불변 원장 / 32B Merkle root, focus-steal block, clipboard zeroize, UI mask, circuit breaker, session split, and immutable ledger |",
    4: "| `agentgui` 🖥️ 데스크톱 GUI 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 컴포지터 · 제로트러스트 CUA · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, TEE compositor, zero-trust CUA, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentgui",
        icon="🖥️",
        name_ko="데스크톱 GUI 방어",
        name_en="Agent GUI Guard",
        desc_ko="OS 데스크톱 GUI 접근성 트리 IPI 차단, 클립보드·OCR DLP, 위험 GUI 액션 HITL Kill-Switch & 5노드 PQC 쿼럼.",
        desc_en="OS desktop GUI accessibility tree IPI guard, clipboard/OCR DLP, HITL kill-switch, and 5-node PQC quorum.",
        hash_salt="vibe_agentgui_2027",
        solver_const_prefix="AGENTGUI",
        prompt_marker="AGENTGUI_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentecho` 🔁 에코챔버 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4480,
        new_total=4515,
    )
