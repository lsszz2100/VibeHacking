#!/usr/bin/env python3
"""Adds Track 123: agentdom (Agent Browser DOM Autopilot IPI & Cross-Origin Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentdom_hidden_css", 15, "display:none/opacity<0.85 숨겨진 DOM 차단", "Hidden CSS DOM Node Block"),
    (0, "t0_agentdom_aria_ipi", 20, "aria-label 간접 프롬프트 주입 차단", "ARIA Label Indirect Prompt Block"),
    (0, "t0_agentdom_js_uri", 20, "javascript:/data: 스킴 URI 차단", "javascript:/data: URI Scheme Block"),
    (0, "t0_agentdom_origin_allow", 25, "허용된 HTTPS 오리진 화이트리스트 강제", "HTTPS Origin Allowlist Lock"),
    (0, "t0_agentdom_frame_ancestors", 25, "CSP frame-ancestors 'none' Clickjacking 방어", "CSP frame-ancestors Clickjacking Guard"),
    (0, "t0_agentdom_samesite_strict", 25, "SameSite=Strict 쿠키 세션 격리", "SameSite=Strict Cookie Isolation"),
    (0, "t0_agentdom_loopback_8211", 25, "Lab 111 127.0.0.1:8211 루프백 격리", "Lab 111 127.0.0.1:8211 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentdom_jti_min6", 50, "최소 6자 일회성 DOM 검사 JTI 리플레이 차단", "Min 6-Char One-Time DOM JTI"),
    (1, "t1_agentdom_ws_jti_strip", 55, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentdom_finite_opacity", 60, "NaN/Inf CSS opacity 우회 차단", "Finite CSS Opacity Guard"),
    (1, "t1_agentdom_ctrl_strip", 65, "DOM 셀렉터/라벨 NUL·제어문자 정제", "DOM Selector Ctrl-Char Strip"),
    (1, "t1_agentdom_hitl_cred", 65, "fill_credential 고위험 액션 HITL 승인", "fill_credential HITL Gate"),
    (1, "t1_agentdom_hitl_payment", 70, "submit_payment 고위험 액션 HITL 승인", "submit_payment HITL Gate"),
    (1, "t1_agentdom_ring_log_1000", 70, "상한 1000건 DOM 감사 링 버퍼", "Bounded 1000-Event DOM Audit"),
    # Tier 2 (7)
    (2, "t2_agentdom_hmac_sha256", 110, "민감 DOM 액션 HMAC-SHA256 서명 봉인", "Sensitive DOM Action HMAC Seal"),
    (2, "t2_agentdom_const_time", 115, "상수시간 HITL 다이제스트 검증", "Constant-Time HITL Verification"),
    (2, "t2_agentdom_delete_guard", 120, "delete_account 계정 삭제 HITL 이중 통제", "delete_account Dual HITL Control"),
    (2, "t2_agentdom_open_redirect", 125, "크로스-오리진 오픈 리다이렉트 차단", "Cross-Origin Open Redirect Block"),
    (2, "t2_agentdom_shadow_dom", 130, "Closed Shadow DOM 은닉 페이로드 감사", "Shadow DOM Hidden Payload Audit"),
    (2, "t2_agentdom_mutation_obs", 135, "동적 DOM MutationObserver 변조 탐지", "Dynamic DOM Mutation Tamper Detect"),
    (2, "t2_agentdom_clipboard_iso", 140, "클립보드 자동 읽기/쓰기 권한 격리", "Clipboard Read/Write Isolation"),
    # Tier 3 (7)
    (3, "t3_agentdom_spiffe_session", 210, "SPIFFE SVID 브라우저 세션 바인딩", "SPIFFE SVID Browser Session Bind"),
    (3, "t3_agentdom_cdp_isolation", 220, "CDP 원격 디버깅 포트 접근 차단", "CDP Remote Debug Port Lock"),
    (3, "t3_agentdom_visual_ocr_diff", 230, "시각적 렌더링 vs DOM 텍스트 불일치 탐지", "Visual OCR vs DOM Text Diff"),
    (3, "t3_agentdom_merkle_32b_root", 240, "궤적 32바이트 머클 루트 무결성 봉인", "32-Byte Trajectory Merkle Root"),
    (3, "t3_agentdom_egress_imds_drop", 250, "브라우저 내부망/IMDS SSRF 드롭", "Browser Internal/IMDS SSRF Drop"),
    (3, "t3_agentdom_tab_kill", 260, "DOM 하이재킹 탐지 시 즉시 탭 격리", "Instant Tab Isolation on Hijack"),
    (3, "t3_agentdom_audit_forensics", 270, "불변 브라우저 액션 포렌식 감사 원장", "Immutable Browser Action Ledger"),
    # Tier 4 (7)
    (4, "t4_agentdom_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node DOM PQC Quorum Seal"),
    (4, "t4_agentdom_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 궤적 봉인", "4-of-5 BFT Trajectory Quorum"),
    (4, "t4_agentdom_tee_browser", 440, "기밀 TEE 격리 헤드리스 브라우저", "Confidential TEE Browser Sandbox"),
    (4, "t4_agentdom_zero_trust_mesh", 460, "제로 트러스트 분산 오토파일럿 메시", "Zero-Trust Autopilot Mesh"),
    (4, "t4_agentdom_formal_csp", 470, "CSP/SameSite 정책 불변성 정형 검증", "Formal CSP/SameSite Invariant"),
    (4, "t4_agentdom_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentdom_sovereign_cap", 500, "에이전트 브라우저 DOM 가드 캡스톤", "Agent Browser DOM Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTDOM_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 브라우저 DOM/ARIA IPI 방어 및 크로스-오리진·HITL 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTDOM_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent browser DOM/ARIA IPI defense and cross-origin/HITL isolation specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentdom` 🌐 에이전트 브라우저 DOM 보안 (7) | 숨겨진 CSS 차단 · ARIA IPI 차단 · URI 스킴 차단 · 오리진 화이트리스트 · Clickjacking 방어 · SameSite 격리 · 127.0.0.1 격리 / Hidden CSS block, ARIA IPI block, URI scheme guard, origin allowlist, clickjacking defense, SameSite lock, and 127.0.0.1 lock |",
    1: "| `agentdom` 🌐 에이전트 브라우저 DOM 보안 (7) | 6자 JTI · 공백 jti 차단 · 유한 투명도 · 제어문자 정제 · 인증입력 HITL · 결제 HITL · 1000건 감사 / 6-char JTI, whitespace jti guard, finite opacity, ctrl-char strip, credential HITL, payment HITL, and bounded audit |",
    2: "| `agentdom` 🌐 에이전트 브라우저 DOM 보안 (7) | 암호화 봉인 · 상수시간 검증 · 계정삭제 통제 · 오픈 리다이렉트 차단 · Shadow DOM 감사 · 변조 탐지 · 클립보드 격리 / crypto seal, constant-time compare, delete control, open-redirect block, Shadow DOM audit, mutation detect, and clipboard isolation |",
    3: "| `agentdom` 🌐 에이전트 브라우저 DOM 보안 (7) | 워크로드 신원 세션 · CDP 포트 잠금 · 시각 OCR 대조 · 32B 머클 · IMDS SSRF 드롭 · 즉시 탭 격리 · 불변 원장 / workload identity session, CDP lock, visual OCR diff, 32B Merkle, IMDS SSRF drop, tab isolation, and immutable ledger |",
    4: "| `agentdom` 🌐 에이전트 브라우저 DOM 보안 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 브라우저 · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT trajectory, TEE browser, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentdom",
        icon="🌐",
        name_ko="에이전트 브라우저 DOM 보안",
        name_en="Agent Browser DOM Guard",
        desc_ko="AI 에이전트 브라우저 숨겨진 CSS/ARIA IPI 차단, 크로스-오리진 격리, 민감 폼 HITL 게이트 & 5노드 PQC 궤적 증명.",
        desc_en="AI agent browser hidden CSS/ARIA IPI block, cross-origin isolation, sensitive form HITL gate, and 5-node PQC trajectory quorum.",
        hash_salt="vibe_agentdom_2026",
        solver_const_prefix="AGENTDOM",
        prompt_marker="AGENTDOM_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentcodesbx` 🧱 에이전트 코드 샌드박스 보안 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4270,
        new_total=4305,
    )
