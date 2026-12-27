#!/usr/bin/env python3
"""Adds Track 127: agentcron (Agentic Cron & Scheduler Persistence Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentcron_task_allowlist", 15, "크론 예약 태스크 화이트리스트 아키텍처", "Cron Task Allowlist Architecture"),
    (0, "t0_agentcron_shell_meta_block", 20, "태스크명 셸 메타문자 주입 차단", "Cron Task Shell Metachar Block"),
    (0, "t0_agentcron_min_interval_60", 20, "최소 실행 주기 60초 하한 강제", "Min 60s Cron Interval Cap"),
    (0, "t0_agentcron_https_webhook", 25, "웹훅 콜백 HTTPS 전송 강제", "HTTPS Webhook Transport Lock"),
    (0, "t0_agentcron_imds_ssrf_block", 25, "169.254.169.254 웹훅 SSRF 차단", "Webhook IMDS SSRF Block"),
    (0, "t0_agentcron_nonroot_uid", 25, "영구 데몬 비특권 UID(>=10000) 격리", "Daemon Non-Root UID Isolation"),
    (0, "t0_agentcron_loopback_8215", 25, "Lab 115 127.0.0.1:8215 루프백 격리", "Lab 115 127.0.0.1:8215 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentcron_schedule_seal", 50, "크론 등록 요청 암호화 서명 무결성", "Cron Schedule Auth-Seal Integrity"),
    (1, "t1_agentcron_jti_min6", 55, "최소 6자 일회성 크론/데몬 JTI 검증", "Min 6-Char One-Time Cron JTI"),
    (1, "t1_agentcron_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentcron_max_iter_100", 65, "영구 데몬 최대 반복 횟수 100회 상한", "Max 100 Daemon Iterations Cap"),
    (1, "t1_agentcron_ctrl_strip", 65, "승인자·데몬ID NUL/제어문자 정제", "Approver & Daemon Ctrl-Char Strip"),
    (1, "t1_agentcron_kill_switch", 70, "영구 데몬 Kill-Switch 상시 무장", "Armed Daemon Kill-Switch"),
    (1, "t1_agentcron_ring_log_1000", 70, "상한 1000건 스케줄러 감사 링 버퍼", "Bounded 1000-Event Cron Audit"),
    # Tier 2 (7)
    (2, "t2_agentcron_signed_webhook", 110, "아웃바운드 웹훅 페이로드 서명 강제", "Signed Outbound Webhook Payload"),
    (2, "t2_agentcron_private_cidr_block", 115, "사설망(10/172.16/192.168) 웹훅 차단", "Private CIDR Webhook SSRF Block"),
    (2, "t2_agentcron_host_allowlist", 120, "웹훅 수신 도메인 화이트리스트 검증", "Webhook Host Allowlist Verify"),
    (2, "t2_agentcron_const_time", 125, "상수시간 스케줄·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentcron_daemon_hitl", 130, "백그라운드 데몬 승격 HITL 승인 게이트", "Background Daemon HITL Gate"),
    (2, "t2_agentcron_max_interval_day", 135, "최대 예약 주기 86400초 경계 검증", "Max 86400s Interval Boundary"),
    (2, "t2_agentcron_blue_telemetry", 140, "비인가 지속성 크론 블루팀 조기 경보", "Blue Team Persistence Telemetry"),
    # Tier 3 (7)
    (3, "t3_agentcron_merkle_32b_root", 210, "스케줄러 32바이트 머클 루트 무결성 봉인", "32-Byte Scheduler Merkle Seal"),
    (3, "t3_agentcron_dns_rebind", 220, "웹훅 도메인 고정 및 시간차 공격 방어", "Webhook Domain Pinning Guard"),
    (3, "t3_agentcron_ephemeral_token", 230, "크론 작업별 단기 수명 토큰 분리", "Per-Job Ephemeral Token Scope"),
    (3, "t3_agentcron_drift_revoke", 240, "크론 주기 변조 탐지 시 즉시 취소", "Interval Drift Auto-Revocation"),
    (3, "t3_agentcron_circuit_breaker", 250, "연속 웹훅 실패 시 자율 서킷 브레이커", "Webhook Failure Circuit Breaker"),
    (3, "t3_agentcron_tenant_isolation", 260, "테넌트별 크론 큐 및 원장 격리", "Per-Tenant Cron Queue Isolation"),
    (3, "t3_agentcron_audit_forensics", 270, "불변 자율 스케줄러 포렌식 원장", "Immutable Cron Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentcron_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Scheduler PQC Quorum Seal"),
    (4, "t4_agentcron_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentcron_tee_scheduler", 440, "기밀 TEE 스케줄러 실행 격리", "Confidential TEE Scheduler"),
    (4, "t4_agentcron_zero_trust_cron", 460, "제로 트러스트 자율 스케줄러 메시", "Zero-Trust Scheduler Mesh"),
    (4, "t4_agentcron_formal_bound", 470, "반복 상한·주기 불변성 정형 검증", "Formal Iteration Bound Invariant"),
    (4, "t4_agentcron_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentcron_sovereign_cap", 500, "자율 크론 지속성 가드 캡스톤", "Agentic Cron Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTCRON_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 자율 에이전트 크론/스케줄러 지속성 방화벽·웹훅 SSRF 차단·영구 데몬 HITL 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTCRON_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the agentic cron scheduler persistence guard, webhook SSRF firewall, and daemon HITL control specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentcron` ⏰ 자율 크론 지속성 방어 (7) | 태스크 화이트리스트 · 메타문자 차단 · 최소 60초 주기 · HTTPS 웹훅 · IMDS 차단 · 비특권 UID · 127.0.0.1 격리 / Task allowlist, metachar block, min 60s interval, HTTPS webhook, IMDS block, non-root UID, and 127.0.0.1 lock |",
    1: "| `agentcron` ⏰ 자율 크론 지속성 방어 (7) | 스케줄 서명 봉인 · 6자 JTI · 공백 jti 차단 · 100회 상한 · 제어문자 정제 · 킬스위치 · 1000건 감사 / Schedule auth-seal, 6-char JTI, whitespace jti guard, 100-iter cap, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentcron` ⏰ 자율 크론 지속성 방어 (7) | 서명 웹훅 · 사설망 차단 · 도메인 허용목록 · 상수시간 비교 · 데몬 HITL · 최대주기 경계 · 블루팀 경보 / Signed webhook, private CIDR block, domain allowlist, constant-time compare, daemon HITL, max interval, and blue alert |",
    3: "| `agentcron` ⏰ 자율 크론 지속성 방어 (7) | 32B 머클 루트 · 도메인 검증 · 단기 작업 토큰 · 변조 자동취소 · 서킷 브레이커 · 테넌트 격리 · 불변 원장 / 32B Merkle root, domain-pinning guard, ephemeral job token, drift revoke, circuit breaker, tenant split, and immutable ledger |",
    4: "| `agentcron` ⏰ 자율 크론 지속성 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 스케줄러 · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, TEE scheduler, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentcron",
        icon="⏰",
        name_ko="자율 크론 지속성 방어",
        name_en="Agentic Cron Guard",
        desc_ko="자율 에이전트 크론/스케줄러 셸 인젝션 차단, 아웃바운드 웹훅 SSRF 방어, 영구 데몬 HITL Kill-Switch & 5노드 PQC 쿼럼.",
        desc_en="Agentic cron scheduler injection guard, outbound webhook SSRF firewall, daemon HITL kill-switch, and 5-node PQC quorum.",
        hash_salt="vibe_agentcron_2026",
        solver_const_prefix="AGENTCRON",
        prompt_marker="AGENTCRON_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentcicd` 🛡️ 자율 CI/CD 공급망 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4410,
        new_total=4445,
    )
