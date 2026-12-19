#!/usr/bin/env python3
"""Adds Track 121: agentmcprp (Agent MCP Rug-Pull & OAuth 2.1 Token Binding Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentmcprp_schema_sha256", 15, "MCP 툴 스키마 SHA-256 해시 핀닝", "MCP Tool Schema SHA-256 Pinning"),
    (0, "t0_agentmcprp_manifest_hmac", 20, "MCP 매니페스트 HMAC-SHA256 무결성", "MCP Manifest HMAC Integrity"),
    (0, "t0_agentmcprp_desc_ipi_filter", 20, "툴 설명 내 <IMPORTANT> IPI 차단", "Tool Description <IMPORTANT> IPI Block"),
    (0, "t0_agentmcprp_trusted_srv", 25, "신뢰 MCP 서버 화이트리스트 검증", "Trusted MCP Server Allowlist"),
    (0, "t0_agentmcprp_ns_prefix", 25, "서버별 툴 네임스페이스 프리픽스 강제", "Server Namespace Prefix Enforcement"),
    (0, "t0_agentmcprp_rfc8707_uri", 25, "RFC 8707 OAuth 리소스 URI 바인딩", "RFC 8707 OAuth Resource URI Binding"),
    (0, "t0_agentmcprp_loopback_8209", 25, "Lab 109 127.0.0.1:8209 루프백 격리", "Lab 109 127.0.0.1:8209 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentmcprp_rug_pull_diff", 50, "런타임 툴 스키마 사후 변조 탐지", "Runtime Schema Post-Approval Diff"),
    (1, "t1_agentmcprp_shadow_block", 55, "크로스서버 예약 툴 섀도잉 차단", "Cross-Server Reserved Tool Shadow Block"),
    (1, "t1_agentmcprp_finite_risk", 60, "NaN/Inf 위험 점수 우회 차단", "Finite Risk Score Guard"),
    (1, "t1_agentmcprp_jti_min_6", 65, "최소 6자 일회성 OAuth JTI 강제", "Min 6-Char One-Time OAuth JTI"),
    (1, "t1_agentmcprp_ws_jti_strip", 65, "공백 패딩 jti 재전송 우회 차단", "Whitespace jti Reuse Guard"),
    (1, "t1_agentmcprp_const_time", 70, "상수시간 증명 다이제스트 비교", "Constant-Time Proof Digest Compare"),
    (1, "t1_agentmcprp_ring_log_1000", 70, "상한 1000건 MCP 감사 링 버퍼", "Bounded 1000-Event MCP Audit"),
    # Tier 2 (7)
    (2, "t2_agentmcprp_crlf_nul_strip", 110, "스키마 개행·NUL 제어문자 정제", "Schema CRLF & NUL Byte Sanitization"),
    (2, "t2_agentmcprp_aud_exact_match", 115, "OAuth audience 정확 일치 강제", "Exact OAuth Audience Match"),
    (2, "t2_agentmcprp_dpop_thumb", 120, "DPoP cnf.jkt 키 소유 증명 바인딩", "DPoP cnf.jkt Proof-of-Possession"),
    (2, "t2_agentmcprp_tools_list_lock", 125, "초기화 이후 tools/list 동결 정책", "Post-Init tools/list Freeze Policy"),
    (2, "t2_agentmcprp_param_json_schema", 130, "엄격한 JSON Schema additionalProperties 차단", "Strict JSON Schema Parameter Lock"),
    (2, "t2_agentmcprp_hitl_diff_alert", 135, "툴 설명 변경 시 HITL 재승인 게이트", "Schema Mutation HITL Re-Approval"),
    (2, "t2_agentmcprp_risk_cap_025", 140, "위험 점수 0.25 이하 임계치 통제", "Risk Score <= 0.25 Threshold"),
    # Tier 3 (7)
    (3, "t3_agentmcprp_cosign_bundle", 210, "Sigstore Cosign MCP 패키지 서명", "Sigstore Cosign MCP Package Seal"),
    (3, "t3_agentmcprp_spiffe_mtls", 220, "SPIFFE SVID 기반 MCP mTLS 채널", "SPIFFE SVID MCP mTLS Channel"),
    (3, "t3_agentmcprp_egress_allow", 230, "MCP 서버 아웃바운드 이그레스 제한", "MCP Server Egress Allowlist"),
    (3, "t3_agentmcprp_merkle_32b_root", 240, "매니페스트 32바이트 머클 루트 봉인", "32-Byte Manifest Merkle Root Seal"),
    (3, "t3_agentmcprp_token_scope_min", 250, "최소 권한 OAuth 스코프 다운스코핑", "Least-Privilege OAuth Downscoping"),
    (3, "t3_agentmcprp_session_revoke", 260, "변조 탐지 시 MCP 세션 즉시 폐기", "Instant Session Revoke on Tamper"),
    (3, "t3_agentmcprp_audit_forensics", 270, "불변 MCP 호출 감사 트레일 기록", "Immutable MCP Call Audit Trail"),
    # Tier 4 (7)
    (4, "t4_agentmcprp_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node MCP PQC Quorum Seal"),
    (4, "t4_agentmcprp_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 매니페스트", "4-of-5 BFT Manifest Quorum"),
    (4, "t4_agentmcprp_tee_mcp_proxy", 440, "기밀 TEE 엔클레이브 MCP 게이트웨이", "Confidential TEE MCP Gateway"),
    (4, "t4_agentmcprp_zero_trust_mesh", 460, "제로 트러스트 크로스서버 MCP 메시", "Zero-Trust Cross-Server MCP Mesh"),
    (4, "t4_agentmcprp_formal_pin_inv", 470, "스키마 불변성 정형 검증 모델", "Formal Schema Pinning Invariant"),
    (4, "t4_agentmcprp_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentmcprp_sovereign_cap", 500, "동적 MCP Rug-Pull 방어 캡스톤", "Agent MCP Rug-Pull Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTMCPRP_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 동적 MCP 툴 스키마 변조(Rug-Pull) 및 OAuth 2.1 리소스 바인딩 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTMCPRP_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the dynamic MCP tool schema rug-pull and OAuth 2.1 resource binding defense specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentmcprp` 🔌 에이전트 MCP Rug-Pull 보안 (7) | 스키마 SHA-256 · 매니페스트 MAC · IPI 차단 · 신뢰 서버 · 스코프 프리픽스 · RFC 8707 · 127.0.0.1 격리 / Schema SHA-256, manifest MAC, IPI filter, trusted server, scoped prefix, RFC 8707, and 127.0.0.1 lock |",
    1: "| `agentmcprp` 🔌 에이전트 MCP Rug-Pull 보안 (7) | 사후 변조 탐지 · 섀도잉 차단 · 유한 점수 · 6자 JTI · 공백 jti 차단 · 상수시간 비교 · 1000건 감사 / Post-init diff, shadow block, finite score, 6-char JTI, whitespace jti guard, constant-time compare, and bounded audit |",
    2: "| `agentmcprp` 🔌 에이전트 MCP Rug-Pull 보안 (7) | CRLF/NUL 정제 · audience 일치 · 소유 증명 바인딩 · 리스트 동결 · 엄격 스키마 · HITL 재승인 · 위험<=0.25 / CRLF/NUL strip, audience match, key-proof bind, tools/list freeze, strict schema, HITL re-approval, and risk <=0.25 |",
    3: "| `agentmcprp` 🔌 에이전트 MCP Rug-Pull 보안 (7) | 서명 번들 · 워크로드 mTLS · 이그레스 제한 · 32B 머클 · 최소 스코프 · 즉시 폐기 · 불변 감사 / Signing bundle, workload mTLS, egress allowlist, 32B Merkle, downscoping, instant revoke, and immutable audit |",
    4: "| `agentmcprp` 🔌 에이전트 MCP Rug-Pull 보안 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 브로커 · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT manifest, TEE broker, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentmcprp",
        icon="🔌",
        name_ko="에이전트 MCP Rug-Pull 보안",
        name_en="Agent MCP Rug-Pull Guard",
        desc_ko="동적 MCP 툴 스키마 SHA-256 핀닝(Rug-Pull 차단), 크로스서버 섀도잉 방지, RFC 8707 OAuth 2.1 바인딩 & 5노드 PQC 쿼럼.",
        desc_en="Dynamic MCP tool schema SHA-256 pinning, cross-server shadowing prevention, RFC 8707 OAuth 2.1 binding, and 5-node PQC quorum.",
        hash_salt="vibe_agentmcprp_2026",
        solver_const_prefix="AGENTMCPRP",
        prompt_marker="AGENTMCPRP_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentvoice` 🎙️ 에이전트 음성 스트림 보안 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4200,
        new_total=4235,
    )
