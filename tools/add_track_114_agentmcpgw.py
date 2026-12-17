#!/usr/bin/env python3
"""Adds Track 114: agentmcpgw (AI Agent Zero-Trust MCP Gateway & Dynamic Authorization)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentmcpgw_jsonrpc_version", 15, "JSON-RPC 2.0 프로토콜 버전 엄격 검증", "JSON-RPC 2.0 Protocol Version Enforcement"),
    (0, "t0_agentmcpgw_method_allowlist", 20, "MCP 허용 메서드 화이트리스트 통제", "MCP Allowed Method Allowlist"),
    (0, "t0_agentmcpgw_tool_allowlist", 20, "승인된 MCP 도구 카탈로그 화이트리스트", "Approved MCP Tool Catalog Allowlist"),
    (0, "t0_agentmcpgw_ssrf_imds_block", 25, "클라우드 메타데이터 169.254.169.254 SSRF 차단", "Cloud Metadata 169.254.169.254 SSRF Block"),
    (0, "t0_agentmcpgw_path_escape_deny", 25, "MCP 리소스 상위 경로 탈출 거부", "MCP Resource Directory Escape Rejection"),
    (0, "t0_agentmcpgw_shell_metachar_block", 25, "도구 인자 셸 메타문자(;/&&/$() 차단", "Tool Argument Shell Metacharacter Block"),
    (0, "t0_agentmcpgw_loopback_8202_lock", 25, "Lab 102 127.0.0.1:8202 루프백 격리", "Lab 102 127.0.0.1:8202 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentmcpgw_dpop_jkt_bind", 50, "DPoP RFC 9449 cnf.jkt 키 바인딩 검증", "DPoP RFC 9449 cnf.jkt Key Binding"),
    (1, "t1_agentmcpgw_jti_replay_cache", 55, "1회성 JTI 리플레이 공격 캐시 차단", "Single-Use JTI Replay Cache Defense"),
    (1, "t1_agentmcpgw_rar_scope_narrow", 60, "OAuth 2.0 RAR 최소 권한 액션 스코프", "OAuth 2.0 RAR Least-Privilege Scope"),
    (1, "t1_agentmcpgw_tenant_rate_bucket", 65, "테넌트별 토큰 버킷 레이트 리밋 격리", "Per-Tenant Token Bucket Rate Isolation"),
    (1, "t1_agentmcpgw_schema_strict_types", 65, "MCP 도구 파라미터 타입 엄격 검증", "MCP Tool Parameter Strict Type Check"),
    (1, "t1_agentmcpgw_local_loopback_ssrf", 70, "게이트웨이 내부 루프백/사설망 접근 차단", "Gateway Internal Loopback SSRF Block"),
    (1, "t1_agentmcpgw_jti_deque_bounded", 70, "JTI 캐시 deque 상한 DoS/OOM 방어", "Bounded JTI Deque OOM Defense"),
    # Tier 2 (7)
    (2, "t2_agentmcpgw_egress_dlp_ghp", 110, "이그레스 응답 GitHub/API 토큰 DLP 마스킹", "Egress Response Token DLP Redaction"),
    (2, "t2_agentmcpgw_egress_aws_akia", 115, "이그레스 AWS 액세스 키 자동 마스킹", "Egress AWS Key Automatic Redaction"),
    (2, "t2_agentmcpgw_ipi_system_tag_strip", 120, "도구 응답 내 <system> IPI 태그 살균", "Tool Response <system> Tag Sanitize"),
    (2, "t2_agentmcpgw_dns_rebind_pin", 125, "MCP 아웃바운드 DNS IP 피닝 방어", "MCP Outbound DNS Resolution Pinning"),
    (2, "t2_agentmcpgw_mtls_spiffe_svid", 130, "게이트웨이-MCP 서버 간 SPIFFE mTLS 인증", "Gateway-to-MCP SPIFFE mTLS Auth"),
    (2, "t2_agentmcpgw_sse_stream_chunk_dlp", 135, "SSE 스트리밍 청크 경계 DLP 탐지", "SSE Streaming Chunk Boundary DLP"),
    (2, "t2_agentmcpgw_tool_shadow_pin", 140, "MCP 도구 설명 변조 및 섀도잉 해시 핀닝", "MCP Tool Description Hash Pinning"),
    # Tier 3 (7)
    (3, "t3_agentmcpgw_opa_rego_policy", 210, "동적 OPA/Rego 컨텍스트 기반 MCP 인가", "Dynamic OPA/Rego Contextual MCP Authz"),
    (3, "t3_agentmcpgw_cross_tenant_isol", 220, "멀티테넌트 MCP 세션 풀 완전 격리", "Multi-Tenant MCP Session Pool Isolation"),
    (3, "t3_agentmcpgw_ebpf_egress_guard", 230, "eBPF 소켓 계층 비인가 아웃바운드 차단", "eBPF Socket Layer Egress Enforcement"),
    (3, "t3_agentmcpgw_hitl_high_risk_gate", 240, "고위험 쓰기/결제 MCP 호출 HITL 승인", "High-Risk Write MCP Call HITL Gate"),
    (3, "t3_agentmcpgw_merkle_audit_trail", 250, "MCP 게이트웨이 머클 트리 불변 감사 로그", "MCP Gateway Merkle Audit Trail"),
    (3, "t3_agentmcpgw_confused_deputy_fix", 260, "에이전트-사용자 위임 혼동(Confused Deputy) 차단", "Agent Confused Deputy Prevention"),
    (3, "t3_agentmcpgw_canary_policy_roll", 270, "카나리 MCP 정책 롤아웃 및 자동 롤백", "Canary MCP Policy Rollout & Rollback"),
    # Tier 4 (7)
    (4, "t4_agentmcpgw_5node_pqc_seal", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 봉인", "5-Node Gateway PQC Policy Seal"),
    (4, "t4_agentmcpgw_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 게이트웨이 증명", "4-of-5 BFT Gateway Quorum Attestation"),
    (4, "t4_agentmcpgw_tee_enclave_proxy", 440, "기밀 TEE 엔클레이브 내부 DLP 키 격리", "Confidential TEE Enclave DLP Key Guard"),
    (4, "t4_agentmcpgw_zero_trust_mesh", 460, "멀티클라우드 MCP 페더레이션 제로 트러스트 메시", "Multi-Cloud MCP Federation Mesh"),
    (4, "t4_agentmcpgw_formal_policy_sat", 470, "MCP 권한 감쇠 형식 SAT/SMT 검증", "Formal MCP Scope Attenuation Proof"),
    (4, "t4_agentmcpgw_isms_nist_owasp", 480, "OWASP Agentic Top 10·KISA ISMS-P 준수", "OWASP Agentic Top 10 & ISMS-P Align"),
    (4, "t4_agentmcpgw_sovereign_capstone", 500, "제로 트러스트 MCP 게이트웨이 그랜드 캡스톤", "Zero-Trust MCP Gateway Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTMCPGW_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 제로 트러스트 MCP 게이트웨이 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTMCPGW_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent zero-trust MCP gateway specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentmcpgw` 🌐 제로 트러스트 MCP 게이트웨이 (7) | JSON-RPC 2.0 · 메서드 화이트리스트 · 도구 카탈로그 · IMDS SSRF 차단 · 경로 탈출 거부 · 셸 메타문자 차단 · 127.0.0.1 격리 / JSON-RPC 2.0, method allowlist, tool catalog, IMDS SSRF deny, traversal block, metachar deny, and 127.0.0.1 lock |",
    1: "| `agentmcpgw` 🌐 제로 트러스트 MCP 게이트웨이 (7) | DPoP 바인딩 · JTI 리플레이 차단 · RAR 최소 스코프 · 테넌트 버킷 · 스키마 타입 · 루프백 SSRF · JTI 상한 / DPoP binding, JTI replay defense, RAR scope, tenant bucket, strict types, loopback SSRF, and bounded deque |",
    2: "| `agentmcpgw` 🌐 제로 트러스트 MCP 게이트웨이 (7) | 이그레스 토큰 DLP · AWS 키 마스킹 · IPI 태그 살균 · DNS 리바인딩 · SPIFFE mTLS · SSE DLP · 도구 핀닝 / Egress token DLP, AWS key redaction, tag sanitize, DNS rebinding, SPIFFE mTLS, SSE DLP, and tool pinning |",
    3: "| `agentmcpgw` 🌐 제로 트러스트 MCP 게이트웨이 (7) | OPA/Rego 인가 · 크로스 테넌트 격리 · eBPF 아웃바운드 · HITL 승인 · 머클 감사 로그 · 위임 혼동 방어 · 카나리 롤백 / OPA/Rego authz, cross-tenant isolation, eBPF egress, HITL gate, Merkle log, confused deputy fix, and canary rollback |",
    4: "| `agentmcpgw` 🌐 제로 트러스트 MCP 게이트웨이 (7) | 5노드 PQC 봉인 · 4/5 BFT 증명 · TEE 엔클레이브 프록시 · 페더레이션 메시 · 형식 SAT 증명 · OWASP/ISMS-P · 그랜드 캡스톤 / 5-node PQC seal, 4/5 BFT quorum, TEE enclave proxy, federation mesh, formal SAT proof, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentmcpgw",
        icon="🌐",
        name_ko="AI 에이전트 제로 트러스트 MCP 게이트웨이",
        name_en="Agent Zero-Trust MCP Gateway",
        desc_ko="JSON-RPC 2.0 스키마/SSRF 인스펙션, RAR/DPoP 토큰 바인딩, Egress DLP/IPI 살균 및 X25519_MLKEM768 + ML-DSA-87 5노드 게이트웨이 봉인.",
        desc_en="JSON-RPC 2.0 schema/SSRF inspection, RAR/DPoP binding, Egress DLP/IPI sanitization, and 5-node PQC gateway seal.",
        hash_salt="vibe_agentmcpgw_2026",
        solver_const_prefix="AGENTMCPGW",
        prompt_marker="AGENTMCPGW_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentrasp` 🛡️ 멀티모달 RASP 가드 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=3955,
        new_total=3990,
    )
