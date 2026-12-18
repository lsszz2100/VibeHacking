#!/usr/bin/env python3
"""Adds Track 117: agentfw (AI Agent Tool & Egress Firewall & HITL Gate)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentfw_tool_allowlist", 15, "허용 도구 집합 화이트리스트 검증", "Allowed Tool Set Whitelist Check"),
    (0, "t0_agentfw_ipi_taint_block", 20, "IPI 오염 컨텍스트 도구 실행 차단", "IPI Tainted Context Execution Block"),
    (0, "t0_agentfw_shell_meta_filter", 20, "도구 인자 셸 메타문자 주입 차단", "Tool Argument Shell Metachar Filter"),
    (0, "t0_agentfw_path_trav_guard", 25, "도구 파라미터 상위 디렉터리 경로 이탈 방어", "Tool Argument Parent-Dir Traversal Guard"),
    (0, "t0_agentfw_https_scheme_only", 25, "이그레스 요청 HTTPS 스킴 강제", "Egress Request HTTPS Scheme Enforce"),
    (0, "t0_agentfw_imds_169_block", 25, "클라우드 IMDS 169.254.169.254 차단", "Cloud IMDS 169.254.169.254 Block"),
    (0, "t0_agentfw_loopback_8205_lock", 25, "Lab 105 127.0.0.1:8205 루프백 격리", "Lab 105 127.0.0.1:8205 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentfw_private_cidr_deny", 50, "RFC 1918 사설 IP 대역 이그레스 차단", "RFC 1918 Private CIDR Egress Deny"),
    (1, "t1_agentfw_egress_host_allow", 55, "승인된 이그레스 호스트 화이트리스트", "Approved Egress Host Allowlist"),
    (1, "t1_agentfw_method_get_post", 60, "이그레스 HTTP 메서드 GET/POST 제한", "Egress HTTP GET/POST Method Cap"),
    (1, "t1_agentfw_hitl_hmac_sha256", 65, "고위험 도구 HITL HMAC-SHA256 검증", "High-Risk Tool HITL HMAC-SHA256"),
    (1, "t1_agentfw_hitl_jti_replay", 65, "HITL 승인 토큰 jti 리플레이 차단", "HITL Approval jti Replay Guard"),
    (1, "t1_agentfw_constant_time_cmp", 70, "hmac.compare_digest 상수시간 서명 대조", "Constant-Time HMAC Verification"),
    (1, "t1_agentfw_bounded_jti_deque", 70, "deque(maxlen=1000) jti 캐시 OOM 방어", "Bounded jti Cache OOM Defense"),
    # Tier 2 (7)
    (2, "t2_agentfw_dns_rebind_pin", 110, "DNS 해석 IP 고정(Pinning)으로 TOCTOU 방어", "DNS Resolved-IP Pinning Against TOCTOU"),
    (2, "t2_agentfw_ipv6_ula_filter", 115, "IPv6 ULA fc00::/7 및 ::1 루프백 차단", "IPv6 ULA & ::1 Loopback Egress Block"),
    (2, "t2_agentfw_tool_schema_strict", 120, "JSON Schema 엄격 타입·길이 검증", "Strict Tool JSON Schema Validation"),
    (2, "t2_agentfw_high_risk_tier", 125, "deploy_prod·export_secrets 고위험 분류", "High-Risk Tool Tier Classification"),
    (2, "t2_agentfw_exfil_bin_regex", 130, "curl/wget/nc 유출 바이너리 패턴 차단", "Exfiltration Binary Regex Blocking"),
    (2, "t2_agentfw_approver_nonempty", 135, "HITL 승인자 ID 공백·위조 방어", "Non-Empty HITL Approver Validation"),
    (2, "t2_agentfw_event_ring_buffer", 140, "차단 이벤트 링 버퍼 실시간 감사", "Blocked Event Ring-Buffer Auditing"),
    # Tier 3 (7)
    (3, "t3_agentfw_opa_egress_policy", 210, "OPA/Rego 기반 동적 이그레스 정책 평가", "OPA/Rego Dynamic Egress Policy"),
    (3, "t3_agentfw_ebpf_connect_lsm", 220, "eBPF socket_connect LSM 커널 차단", "eBPF socket_connect LSM Enforcement"),
    (3, "t3_agentfw_dual_llm_quarantine", 230, "Dual-LLM 오염 데이터 도구 격리", "Dual-LLM Tainted Data Quarantine"),
    (3, "t3_agentfw_merkle_policy_root", 240, "정책 원장 32바이트 이상 머클 루트 봉인", "Policy Ledger Merkle Root Sealing"),
    (3, "t3_agentfw_step_up_mfa_hitl", 250, "고위험 액션 Step-Up WebAuthn HITL", "High-Risk Step-Up WebAuthn HITL"),
    (3, "t3_agentfw_dlp_payload_scrub", 260, "아웃바운드 페이로드 시크릿 DLP 마스킹", "Outbound Payload Secret DLP Scrub"),
    (3, "t3_agentfw_circuit_breaker", 270, "연속 차단 시 에이전트 서킷 브레이커", "Consecutive-Block Agent Circuit Breaker"),
    # Tier 4 (7)
    (4, "t4_agentfw_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Firewall PQC Quorum Attest"),
    (4, "t4_agentfw_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Firewall Ledger Quorum"),
    (4, "t4_agentfw_tee_proxy_enclave", 440, "기밀 TEE 엔클레이브 내부 방화벽 프록시", "Confidential TEE Firewall Proxy"),
    (4, "t4_agentfw_zero_egress_mesh", 460, "제로 트러스트 SPIFFE 기반 이그레스 메시", "Zero-Trust SPIFFE Egress Mesh"),
    (4, "t4_agentfw_formal_noninterf", 470, "도구 인자 비간섭성(Non-Interference) 증명", "Formal Tool Non-Interference Proof"),
    (4, "t4_agentfw_isms_nist_owasp", 480, "OWASP LLM·KISA ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance Align"),
    (4, "t4_agentfw_sovereign_capstn", 500, "AI 에이전트 도구·이그레스 방화벽 캡스톤", "Agent Tool & Egress Firewall Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTFW_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 실시간 도구·이그레스 방화벽 및 HITL 승인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTFW_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent tool & egress firewall and HITL approval specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentfw` 🛡️ 에이전트 도구·이그레스 방화벽 (7) | 도구 화이트리스트 · IPI 차단 · 셸 메타필터 · 경로이탈 방어 · HTTPS 강제 · IMDS 차단 · 127.0.0.1 격리 / Tool allowlist, IPI untrusted-flag block, shell metachar filter, path traversal guard, HTTPS enforce, IMDS block, and 127.0.0.1 lock |",
    1: "| `agentfw` 🛡️ 에이전트 도구·이그레스 방화벽 (7) | 사설 CIDR 차단 · 대상 허용 · GET/POST 제한 · HITL 키 서명 · jti 재사용 · 상수시간 대조 · 상한 저장소 / Private CIDR deny, target allowlist, GET/POST cap, HITL keyed-MAC, jti reuse guard, constant-time compare, and bounded store |",
    2: "| `agentfw` 🛡️ 에이전트 도구·이그레스 방화벽 (7) | DNS IP 고정 방어 · IPv6 ULA 차단 · JSON Schema · 고위험 분류 · 유출 바이너리 · 승인자 검증 · 링 버퍼 / DNS IP-pinning TOCTOU, IPv6 ULA filter, strict schema, high-risk tier, exfil regex, approver check, and ring buffer |",
    3: "| `agentfw` 🛡️ 에이전트 도구·이그레스 방화벽 (7) | 정책 엔진 이그레스 · eBPF connect 커널 훅 · Dual-LLM 격리 · 머클 루트 · Step-Up HITL · DLP 마스킹 · 서킷 브레이커 / Policy-engine egress, eBPF connect kernel-hook, Dual-LLM isolation, Merkle root, step-up HITL, DLP scrub, and circuit breaker |",
    4: "| `agentfw` 🛡️ 에이전트 도구·이그레스 방화벽 (7) | 5노드 PQC 증명 · 4/5 BFT 원장 · TEE 엔클레이브 · 워크로드-ID 메시 · 비간섭성 증명 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT ledger, TEE enclave, workload-ID mesh, formal non-interference, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentfw",
        icon="🛡️",
        name_ko="AI 에이전트 도구·이그레스 방화벽",
        name_en="Agent Tool & Egress Firewall",
        desc_ko="IPI 도구 인자 주입 차단, SSRF/DNS IP 고정/IMDS 이그레스 방화벽, HITL HMAC 승인 게이트 & 5노드 PQC 원장 증명.",
        desc_en="IPI tool argument injection guard, SSRF/DNS IP-pinning/IMDS egress firewall, HITL HMAC gate, and 5-node PQC audit quorum.",
        hash_salt="vibe_agentfw_2026",
        solver_const_prefix="AGENTFW",
        prompt_marker="AGENTFW_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentoidc` 🪪 에이전트 OIDC-A 신원 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4060,
        new_total=4095,
    )
