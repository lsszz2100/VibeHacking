#!/usr/bin/env python3
"""Adds Track 111: agentpolicy (AI Agent Swarm Mesh OPA & eBPF Policy Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentpolicy_opa_bundle_hmac", 15, "OPA/Rego 정책 번들 HMAC 서명 검증", "OPA/Rego Policy Bundle HMAC Verification"),
    (0, "t0_agentpolicy_revision_anti_rollback", 20, "정책 리비전 Anti-Rollback 하한 강제", "Policy Revision Anti-Rollback Guard"),
    (0, "t0_agentpolicy_wildcard_scope_deny", 20, "스웜 RBAC 와일드카드(*) 스코프 차단", "Deny Wildcard (*) Swarm RBAC Scopes"),
    (0, "t0_agentpolicy_role_whitelist", 25, "에이전트 역할 화이트리스트 인가", "Agent Role Whitelist Enforcement"),
    (0, "t0_agentpolicy_imds_egress_block", 25, "클라우드 메타데이터(169.254.169.254) 이그레스 차단", "Block Metadata IP Egress via eBPF"),
    (0, "t0_agentpolicy_tls_port_only", 25, "비암호화 아웃바운드 포트(80/22) 봉쇄", "Block Plaintext Egress Ports"),
    (0, "t0_agentpolicy_default_deny_all", 25, "스웜 메시 Default-Deny 기본 차단 원칙", "Swarm Mesh Default-Deny Baseline"),
    # Tier 1 (7)
    (1, "t1_agentpolicy_rego_ast_lint", 50, "Rego 정책 안전성 정적 AST 린팅", "Rego Policy Static AST Safety Lint"),
    (1, "t1_agentpolicy_abac_tenant_tag", 55, "ABAC 테넌트 라벨 교차 접근 차단", "ABAC Tenant Label Cross-Access Guard"),
    (1, "t1_agentpolicy_dns_exfil_ebpf", 60, "eBPF DNS 터널링 이그레스 탐지", "eBPF DNS Tunneling Egress Detection"),
    (1, "t1_agentpolicy_cidr_allowlist_pin", 65, "내부 서비스 CIDR 화이트리스트 고정", "Internal Service CIDR Allowlist Pinning"),
    (1, "t1_agentpolicy_token_scope_attenuate", 65, "스웜 홉(Hop)별 권한 스코프 감쇠", "Per-Hop Swarm Token Scope Attenuation"),
    (1, "t1_agentpolicy_pdp_cache_ttl_cap", 70, "정책 결정 캐시(PDP) TTL 상한 통제", "Policy Decision Cache TTL Cap"),
    (1, "t1_agentpolicy_audit_decision_log", 70, "모든 Deny/Allow 결정 불변 감사 로깅", "Immutable Policy Decision Audit Logging"),
    # Tier 2 (7)
    (2, "t2_agentpolicy_cilium_l7_http", 110, "Cilium L7 HTTP 메서드·경로 인가", "Cilium L7 HTTP Method & Path Policy"),
    (2, "t2_agentpolicy_spiffe_mtls_policy", 115, "SPIFFE ID 기반 mTLS 피어 인가", "SPIFFE ID Peer Authorization Policy"),
    (2, "t2_agentpolicy_wasm_envoy_filter", 120, "Envoy Wasm 정책 필터 헤더 살균", "Envoy Wasm Policy Filter Header Sanitization"),
    (2, "t2_agentpolicy_rate_limit_quota", 125, "에이전트별 도구 호출 토큰 버킷 쿼터", "Per-Agent Tool Invocation Quota Limit"),
    (2, "t2_agentpolicy_shadow_policy_dryrun", 130, "신규 정책 배포 전 섀도우 드라이런 검증", "Pre-Rollout Shadow Policy Dry-Run"),
    (2, "t2_agentpolicy_cidr_ipv6_dualstack", 135, "IPv4/IPv6 듀얼스택 이그레스 우회 차단", "IPv4/IPv6 Dual-Stack Egress Parity"),
    (2, "t2_agentpolicy_cosign_bundle_attest", 140, "Sigstore Cosign OPA 번들 출처 증명", "Sigstore Cosign OPA Bundle Attestation"),
    # Tier 3 (7)
    (3, "t3_agentpolicy_ebpf_sock_ops_kill", 210, "eBPF sock_ops 비인가 소켓 0ms 종료", "eBPF sock_ops 0ms Socket Termination"),
    (3, "t3_agentpolicy_policy_drift_reconcile", 220, "스웜 노드 정책 드리프트 자율 재조정", "Autonomous Swarm Policy Drift Reconciliation"),
    (3, "t3_agentpolicy_confused_deputy_opa", 230, "OPA 호출자-대상 바인딩 Confused Deputy 방어", "OPA Caller-Target Confused Deputy Defense"),
    (3, "t3_agentpolicy_bpf_map_ro_lock", 240, "eBPF 정책 맵(BPF_F_RDONLY_PROG) 잠금", "Lock eBPF Policy Maps Read-Only"),
    (3, "t3_agentpolicy_cross_cluster_fed", 250, "멀티클러스터 스웜 정책 연합 일관성", "Multi-Cluster Swarm Policy Federation"),
    (3, "t3_agentpolicy_time_bounded_jit_grant", 260, "고위험 도구 JIT(Just-In-Time) 시간제한 인가", "Time-Bounded JIT High-Risk Tool Grant"),
    (3, "t3_agentpolicy_zk_policy_compliance", 270, "규제 준수 영지식 정책 평가 증명", "Zero-Knowledge Policy Compliance Proof"),
    # Tier 4 (7)
    (4, "t4_agentpolicy_pqc_4node_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 4노드 정책 봉인", "4-Node PQC Policy Quorum Seal"),
    (4, "t4_agentpolicy_bft_pdp_consensus", 420, "비잔틴 내성 분산 PDP 합의 엔진", "Byzantine Fault-Tolerant Distributed PDP"),
    (4, "t4_agentpolicy_formal_rego_sat", 440, "SMT/SAT 솔버 기반 Rego 충돌 형식 검증", "Formal Rego Policy Conflict Verification"),
    (4, "t4_agentpolicy_adaptive_risk_score", 460, "실시간 위험 점수 연동 동적 정책 축소", "Risk-Adaptive Dynamic Policy Tightening"),
    (4, "t4_agentpolicy_airgap_bundle_sync", 470, "에어갭 폐쇄망 오프라인 정책 동기화", "Air-Gapped Offline Policy Bundle Sync"),
    (4, "t4_agentpolicy_sovereign_isms_map", 480, "소버린 AI 스웜 ISMS-P/NIST 정책 매핑", "Sovereign AI Swarm ISMS-P/NIST Mapping"),
    (4, "t4_agentpolicy_capstone_mesh_guard", 500, "멀티스웜 OPA & eBPF 정책 가드 캡스톤", "Swarm Mesh OPA & eBPF Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 정책 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTPOLICY_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 스웜 정책 가드 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} policy control.\n\n[Challenge Identifier]\n`AGENTPOLICY_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the swarm policy guard specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentpolicy` 🛡️ 스웜 정책 가드 (7) | OPA 번들 HMAC · 리비전 Anti-Rollback · 와일드카드 스코프 차단 · 역할 화이트리스트 · IMDS 이그레스 차단 · 평문 포트 봉쇄 · Default-Deny / OPA HMAC, revision anti-rollback, wildcard deny, role whitelist, IMDS block, plaintext port block, and default-deny |",
    1: "| `agentpolicy` 🛡️ 스웜 정책 가드 (7) | Rego AST 린트 · ABAC 테넌트 격리 · eBPF DNS 탐지 · CIDR 화이트리스트 · 홉별 권한 감쇠 · PDP 캐시 TTL · 불변 결정 로그 / Rego AST lint, ABAC tenant tag, eBPF DNS detection, CIDR allowlist, hop scope attenuation, PDP TTL cap, and immutable audit log |",
    2: "| `agentpolicy` 🛡️ 스웜 정책 가드 (7) | Cilium L7 HTTP · SPIFFE mTLS 인가 · Envoy Wasm 필터 · 도구 호출 쿼터 · 섀도우 드라이런 · IPv6 듀얼스택 일치 · Cosign 번들 증명 / Cilium L7 HTTP, SPIFFE mTLS, Envoy Wasm filter, tool quota, shadow dry-run, dual-stack parity, and Cosign bundle attest |",
    3: "| `agentpolicy` 🛡️ 스웜 정책 가드 (7) | eBPF sock_ops 0ms 차단 · 정책 드리프트 재조정 · Confused Deputy 방어 · BPF 맵 읽기전용 잠금 · 멀티클러스터 연합 · JIT 시간제한 인가 · 영지식 정책 증명 / eBPF sock_ops kill, drift reconcile, confused deputy defense, BPF map RO lock, federation, JIT grant, and ZK compliance |",
    4: "| `agentpolicy` 🛡️ 스웜 정책 가드 (7) | PQC 4노드 정책 봉인 · BFT 분산 PDP · SMT/SAT Rego 검증 · 위험연동 동적 정책 · 에어갭 번들 동기화 · 소버린 ISMS-P 매핑 · 스웜 정책 캡스톤 / 4-node PQC policy seal, BFT PDP, formal Rego SAT, adaptive risk tightening, air-gap sync, sovereign ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentpolicy",
        icon="🛡️",
        name_ko="AI 에이전트 스웜 OPA & eBPF 정책",
        name_en="AI Agent Swarm Mesh OPA & eBPF Policy",
        desc_ko="서명된 OPA/Rego 번들 Anti-Rollback, 스웜 최소권한 RBAC, eBPF 소켓 이그레스 방화벽 및 X25519_MLKEM768 + ML-DSA-87 4노드 정책 쿼럼 봉인.",
        desc_en="Signed OPA/Rego bundle anti-rollback, swarm least-privilege RBAC, eBPF egress firewall, and 4-node PQC policy quorum seal.",
        hash_salt="vibe_agentpolicy_2026",
        solver_const_prefix="AGENTPOLICY",
        prompt_marker="AGENTPOLICY_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agenttee` 🔐 에이전트 TEE 격리 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=3850,
        new_total=3885,
    )
