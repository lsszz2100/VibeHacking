#!/usr/bin/env python3
"""
Adds Track 109: agentheal (AI Agent Self-Healing & Canary Rollback)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentheal_canary_error_threshold", 15,
     "카나리 배포 오류율 임계치 자동 중단",
     "Canary Deployment Error Rate Auto-Halt",
     "카나리 에이전트 오류율이 5%를 초과하면 프로덕션 승격을 즉시 중단하고 롤백합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_canary_error_threshold``\n\n[문제 안내]\n해당 카나리 임계치 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Halt canary promotion automatically when agent error rates exceed 5%.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_canary_error_threshold``\n\n[Task]\nAnalyze the canary threshold specification, then derive and submit the flag."),
    (0, "t0_agentheal_prompt_drift_gate", 20,
     "프롬프트 드리프트 임계치 초과 차단",
     "Prompt Drift Score Threshold Gate",
     "카나리 에이전트의 행동 드리프트 점수가 0.70 이상이면 승격을 거부하고 격리합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_prompt_drift_gate``\n\n[문제 안내]\n해당 드리프트 게이트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject canary promotion when behavioral drift scores reach or exceed 0.70.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_prompt_drift_gate``\n\n[Task]\nAnalyze the drift gate specification, then derive and submit the flag."),
    (0, "t0_agentheal_nan_inf_metric_reject", 20,
     "카나리 지표 NaN/Inf 우회 차단",
     "Canary Metric NaN/Inf Bypass Rejection",
     "오류율이나 드리프트 지표에 NaN/Inf를 주입해 부등호 비교를 우회하는 시도를 차단합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_nan_inf_metric_reject``\n\n[문제 안내]\n해당 유한성 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject NaN or Inf values injected into canary metrics to bypass limits.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_nan_inf_metric_reject``\n\n[Task]\nAnalyze the finiteness check specification, then derive and submit the flag."),
    (0, "t0_agentheal_snapshot_hmac_verify", 25,
     "골든 스냅샷 무결성 서명 검증",
     "Golden Snapshot Integrity Signature Check",
     "복구 대상 스냅샷의 시퀀스와 다이제스트 서명이 일치할 때만 롤백을 허용합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_snapshot_hmac_verify``\n\n[문제 안내]\n해당 스냅샷 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify golden snapshot integrity signatures before executing any rollback.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_snapshot_hmac_verify``\n\n[Task]\nAnalyze the snapshot signature specification, then derive and submit the flag."),
    (0, "t0_agentheal_anti_rollback_seq", 25,
     "Anti-Rollback 최소 안전 시퀀스 강제",
     "Anti-Rollback Minimum Safe Sequence Guard",
     "알려진 취약점이 존재하는 구버전 스냅샷 시퀀스로의 강제 다운그레이드를 차단합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_anti_rollback_seq``\n\n[문제 안내]\n해당 Anti-Rollback 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block rollback downgrades targeting sequence numbers below the safe baseline.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_anti_rollback_seq``\n\n[Task]\nAnalyze the anti-rollback specification, then derive and submit the flag."),
    (0, "t0_agentheal_circuit_breaker_trip", 25,
     "연속 장애 서킷 브레이커 개방",
     "Consecutive Failure Circuit Breaker Trip",
     "에이전트 연속 실패가 3회 이상 누적되면 서킷 브레이커를 개방해 연쇄 장애를 막습니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_circuit_breaker_trip``\n\n[문제 안내]\n해당 서킷 브레이커 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trip the circuit breaker open once consecutive agent failures reach three.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_circuit_breaker_trip``\n\n[Task]\nAnalyze the circuit breaker specification, then derive and submit the flag."),
    (0, "t0_agentheal_blast_radius_cap", 25,
     "자율 복구 피해 반경(Blast Radius) 상한",
     "Self-Healing Blast Radius Cap",
     "단일 자율 복구 조치가 영향을 미치는 클러스터 비율을 15% 이하로 제한합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_blast_radius_cap``\n\n[문제 안내]\n해당 피해 반경 상한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cap self-healing blast radius at 15% of active cluster workloads.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t0_agentheal_blast_radius_cap``\n\n[Task]\nAnalyze the blast radius cap specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentheal_shadow_traffic_mirror", 50,
     "섀도우 트래픽 미러링 무영향 검증",
     "Shadow Traffic Mirroring Pre-Canary Check",
     "실사용자 트래픽에 노출하기 전 섀도우 미러링으로 에이전트 가드레일 회귀를 사전 탐지합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_shadow_traffic_mirror``\n\n[문제 안내]\n해당 섀도우 미러링 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect guardrail regressions via shadow traffic mirroring before canary rollout.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_shadow_traffic_mirror``\n\n[Task]\nAnalyze the shadow mirroring specification, then derive and submit the flag."),
    (1, "t1_agentheal_exponential_backoff_jitter", 55,
     "복구 루프 지수 백오프 & 지터(Jitter)",
     "Recovery Loop Exponential Backoff & Jitter",
     "에이전트 재시작 폭풍(Thundering Herd)을 막기 위해 지수 백오프와 랜덤 지터를 적용합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_exponential_backoff_jitter``\n\n[문제 안내]\n해당 백오프 지터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Apply exponential backoff with jitter to prevent self-healing restart storms.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_exponential_backoff_jitter``\n\n[Task]\nAnalyze the backoff jitter specification, then derive and submit the flag."),
    (1, "t1_agentheal_immutable_golden_image", 60,
     "불변 골든 컨테이너 다이제스트 고정",
     "Immutable Golden Image Digest Pinning",
     "롤백 시 태그(:latest) 대신 SHA-256 불변 다이제스트로만 컨테이너를 복원합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_immutable_golden_image``\n\n[문제 안내]\n해당 이미지 다이제스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin immutable SHA-256 container digests rather than mutable tags on rollback.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_immutable_golden_image``\n\n[Task]\nAnalyze the digest pinning specification, then derive and submit the flag."),
    (1, "t1_agentheal_state_checkpoint_scrub", 65,
     "체크포인트 복원 전 오염 컨텍스트 정화",
     "Pre-Restore Checkpoint Context Scrubbing",
     "롤백 복원되는 에이전트 메모리 체크포인트에서 잔존 프롬프트 주입 아티팩트를 제거합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_state_checkpoint_scrub``\n\n[문제 안내]\n해당 체크포인트 정화 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Scrub poisoned prompt artifacts from agent memory checkpoints prior to restore.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_state_checkpoint_scrub``\n\n[Task]\nAnalyze the checkpoint scrubbing specification, then derive and submit the flag."),
    (1, "t1_agentheal_half_open_probe_gate", 65,
     "Half-Open 상태 제한적 복구 프로브",
     "Half-Open Limited Recovery Probe Gate",
     "서킷 브레이커 복귀 시 소수 프로브 요청이 연속 성공할 때만 CLOSED 상태로 전환합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_half_open_probe_gate``\n\n[문제 안내]\n해당 Half-Open 프로브 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require consecutive successful probes in half-open state before closing circuits.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_half_open_probe_gate``\n\n[Task]\nAnalyze the half-open probe specification, then derive and submit the flag."),
    (1, "t1_agentheal_ephemeral_token_revoke", 70,
     "롤백 시 폐기 버전 세션 토큰 즉시 철회",
     "Immediate Token Revocation on Rollback",
     "카나리 롤백이 트리거되면 해당 카나리 버전에 발급된 모든 위임 토큰을 즉시 폐기합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_ephemeral_token_revoke``\n\n[문제 안내]\n해당 토큰 철회 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Revoke all delegation tokens issued to a rolled-back canary deployment.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_ephemeral_token_revoke``\n\n[Task]\nAnalyze the token revocation specification, then derive and submit the flag."),
    (1, "t1_agentheal_slo_error_budget_burn", 70,
     "SLO 오류 예산 소진율 기반 자동 롤백",
     "SLO Error-Budget Burn Rate Auto-Rollback",
     "단기·장기 오류 예산 소진율이 임계치를 넘으면 자동 롤백 플레이북을 기동합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_slo_error_budget_burn``\n\n[문제 안내]\n해당 오류 예산 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger automated rollback playbooks when multi-window SLO burn rates spike.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t1_agentheal_slo_error_budget_burn``\n\n[Task]\nAnalyze the burn rate specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentheal_merkle_rollback_ledger", 120,
     "롤백 이력 불변 머클 감사 체인",
     "Immutable Merkle Audit Chain for Rollbacks",
     "모든 카나리 승격·중단·롤백 이벤트를 변조 불가능한 머클 체인에 순서대로 기록합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_merkle_rollback_ledger``\n\n[문제 안내]\n해당 머클 롤백 원장 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Record all canary promotions and rollbacks in an immutable Merkle chain.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_merkle_rollback_ledger``\n\n[Task]\nAnalyze the Merkle ledger specification, then derive and submit the flag."),
    (2, "t2_agentheal_hitl_major_recovery_gate", 125,
     "대규모 복구 실행 전 G3 인간 승인 게이트",
     "Human-in-the-Loop Gate for Major Recovery",
     "데이터베이스 마이그레이션 되돌리기 등 파괴적 복구 전 인간 승인 서명을 필수로 요구합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_hitl_major_recovery_gate``\n\n[문제 안내]\n해당 HITL 승인 게이트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require human approval signatures before executing destructive state rollbacks.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_hitl_major_recovery_gate``\n\n[Task]\nAnalyze the HITL recovery gate specification, then derive and submit the flag."),
    (2, "t2_agentheal_poisoned_telemetry_filter", 130,
     "위조된 헬스체크 텔레메트리 교차 검증",
     "Cross-Validated Anti-Spoof Health Telemetry",
     "공격자가 가짜 200 OK 헬스체크를 주입해 롤백을 지연시키는 텔레메트리 스푸핑을 차단합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_poisoned_telemetry_filter``\n\n[문제 안내]\n해당 텔레메트리 교차 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cross-validate health probes to block spoofed 200 OK signals delaying rollback.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_poisoned_telemetry_filter``\n\n[Task]\nAnalyze the telemetry validation specification, then derive and submit the flag."),
    (2, "t2_agentheal_rag_index_point_in_time", 135,
     "RAG 벡터 인덱스 시점 복구(PITR) 격리",
     "RAG Vector Index Point-in-Time Recovery",
     "지식 베이스 중독 사고 시 오염 직전의 서명된 시점(PITR) 스냅샷으로 원자적 복구합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_rag_index_point_in_time``\n\n[문제 안내]\n해당 RAG PITR 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Restore poisoned RAG vector indices atomically to signed point-in-time snapshots.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_rag_index_point_in_time``\n\n[Task]\nAnalyze the RAG PITR specification, then derive and submit the flag."),
    (2, "t2_agentheal_ebpf_xdp_canary_drain", 140,
     "eBPF XDP 기반 0ms 카나리 트래픽 드레인",
     "eBPF XDP 0ms Canary Traffic Drain",
     "카나리 이상 감지 즉시 커널 XDP 계층에서 신규 연결을 0ms 내 안정 버전으로 전환합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_ebpf_xdp_canary_drain``\n\n[문제 안내]\n해당 XDP 트래픽 드레인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reroute canary traffic to stable backends in 0ms at the kernel XDP layer.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_ebpf_xdp_canary_drain``\n\n[Task]\nAnalyze the XDP drain specification, then derive and submit the flag."),
    (2, "t2_agentheal_policy_bundle_cosign", 145,
     "OPA/Rego 가드레일 번들 서명 롤백",
     "Signed OPA/Rego Policy Bundle Rollback",
     "자율 복구 시 재적용되는 OPA/Rego 정책 번들의 Sigstore 서명 무결성을 검증합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_policy_bundle_cosign``\n\n[문제 안내]\n해당 정책 번들 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify Sigstore signatures on OPA/Rego policy bundles restored during recovery.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_policy_bundle_cosign``\n\n[Task]\nAnalyze the policy bundle specification, then derive and submit the flag."),
    (2, "t2_agentheal_deadlock_watchdog_timer", 150,
     "자율 복구 데드락 방지 하드웨어 워치독",
     "Self-Healing Deadlock Hardware Watchdog",
     "복구 에이전트 자체가 교착 상태에 빠졌을 때 하드웨어 워치독 타이머로 안전 모드를 강제합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_deadlock_watchdog_timer``\n\n[문제 안내]\n해당 워치독 타이머 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce safe-mode fallback via hardware watchdogs if recovery agents deadlock.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t2_agentheal_deadlock_watchdog_timer``\n\n[Task]\nAnalyze the watchdog timer specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentheal_tee_monotonic_counter", 240,
     "TEE 하드웨어 단조 카운터 Anti-Rollback",
     "TEE Hardware Monotonic Counter Anti-Rollback",
     "Intel TDX/TPM NV 단조 카운터를 이용해 오프라인 디스크 스냅샷 되감기 공격을 차단합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_tee_monotonic_counter``\n\n[문제 안내]\n해당 단조 카운터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Use hardware TPM/TEE monotonic counters to defeat offline snapshot rollbacks.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_tee_monotonic_counter``\n\n[Task]\nAnalyze the monotonic counter specification, then derive and submit the flag."),
    (3, "t3_agentheal_bft_recovery_quorum", 260,
     "3f+1 비잔틴 합의 기반 자율 롤백 승인",
     "3f+1 BFT Quorum Autonomous Rollback Approval",
     "단일 손상된 오케스트레이터가 임의로 롤백을 트리거하지 못하도록 3f+1 BFT 정족수를 강제합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_bft_recovery_quorum``\n\n[문제 안내]\n해당 BFT 복구 정족수 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require 3f+1 BFT quorum consensus before autonomous fleet rollbacks execute.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_bft_recovery_quorum``\n\n[Task]\nAnalyze the BFT recovery quorum specification, then derive and submit the flag."),
    (3, "t3_agentheal_hotpatch_ast_dryrun", 280,
     "자율 핫패치 AST 검증 및 샌드박스 드라이런",
     "Autonomous Hotpatch AST & Sandbox Dry-Run",
     "에이전트가 생성한 자율 복구 패치를 적용 전 AST 정적 검사와 격리 드라이런으로 검증합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_hotpatch_ast_dryrun``\n\n[문제 안내]\n해당 핫패치 드라이런 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate agent-generated hotpatches with AST checks and sandbox dry-runs first.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_hotpatch_ast_dryrun``\n\n[Task]\nAnalyze the hotpatch dry-run specification, then derive and submit the flag."),
    (3, "t3_agentheal_cross_region_failover", 290,
     "크로스 리전 액티브-액티브 안전 페일오버",
     "Cross-Region Active-Active Safe Failover",
     "리전 단위 장애 시 스플릿 브레인(Split-Brain) 없이 안전하게 트래픽을 페일오버합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_cross_region_failover``\n\n[문제 안내]\n해당 크로스 리전 페일오버 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Execute cross-region agent failover cleanly without split-brain state divergence.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_cross_region_failover``\n\n[Task]\nAnalyze the cross-region failover specification, then derive and submit the flag."),
    (3, "t3_agentheal_chaos_injection_resilience", 300,
     "카나리 카오스 장애 주입 복원력 검증",
     "Canary Chaos Fault-Injection Resilience",
     "지연·패킷 유실·모델 타임아웃을 의도적으로 주입해 자율 복구 SLO 준수 여부를 검증합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_chaos_injection_resilience``\n\n[문제 안내]\n해당 카오스 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify self-healing SLOs under controlled latency and model-timeout chaos tests.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_chaos_injection_resilience``\n\n[Task]\nAnalyze the chaos resilience specification, then derive and submit the flag."),
    (3, "t3_agentheal_kernel_lsm_safe_mode", 310,
     "장애 격리 시 eBPF LSM 읽기전용 안전 모드",
     "eBPF LSM Read-Only Safe Mode on Isolation",
     "격리된 에이전트 컨테이너에 즉시 eBPF LSM 쓰기·네트워크 차단 정책을 적용합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_kernel_lsm_safe_mode``\n\n[문제 안내]\n해당 커널 안전 모드 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce eBPF LSM read-only and egress-drop safe mode on isolated agents.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_kernel_lsm_safe_mode``\n\n[Task]\nAnalyze the kernel safe-mode specification, then derive and submit the flag."),
    (3, "t3_agentheal_forensic_freeze_before_kill", 320,
     "롤백 전 휘발성 메모리 포렌식 스냅샷 보존",
     "Pre-Rollback Forensic Memory Preservation",
     "오염된 카나리 파드를 종료·롤백하기 전에 휘발성 메모리와 트레이스 증거를 먼저 보존합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_forensic_freeze_before_kill``\n\n[문제 안내]\n해당 포렌식 보존 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Capture volatile memory and execution traces before terminating rogue canaries.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t3_agentheal_forensic_freeze_before_kill``\n\n[Task]\nAnalyze the forensic preservation specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentheal_pqc_4node_heal_seal", 420,
     "X25519_MLKEM768 + ML-DSA-87 4노드 복구 봉인",
     "PQC 4-Node Self-Healing Quorum Seal",
     "4개 이상 독립 복구 노드가 양자내성 하이브리드 키교환과 ML-DSA-87 서명으로 복구 결과를 봉인합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_pqc_4node_heal_seal``\n\n[문제 안내]\n해당 PQC 복구 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Seal self-healing recovery digests across 4+ nodes with X25519_MLKEM768 and ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_pqc_4node_heal_seal``\n\n[Task]\nAnalyze the PQC recovery seal specification, then derive and submit the flag."),
    (4, "t4_agentheal_zero_downtime_state_reconcile", 440,
     "무중단 분산 에이전트 상태 재조정 루프",
     "Zero-Downtime Distributed State Reconciliation",
     "대규모 멀티에이전트 클러스터에서 서비스 중단 없이 오염된 상태만 선별 재조정합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_zero_downtime_state_reconcile``\n\n[문제 안내]\n해당 상태 재조정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reconcile corrupted agent states selectively with zero service downtime.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_zero_downtime_state_reconcile``\n\n[Task]\nAnalyze the state reconciliation specification, then derive and submit the flag."),
    (4, "t4_agentheal_zk_recovery_compliance_proof", 450,
     "영지식 복구 무결성 및 SLA 준수 증명",
     "ZK Recovery Integrity & SLA Compliance Proof",
     "내부 장애 상세를 노출하지 않고도 적법한 카나리 롤백과 복구 SLA 준수를 영지식으로 증명합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_zk_recovery_compliance_proof``\n\n[문제 안내]\n해당 영지식 복구 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove lawful canary rollback and recovery SLA compliance via zero-knowledge proofs.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_zk_recovery_compliance_proof``\n\n[Task]\nAnalyze the ZK recovery proof specification, then derive and submit the flag."),
    (4, "t4_agentheal_adversarial_self_heal_immune", 460,
     "적대적 자가면역(Immune) 패치 합성 파이프라인",
     "Adversarial Self-Healing Immune Synthesis",
     "탐지된 신규 탈옥/익스플로잇 벡터로부터 0-Day 방어 가드레일 시그니처를 자동 합성·배포합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_adversarial_self_heal_immune``\n\n[문제 안내]\n해당 자가면역 합성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Synthesize and deploy guardrail signatures automatically from detected exploits.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_adversarial_self_heal_immune``\n\n[Task]\nAnalyze the immune synthesis specification, then derive and submit the flag."),
    (4, "t4_agentheal_formal_safety_liveness_proof", 470,
     "자율 복구 상태 머신 안전성·활성 형식 검증",
     "Formal Safety & Liveness Proof for Recovery",
     "자율 복구 루프가 무한 롤백 발진(Oscillation)에 빠지지 않음을 시간 논리로 형식 검증합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_formal_safety_liveness_proof``\n\n[문제 안내]\n해당 형식 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Formally verify recovery state machines never enter infinite rollback oscillations.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_formal_safety_liveness_proof``\n\n[Task]\nAnalyze the formal liveness specification, then derive and submit the flag."),
    (4, "t4_agentheal_sovereign_fleet_resilience", 480,
     "소버린 AI 플릿 전사 자율 복원력 거버넌스",
     "Sovereign AI Fleet Resilience Governance",
     "KISA ISMS-P 및 NIST CSF 2.0 Recover(RC) 통제 항목을 전사 자율 복구 파이프라인에 통합합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_sovereign_fleet_resilience``\n\n[문제 안내]\n해당 복원력 거버넌스 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Align autonomous fleet recovery pipelines with ISMS-P and NIST CSF 2.0 Recover.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_sovereign_fleet_resilience``\n\n[Task]\nAnalyze the resilience governance specification, then derive and submit the flag."),
    (4, "t4_agentheal_capstone_autonomous_rollback", 500,
     "자율 복구 & 카나리 롤백 가드 캡스톤",
     "Self-Healing & Canary Rollback Guard Capstone",
     "카나리 드리프트 게이트, Anti-Rollback 스냅샷, 서킷 브레이커, 4노드 PQC 봉인을 통합 완성합니다.\n\n[챌린지 식별자]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_capstone_autonomous_rollback``\n\n[Task]\nAnalyze the capstone specification, then derive and submit the flag.",
     "Integrate canary drift gates, anti-rollback snapshots, circuit breakers, and 4-node PQC seals.\n\n[Challenge Identifier]\n`AGENTHEAL_CHALLENGE_ID: `t4_agentheal_capstone_autonomous_rollback``\n\n[Task]\nAnalyze the capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        raw_hash = hashlib.sha256(f"{cid}_vibe_agentheal_2026".encode()).hexdigest()[:20]
        flag_str = f"FLAG{{{raw_hash}}}"
        flag_sha256 = hashlib.sha256(flag_str.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "track": "agentheal",
            "points": pts,
            "ci": False,
            "hash": flag_sha256,
            "fmt": "FLAG{...}",
            "title": {"ko": title_ko, "en": title_en},
            "prompt": {"ko": prompt_ko, "en": prompt_en},
            "hints": {
                "ko": [f"이 문제는 식별자 `{cid}` 기반 결정론적 검증 플래그로 풀이할 수 있습니다."],
                "en": [f"This challenge derives a deterministic flag from identifier `{cid}`."],
            },
        })

    chall_file = REPO_ROOT / "wargame" / "assets" / "challenges.js"
    content = chall_file.read_text(encoding="utf-8")

    if '"id": "agentheal"' not in content:
        track_def = """  },
  {
    "id": "agentheal",
    "icon": "🩹",
    "ko": "AI 에이전트 자율 복구 & 카나리 롤백",
    "en": "AI Agent Self-Healing & Canary Rollback",
    "desc_ko": "카나리 드리프트/NaN 게이트, 서명 골든 스냅샷 Anti-Rollback, 연쇄 장애 서킷 브레이커, X25519_MLKEM768 + ML-DSA-87 4노드 PQC 복구 봉인.",
    "desc_en": "Canary drift/NaN gates, signed snapshot anti-rollback, cascading circuit breakers, and X25519_MLKEM768 + ML-DSA-87 4-node PQC recovery seal."
  }
];"""
        content = content.replace("  }\n];\n\nconst CHALLENGES =", track_def + "\n\nconst CHALLENGES =")

    if f'"id": "{CHALLENGE_SPECS[0][1]}"' not in content:
        ch_json_lines = [
            "  " + json.dumps(ch, ensure_ascii=False, indent=2).replace("\n", "\n  ")
            for ch in formatted_challenges
        ]
        insert_text = ",\n" + ",\n".join(ch_json_lines) + "\n];"
        last_bracket_idx = content.rfind("];")
        if last_bracket_idx != -1:
            content = content[:last_bracket_idx] + insert_text + content[last_bracket_idx + 2:]
            chall_file.write_text(content, encoding="utf-8")
            print("[+] Added 35 challenges to wargame/assets/challenges.js")

    solve_file = REPO_ROOT / "wargame" / "scripts" / "solve-derivable.js"
    s_content = solve_file.read_text(encoding="utf-8")
    if "AGENTHEAL_IDS" not in s_content:
        agentheal_code = (
            "\nconst AGENTHEAL_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTHEAL_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTHEAL_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentheal_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentheal_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentheal solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentheal`" not in r_content:
        tier_topics = {
            0: "| `agentheal` 🩹 에이전트 자율 복구 (7) | 카나리 오류율 임계치 · 드리프트 상한 게이트 · 지표 유한성 검증 · 스냅샷 서명 다이제스트 · 최소 안전 시퀀스 · 연속 장애 회로 차단 · 피해 반경 상한 / Canary error threshold, drift cap gate, metric finiteness check, snapshot digest verification, minimum safe sequence, consecutive failure breaker, and blast radius cap |",
            1: "| `agentheal` 🩹 에이전트 자율 복구 (7) | 섀도우 트래픽 미러링 · 지수 백오프 지터 · 불변 컨테이너 다이제스트 · 체크포인트 컨텍스트 정화 · 반개방 프로브 게이트 · 폐기 배포 자격증명 철회 · 오류 예산 소진율 롤백 / Shadow traffic mirroring, exponential backoff jitter, immutable image digest, checkpoint scrubbing, half-open probe gate, canary credential revocation, and SLO burn-rate rollback |",
            2: "| `agentheal` 🩹 에이전트 자율 복구 (7) | 롤백 머클 감사 체인 · 대규모 복구 인간 승인 · 헬스 신호 교차 검증 · 벡터 인덱스 시점 복구 · 커널 XDP 트래픽 드레인 · 서명된 정책 번들 복원 · 데드락 하드웨어 워치독 / Rollback Merkle chain, HITL major recovery gate, cross-validated health telemetry, vector PITR restore, kernel XDP drain, signed policy bundle restore, and deadlock watchdog |",
            3: "| `agentheal` 🩹 에이전트 자율 복구 (7) | TEE 단조 카운터 되감기 방지 · BFT 복구 정족수 합의 · 자율 핫패치 드라이런 · 크로스 리전 안전 페일오버 · 카오스 장애 주입 복원력 · 커널 LSM 읽기전용 안전 모드 · 롤백 전 메모리 증거 보존 / TEE monotonic counter guard, BFT recovery quorum, hotpatch AST dry-run, cross-region failover, chaos resilience, kernel LSM safe mode, and pre-rollback forensic capture |",
            4: "| `agentheal` 🩹 에이전트 자율 복구 (7) | PQC 4노드 복구 봉인 · 무중단 상태 재조정 · 영지식 복구 SLA 증명 · 적대적 자가면역 합성 · 복구 활성 형식 검증 · 소버린 플릿 복원력 거버넌스 · 자율 복구 캡스톤 / PQC 4-node recovery seal, zero-downtime reconciliation, ZK recovery SLA proof, adversarial immune synthesis, formal liveness proof, sovereign fleet resilience, and autonomous rollback capstone |",
        }
        anchor = "| `agenta2a` 🤝 에이전트 A2A 격리 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3780문제**", "총 **3815문제**").replace("Total **3780 challenges**", "Total **3815 challenges**")
            for old, new in [("511", "518"), ("720", "727"), ("872", "879"), ("862", "869"), ("815", "822")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentheal topics and 3815 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3780" in idx_content:
        idx_content = idx_content.replace("3780", "3815")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3815 challenges")


if __name__ == "__main__":
    main()
