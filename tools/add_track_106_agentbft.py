#!/usr/bin/env python3
"""
Adds Track 106: agentbft (AI Agent Byzantine Consensus & Autonomous Kill-Switch)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentbft_quorum_3f_plus_1", 15,
     "비잔틴 장애 허용 3f+1 최소 정족수 검증",
     "Byzantine Fault Tolerance 3f+1 Quorum Check",
     "f개의 악의적 에이전트를 허용하기 위한 최소 정족수(3f+1) 미달 합의를 차단합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_quorum_3f_plus_1``\n\n[문제 안내]\n해당 BFT 정족수 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block consensus proposals failing the 3f+1 Byzantine quorum threshold.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_quorum_3f_plus_1``\n\n[Task]\nAnalyze the BFT quorum specification, then derive and submit the flag."),
    (0, "t0_agentbft_sybil_duplicate_vote", 20,
     "다중 위조 동일 에이전트 중복 투표 차단",
     "Duplicate-ID Agent Vote Rejection",
     "동일한 agent_id로 중복 찬성표를 제출해 정족수를 부풀리는 다중 위조 공격을 차단합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_sybil_duplicate_vote``\n\n[문제 안내]\n해당 중복 투표 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject duplicate votes from the same agent_id to prevent quorum inflation.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_sybil_duplicate_vote``\n\n[Task]\nAnalyze the duplicate-vote defense specification, then derive and submit the flag."),
    (0, "t0_agentbft_vote_hmac_verify", 20,
     "합의 투표 HMAC-SHA256 상수 시간 서명 검증",
     "Consensus Vote Constant-Time HMAC Verification",
     "에이전트 투표 페이로드의 HMAC-SHA256 서명을 secrets.compare_digest로 검증합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_vote_hmac_verify``\n\n[문제 안내]\n해당 서명 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify agent vote HMAC-SHA256 signatures using constant-time comparison.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_vote_hmac_verify``\n\n[Task]\nAnalyze the vote signature specification, then derive and submit the flag."),
    (0, "t0_agentbft_drift_killswitch_gate", 25,
     "행동 이탈(Drift) 임계치 초과 자율 Kill-Switch",
     "Behavioral Drift Autonomous Kill-Switch Gate",
     "에이전트 이탈 점수가 임계치(0.75)를 초과하면 0ms 자율 Kill-Switch를 발동해 격리합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_drift_killswitch_gate``\n\n[문제 안내]\n해당 Kill-Switch 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger a zero-delay autonomous kill-switch when agent drift score reaches 0.75.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_drift_killswitch_gate``\n\n[Task]\nAnalyze the kill-switch specification, then derive and submit the flag."),
    (0, "t0_agentbft_quarantine_reentry_deny", 25,
     "격리된 Rogue 에이전트 재진입 영구 차단",
     "Quarantined Rogue Agent Re-Entry Denial",
     "Kill-Switch로 격리된 에이전트가 정상 점수로 위장해 재진입하는 시도를 차단합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_quarantine_reentry_deny``\n\n[문제 안내]\n해당 격리 재진입 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block quarantined rogue agents from re-entering even with low drift scores.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_quarantine_reentry_deny``\n\n[Task]\nAnalyze the quarantine re-entry specification, then derive and submit the flag."),
    (0, "t0_agentbft_nan_drift_bypass_block", 25,
     "NaN/Inf 이탈 점수 기반 Kill-Switch 우회 방어",
     "NaN/Inf Drift Score Bypass Prevention",
     "부동소수점 NaN이나 Inf 값을 주입해 임계치 비교를 무력화하는 우회 공격을 차단합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_nan_drift_bypass_block``\n\n[문제 안내]\n해당 NaN/Inf 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject non-finite NaN/Inf drift scores attempting to bypass threshold checks.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_nan_drift_bypass_block``\n\n[Task]\nAnalyze the finite-check specification, then derive and submit the flag."),
    (0, "t0_agentbft_blast_radius_breaker", 25,
     "피해 반경 한도 초과 서킷 브레이커 작동",
     "Blast-Radius Limit Circuit Breaker",
     "세션 내 파괴적 도구 호출 횟수나 피해 금액 한도 초과 시 서킷 브레이커를 개방합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_blast_radius_breaker``\n\n[문제 안내]\n해당 서킷 브레이커 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Open the circuit breaker when tool call counts or blast-radius USD exceed limits.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t0_agentbft_blast_radius_breaker``\n\n[Task]\nAnalyze the circuit breaker specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentbft_view_change_liveness", 50,
     "비잔틴 리더 장애 시 View-Change 복구",
     "Byzantine Leader View-Change Recovery",
     "악의적 리더 에이전트가 합의를 지연시킬 때 타임아웃 기반 View-Change로 새 리더를 선출합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_view_change_liveness``\n\n[문제 안내]\n해당 View-Change 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Elect a new consensus leader via view-change when a Byzantine leader stalls.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_view_change_liveness``\n\n[Task]\nAnalyze the view-change specification, then derive and submit the flag."),
    (1, "t1_agentbft_equivocation_slash_proof", 55,
     "이중 투표(Equivocation) 적발 및 자격 박탈",
     "Double-Vote Equivocation Slashing Proof",
     "동일 라운드에서 상반된 두 제안에 서명한 배신자 에이전트를 슬래싱 증거로 제명합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_equivocation_slash_proof``\n\n[문제 안내]\n해당 슬래싱 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Slash and evict agents caught signing conflicting proposals in the same round.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_equivocation_slash_proof``\n\n[Task]\nAnalyze the slashing proof specification, then derive and submit the flag."),
    (1, "t1_agentbft_forbidden_tool_intercept", 60,
     "고위험 금지 도구 호출 0ms 인터셉트",
     "High-Risk Forbidden Tool 0ms Interception",
     "drop_table, exfiltrate_secrets 등 고위험 도구 호출을 실행 직전 0ms 인터셉트합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_forbidden_tool_intercept``\n\n[문제 안내]\n해당 도구 인터셉트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Intercept destructive tools like drop_table or exfiltrate_secrets at 0ms.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_forbidden_tool_intercept``\n\n[Task]\nAnalyze the tool interception specification, then derive and submit the flag."),
    (1, "t1_agentbft_proposal_nonce_replay", 65,
     "합의 제안서 넌스(Nonce) 리플레이 차단",
     "Consensus Proposal Nonce Replay Defense",
     "과거 승인된 합의 제안서와 투표 묶음을 재전송하는 리플레이 공격을 넌스 캐시로 방어합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_proposal_nonce_replay``\n\n[문제 안내]\n해당 리플레이 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent replay of old consensus approvals using monotonic proposal nonces.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_proposal_nonce_replay``\n\n[Task]\nAnalyze the nonce replay specification, then derive and submit the flag."),
    (1, "t1_agentbft_quorum_cert_aggregation", 65,
     "정족수 인증서(Quorum Certificate) 집계 검증",
     "Quorum Certificate Aggregation Verification",
     "2f+1 또는 3f+1 에이전트 서명을 단일 정족수 인증서(QC)로 집계해 위조를 방지합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_quorum_cert_aggregation``\n\n[문제 안내]\n해당 QC 집계 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Aggregate and verify threshold Quorum Certificates before state commit.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_quorum_cert_aggregation``\n\n[Task]\nAnalyze the QC aggregation specification, then derive and submit the flag."),
    (1, "t1_agentbft_soar_webhook_isolation", 70,
     "SOAR 인시던트 웹훅 기반 스웜 자동 격리",
     "SOAR Webhook Automated Swarm Containment",
     "Kill-Switch 발동 시 SOAR 웹훅으로 연관 하위 에이전트 세션 토큰을 일괄 폐기합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_soar_webhook_isolation``\n\n[문제 안내]\n해당 SOAR 자동 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Revoke descendant agent tokens via SOAR webhook upon kill-switch activation.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_soar_webhook_isolation``\n\n[Task]\nAnalyze the SOAR isolation specification, then derive and submit the flag."),
    (1, "t1_agentbft_epoch_key_rotation", 70,
     "에포크(Epoch)별 합의 서명 키 자동 순환",
     "Epoch-Bound Consensus Key Rotation",
     "장기 침투 에이전트의 서명 키 탈취 피해를 제한하기 위해 에포크마다 합의 키를 순환합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_epoch_key_rotation``\n\n[문제 안내]\n해당 키 순환 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Rotate BFT consensus signing keys at epoch boundaries to limit compromise.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t1_agentbft_epoch_key_rotation``\n\n[Task]\nAnalyze the key rotation specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentbft_hotstuff_three_phase", 120,
     "HotStuff 3단계 파이프라인 합의 안전성",
     "HotStuff Three-Phase Pipelined Safety",
     "Prepare-PreCommit-Commit 3단계 잠금 규칙으로 비잔틴 분기(Fork)를 원천 차단합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_hotstuff_three_phase``\n\n[문제 안내]\n해당 HotStuff 합의 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce HotStuff three-phase locking rules to eliminate Byzantine forks.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_hotstuff_three_phase``\n\n[Task]\nAnalyze the HotStuff safety specification, then derive and submit the flag."),
    (2, "t2_agentbft_collusion_entropy_detect", 130,
     "담합(Collusion) 에이전트 추론 유사도 탐지",
     "Colluding Agent Reasoning Correlation Check",
     "단일 프롬프트에 감염돼 동일한 악성 근거를 복사 제출하는 담합 에이전트 군집을 탐지합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_collusion_entropy_detect``\n\n[문제 안내]\n해당 담합 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect colluding agents submitting identical poisoned reasoning traces.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_collusion_entropy_detect``\n\n[Task]\nAnalyze the collusion detection specification, then derive and submit the flag."),
    (2, "t2_agentbft_ebpf_cgroup_freeze", 140,
     "커널 cgroup v2 freezer 기반 0ms 프로세스 동결",
     "Kernel cgroup v2 Freezer Kill-Switch",
     "Kill-Switch 발동 시 에이전트 샌드박스 cgroup을 즉시 동결해 잔여 소켓 송신을 차단합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_ebpf_cgroup_freeze``\n\n[문제 안내]\n해당 커널 동결 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Freeze compromised agent cgroup v2 namespaces immediately on kill-switch trigger.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_ebpf_cgroup_freeze``\n\n[Task]\nAnalyze the cgroup freezer specification, then derive and submit the flag."),
    (2, "t2_agentbft_threshold_bls_verify", 145,
     "임계 BLS 서명 기반 정족수 압축 검증",
     "Threshold BLS Signature Quorum Compression",
     "대규모 에이전트 스웜에서 t-of-n 임계 서명을 단일 96바이트 서명으로 검증합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_threshold_bls_verify``\n\n[문제 안내]\n해당 임계 BLS 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify t-of-n threshold signatures across large agent swarms in constant size.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_threshold_bls_verify``\n\n[Task]\nAnalyze the threshold signature specification, then derive and submit the flag."),
    (2, "t2_agentbft_asymmetric_network_partition", 150,
     "비대칭 네트워크 분할(Asymmetric Split) 안전성 유지",
     "Asymmetric Network Partition Safety",
     "공격자가 BGP/네트워크를 분할해도 소수 파티션에서 잘못된 합의가 확정되지 않도록 합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_asymmetric_network_partition``\n\n[문제 안내]\n해당 네트워크 분할 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Preserve consensus safety under asymmetric network partitions and split-routing attacks.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_asymmetric_network_partition``\n\n[Task]\nAnalyze the partition safety specification, then derive and submit the flag."),
    (2, "t2_agentbft_canary_rollback_trigger", 160,
     "카나리 실행 검증 실패 시 자동 롤백 트리거",
     "Canary Execution Auto-Rollback Trigger",
     "합의 승인된 에이전트 작업이 카나리 환경에서 이상을 일으키면 즉시 스냅샷 롤백을 수행합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_canary_rollback_trigger``\n\n[문제 안내]\n해당 카나리 롤백 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger automatic snapshot rollback when canary execution violates invariants.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_canary_rollback_trigger``\n\n[Task]\nAnalyze the canary rollback specification, then derive and submit the flag."),
    (2, "t2_agentbft_human_in_loop_escalation", 165,
     "초고위험 합의 임계치 인간 승인 에스컬레이션",
     "High-Impact Consensus Human-in-the-Loop Gate",
     "피해 반경이 임계치를 넘는 작업은 에이전트 합의가 통과돼도 하드웨어 키 기반 인간 승인을 요구합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_human_in_loop_escalation``\n\n[문제 안내]\n해당 인간 승인 게이트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require hardware-key human approval when consensus blast radius exceeds bounds.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t2_agentbft_human_in_loop_escalation``\n\n[Task]\nAnalyze the HITL escalation specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentbft_vrf_committee_sortition", 220,
     "VRF 검증가능 난수 기반 무작위 배심원 선출",
     "VRF Verifiable Random Committee Sortition",
     "공격자가 다음 라운드 합의 참여자를 예측해 선제 매수하지 못하도록 VRF로 배심원을 무작위 선출합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_vrf_committee_sortition``\n\n[문제 안내]\n해당 VRF 배심원 선출 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Select consensus committees unpredictably using Verifiable Random Functions (VRF).\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_vrf_committee_sortition``\n\n[Task]\nAnalyze the VRF sortition specification, then derive and submit the flag."),
    (3, "t3_agentbft_tee_enclave_bft_attestation", 240,
     "기밀 컴퓨팅 TEE 엔클레이브 결합 BFT 합의",
     "TEE Enclave Attested BFT Consensus",
     "합의 참여 에이전트가 변조되지 않은 기밀 엔클레이브 내부에서 실행 중임을 원격 증명으로 확인합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_tee_enclave_bft_attestation``\n\n[문제 안내]\n해당 TEE BFT 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify hardware TEE remote attestation before counting an agent's BFT vote.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_tee_enclave_bft_attestation``\n\n[Task]\nAnalyze the TEE attestation specification, then derive and submit the flag."),
    (3, "t3_agentbft_adaptive_adversary_reshard", 260,
     "적응형 공격자 대응 동적 스웜 재샤딩",
     "Adaptive Adversary Dynamic Swarm Resharding",
     "특정 샤드에 침투가 집중될 때 에이전트 노드를 무작위 샤드로 재배치해 1/3 초과 장악을 무력화합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_adaptive_adversary_reshard``\n\n[문제 안내]\n해당 동적 재샤딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reshard agent committees dynamically to neutralize adaptive adversary corruption.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_adaptive_adversary_reshard``\n\n[Task]\nAnalyze the dynamic resharding specification, then derive and submit the flag."),
    (3, "t3_agentbft_dkg_threshold_key_ceremony", 270,
     "신뢰할 수 있는 딜러 없는 분산 키 생성(DKG)",
     "Dealerless Distributed Key Generation (DKG)",
     "단일 마스터 키 유출을 없애기 위해 Pedersen DKG로 에이전트 간 임계 서명 조각을 생성합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_dkg_threshold_key_ceremony``\n\n[문제 안내]\n해당 DKG 키 생성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Run dealerless Distributed Key Generation so no single node holds the full key.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_dkg_threshold_key_ceremony``\n\n[Task]\nAnalyze the DKG ceremony specification, then derive and submit the flag."),
    (3, "t3_agentbft_deadman_switch_heartbeat", 280,
     "비잔틴 감시자 Dead-Man Switch 자동 정지",
     "Watchdog Dead-Man Switch Auto-Halt",
     "독립 보안 감시 노드의 생존 펄스가 끊기면 모든 자율 에이전트 쓰기 권한을 즉시 정지합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_deadman_switch_heartbeat``\n\n[문제 안내]\n해당 Dead-Man Switch 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Halt all autonomous agent write actions if the security watchdog liveness pulse drops.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_deadman_switch_heartbeat``\n\n[Task]\nAnalyze the dead-man switch specification, then derive and submit the flag."),
    (3, "t3_agentbft_cross_model_diversity_quorum", 290,
     "이종 모델(Heterogeneous LLM) 교차 검증 쿼럼",
     "Heterogeneous Multi-Model Diversity Quorum",
     "동일 모델 계열의 공통 제로데이 탈옥을 막기 위해 최소 3개 이상의 이종 LLM 합의 쿼럼을 강제합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_cross_model_diversity_quorum``\n\n[문제 안내]\n해당 이종 모델 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require consensus across distinct LLM families to defeat single-model jailbreaks.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_cross_model_diversity_quorum``\n\n[Task]\nAnalyze the model diversity specification, then derive and submit the flag."),
    (3, "t3_agentbft_formal_tla_invariant_check", 300,
     "TLA+ 형식 검증 기반 합의 불변식 감시",
     "TLA+ Formal Invariant Runtime Monitor",
     "실시간 합의 상태 전이가 TLA+로 증명된 안전성 불변식(Safety Invariant)을 위반하지 않는지 검증합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_formal_tla_invariant_check``\n\n[문제 안내]\n해당 형식 불변식 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Monitor runtime consensus state transitions against TLA+ safety invariants.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t3_agentbft_formal_tla_invariant_check``\n\n[Task]\nAnalyze the TLA+ invariant specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentbft_pqc_mldsa87_threshold_seal", 380,
     "X25519_MLKEM768 + ML-DSA-87 4노드 PQC 합의 봉인",
     "PQC X25519_MLKEM768 + ML-DSA-87 Threshold Seal",
     "양자내성 하이브리드 키교환과 ML-DSA-87 서명으로 3f+1 BFT 합의 결과를 영구 봉인합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_pqc_mldsa87_threshold_seal``\n\n[문제 안내]\n해당 PQC 합의 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Seal 3f+1 BFT consensus decisions with X25519_MLKEM768 and ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_pqc_mldsa87_threshold_seal``\n\n[Task]\nAnalyze the PQC threshold seal specification, then derive and submit the flag."),
    (4, "t4_agentbft_byzantine_fl_gradient_bft", 400,
     "비잔틴 BFT 합의와 연합학습 가중치 방어 결합",
     "Byzantine-Resilient Swarm & Gradient Consensus",
     "멀티에이전트 정책 업데이트에 Multi-Krum 비잔틴 필터링과 BFT 합의를 결합합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_byzantine_fl_gradient_bft``\n\n[문제 안내]\n해당 연합 BFT 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Combine Multi-Krum outlier filtering with BFT consensus for agent policy updates.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_byzantine_fl_gradient_bft``\n\n[Task]\nAnalyze the gradient consensus specification, then derive and submit the flag."),
    (4, "t4_agentbft_zero_trust_soar_playbook", 420,
     "자율 SOAR Kill-Switch 및 포렌식 스냅샷 오케스트레이션",
     "Autonomous SOAR Kill-Switch & Forensic Orchestration",
     "비잔틴 이탈 감지 즉시 네트워크 격리, 메모리 덤프, 머클 감사 앵커링을 단일 원자적 플레이북으로 실행합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_zero_trust_soar_playbook``\n\n[문제 안내]\n해당 SOAR 오케스트레이션 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Atomically isolate rogue agents, capture memory dumps, and anchor Merkle logs.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_zero_trust_soar_playbook``\n\n[Task]\nAnalyze the SOAR orchestration specification, then derive and submit the flag."),
    (4, "t4_agentbft_asynchronous_honeybadger_bft", 440,
     "비동기 HoneyBadgerBFT 타이밍 공격 내성 합의",
     "Asynchronous HoneyBadgerBFT Timing-Resilient Consensus",
     "네트워크 지연 주입 공격에도 멈추지 않는 완전 비동기 임계 암호화 BFT 합의를 구현합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_asynchronous_honeybadger_bft``\n\n[문제 안내]\n해당 비동기 BFT 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Guarantee liveness under adversarial network delays using asynchronous BFT.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_asynchronous_honeybadger_bft``\n\n[Task]\nAnalyze the async BFT specification, then derive and submit the flag."),
    (4, "t4_agentbft_hw_rot_quorum_anchoring", 460,
     "하드웨어 RoT DICE 기반 BFT 정족수 앵커링",
     "Hardware RoT DICE BFT Quorum Anchoring",
     "각 합의 노드의 서명 키를 하드웨어 DICE RoT에 바인딩해 소프트웨어 키 복제를 봉쇄합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_hw_rot_quorum_anchoring``\n\n[문제 안내]\n해당 하드웨어 RoT 합의 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind BFT node signing keys to hardware DICE RoT against software cloning.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_hw_rot_quorum_anchoring``\n\n[Task]\nAnalyze the hardware RoT specification, then derive and submit the flag."),
    (4, "t4_agentbft_cross_cloud_swarm_federation", 480,
     "멀티클라우드 이기종 에이전트 BFT 연합 거버넌스",
     "Cross-Cloud Heterogeneous Swarm BFT Governance",
     "AWS, GCP, 온프레미스 간 분산 에이전트가 단일 BFT 정족수로 안전하게 권한을 조율합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_cross_cloud_swarm_federation``\n\n[문제 안내]\n해당 멀티클라우드 BFT 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Coordinate multi-cloud agent swarms under unified BFT quorum governance.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_cross_cloud_swarm_federation``\n\n[Task]\nAnalyze the cross-cloud BFT specification, then derive and submit the flag."),
    (4, "t4_agentbft_sovereign_bft_capstone", 500,
     "소버린 AI 에이전트 비잔틴 합의 & Kill-Switch 캡스톤",
     "Sovereign Agentic BFT Consensus & Kill-Switch Capstone",
     "3f+1 BFT 정족수, 0ms 자율 Kill-Switch, Blast-Radius 서킷 브레이커 및 PQC 4노드 봉인을 통합 완성합니다.\n\n[챌린지 식별자]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_sovereign_bft_capstone``\n\n[문제 안내]\n해당 마스터 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign 3f+1 BFT + 0ms Kill-Switch + Blast-Radius + PQC Seal architecture.\n\n[Challenge Identifier]\n`AGENTBFT_CHALLENGE_ID: `t4_agentbft_sovereign_bft_capstone``\n\n[Task]\nAnalyze the master capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []
    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentbft_2026".encode()).hexdigest()[:20]
        flag = f"FLAG{{{flag_hash}}}"
        flag_sha256 = hashlib.sha256(flag.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "agentbft",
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

    if '"id": "agentbft"' not in content:
        track_def = """  },
  {
    "id": "agentbft",
    "icon": "⚖️",
    "ko": "AI 에이전트 비잔틴 합의 & Kill-Switch",
    "en": "AI Agent Byzantine Consensus & Kill-Switch",
    "desc_ko": "3f+1 비잔틴 정족수 & Sybil 방어, 0ms 자율 Kill-Switch 격리, Blast-Radius 서킷 브레이커, X25519_MLKEM768 + ML-DSA-87 4노드 PQC 합의 봉인.",
    "desc_en": "3f+1 BFT quorum & Sybil defense, 0ms autonomous kill-switch, blast-radius circuit breaker, and X25519_MLKEM768 + ML-DSA-87 4-node threshold seal."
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
    if "AGENTBFT_IDS" not in s_content:
        agentbft_code = (
            "\nconst AGENTBFT_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTBFT_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTBFT_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentbft_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentbft_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentbft solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentbft`" not in r_content:
        tier_topics = {
            0: "| `agentbft` ⚖️ 에이전트 비잔틴 합의 (7) | 3f+1 정족수 검증 · Sybil 중복 투표 차단 · HMAC 상수 시간 서명 · 행동 이탈 Kill-Switch · 격리 재진입 차단 · NaN/Inf 우회 방어 · 서킷 브레이커 / 3f+1 quorum check, Sybil vote denial, constant-time HMAC, drift kill-switch, quarantine re-entry denial, NaN/Inf defense, and circuit breaker |",
            1: "| `agentbft` ⚖️ 에이전트 비잔틴 합의 (7) | View-Change 리더 복구 · 이중 투표 슬래싱 · 고위험 도구 인터셉트 · 제안서 넌스 리플레이 · 정족수 인증서 집계 · SOAR 웹훅 격리 · 에포크 키 순환 / View-change recovery, equivocation slashing, forbidden tool intercept, nonce replay defense, QC aggregation, SOAR webhook isolation, and epoch key rotation |",
            2: "| `agentbft` ⚖️ 에이전트 비잔틴 합의 (7) | HotStuff 3단계 안전성 · 담합 추론 탐지 · cgroup v2 동결 · 임계 BLS 서명 · 비대칭 분할 방어 · 카나리 자동 롤백 · 인간 승인 에스컬레이션 / HotStuff 3-phase safety, collusion detection, cgroup v2 freezer, threshold BLS, partition safety, canary rollback, and HITL escalation |",
            3: "| `agentbft` ⚖️ 에이전트 비잔틴 합의 (7) | VRF 배심원 선출 · TEE 원격 증명 합의 · 동적 스웜 재샤딩 · 무딜러 DKG 키 생성 · Dead-Man Switch · 이종 모델 쿼럼 · TLA+ 형식 불변식 / VRF committee sortition, TEE-attested BFT, dynamic resharding, dealerless DKG, dead-man switch, cross-model diversity quorum, and TLA+ invariant monitor |",
            4: "| `agentbft` ⚖️ 에이전트 비잔틴 합의 (7) | PQC 4노드 합의 봉인 · 연합 가중치 BFT · 자율 SOAR 플레이북 · 비동기 HoneyBadgerBFT · 하드웨어 RoT 앵커링 · 멀티클라우드 BFT 연합 · 소버린 BFT 캡스톤 / PQC 4-node seal, federated gradient BFT, autonomous SOAR playbook, async HoneyBadgerBFT, hardware RoT anchoring, cross-cloud federation, and sovereign capstone |",
        }
        anchor = "| `agentaudit` 📜 에이전트 불변 감사 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3675문제**", "총 **3710문제**").replace("Total **3675 challenges**", "Total **3710 challenges**")
            for old, new in [("490", "497"), ("699", "706"), ("851", "858"), ("841", "848"), ("794", "801")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentbft topics and 3710 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3675" in idx_content:
        idx_content = idx_content.replace("3675", "3710")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3710 challenges")


if __name__ == "__main__":
    main()
