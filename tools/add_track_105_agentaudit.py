#!/usr/bin/env python3
"""
Adds Track 105: agentaudit (AI Agent Immutable Audit & Forensic Triage)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentaudit_merkle_prev_hash", 15,
     "머클 감사 체인 직전 해시 연속성 검증",
     "Merkle Audit Chain Prev-Hash Continuity",
     "에이전트 도구 호출 감사 원장의 직전 해시(prev_hash) 불일치를 탐지해 로그 변조를 차단합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_merkle_prev_hash``\n\n[문제 안내]\n해당 머클 체인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify prev_hash continuity across agent tool audit entries to block log tampering.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_merkle_prev_hash``\n\n[Task]\nAnalyze the Merkle chain specification, then derive and submit the flag."),
    (0, "t0_agentaudit_genesis_anchor_check", 20,
     "제네시스 블록 앵커 무결성 검증",
     "Genesis Audit Anchor Verification",
     "감사 원장 최초 제네시스 앵커 해시가 변조되지 않았는지 기동 시점에 검증합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_genesis_anchor_check``\n\n[문제 안내]\n해당 제네시스 앵커 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify the genesis audit anchor hash at startup before accepting ledger entries.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_genesis_anchor_check``\n\n[Task]\nAnalyze the genesis anchor specification, then derive and submit the flag."),
    (0, "t0_agentaudit_cot_hmac_signature", 20,
     "추론 트레이스 HMAC-SHA256 서명 검증",
     "Reasoning Trace HMAC-SHA256 Signature",
     "에이전트 CoT 추론 트레이스의 HMAC-SHA256 서명을 상수 시간 비교로 검증합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_cot_hmac_signature``\n\n[문제 안내]\n해당 추론 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify CoT reasoning trace HMAC-SHA256 signatures using constant-time comparison.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_cot_hmac_signature``\n\n[Task]\nAnalyze the trace signature specification, then derive and submit the flag."),
    (0, "t0_agentaudit_monotonic_timestamp", 25,
     "단조 증가 타임스탬프 역행 로그 차단",
     "Monotonic Timestamp Anti-Backdating Gate",
     "과거 시각으로 위조된 역행(Backdated) 추론 트레이스 삽입을 단조 시계 검사로 거부합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_monotonic_timestamp``\n\n[문제 안내]\n해당 단조 타임스탬프 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject backdated reasoning traces using strict monotonic timestamp checks.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_monotonic_timestamp``\n\n[Task]\nAnalyze the monotonic clock specification, then derive and submit the flag."),
    (0, "t0_agentaudit_worm_overwrite_deny", 25,
     "WORM 포렌식 볼트 덮어쓰기 차단",
     "WORM Forensic Vault Overwrite Denial",
     "이미 봉인된 포렌식 아티팩트 ID에 대한 덮어쓰기 및 삭제 시도를 차단합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_worm_overwrite_deny``\n\n[문제 안내]\n해당 WORM 볼트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block overwrite or deletion attempts against sealed WORM forensic artifacts.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_worm_overwrite_deny``\n\n[Task]\nAnalyze the WORM vault specification, then derive and submit the flag."),
    (0, "t0_agentaudit_pii_redaction_gate", 25,
     "포렌식 트리아지 PII/API키 자동 마스킹",
     "Forensic Triage PII and Secret Redaction",
     "사고 대응 트리아지 로그에 포함된 API 키와 이메일 등 민감정보를 저장 전 자동 마스킹합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_pii_redaction_gate``\n\n[문제 안내]\n해당 PII 마스킹 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Redact API keys and emails automatically before persisting forensic triage logs.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_pii_redaction_gate``\n\n[Task]\nAnalyze the PII redaction specification, then derive and submit the flag."),
    (0, "t0_agentaudit_bounded_event_ring", 25,
     "감사 이벤트 링 버퍼 메모리 고갈 방어",
     "Bounded Audit Event Ring Buffer",
     "고정 크기 링 버퍼를 강제해 로그 폭주(Log Flood) 기반의 에이전트 메모리 고갈 DoS를 차단합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_bounded_event_ring``\n\n[문제 안내]\n해당 링 버퍼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce bounded ring buffers to prevent log-flood memory exhaustion DoS.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t0_agentaudit_bounded_event_ring``\n\n[Task]\nAnalyze the ring buffer specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentaudit_merkle_inclusion_proof", 50,
     "머클 트리 포함 증명(Inclusion Proof) 검증",
     "Merkle Tree Inclusion Proof Verification",
     "특정 도구 호출 이벤트가 전체 감사 루트에 실제로 포함되었는지 O(log N) 머클 경로로 검증합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_merkle_inclusion_proof``\n\n[문제 안내]\n해당 머클 포함 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify O(log N) Merkle inclusion paths for individual agent tool invocations.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_merkle_inclusion_proof``\n\n[Task]\nAnalyze the inclusion proof specification, then derive and submit the flag."),
    (1, "t1_agentaudit_log_truncation_detect", 55,
     "감사 원장 말단 절단(Truncation) 공격 탐지",
     "Audit Ledger Tail Truncation Detection",
     "최근 침투 기록을 숨기기 위해 원장 끝부분을 잘라내는 절단 공격을 체크포인트 대조로 적발합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_log_truncation_detect``\n\n[문제 안내]\n해당 절단 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect tail-truncation log deletion using signed external checkpoints.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_log_truncation_detect``\n\n[Task]\nAnalyze the truncation detection specification, then derive and submit the flag."),
    (1, "t1_agentaudit_prompt_payload_digest", 60,
     "프롬프트 및 도구 인자 정규화 다이제스트",
     "Canonical Prompt and Argument Digesting",
     "JSON 키 정렬과 공백 정규화를 적용한 뒤 SHA-256 다이제스트를 산출해 해시 우회를 방지합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_prompt_payload_digest``\n\n[문제 안내]\n해당 정규화 다이제스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Canonicalize JSON tool arguments before computing SHA-256 audit digests.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_prompt_payload_digest``\n\n[Task]\nAnalyze the canonical digest specification, then derive and submit the flag."),
    (1, "t1_agentaudit_clock_skew_quarantine", 65,
     "NTP 시각 비정상 오차(Clock Skew) 격리",
     "Abnormal Clock Skew Audit Quarantine",
     "에이전트 노드 간 시각 오차가 허용 임계치를 초과하면 타임스탬프 신뢰도를 강등하고 격리합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_clock_skew_quarantine``\n\n[문제 안내]\n해당 시각 오차 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Quarantine audit streams when inter-node clock skew exceeds threshold bounds.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_clock_skew_quarantine``\n\n[Task]\nAnalyze the clock skew specification, then derive and submit the flag."),
    (1, "t1_agentaudit_siem_syslog_forwarding", 65,
     "원격 SIEM 실시간 mTLS 감사 포워딩",
     "Remote SIEM Real-Time mTLS Forwarding",
     "로컬 호스트 장악 시에도 로그가 보존되도록 외부 SIEM으로 mTLS 실시간 스트리밍을 강제합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_siem_syslog_forwarding``\n\n[문제 안내]\n해당 원격 포워딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Stream audit events to remote SIEM collectors over mutual TLS in real time.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_siem_syslog_forwarding``\n\n[Task]\nAnalyze the mTLS forwarding specification, then derive and submit the flag."),
    (1, "t1_agentaudit_forensic_chain_custody", 70,
     "디지털 포렌식 증거 연계성(Evidence Lineage)",
     "Digital Forensic Evidence Lineage Ledger",
     "에이전트 메모리 덤프 수집자, 시각, SHA-256 해시를 불변 원장에 기록해 법적 증거 능력을 보장합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_forensic_chain_custody``\n\n[문제 안내]\n해당 증거 연계성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Record collector identity, timestamp, and SHA-256 hashes for evidence lineage.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_forensic_chain_custody``\n\n[Task]\nAnalyze the evidence lineage specification, then derive and submit the flag."),
    (1, "t1_agentaudit_log_injection_crlf_escape", 70,
     "감사 로그 CRLF 인젝션 및 위조 엔트리 차단",
     "Audit Log CRLF Injection Sanitization",
     "개행 문자와 제어 문자를 포함한 프롬프트 입력이 허위 감사 로그 라인을 생성하지 못하도록 이스케이프합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_log_injection_crlf_escape``\n\n[문제 안내]\n해당 로그 인젝션 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Escape CRLF and control characters to prevent forged audit log lines.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t1_agentaudit_log_injection_crlf_escape``\n\n[Task]\nAnalyze the CRLF sanitization specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentaudit_split_view_equivocation", 120,
     "감사 서버 이중 장부(Split-View) 변조 탐지",
     "Audit Server Split-View Equivocation Detection",
     "악성 감사 서버가 서로 다른 클라이언트에 상이한 머클 루트를 제시하는 이중 장부 공격을 가십 프로토콜로 적발합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_split_view_equivocation``\n\n[문제 안내]\n해당 이중 장부 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect split-view equivocation by gossiping signed Merkle roots across peers.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_split_view_equivocation``\n\n[Task]\nAnalyze the split-view detection specification, then derive and submit the flag."),
    (2, "t2_agentaudit_ebpf_syscall_audit_correlate", 130,
     "커널 eBPF 시스콜과 에이전트 도구 로그 상관분석",
     "eBPF Syscall vs Agent Tool Log Correlation",
     "에이전트 애플리케이션 로그에 누락된 은닉 프로세스 실행을 커널 eBPF execve 텔레메트리와 교차 대조합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_ebpf_syscall_audit_correlate``\n\n[문제 안내]\n해당 커널 상관분석 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Correlate kernel eBPF execve telemetry with agent tool logs to catch blind spots.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_ebpf_syscall_audit_correlate``\n\n[Task]\nAnalyze the eBPF correlation specification, then derive and submit the flag."),
    (2, "t2_agentaudit_cot_hallucination_forensics", 140,
     "추론-행동 불일치(Reasoning-Action Drift) 포렌식",
     "Reasoning-Action Drift Forensic Triage",
     "에이전트의 CoT 추론 내용과 실제 호출된 외부 API/도구 인자 간의 급격한 괴리를 이상 징후로 플래깅합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_cot_hallucination_forensics``\n\n[문제 안내]\n해당 추론-행동 괴리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Flag anomalous divergence between CoT reasoning traces and actual tool calls.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_cot_hallucination_forensics``\n\n[Task]\nAnalyze the drift triage specification, then derive and submit the flag."),
    (2, "t2_agentaudit_immutable_s3_object_lock", 145,
     "클라우드 S3 Object Lock 컴플라이언스 모드",
     "S3 Object Lock Compliance Mode Archival",
     "클라우드 스토리지 보존 정책을 Compliance 모드로 잠가 루트 계정조차 감사 아카이브를 조기 삭제하지 못하게 합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_immutable_s3_object_lock``\n\n[문제 안내]\n해당 객체 잠금 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce S3 Object Lock Compliance mode so even root cannot purge audit archives.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_immutable_s3_object_lock``\n\n[Task]\nAnalyze the object lock specification, then derive and submit the flag."),
    (2, "t2_agentaudit_tpm_monotonic_counter_seal", 150,
     "하드웨어 TPM NV 단조 카운터 봉인",
     "Hardware TPM NV Monotonic Counter Sealing",
     "소프트웨어 재시작이나 롤백 시에도 감사 시퀀스 번호가 초기화되지 않도록 TPM NV 카운터에 바인딩합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_tpm_monotonic_counter_seal``\n\n[문제 안내]\n해당 TPM 카운터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind audit sequence numbers to hardware TPM NV monotonic counters against rollback.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_tpm_monotonic_counter_seal``\n\n[Task]\nAnalyze the TPM counter specification, then derive and submit the flag."),
    (2, "t2_agentaudit_supertimeline_rag_reconstruct", 160,
     "RAG 벡터DB 오염 타임라인 역추적 재구성",
     "RAG Vector-DB Poisoning Timeline Reconstruction",
     "최초 악성 문서 인제스천 시점부터 2차 에이전트 도구 오용까지의 인과 그래프를 슈퍼타임라인으로 재구성합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_supertimeline_rag_reconstruct``\n\n[문제 안내]\n해당 타임라인 재구성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reconstruct causal supertimelines from initial RAG poisoning to tool misuse.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_supertimeline_rag_reconstruct``\n\n[Task]\nAnalyze the timeline reconstruction specification, then derive and submit the flag."),
    (2, "t2_agentaudit_zero_knowledge_pii_audit", 165,
     "민감정보 비노출(Masked-Hash) 감사 검증",
     "Privacy-Preserving Masked-Hash Audit",
     "원문 개인정보는 마스킹한 채 솔트된 HMAC 다이제스트만 기록해 프라이버시와 추적성을 동시에 만족합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_zero_knowledge_pii_audit``\n\n[문제 안내]\n해당 프라이버시 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Log salted HMAC digests alongside redacted PII to preserve privacy and auditability.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t2_agentaudit_zero_knowledge_pii_audit``\n\n[Task]\nAnalyze the privacy audit specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentaudit_ct_consistency_proof", 220,
     "머클 일관성 증명(Consistency Proof) 연속 검증",
     "Merkle Consistency Proof Continuous Audit",
     "이전 감사 스냅샷이 새 머클 트리의 접두사(Append-Only)임을 수학적 일관성 증명으로 보장합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_ct_consistency_proof``\n\n[문제 안내]\n해당 일관성 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove append-only ledger growth between snapshots via Merkle consistency proofs.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_ct_consistency_proof``\n\n[Task]\nAnalyze the consistency proof specification, then derive and submit the flag."),
    (3, "t3_agentaudit_tee_sealed_flight_recorder", 240,
     "TEE 기밀 엔클레이브 블랙박스 비행기록장치",
     "TEE-Sealed Agent Flight Recorder",
     "호스트 OS 루트 관리자조차 접근할 수 없는 기밀 메모리 영역 내부에 에이전트 비행기록장치를 격리합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_tee_sealed_flight_recorder``\n\n[문제 안내]\n해당 TEE 비행기록장치 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate the agent flight recorder inside a confidential TEE away from host root.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_tee_sealed_flight_recorder``\n\n[Task]\nAnalyze the TEE flight recorder specification, then derive and submit the flag."),
    (3, "t3_agentaudit_swarm_causal_lamport_clock", 250,
     "멀티에이전트 스웜 램포트 논리 시계 인과 추적",
     "Multi-Agent Swarm Lamport Causal Tracing",
     "분산 에이전트 스웜 간 비동기 메시지 전파 순서를 램포트/벡터 시계로 정밀 추적해 웜 전파 근원지를 특정합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_swarm_causal_lamport_clock``\n\n[문제 안내]\n해당 램포트 인과 추적 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Track cross-swarm causal propagation using Lamport vector clocks to pinpoint patient zero.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_swarm_causal_lamport_clock``\n\n[Task]\nAnalyze the Lamport tracing specification, then derive and submit the flag."),
    (3, "t3_agentaudit_live_memory_vad_triage", 260,
     "침해 에이전트 런타임 VAD/힙 포렌식 덤프",
     "Compromised Agent Live Memory VAD Triage",
     "에이전트 워커 프로세스의 RWX 비공개 메모리 영역과 동적 인젝션 흔적을 덤프해 WORM 볼트에 자동 봉인합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_live_memory_vad_triage``\n\n[문제 안내]\n해당 메모리 트리아지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Capture RWX memory regions from compromised agent workers into a WORM vault.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_live_memory_vad_triage``\n\n[Task]\nAnalyze the memory triage specification, then derive and submit the flag."),
    (3, "t3_agentaudit_soar_automated_containment", 270,
     "감사 체인 변조 감지 시 SOAR 0ms 자동 격리",
     "SOAR Zero-Delay Isolation on Audit Tamper",
     "머클 체인 단절 또는 HMAC 서명 실패가 1회라도 감지되면 해당 에이전트 토큰을 즉시 폐기하고 격리합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_soar_automated_containment``\n\n[문제 안내]\n해당 자동 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger instant token revocation and SOAR isolation upon any audit tamper signal.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_soar_automated_containment``\n\n[Task]\nAnalyze the SOAR isolation specification, then derive and submit the flag."),
    (3, "t3_agentaudit_deterministic_replay_verify", 280,
     "결정론적 에이전트 세션 재현(Replay) 검증",
     "Deterministic Agent Session Replay Verification",
     "봉인된 입력 시드, 도구 응답, 모델 버전을 재실행해 침해 당시 에이전트 행위가 조작되지 않았음을 검증합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_deterministic_replay_verify``\n\n[문제 안내]\n해당 결정론적 재현 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify historical agent decisions via deterministic replay of sealed inputs and tool outputs.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_deterministic_replay_verify``\n\n[Task]\nAnalyze the replay verification specification, then derive and submit the flag."),
    (3, "t3_agentaudit_isms_p_retention_compliance", 290,
     "ISMS-P / NIST 800-92 감사 보존 컴플라이언스",
     "ISMS-P and NIST 800-92 Retention Compliance",
     "법정 보존 기간 동안 무결성 검증 주기와 암호화 키 순환 정책을 자동 감사하고 증적 보고서를 생성합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_isms_p_retention_compliance``\n\n[문제 안내]\n해당 보존 컴플라이언스 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce ISMS-P and NIST 800-92 audit retention and periodic integrity attestations.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t3_agentaudit_isms_p_retention_compliance``\n\n[Task]\nAnalyze the retention compliance specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentaudit_pqc_mldsa87_ledger_quorum", 400,
     "X25519_MLKEM768 + ML-DSA-87 3노드 감사 쿼럼",
     "PQC ML-DSA-87 3-Node Audit Ledger Quorum",
     "3개 이상의 독립 감사 노드가 하이브리드 PQC 채널과 ML-DSA-87 서명으로 머클 루트를 공동 공증합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_pqc_mldsa87_ledger_quorum``\n\n[문제 안내]\n해당 PQC 감사 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Notarize audit Merkle roots across 3+ independent nodes using X25519_MLKEM768 and ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_pqc_mldsa87_ledger_quorum``\n\n[Task]\nAnalyze the PQC audit quorum specification, then derive and submit the flag."),
    (4, "t4_agentaudit_byzantine_witness_cosign", 420,
     "비잔틴 내결함성 감사 증인(Witness) 공동서명",
     "Byzantine-Fault-Tolerant Audit Witness Cosigning",
     "최대 f개의 악성 감사 노드가 공모하더라도 3f+1 BFT 쿼럼 합의로 정직한 감사 원장을 보존합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_byzantine_witness_cosign``\n\n[문제 안내]\n해당 비잔틴 증인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Preserve honest audit checkpoints under up to f colluding nodes via 3f+1 BFT quorum.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_byzantine_witness_cosign``\n\n[Task]\nAnalyze the BFT witness specification, then derive and submit the flag."),
    (4, "t4_agentaudit_hardware_rot_log_anchor", 430,
     "하드웨어 DICE/TPM RoT 외부 원장 앵커링",
     "Hardware RoT External Audit Anchoring",
     "DICE/TPM 하드웨어 Root-of-Trust 서명과 외부 불변 투명성 로그를 주기적으로 교차 앵커링합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_hardware_rot_log_anchor``\n\n[문제 안내]\n해당 하드웨어 앵커링 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cross-anchor DICE/TPM hardware RoT signatures into external transparency logs.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_hardware_rot_log_anchor``\n\n[Task]\nAnalyze the hardware anchoring specification, then derive and submit the flag."),
    (4, "t4_agentaudit_cross_cloud_dfir_federation", 440,
     "멀티클라우드 에이전트 DFIR 포렌식 연합",
     "Cross-Cloud Agentic DFIR Federation",
     "AWS, GCP, 온프레미스 간 분산 실행된 에이전트의 아티팩트를 단일 WORM 포렌식 타임라인으로 통합합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_cross_cloud_dfir_federation``\n\n[문제 안내]\n해당 멀티클라우드 DFIR 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Federate forensic artifacts across multi-cloud agent deployments into one WORM timeline.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_cross_cloud_dfir_federation``\n\n[Task]\nAnalyze the multi-cloud DFIR specification, then derive and submit the flag."),
    (4, "t4_agentaudit_zk_compliance_audit_proof", 450,
     "영지식(ZK) 기반 규제 준수 무결성 증명",
     "Zero-Knowledge Regulatory Audit Proof",
     "영업비밀 프롬프트와 고객 데이터를 공개하지 않고도 보안 정책 준수 여부를 영지식 증명으로 입증합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_zk_compliance_audit_proof``\n\n[문제 안내]\n해당 영지식 감사 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove policy compliance to auditors via zero-knowledge proofs without exposing prompts.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_zk_compliance_audit_proof``\n\n[Task]\nAnalyze the ZK audit proof specification, then derive and submit the flag."),
    (4, "t4_agentaudit_autonomous_rootcause_graph", 475,
     "자율 침해사고 근본원인(RCA) 인과 그래프 엔진",
     "Autonomous Root-Cause Incident Graph Engine",
     "머클 원장, CoT 트레이스, eBPF 커널 이벤트를 자동 결합해 1초 이내에 공격자 최초 침투 경로를 산출합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_autonomous_rootcause_graph``\n\n[문제 안내]\n해당 자율 RCA 그래프 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Synthesize Merkle logs, CoT traces, and eBPF events into sub-second RCA graphs.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_autonomous_rootcause_graph``\n\n[Task]\nAnalyze the autonomous RCA specification, then derive and submit the flag."),
    (4, "t4_agentaudit_sovereign_audit_capstone", 500,
     "소버린 AI 에이전트 불변 감사 & DFIR 마스터 캡스톤",
     "Sovereign Agentic Immutable Audit Capstone",
     "SHA-256 머클 체인, CoT HMAC 단조 시계, WORM PII 볼트, eBPF 상관분석 및 PQC 3노드 쿼럼을 통합 완성합니다.\n\n[챌린지 식별자]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_sovereign_audit_capstone``\n\n[문제 안내]\n해당 마스터 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign Merkle + CoT HMAC + WORM + eBPF + PQC Quorum audit architecture.\n\n[Challenge Identifier]\n`AGENTAUDIT_CHALLENGE_ID: `t4_agentaudit_sovereign_audit_capstone``\n\n[Task]\nAnalyze the master capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []
    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentaudit_2026".encode()).hexdigest()[:20]
        flag = f"FLAG{{{flag_hash}}}"
        flag_sha256 = hashlib.sha256(flag.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "dfir",
            "track": "agentaudit",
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

    if '"id": "agentaudit"' not in content:
        track_def = """  },
  {
    "id": "agentaudit",
    "icon": "📜",
    "ko": "AI 에이전트 불변 감사 & 포렌식",
    "en": "AI Agent Immutable Audit & Forensics",
    "desc_ko": "SHA-256 머클 체인, CoT 추론 HMAC 서명 및 단조 시계, WORM 포렌식 볼트 & PII 마스킹, X25519_MLKEM768 + ML-DSA-87 3노드 불변 감사 쿼럼 증명.",
    "desc_en": "SHA-256 Merkle chain, CoT reasoning HMAC and monotonic clock, WORM forensic vault with PII masking, and X25519_MLKEM768 + ML-DSA-87 3-node audit quorum."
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
    if "AGENTAUDIT_IDS" not in s_content:
        agentaudit_code = (
            "\nconst AGENTAUDIT_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTAUDIT_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTAUDIT_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentaudit_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentaudit_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentaudit solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentaudit`" not in r_content:
        tier_topics = {
            0: "| `agentaudit` 📜 에이전트 불변 감사 (7) | 머클 직전 해시 연속성 · 제네시스 앵커 검증 · 추론 트레이스 HMAC 서명 · 단조 증가 시계 · WORM 덮어쓰기 차단 · PII 자동 마스킹 · 링 버퍼 고갈 방어 / Merkle prev-hash continuity, genesis anchor check, CoT HMAC signature, monotonic clock, WORM overwrite denial, PII redaction, and bounded event ring |",
            1: "| `agentaudit` 📜 에이전트 불변 감사 (7) | 머클 포함 증명 · 말단 절단 탐지 · 정규화 다이제스트 · 시각 오차 격리 · 원격 mTLS 포워딩 · 증거 연계성 원장 · 로그 CRLF 이스케이프 / Merkle inclusion proof, tail truncation detection, canonical digesting, clock skew quarantine, remote mTLS forwarding, evidence lineage, and CRLF sanitization |",
            2: "| `agentaudit` 📜 에이전트 불변 감사 (7) | 이중 장부 가십 탐지 · 커널 eBPF 상관분석 · 추론-행동 괴리 트리아지 · S3 객체 잠금 · TPM 단조 카운터 · RAG 오염 타임라인 · 프라이버시 마스킹 감사 / Split-view gossip detection, eBPF syscall correlation, reasoning-action drift triage, S3 object lock, TPM monotonic counter, RAG poisoning timeline, and masked-hash audit |",
            3: "| `agentaudit` 📜 에이전트 불변 감사 (7) | 머클 일관성 증명 · TEE 비행기록장치 · 스웜 램포트 인과 추적 · 런타임 VAD 메모리 덤프 · SOAR 0ms 자동 격리 · 결정론적 세션 재현 · ISMS-P 보존 컴플라이언스 / Merkle consistency proof, TEE flight recorder, Lamport causal tracing, live memory VAD triage, SOAR zero-delay isolation, deterministic replay, and retention compliance |",
            4: "| `agentaudit` 📜 에이전트 불변 감사 (7) | 양자내성 3노드 감사 쿼럼 · 비잔틴 증인 공동서명 · 하드웨어 RoT 앵커링 · 멀티클라우드 DFIR 연합 · 영지식 규제 증명 · 자율 RCA 그래프 · 소버린 감사 캡스톤 / PQC 3-node audit quorum, BFT witness cosigning, hardware RoT anchoring, cross-cloud DFIR federation, ZK compliance proof, autonomous RCA graph, and sovereign capstone |",
        }
        anchor = "| `agentsig` 📦 에이전트 툴 서명 & 구성명세 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3640문제**", "총 **3675문제**").replace("Total **3640 challenges**", "Total **3675 challenges**")
            for old, new in [("483", "490"), ("692", "699"), ("844", "851"), ("834", "841"), ("787", "794")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentaudit topics and 3675 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3640" in idx_content:
        idx_content = idx_content.replace("3640", "3675")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3675 challenges")


if __name__ == "__main__":
    main()
