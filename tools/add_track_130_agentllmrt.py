#!/usr/bin/env python3
"""Adds Track 130: agentllmrt (Local AI Model Runtime & Integrity Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentllmrt_loopback_bind", 15, "로컬 LLM API 127.0.0.1 루프백 바인딩 강제", "Local LLM API Loopback Bind"),
    (0, "t0_agentllmrt_token_required", 20, "로컬 추론 API 인증 토큰 필수 검증", "Local Inference Auth Token Check"),
    (0, "t0_agentllmrt_safe_format", 20, "안전한 가중치 포맷(SafeTensors/GGUF) 강제", "Safe Weight Format Enforcement"),
    (0, "t0_agentllmrt_reg_allowlist", 25, "인가 모델 레지스트리 화이트리스트 통제", "Trusted Model Registry Allowlist"),
    (0, "t0_agentllmrt_sha256_pin", 25, "64자 SHA-256 모델 다이제스트 핀닝", "64-Char SHA-256 Digest Pinning"),
    (0, "t0_agentllmrt_hitl_pull_gate", 25, "원격 모델 풀 HITL 승인 게이트", "Remote Model Pull HITL Gate"),
    (0, "t0_agentllmrt_loopback_8218", 25, "Lab 118 127.0.0.1:8218 루프백 격리", "Lab 118 127.0.0.1:8218 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentllmrt_bind_auth_seal", 50, "런타임 바인딩 설정 서명 무결성 검증", "Runtime Bind Config Auth-Seal"),
    (1, "t1_agentllmrt_jti_min6", 55, "최소 6자 일회성 런타임·승인 JTI 검증", "Min 6-Char One-Time Runtime JTI"),
    (1, "t1_agentllmrt_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentllmrt_port_range", 65, "비특권 포트 범위(1024..65535) 검증", "Unprivileged Port Range Guard"),
    (1, "t1_agentllmrt_ctrl_strip", 65, "모델ID·호스트·승인자 제어문자 정제", "Model & Host Ctrl-Char Strip"),
    (1, "t1_agentllmrt_kill_switch", 70, "로컬 런타임 변경 Kill-Switch 상시 무장", "Armed Runtime Mutation Kill-Switch"),
    (1, "t1_agentllmrt_ring_log_1000", 70, "상한 1000건 런타임 감사 링 버퍼", "Bounded 1000-Event Runtime Audit"),
    # Tier 2 (7)
    (2, "t2_agentllmrt_0000_expose_deny", 110, "0.0.0.0 전체 인터페이스 바인딩 차단", "Wildcard 0.0.0.0 Bind Block"),
    (2, "t2_agentllmrt_deser_rce_block", 115, "역직렬화 취약 가중치 포맷 로딩 차단", "Unsafe Deserialization Weight Block"),
    (2, "t2_agentllmrt_const_time", 120, "상수시간 바인딩·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentllmrt_tool_schema_hitl", 125, "툴 스키마 바인딩 변경 HITL 게이트", "Tool Schema Bind HITL Gate"),
    (2, "t2_agentllmrt_guardrail_hitl", 130, "가드레일 해제 요청 HITL 이중 통제", "Guardrail Unload HITL Gate"),
    (2, "t2_agentllmrt_ssrf_pull_block", 135, "모델 풀 사설망/IMDS SSRF 우회 차단", "Model Pull Private CIDR SSRF Block"),
    (2, "t2_agentllmrt_blue_telemetry", 140, "로컬 모델 런타임 침해 블루팀 조기 경보", "Blue Team Runtime Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentllmrt_merkle_32b_root", 210, "런타임 32바이트 머클 루트 무결성 봉인", "32-Byte Runtime Merkle Root Seal"),
    (3, "t3_agentllmrt_vram_zeroize", 220, "언로드 시 GPU VRAM/KV 텐서 즉시 제로화", "VRAM & KV Tensor Zeroization"),
    (3, "t3_agentllmrt_mmap_readonly", 230, "가중치 mmap 읽기 전용(PROT_READ) 격리", "Read-Only Weight mmap Isolation"),
    (3, "t3_agentllmrt_cosign_manifest", 240, "모델 매니페스트 Sigstore Cosign 검증", "Model Manifest Cosign Verify"),
    (3, "t3_agentllmrt_circuit_breaker", 250, "연속 해시 불일치 시 자율 서킷 브레이커", "Hash Mismatch Circuit Breaker"),
    (3, "t3_agentllmrt_seccomp_gpu", 260, "추론 프로세스 Seccomp-BPF 최소권한", "Inference Seccomp-BPF Sandbox"),
    (3, "t3_agentllmrt_audit_forensics", 270, "불변 로컬 LLM 런타임 포렌식 원장", "Immutable Runtime Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentllmrt_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Runtime PQC Quorum Seal"),
    (4, "t4_agentllmrt_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentllmrt_tee_vllm", 440, "기밀 GPU TEE 로컬 추론 엔클레이브 격리", "Confidential GPU TEE Inference"),
    (4, "t4_agentllmrt_zero_trust_rt", 460, "제로 트러스트 에어갭 AI 런타임 메시", "Zero-Trust Air-Gapped Runtime"),
    (4, "t4_agentllmrt_formal_pinning", 470, "해시 핀닝 불변성 정형 검증", "Formal Digest Pinning Invariant"),
    (4, "t4_agentllmrt_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentllmrt_sovereign_cap", 500, "로컬 LLM 런타임 가드 캡스톤", "Local Model Runtime Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTLLMRT_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 로컬 AI 모델 런타임 루프백 격리·가중치 무결성 핀닝·HITL Kill-Switch 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTLLMRT_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the local AI model runtime loopback isolation, weight integrity pinning, and HITL kill-switch specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentllmrt` 🧠 로컬 LLM 런타임 방어 (7) | 루프백 바인딩 · 인증 토큰 · 안전 가중치 포맷 · 레지스트리 허용목록 · 64자 해시 핀닝 · 모델 풀 HITL · 127.0.0.1 격리 / Loopback bind, auth token, safe weight format, registry allowlist, 64-char hash pin, pull HITL, and 127.0.0.1 lock |",
    1: "| `agentllmrt` 🧠 로컬 LLM 런타임 방어 (7) | 바인딩 서명 봉인 · 6자 JTI · 공백 jti 차단 · 비특권 포트 · 제어문자 정제 · 킬스위치 · 1000건 감사 / Bind auth-seal, 6-char JTI, whitespace jti guard, port range, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentllmrt` 🧠 로컬 LLM 런타임 방어 (7) | 와일드카드 노출 차단 · 역직렬화 포맷 차단 · 상수시간 비교 · 툴 스키마 HITL · 가드레일 HITL · 풀 SSRF 차단 · 블루팀 경보 / Wildcard bind block, deser weight block, constant-time compare, tool HITL, guard HITL, SSRF block, and blue alert |",
    3: "| `agentllmrt` 🧠 로컬 LLM 런타임 방어 (7) | 32B 머클 루트 · VRAM 제로화 · 읽기전용 mmap · 매니페스트 서명 · 서킷 브레이커 · Seccomp 격리 · 불변 원장 / 32B Merkle root, VRAM zeroize, read-only mmap, manifest verify, circuit breaker, Seccomp sandbox, and immutable ledger |",
    4: "| `agentllmrt` 🧠 로컬 LLM 런타임 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · 기밀 GPU TEE · 에어갭 제로트러스트 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, GPU TEE inference, air-gapped runtime, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentllmrt",
        icon="🧠",
        name_ko="로컬 LLM 런타임",
        name_en="Local LLM Runtime",
        desc_ko="로컬 AI 모델 런타임 127.0.0.1 루프백 격리, SafeTensors/GGUF SHA-256 핀닝, HITL Kill-Switch & 5노드 PQC 쿼럼.",
        desc_en="Local AI model runtime 127.0.0.1 isolation, SafeTensors/GGUF SHA-256 pinning, HITL kill-switch, and 5-node PQC quorum.",
        hash_salt="vibe_agentllmrt_2027",
        solver_const_prefix="AGENTLLMRT",
        prompt_marker="AGENTLLMRT_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentgui` 🖥️ 데스크톱 GUI 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4515,
        new_total=4550,
    )
