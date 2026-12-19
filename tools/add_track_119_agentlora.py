#!/usr/bin/env python3
"""Adds Track 119: agentlora (AI Agent LoRA Adapter Integrity & Zero-Trust Supply Chain)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentlora_safetensors_only", 15, "SafeTensors 전용 어댑터 포맷 강제", "SafeTensors-Only Adapter Format"),
    (0, "t0_agentlora_block_pickle_bin", 20, "Pickle/PT/BIN 비안전 직렬화 차단", "Block Unsafe Pickle/PT/BIN Files"),
    (0, "t0_agentlora_base_sha256_pin", 20, "베이스 모델 SHA-256 해시 핀닝", "Base Model SHA-256 Hash Pinning"),
    (0, "t0_agentlora_adapter_hmac_sig", 25, "어댑터 HMAC-SHA256 서명 무결성", "Adapter HMAC-SHA256 Verification"),
    (0, "t0_agentlora_rank_cap_64", 25, "LoRA 병합 Rank 64 이하 상한 통제", "LoRA Merge Rank <= 64 Cap"),
    (0, "t0_agentlora_alpha_scale_cap", 25, "LoRA Alpha 스케일 2.0 이하 제한", "LoRA Alpha Scale <= 2.0 Limit"),
    (0, "t0_agentlora_loopback_8207_ok", 25, "Lab 107 127.0.0.1:8207 루프백 격리", "Lab 107 127.0.0.1:8207 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentlora_l2_delta_cap_5", 50, "병합 가중치 L2 노름 델타 5.0 이하", "Merge L2 Norm Delta <= 5.0 Guard"),
    (1, "t1_agentlora_trigger_score_ok", 55, "백도어 트리거 점수 0.35 미만 검증", "Backdoor Trigger Score < 0.35 Check"),
    (1, "t1_agentlora_finite_alpha_chk", 60, "NaN/Inf Alpha 스케일 우회 차단", "Finite Alpha Scale Input Guard"),
    (1, "t1_agentlora_const_time_pin", 65, "베이스 해시 상수시간 비교 적용", "Constant-Time Base Hash Compare"),
    (1, "t1_agentlora_tenant_ns_split", 65, "테넌트별 lora- 네임스페이스 분리", "Per-Tenant LoRA Namespace Split"),
    (1, "t1_agentlora_no_global_share", 70, "크로스-테넌트 어댑터 공유 금지", "Cross-Tenant Adapter Sharing Off"),
    (1, "t1_agentlora_slot_evict_100us", 70, "100마이크로초 이하 VRAM 슬롯 퇴거", "Sub-100us VRAM Slot Purge SLA"),
    # Tier 2 (7)
    (2, "t2_agentlora_slot_zeroize_chk", 110, "테넌트 전환 시 어댑터 VRAM 제로화", "VRAM Adapter Slot Wipe on Swap"),
    (2, "t2_agentlora_ws_tenant_guard", 115, "공백 패딩 동일 테넌트 우회 차단", "Whitespace Tenant Swap Guard"),
    (2, "t2_agentlora_cosign_rekor_log", 120, "Sigstore Cosign/Rekor 서명 투명성", "Sigstore Cosign/Rekor Transparency"),
    (2, "t2_agentlora_slsa_v1_builder", 125, "SLSA v1.0 격리 학습 빌드 증명", "SLSA v1.0 Hermetic Build Provenance"),
    (2, "t2_agentlora_cyclonedx_ml_bom", 130, "CycloneDX 1.6 ML-BOM 출처 목록", "CycloneDX 1.6 ML-BOM Inventory"),
    (2, "t2_agentlora_svd_anomaly_scan", 135, "특이값(SVD) 스펙트럼 백도어 스캔", "SVD Spectrum Backdoor Anomaly Scan"),
    (2, "t2_agentlora_canary_eval_gate", 140, "어댑터 배포 전 카나리 회귀 게이트", "Pre-Deploy Canary Eval Gate"),
    # Tier 3 (7)
    (3, "t3_agentlora_layer_hash_tree", 210, "레이어별 가중치 머클 해시 검증", "Per-Layer Weight Merkle Verification"),
    (3, "t3_agentlora_sgx_tdx_load_tee", 220, "기밀 TEE 엔클레이브 내 어댑터 로딩", "Confidential TEE Adapter Loading"),
    (3, "t3_agentlora_mig_vram_slice", 230, "GPU MIG 기반 어댑터 메모리 격리", "GPU MIG Adapter Memory Isolation"),
    (3, "t3_agentlora_revocation_crl", 240, "오염 어댑터 실시간 폐기 목록(CRL)", "Compromised Adapter Live CRL"),
    (3, "t3_agentlora_weight_norm_clip", 250, "동적 가중치 노름 클리핑 방어", "Dynamic Weight Norm Clipping"),
    (3, "t3_agentlora_ring_audit_trail", 260, "상한 링 버퍼 핫스왑 감사 추적", "Bounded Ring-Buffer Hot-Swap Audit"),
    (3, "t3_agentlora_auto_quarantine", 270, "서명 불일치 어댑터 즉시 격리", "Invalid Adapter Instant Quarantine"),
    # Tier 4 (7)
    (4, "t4_agentlora_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node LoRA PQC Quorum Attestation"),
    (4, "t4_agentlora_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Registry Ledger Quorum"),
    (4, "t4_agentlora_merkle_32b_root", 440, "어댑터 원장 32바이트 머클 루트", "32-Byte Adapter Merkle Root Seal"),
    (4, "t4_agentlora_zero_trust_mesh", 460, "제로 트러스트 멀티테넌트 어댑터 메시", "Zero-Trust Multi-Tenant LoRA Mesh"),
    (4, "t4_agentlora_formal_iso_proof", 470, "어댑터 전환 비간섭성 정형 검증", "Formal Adapter Non-Interference"),
    (4, "t4_agentlora_isms_nist_owasp", 480, "OWASP LLM03·ISMS-P·NIST CSF 준수", "OWASP LLM03 & ISMS-P Compliance"),
    (4, "t4_agentlora_sovereign_capstn", 500, "AI 에이전트 LoRA 공급망 방어 캡스톤", "Agent LoRA Supply Chain Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTLORA_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 LoRA 어댑터 무결성 및 가중치 제로 트러스트 공급망 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTLORA_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent LoRA adapter integrity and zero-trust weight supply chain defense specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentlora` 🧩 에이전트 LoRA 공급망 보안 (7) | 안전 직렬화 전용 · 비안전 형식 차단 · 베이스 SHA-256 핀닝 · MAC 서명 · Rank 상한 · Alpha 제한 · 127.0.0.1 격리 / Safe tensor format, unsafe format block, base SHA-256 pin, MAC tag, rank cap, alpha limit, and 127.0.0.1 lock |",
    1: "| `agentlora` 🧩 에이전트 LoRA 공급망 보안 (7) | L2 델타 상한 · 트리거 점수 · 유한 Alpha · 상수시간 해시 · 테넌트 구획 · 공유 금지 · 100us 퇴거 / L2 delta cap, trigger score, finite alpha, constant-time hash, tenant partition, no sharing, and 100us purge |",
    2: "| `agentlora` 🧩 에이전트 LoRA 공급망 보안 (7) | VRAM 제로화 · 공백 테넌트 가드 · 투명성 로그 · 격리 빌드 · ML-BOM · SVD 스캔 · 사전 게이트 / VRAM wipe, whitespace tenant guard, transparency log, hermetic build, ML-BOM, SVD scan, and pre-deploy gate |",
    3: "| `agentlora` 🧩 에이전트 LoRA 공급망 보안 (7) | 레이어 머클 · TEE 로딩 · MIG 격리 · 폐기 목록(CRL) · 노름 클리핑 · 링 감사 · 즉시 차단 / Layer Merkle, TEE load, MIG split, live CRL, norm clipping, ring audit, and instant isolation |",
    4: "| `agentlora` 🧩 에이전트 LoRA 공급망 보안 (7) | 5노드 PQC 증명 · 4/5 BFT 원장 · 32B 머클 루트 · 제로트러스트 메시 · 비간섭성 증명 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT ledger, 32B Merkle root, zero-trust mesh, formal proof, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentlora",
        icon="🧩",
        name_ko="AI 에이전트 LoRA 공급망",
        name_en="Agent LoRA Supply Chain",
        desc_ko="LoRA 어댑터 SafeTensors 서명·베이스 모델 핀닝, 병합 백도어 이상치 차단, 멀티테넌트 VRAM 격리 & 5노드 PQC 레지스트리 증명.",
        desc_en="LoRA adapter SafeTensors signing, base model pinning, merge backdoor delta guard, multi-tenant VRAM wipe, and 5-node PQC attestation.",
        hash_salt="vibe_agentlora_2026",
        solver_const_prefix="AGENTLORA",
        prompt_marker="AGENTLORA_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentkvcache` ⚡ 에이전트 KV-Cache 격리 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4130,
        new_total=4165,
    )
