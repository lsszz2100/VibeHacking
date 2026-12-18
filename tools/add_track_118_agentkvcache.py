#!/usr/bin/env python3
"""Adds Track 118: agentkvcache (AI Agent KV-Cache Isolation & Side-Channel Defense)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentkv_tenant_ns_split", 15, "테넌트별 KV 네임스페이스 분리 검증", "Tenant KV Namespace Separation"),
    (0, "t0_agentkv_no_global_share", 20, "크로스-테넌트 프리픽스 공유 비활성화", "Cross-Tenant Prefix Sharing Off"),
    (0, "t0_agentkv_salted_key_mac", 20, "프리픽스 키 테넌트 솔트 서명 검증", "Salted Prefix Key Signature Check"),
    (0, "t0_agentkv_64tok_block_pad", 25, "64토큰 배수 블록 패딩 정렬 강제", "64-Token Multiple Block Padding"),
    (0, "t0_agentkv_jitter_2ms_cap", 25, "추론 지연 편차 2.0ms 이하 정규화", "Inference Jitter 2.0ms Cap"),
    (0, "t0_agentkv_hbm_zero_on_swap", 25, "테넌트 전환 시 HBM 페이지 초기화", "HBM Page Wipe on Tenant Swap"),
    (0, "t0_agentkv_loopback_8206_lock", 25, "Lab 106 127.0.0.1:8206 루프백 격리", "Lab 106 127.0.0.1:8206 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentkv_ttft_probe_stop", 50, "TTFT 캐시 히트 프로빙 측채널 차단", "TTFT Hit-Probing Sidechannel Stop"),
    (1, "t1_agentkv_spec_draft_flush", 55, "투기적 디코딩 드래프트 버퍼 플러시", "Speculative Draft Buffer Flush"),
    (1, "t1_agentkv_evict_50us_sla", 60, "50마이크로초 이하 HBM 제거 SLA", "Sub-50us HBM Purge SLA"),
    (1, "t1_agentkv_nan_jitter_deny", 65, "NaN/Inf 지터 입력값 우회 차단", "Finite Jitter Input Guard"),
    (1, "t1_agentkv_const_time_mask", 65, "상수시간 어텐션 마스킹 활성화", "Constant-Time Attention Masking"),
    (1, "t1_agentkv_const_time_cmp", 70, "상수시간 키 다이제스트 비교 적용", "Constant-Time Digest Comparison"),
    (1, "t1_agentkv_ring_event_log", 70, "상한 링 버퍼 감사 이벤트 기록", "Bounded Ring-Buffer Audit Events"),
    # Tier 2 (7)
    (2, "t2_agentkv_paged_attn_iso", 110, "PagedAttention 물리 블록 테넌트 격리", "PagedAttention Physical Block Isolation"),
    (2, "t2_agentkv_radix_tree_salt", 115, "RadixAttention 접두사 트리 테넌트 태그 분리", "RadixAttention Tree Per-Tenant Tagging"),
    (2, "t2_agentkv_l2_cache_partition", 120, "GPU L2 캐시 웨이 분할(Way-Partition)", "GPU L2 Cache Way-Partitioning"),
    (2, "t2_agentkv_cuda_stream_iso", 125, "테넌트별 CUDA 스트림 컨텍스트 분리", "Per-Tenant CUDA Stream Isolation"),
    (2, "t2_agentkv_pcie_dma_bounce", 130, "PCIe 기밀 바운스 버퍼 암호화 전송", "PCIe Confidential Bounce Buffer"),
    (2, "t2_agentkv_batch_padding_eq", 135, "연속 배칭 동등 길이 패딩 적용", "Continuous Batching Equal-Length Pad"),
    (2, "t2_agentkv_stale_kv_scrub", 140, "해제된 KV 슬롯 즉시 스크럽 검증", "Freed KV Slot Immediate Scrub"),
    # Tier 3 (7)
    (3, "t3_agentkv_mig_hw_slice", 210, "NVIDIA MIG 하드웨어 인스턴스 분할", "NVIDIA MIG Hardware Slice Isolation"),
    (3, "t3_agentkv_hbm3_xts_encrypt", 220, "HBM3 메모리 인라인 AES-XTS 암호화", "HBM3 Inline AES-XTS Encryption"),
    (3, "t3_agentkv_nvlink_spdm_auth", 230, "NVLink SPDM 피어 GPU 상호 인증", "NVLink SPDM Peer GPU Authentication"),
    (3, "t3_agentkv_merkle_kv_ledger", 240, "KV 감사 원장 32바이트 머클 루트 봉인", "KV Ledger 32-Byte Merkle Root Seal"),
    (3, "t3_agentkv_power_dpa_mask", 250, "GPU 전력/EM 차분 분석 마스킹", "GPU Power/EM DPA Masking"),
    (3, "t3_agentkv_flush_reload_def", 260, "Flush+Reload 공유 메모리 측채널 방어", "Flush+Reload Shared-Mem Defense"),
    (3, "t3_agentkv_auto_evict_alert", 270, "타이밍 이상 탐지 시 세션 즉시 퇴거", "Timing Anomaly Instant Purge"),
    # Tier 4 (7)
    (4, "t4_agentkv_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node KV PQC Quorum Attestation"),
    (4, "t4_agentkv_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT KV Ledger Quorum"),
    (4, "t4_agentkv_cc_gpu_tee_rot", 440, "기밀 GPU TEE 하드웨어 신뢰 루트", "Confidential GPU TEE Root-of-Trust"),
    (4, "t4_agentkv_zero_leak_infer", 460, "제로-누출 기밀 추론 메시 아키텍처", "Zero-Leak Confidential Inference Mesh"),
    (4, "t4_agentkv_formal_noninterf", 470, "테넌트 간 추론 비간섭성 정형 증명", "Formal Inference Non-Interference"),
    (4, "t4_agentkv_isms_nist_owasp", 480, "OWASP LLM·KISA ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance Align"),
    (4, "t4_agentkv_sovereign_capstn", 500, "AI 에이전트 KV-Cache 격리 캡스톤", "Agent KV-Cache Isolation Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTKV_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 KV-Cache 테넌트 격리 및 추론 측채널 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTKV_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent KV-Cache tenant isolation and inference side-channel defense specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentkvcache` ⚡ 에이전트 KV-Cache 격리 (7) | 테넌트 네임스페이스 · 공유 비활성화 · 솔트 서명 · 64토큰 패딩 · 2ms 지터 상한 · HBM 초기화 · 127.0.0.1 격리 / Tenant partition, no cross-sharing, salted MAC, 64-token pad, 2ms latency-skew cap, HBM wipe, and 127.0.0.1 lock |",
    1: "| `agentkvcache` ⚡ 에이전트 KV-Cache 격리 (7) | TTFT 프로빙 차단 · 드래프트 플러시 · 50us 제거 · 유한 지터 · 상수시간 마스킹 · 다이제스트 비교 · 링 감사 / TTFT probe stop, draft flush, 50us purge, finite latency-skew, constant-time mask, digest compare, and ring audit |",
    2: "| `agentkvcache` ⚡ 에이전트 KV-Cache 격리 (7) | PagedAttention 격리 · Radix 태그 · L2 웨이 분할 · CUDA 스트림 분리 · PCIe 바운스 · 동등 패딩 · 슬롯 스크럽 / PagedAttention split, Radix tag, L2 way-partition, CUDA stream split, PCIe bounce, equal pad, and slot scrub |",
    3: "| `agentkvcache` ⚡ 에이전트 KV-Cache 격리 (7) | MIG 하드웨어 분할 · HBM3 XTS · NVLink SPDM · 머클 루트 · 전력 마스킹 · Flush+Reload 방어 · 즉시 퇴거 / MIG HW slice, HBM3 XTS, NVLink SPDM, Merkle root, power masking, Flush+Reload defense, and instant purge |",
    4: "| `agentkvcache` ⚡ 에이전트 KV-Cache 격리 (7) | 5노드 PQC 증명 · 4/5 BFT 원장 · GPU TEE RoT · 제로누출 추론 · 비간섭성 증명 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT ledger, GPU TEE RoT, zero-leak decoding, formal non-interference, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentkvcache",
        icon="⚡",
        name_ko="AI 에이전트 KV-Cache 격리",
        name_en="Agent KV-Cache Isolation",
        desc_ko="멀티테넌트 KV-Cache 프리픽스 키 테넌트 태그 격리, 상수시간 타이밍 측채널 방어, HBM 제로화 & 5노드 PQC 원격 증명.",
        desc_en="Multi-tenant KV-Cache prefix tenant-tag isolation, constant-time timing side-channel defense, HBM wipe, and 5-node PQC attestation.",
        hash_salt="vibe_agentkvcache_2026",
        solver_const_prefix="AGENTKV",
        prompt_marker="AGENTKV_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentfw` 🛡️ 에이전트 도구·이그레스 방화벽 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4095,
        new_total=4130,
    )
