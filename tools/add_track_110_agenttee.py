#!/usr/bin/env python3
"""Adds Track 110: agenttee (AI Agent Hardware TEE Enclave Isolation)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agenttee_debug_mode_reject", 15, "TEE 디버그 엔클레이브 거부", "Reject Debug Mode TEE Enclaves"),
    (0, "t0_agenttee_tcb_uptodate_check", 20, "TCB 최신 마이크로코드 상태 검증", "Verify UpToDate TCB Status"),
    (0, "t0_agenttee_mrenclave_whitelist", 20, "MRENCLAVE 측정값 화이트리스트 대조", "MRENCLAVE Measurement Whitelist"),
    (0, "t0_agenttee_sealed_kv_hmac", 25, "봉인된 KV-Cache HMAC 무결성 검증", "Sealed KV-Cache HMAC Verification"),
    (0, "t0_agenttee_epoch_anti_rollback", 25, "TEE 에포크 Anti-Rollback 하한선 강제", "TEE Epoch Anti-Rollback Enforcement"),
    (0, "t0_agenttee_aes_xts_mem_enc", 25, "AES-256-XTS 하드웨어 메모리 암호화", "AES-256-XTS Hardware Memory Encryption"),
    (0, "t0_agenttee_constant_time_ntt", 25, "상수 시간 NTT 연산 부채널 방어", "Constant-Time NTT Side-Channel Defense"),
    # Tier 1 (7)
    (1, "t1_agenttee_page_fault_obfuscate", 50, "페이지 폴트 접근 패턴 난독화", "Page-Fault Access Pattern Obfuscation"),
    (1, "t1_agenttee_sev_snp_vmsa_seal", 55, "AMD SEV-SNP VMSA 레지스터 암호화 봉인", "AMD SEV-SNP VMSA Register Sealing"),
    (1, "t1_agenttee_tdx_tdreport_quote", 60, "Intel TDX TDREPORT Quote 서명 검증", "Intel TDX TDREPORT Quote Verification"),
    (1, "t1_agenttee_rmp_page_splicing", 65, "RMP 페이지 스플라이싱 재매핑 차단", "Block RMP Page Splicing Remap Attacks"),
    (1, "t1_agenttee_vcpu_msr_smuggling", 65, "vCPU MSR 레지스터 스머글링 차단", "Block vCPU MSR Register Smuggling"),
    (1, "t1_agenttee_flush_reload_jitter", 70, "Flush+Reload 캐시 타이밍 노이즈 지터", "Flush+Reload Cache Timing Jitter"),
    (1, "t1_agenttee_ephemeral_session_key", 70, "엔클레이브 세션별 임시 키 회전", "Per-Session Ephemeral Enclave Key Rotation"),
    # Tier 2 (7)
    (2, "t2_agenttee_kv_cache_zeroize", 110, "추론 종료 후 KV-Cache 메모리 즉시 제로화", "Immediate KV-Cache Zeroization on Exit"),
    (2, "t2_agenttee_dma_iommu_isolation", 115, "PCIe DMA / IOMMU 엔클레이브 경계 격리", "PCIe DMA & IOMMU Enclave Isolation"),
    (2, "t2_agenttee_hbm3_cc_gpu_attest", 120, "기밀 GPU HBM3 메모리 원격 증명", "Confidential GPU HBM3 Remote Attestation"),
    (2, "t2_agenttee_spiffe_tee_binding", 125, "SPIFFE SVID 워크로드 신원 TEE 바인딩", "Bind SPIFFE SVID to Hardware TEE Quote"),
    (2, "t2_agenttee_ocall_ecall_sanitize", 130, "엔클레이브 OCALL/ECALL 포인터 경계 살균", "Sanitize Enclave OCALL/ECALL Pointers"),
    (2, "t2_agenttee_aead_prompt_ingress", 135, "엔클레이브 인그레스 프롬프트 AEAD 복호화", "Enclave Ingress Prompt AEAD Decryption"),
    (2, "t2_agenttee_nonce_replay_window", 140, "원격 증명 챌린지 논스 재전송 차단", "Attestation Challenge Nonce Replay Window"),
    # Tier 3 (7)
    (3, "t3_agenttee_voltage_glitch_trap", 210, "전압 글리치 결함 주입 트랩 감지", "Voltage Glitch Fault Injection Detection"),
    (3, "t3_agenttee_speculative_spectre_fence", 220, "엔클레이브 내 Spectre/Meltdown LFENCE 격리", "In-Enclave Speculative Execution Fence"),
    (3, "t3_agenttee_cold_boot_dram_scramble", 230, "콜드 부트 DRAM 스크램블링 & 키 소거", "Cold-Boot DRAM Scrambling & Key Erasure"),
    (3, "t3_agenttee_nvram_monotonic_fuse", 240, "하드웨어 퓨즈 기반 단조 카운터 봉인", "Hardware Fuse Monotonic Counter Sealing"),
    (3, "t3_agenttee_multi_tenant_llc_cat", 250, "Intel CAT 기반 LLC 캐시 웨이 분할 격리", "Intel CAT LLC Cache-Way Partitioning"),
    (3, "t3_agenttee_debug_jtag_efuse_lock", 260, "프로덕션 JTAG/SWD 디버그 eFuse 영구 잠금", "Permanent JTAG/SWD eFuse Lock"),
    (3, "t3_agenttee_ra_tls_mrenclave_pin", 270, "RA-TLS 상호 인증 MRENCLAVE 고정 검증", "RA-TLS Mutual Auth MRENCLAVE Pinning"),
    # Tier 4 (7)
    (4, "t4_agenttee_pqc_4node_quorum_seal", 400, "X25519_MLKEM768 + ML-DSA-87 4노드 TEE 봉인", "4-Node PQC Hardware TEE Quorum Seal"),
    (4, "t4_agenttee_cross_tee_key_migration", 420, "TDX ↔ SEV-SNP 이기종 TEE 기밀 키 이관", "Heterogeneous TDX-to-SNP Key Migration"),
    (4, "t4_agenttee_zero_knowledge_quote_proof", 440, "가중치 비노출 영지식 TEE Quote 검증", "Zero-Knowledge Weight-Blind TEE Proof"),
    (4, "t4_agenttee_byzantine_tee_committee", 460, "비잔틴 내성 분산 TEE 증명 위원회", "Byzantine Fault-Tolerant TEE Committee"),
    (4, "t4_agenttee_formal_isolation_tla", 470, "엔클레이브 메모리 비간섭성 형식 검증", "Formal Enclave Non-Interference Proof"),
    (4, "t4_agenttee_sovereign_cc_compliance", 480, "소버린 기밀 컴퓨팅 ISMS-P/NIST 거버넌스", "Sovereign Confidential Computing Governance"),
    (4, "t4_agenttee_capstone_enclave_mesh", 500, "하드웨어 TEE 엔클레이브 격리 캡스톤", "Hardware TEE Enclave Isolation Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 보안 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTTEE_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 하드웨어 TEE 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} security control.\n\n[Challenge Identifier]\n`AGENTTEE_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the hardware TEE isolation specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agenttee` 🔐 에이전트 TEE 격리 (7) | 디버그 엔클레이브 거부 · TCB 상태 검증 · MRENCLAVE 화이트리스트 · KV-Cache HMAC · 에포크 Anti-Rollback · AES-256-XTS · 상수시간 NTT / Reject debug TEE, TCB check, MRENCLAVE whitelist, KV HMAC, epoch anti-rollback, AES-256-XTS, and constant-time NTT |",
    1: "| `agenttee` 🔐 에이전트 TEE 격리 (7) | 페이지 폴트 난독화 · SEV-SNP VMSA 봉인 · TDX Quote 검증 · RMP 스플라이싱 차단 · MSR 스머글링 방어 · 캐시 지터 · 임시 세션 키 / Page-fault obfuscation, VMSA seal, TDX quote, RMP anti-splice, MSR guard, cache jitter, and ephemeral session keys |",
    2: "| `agenttee` 🔐 에이전트 TEE 격리 (7) | KV-Cache 제로화 · DMA/IOMMU 격리 · GPU HBM3 증명 · SPIFFE TEE 바인딩 · OCALL/ECALL 살균 · AEAD 인그레스 · 논스 재전송 차단 / KV zeroization, DMA/IOMMU isolation, HBM3 attest, SPIFFE binding, OCALL sanitize, AEAD ingress, and nonce replay window |",
    3: "| `agenttee` 🔐 에이전트 TEE 격리 (7) | 전압 글리치 트랩 · Spectre LFENCE 격리 · 콜드부트 DRAM 스크램블 · 퓨즈 단조 카운터 · Intel CAT LLC 분할 · JTAG eFuse 잠금 · RA-TLS 고정 / Voltage glitch trap, Spectre fence, cold-boot scramble, fuse counter, Intel CAT LLC, JTAG eFuse lock, and RA-TLS pinning |",
    4: "| `agenttee` 🔐 에이전트 TEE 격리 (7) | PQC 4노드 TEE 봉인 · 이기종 TEE 키 이관 · 영지식 Quote 증명 · BFT TEE 위원회 · 비간섭성 형식 검증 · 소버린 기밀 거버넌스 · TEE 캡스톤 / 4-node PQC TEE seal, cross-TEE key migration, ZK quote proof, BFT TEE committee, formal non-interference, sovereign CC, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agenttee",
        icon="🔐",
        name_ko="AI 에이전트 하드웨어 TEE 엔클레이브",
        name_en="AI Agent Hardware TEE Enclave Isolation",
        desc_ko="Intel TDX/AMD SEV-SNP Quote 검증, 봉인 KV-Cache Anti-Rollback, 부채널 방어 및 X25519_MLKEM768 + ML-DSA-87 4노드 TEE 쿼럼 봉인.",
        desc_en="Intel TDX/AMD SEV-SNP quote verification, sealed KV-Cache anti-rollback, side-channel hardening, and 4-node PQC TEE quorum seal.",
        hash_salt="vibe_agenttee_2026",
        solver_const_prefix="AGENTTEE",
        prompt_marker="AGENTTEE_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentheal` 🩹 에이전트 자율 복구 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=3815,
        new_total=3850,
    )
