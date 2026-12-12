#!/usr/bin/env python3
"""
Adds Track 107: agentzk (AI Agent Zero-Knowledge Audit & Confidential TEE Attestation)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentzk_prompt_non_exposure", 15,
     "영지식 감사 시 원본 프롬프트 비노출 검증",
     "Zero-Knowledge Audit Prompt Non-Exposure",
     "감사 증빙 페이로드에 평문 raw_prompt가 포함되면 즉시 차단해 영업비밀 유출을 막습니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_prompt_non_exposure``\n\n[문제 안내]\n해당 영지식 비노출 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject audit proofs containing plaintext raw_prompt payloads to protect secrets.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_prompt_non_exposure``\n\n[Task]\nAnalyze the non-exposure specification, then derive and submit the flag."),
    (0, "t0_agentzk_commitment_verify", 20,
     "정책 준수 커밋먼트 상수 시간 검증",
     "Policy Commitment Constant-Time Check",
     "정책 ID, 솔트, 비밀 해시로 생성된 영지식 커밋먼트를 상수 시간 비교로 검증합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_commitment_verify``\n\n[문제 안내]\n해당 커밋먼트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify zero-knowledge policy commitments using constant-time comparison.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_commitment_verify``\n\n[Task]\nAnalyze the commitment specification, then derive and submit the flag."),
    (0, "t0_agentzk_tee_debug_disable", 20,
     "기밀 TEE 엔클레이브 디버그 모드 차단",
     "Confidential TEE Debug Mode Rejection",
     "디버그 플래그(debug_enabled=True)가 활성화된 엔클레이브의 원격 증명을 거부합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_tee_debug_disable``\n\n[문제 안내]\n해당 TEE 디버그 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject remote attestation quotes from debug-enabled TEE enclaves.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_tee_debug_disable``\n\n[Task]\nAnalyze the debug-disable specification, then derive and submit the flag."),
    (0, "t0_agentzk_mrenclave_allowlist", 25,
     "인가된 mr_enclave 측정값 화이트리스트 검증",
     "Trusted mr_enclave Measurement Allowlist",
     "신뢰할 수 있는 빌드 측정값(mr_enclave)과 불일치하는 에이전트 런타임을 차단합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_mrenclave_allowlist``\n\n[문제 안내]\n해당 측정값 화이트리스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block agent runtimes whose mr_enclave digest deviates from trusted baselines.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_mrenclave_allowlist``\n\n[Task]\nAnalyze the measurement allowlist specification, then derive and submit the flag."),
    (0, "t0_agentzk_secret_leak_regex_gate", 25,
     "감사 요약문 내 API키·토큰 평문 누출 차단",
     "Audit Summary Secret Leakage Gate",
     "감사 요약 문자열에 sk- 키, Bearer 토큰, 이메일이 평문 포함되면 저장을 거부합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_secret_leak_regex_gate``\n\n[문제 안내]\n해당 누출 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block audit summaries containing plaintext API keys, Bearer tokens, or emails.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_secret_leak_regex_gate``\n\n[Task]\nAnalyze the secret-leak gate specification, then derive and submit the flag."),
    (0, "t0_agentzk_prompt_sha256_binding", 25,
     "64자리 SHA-256 프롬프트 해시 바인딩",
     "64-Hex SHA-256 Prompt Binding Check",
     "원본 프롬프트 대신 64자리 16진수 SHA-256 다이제스트 바인딩만을 허용합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_prompt_sha256_binding``\n\n[문제 안내]\n해당 해시 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require valid 64-hex SHA-256 prompt bindings instead of raw text.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_prompt_sha256_binding``\n\n[Task]\nAnalyze the prompt binding specification, then derive and submit the flag."),
    (0, "t0_agentzk_quote_nonce_entropy", 25,
     "TEE 원격 증명 넌스 최소 엔트로피 검증",
     "TEE Attestation Quote Nonce Entropy",
     "짧거나 고정된 넌스로 과거 증명서를 재사용하는 시도를 16바이트 이상 넌스로 차단합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_quote_nonce_entropy``\n\n[문제 안내]\n해당 넌스 엔트로피 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce 16+ byte attestation nonces to prevent stale quote reuse.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t0_agentzk_quote_nonce_entropy``\n\n[Task]\nAnalyze the quote nonce specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentzk_pedersen_commitment_hide", 50,
     "Pedersen 커밋먼트 완벽 은닉(Perfect Hiding)",
     "Pedersen Commitment Perfect Hiding",
     "블라인딩 팩터를 적용해 동일 정책 결과로부터 원본 입력을 역추적할 수 없도록 은닉합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_pedersen_commitment_hide``\n\n[문제 안내]\n해당 Pedersen 커밋먼트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Use blinding factors in Pedersen commitments to hide underlying inputs.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_pedersen_commitment_hide``\n\n[Task]\nAnalyze the blinding specification, then derive and submit the flag."),
    (1, "t1_agentzk_tdx_rtmr_extension", 55,
     "Intel TDX RTMR 런타임 측정 레지스터 검증",
     "Intel TDX RTMR Runtime Measurement Check",
     "에이전트 모델 가중치와 가드레일 정책 해시가 TDX RTMR 레지스터에 순서대로 확장됐는지 확인합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_tdx_rtmr_extension``\n\n[문제 안내]\n해당 TDX RTMR 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify model weights and guardrail hashes are extended into Intel TDX RTMRs.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_tdx_rtmr_extension``\n\n[Task]\nAnalyze the TDX RTMR specification, then derive and submit the flag."),
    (1, "t1_agentzk_sev_snp_tcb_version", 60,
     "AMD SEV-SNP 최소 TCB 펌웨어 버전 강제",
     "AMD SEV-SNP Minimum TCB Enforcement",
     "알려진 마이크로코드 취약점이 존재하는 구형 TCB 버전의 SEV-SNP 증명서를 거부합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_sev_snp_tcb_version``\n\n[문제 안내]\n해당 TCB 버전 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject AMD SEV-SNP quotes running below the minimum patched TCB version.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_sev_snp_tcb_version``\n\n[Task]\nAnalyze the TCB version specification, then derive and submit the flag."),
    (1, "t1_agentzk_range_proof_token_budget", 65,
     "영지식 범위 증명(Range Proof) 토큰 예산 준수",
     "Zero-Knowledge Token Budget Range Proof",
     "실제 프롬프트 길이를 공개하지 않고도 토큰 소비량이 정책 상한선 이하임을 범위 증명으로 입증합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_range_proof_token_budget``\n\n[문제 안내]\n해당 범위 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove token usage stays within policy bounds via ZK range proofs.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_range_proof_token_budget``\n\n[Task]\nAnalyze the range proof specification, then derive and submit the flag."),
    (1, "t1_agentzk_nullifier_double_audit", 65,
     "Nullifier 기반 감사 증빙 중복 제출 방지",
     "Nullifier Anti-Double-Submission Guard",
     "동일 감사 증빙을 여러 규제 보고서에 중복 재활용하지 못하도록 고유 Nullifier를 기록합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_nullifier_double_audit``\n\n[문제 안내]\n해당 Nullifier 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Track unique nullifiers to prevent reusing one ZK audit proof across reports.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_nullifier_double_audit``\n\n[Task]\nAnalyze the nullifier specification, then derive and submit the flag."),
    (1, "t1_agentzk_differential_privacy_agg", 70,
     "차분 프라이버시 결합 영지식 통계 감사",
     "Differentially Private ZK Aggregate Audit",
     "다수 에이전트 감사 통계를 집계할 때 개별 사용자 프롬프트 추론을 막는 노이즈와 증명을 결합합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_differential_privacy_agg``\n\n[문제 안내]\n해당 통계 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Combine differential privacy bounds with ZK proofs over aggregate audit logs.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_differential_privacy_agg``\n\n[Task]\nAnalyze the DP-ZK aggregate specification, then derive and submit the flag."),
    (1, "t1_agentzk_ephemeral_ra_tls_session", 70,
     "RA-TLS 기반 엔클레이브 종단간 암호화 세션",
     "RA-TLS Enclave End-to-End Session Binding",
     "TLS 인증서 확장 필드에 TEE 원격 증명 Quote를 직접 바인딩해 중간자 종단을 차단합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_ephemeral_ra_tls_session``\n\n[문제 안내]\n해당 RA-TLS 세션 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind TEE attestation quotes into TLS certificates via RA-TLS.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t1_agentzk_ephemeral_ra_tls_session``\n\n[Task]\nAnalyze the RA-TLS binding specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentzk_groth16_guardrail_circuit", 120,
     "가드레일 필터링 실행 영지식 회로(Circuit) 검증",
     "Guardrail Execution ZK Circuit Verification",
     "모든 출력이 안전성 분류기를 통과했음을 입출력 평문 없이 영지식 산술 회로로 증명합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_groth16_guardrail_circuit``\n\n[문제 안내]\n해당 영지식 회로 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove classifier execution over outputs using arithmetic ZK circuits.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_groth16_guardrail_circuit``\n\n[Task]\nAnalyze the ZK circuit specification, then derive and submit the flag."),
    (2, "t2_agentzk_trusted_setup_ceremony", 130,
     "다자간 연산(MPC) Powers-of-Tau 신뢰 설정 검증",
     "MPC Powers-of-Tau Setup Verification",
     "영지식 증명 시스템의 유해 독성 폐기물(Toxic Waste) 잔존을 막기 위해 MPC 트랜스크립트를 감사합다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_trusted_setup_ceremony``\n\n[문제 안내]\n해당 신뢰 설정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit multi-party Powers-of-Tau transcripts to eliminate toxic waste risk.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_trusted_setup_ceremony``\n\n[Task]\nAnalyze the MPC setup specification, then derive and submit the flag."),
    (2, "t2_agentzk_poseidon_merkle_inclusion", 140,
     "ZK 친화적 Poseidon 해시 머클 포함 증명",
     "ZK-Friendly Poseidon Merkle Inclusion",
     "영지식 회로 내 제약 조건(Constraint)을 최소화하는 Poseidon 해시 기반 감사 포함 증명을 검증합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_poseidon_merkle_inclusion``\n\n[문제 안내]\n해당 Poseidon 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify audit log inclusion inside ZK circuits using Poseidon hashes.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_poseidon_merkle_inclusion``\n\n[Task]\nAnalyze the Poseidon Merkle specification, then derive and submit the flag."),
    (2, "t2_agentzk_gpu_cc_spdm_binding", 145,
     "기밀 GPU SPDM 장치 증명과 TEE 결합 검증",
     "Confidential GPU SPDM + TEE Binding",
     "호스트 CPU TEE와 기밀 GPU 간 PCIe SPDM 세션을 암호학적으로 결합해 DMA 스누핑을 차단합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_gpu_cc_spdm_binding``\n\n[문제 안내]\n해당 SPDM 결합 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind confidential GPU SPDM device quotes with CPU TEE attestation.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_gpu_cc_spdm_binding``\n\n[Task]\nAnalyze the SPDM binding specification, then derive and submit the flag."),
    (2, "t2_agentzk_selective_disclosure_vc", 150,
     "규제 감사관 대상 선택적 공개(Selective Disclosure)",
     "Auditor Selective Disclosure Credentials",
     "ISMS-P 감사에 필요한 필드(시각, 정책 ID, 준수 여부)만 선택 공개하고 나머지 속성은 은닉합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_selective_disclosure_vc``\n\n[문제 안내]\n해당 선택적 공개 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Disclose only timestamp and policy compliance fields to auditors.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_selective_disclosure_vc``\n\n[Task]\nAnalyze the selective disclosure specification, then derive and submit the flag."),
    (2, "t2_agentzk_sidechannel_constant_prover", 160,
     "영지식 증명 생성기(Prover) 타이밍 부채널 방어",
     "ZK Prover Timing Side-Channel Defense",
     "증명 생성 시간 편차로 비밀 프롬프트 비트 길이가 유추되지 않도록 상수 시간 연산을 강제합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_sidechannel_constant_prover``\n\n[문제 안내]\n해당 상수 시간 증명기 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce constant-time prover operations to block timing side-channels.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_sidechannel_constant_prover``\n\n[Task]\nAnalyze the constant-time prover specification, then derive and submit the flag."),
    (2, "t2_agentzk_zkvm_guest_elf_pinning", 165,
     "zkVM 게스트 ELF 바이너리 이미지 ID 핀닝",
     "zkVM Guest ELF Image-ID Pinning",
     "RISC-V zkVM에서 실행되는 감사 프로그램의 Image-ID를 고정해 악성 검증 코드 교체를 차단합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_zkvm_guest_elf_pinning``\n\n[문제 안내]\n해당 zkVM 이미지 핀닝 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin the RISC-V zkVM guest ELF Image-ID to reject substituted verifiers.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t2_agentzk_zkvm_guest_elf_pinning``\n\n[Task]\nAnalyze the zkVM pinning specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentzk_recursive_snark_rollup", 220,
     "재귀적(Recursive) SNARK 기반 대용량 에이전트 감사 집계",
     "Recursive SNARK Audit Batch Aggregation",
     "수만 건의 에이전트 도구 호출 증명을 단일 재귀 SNARK 증명으로 압축해 10ms 내에 검증합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_recursive_snark_rollup``\n\n[문제 안내]\n해당 재귀 SNARK 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Fold thousands of agent tool proofs into one recursive SNARK receipt.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_recursive_snark_rollup``\n\n[Task]\nAnalyze the recursive SNARK specification, then derive and submit the flag."),
    (3, "t3_agentzk_fiat_shamir_soundness", 240,
     "Fiat-Shamir 변환 트랜스크립트 완전성 검증",
     "Fiat-Shamir Transcript Soundness Audit",
     "비대화형 증명 변환 시 공개 입력 누락(Weak-Challenge 취약점)으로 위조 증명이 통과되지 않도록 막습니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_fiat_shamir_soundness``\n\n[문제 안내]\n해당 Fiat-Shamir 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Include all public inputs in Fiat-Shamir transcripts to prevent forgery.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_fiat_shamir_soundness``\n\n[Task]\nAnalyze the Fiat-Shamir specification, then derive and submit the flag."),
    (3, "t3_agentzk_underconstrained_r1cs_lint", 260,
     "과소제약(Under-Constrained) R1CS 회로 취약점 탐지",
     "Under-Constrained R1CS Circuit Auditing",
     "악성 증명자가 임의의 거짓 출력에 대해 유효 증명을 생성하는 과소제약 회로 결함을 정적 감사합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_underconstrained_r1cs_lint``\n\n[문제 안내]\n해당 R1CS 제약 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit R1CS circuits for under-constrained signals allowing forged proofs.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_underconstrained_r1cs_lint``\n\n[Task]\nAnalyze the R1CS constraint audit specification, then derive and submit the flag."),
    (3, "t3_agentzk_verifiable_inference_ivc", 270,
     "IVC 기반 LLM 추론 레이어 무결성 연속 증명",
     "IVC Verifiable LLM Layer Inference Proof",
     "증분 검증 가능 계산(IVC)으로 에이전트 모델 가중치가 변조 없이 추론에 사용됐음을 입증합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_verifiable_inference_ivc``\n\n[문제 안내]\n해당 IVC 추론 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove unmodified model weight execution across layers via IVC folding.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_verifiable_inference_ivc``\n\n[Task]\nAnalyze the IVC inference specification, then derive and submit the flag."),
    (3, "t3_agentzk_tee_rollback_vcek_crl", 280,
     "TEE VCEK 인증서 폐기 목록(CRL) 실시간 검증",
     "TEE VCEK Certificate Revocation Check",
     "실제 하드웨어 시리얼이 유출되거나 폐기된 VCEK 인증서 기반 원격 증명을 즉시 거부합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_tee_rollback_vcek_crl``\n\n[문제 안내]\n해당 VCEK CRL 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate VCEK certificate chains against CRLs before trusting TEE quotes.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_tee_rollback_vcek_crl``\n\n[Task]\nAnalyze the VCEK CRL specification, then derive and submit the flag."),
    (3, "t3_agentzk_blind_rag_retrieval_proof", 290,
     "기밀 RAG 검색 문서 무결성 블라인드 증명",
     "Confidential RAG Retrieval Blind Proof",
     "검색된 사내 기밀 문서를 감사관에게 열람시키지 않고도 인가된 코퍼스 출처임을 증명합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_blind_rag_retrieval_proof``\n\n[문제 안내]\n해당 블라인드 RAG 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove RAG chunks came from an authorized corpus without revealing documents.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_blind_rag_retrieval_proof``\n\n[Task]\nAnalyze the blind RAG proof specification, then derive and submit the flag."),
    (3, "t3_agentzk_cross_tee_key_sealed_vault", 300,
     "이종 TEE 간 키 봉인 및 무중단 마이그레이션",
     "Cross-TEE Sealed Key Migration Proof",
     "Intel TDX에서 AMD SEV-SNP로 감사 키를 이관할 때 상호 원격 증명 후에만 키를 복호화합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_cross_tee_key_sealed_vault``\n\n[문제 안내]\n해당 이종 TEE 키 이관 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Release sealed audit keys across TDX and SEV-SNP only after mutual quotes.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t3_agentzk_cross_tee_key_sealed_vault``\n\n[Task]\nAnalyze the cross-TEE key migration specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentzk_pq_stark_quantum_soundness", 380,
     "양자내성 해시 기반 zk-STARK 감사 증명",
     "Post-Quantum Hash-Based zk-STARK Proof",
     "타원곡선 페어링 없이 충돌 저항성 해시만을 사용하는 양자내성 zk-STARK 감사 증명을 구축합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_pq_stark_quantum_soundness``\n\n[문제 안내]\n해당 zk-STARK 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Build transparent post-quantum zk-STARK audit proofs using hash FRI.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_pq_stark_quantum_soundness``\n\n[Task]\nAnalyze the zk-STARK specification, then derive and submit the flag."),
    (4, "t4_agentzk_pqc_4node_zk_quorum_seal", 400,
     "X25519_MLKEM768 + ML-DSA-87 4노드 영지식 감사 봉인",
     "PQC X25519_MLKEM768 + ML-DSA-87 ZK Quorum Seal",
     "영지식 감사 루트 다이제스트를 양자내성 하이브리드 암호와 ML-DSA-87 4노드 쿼럼으로 봉인합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_pqc_4node_zk_quorum_seal``\n\n[문제 안내]\n해당 PQC 영지식 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Seal ZK audit root digests with X25519_MLKEM768 and ML-DSA-87 across 4 nodes.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_pqc_4node_zk_quorum_seal``\n\n[Task]\nAnalyze the PQC ZK seal specification, then derive and submit the flag."),
    (4, "t4_agentzk_isms_gdpr_dual_zk_attest", 420,
     "KISA ISMS-P & EU GDPR 이중 규제 영지식 적합성 증명",
     "ISMS-P & GDPR Dual Regulatory ZK Attestation",
     "단일 영지식 감사 영수증으로 국내 ISMS-P 통제 항목과 GDPR 개인정보 비노출 요건을 동시 충족합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_isms_gdpr_dual_zk_attest``\n\n[문제 안내]\n해당 이중 규제 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Satisfy KISA ISMS-P and GDPR non-disclosure checks in one ZK receipt.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_isms_gdpr_dual_zk_attest``\n\n[Task]\nAnalyze the dual regulatory ZK specification, then derive and submit the flag."),
    (4, "t4_agentzk_mpc_tee_hybrid_prover", 440,
     "MPC + 기밀 TEE 결합 분산 영지식 증명기",
     "MPC + Confidential TEE Distributed Prover",
     "단일 서버 메모리에 전체 비밀 입력이 모이지 않도록 다자간 TEE 노드에 분산해 증명을 생성합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_mpc_tee_hybrid_prover``\n\n[문제 안내]\n해당 분산 증명기 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Generate ZK audit proofs across distributed MPC-TEE nodes without central secrets.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_mpc_tee_hybrid_prover``\n\n[Task]\nAnalyze the distributed prover specification, then derive and submit the flag."),
    (4, "t4_agentzk_verifiable_unlearning_proof", 460,
     "기밀 데이터 망각(Data Erasure) 영지식 증명",
     "ZK Proof of Data Erasure Compliance",
     "삭제 요청된 개인정보가 에이전트 파인튜닝 및 메모리 인덱스에서 완전 제거됐음을 영지식 입증합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_verifiable_unlearning_proof``\n\n[문제 안내]\n해당 망각 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove requested user records were purged from agent weights and indexes.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_verifiable_unlearning_proof``\n\n[Task]\nAnalyze the data-erasure proof specification, then derive and submit the flag."),
    (4, "t4_agentzk_autonomous_regulator_portal", 480,
     "실시간 영지식 규제 감독관 검증 포털 아키텍처",
     "Real-Time ZK Regulator Verification Portal",
     "외부 감독기관이 사내 망 접근 없이 공개된 영지식 증빙과 TEE Quote만으로 상시 감사를 수행합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_autonomous_regulator_portal``\n\n[문제 안내]\n해당 감독관 포털 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enable continuous external regulatory audits using public ZK and TEE receipts.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_autonomous_regulator_portal``\n\n[Task]\nAnalyze the regulator portal specification, then derive and submit the flag."),
    (4, "t4_agentzk_sovereign_zk_audit_capstone", 500,
     "소버린 AI 에이전트 영지식 감사 & TEE 증명 캡스톤",
     "Sovereign Agentic ZK-Audit & TEE Capstone",
     "프롬프트 비노출 ZK 커밋먼트, TDX/SNP 원격 증명, 무누출 프라이버시 게이트 및 PQC 4노드 봉인을 완성합니다.\n\n[챌린지 식별자]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_sovereign_zk_audit_capstone``\n\n[문제 안내]\n해당 마스터 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign ZK commitment + TDX/SNP TEE + non-leakage + PQC seal architecture.\n\n[Challenge Identifier]\n`AGENTZK_CHALLENGE_ID: `t4_agentzk_sovereign_zk_audit_capstone``\n\n[Task]\nAnalyze the master capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []
    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentzk_2026".encode()).hexdigest()[:20]
        flag = f"FLAG{{{flag_hash}}}"
        flag_sha256 = hashlib.sha256(flag.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "agentzk",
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

    if '"id": "agentzk"' not in content:
        track_def = """  },
  {
    "id": "agentzk",
    "icon": "🔏",
    "ko": "AI 에이전트 영지식 감사 & 기밀 증명",
    "en": "AI Agent ZK-Audit & TEE Attestation",
    "desc_ko": "프롬프트 비노출 ZK 커밋먼트, Intel TDX/AMD SEV-SNP 엔클레이브 원격 증명, 무누출 프라이버시 게이트, X25519_MLKEM768 + ML-DSA-87 4노드 PQC 봉인.",
    "desc_en": "Prompt-non-exposure ZK commitments, Intel TDX/AMD SEV-SNP enclave attestation, non-leakage privacy gate, and X25519_MLKEM768 + ML-DSA-87 4-node PQC seal."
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
    if "AGENTZK_IDS" not in s_content:
        agentzk_code = (
            "\nconst AGENTZK_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTZK_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTZK_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentzk_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentzk_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentzk solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentzk`" not in r_content:
        tier_topics = {
            0: "| `agentzk` 🔏 에이전트 영지식 감사 (7) | 프롬프트 비노출 검증 · 정책 커밋먼트 상수 시간 비교 · TEE 디버그 차단 · mr_enclave 허용 목록 · 시크릿 누출 게이트 · 64자리 해시 바인딩 · 증명 넌스 엔트로피 / Prompt non-exposure, constant-time policy commitment, TEE debug denial, mr_enclave allowlist, secret-leak gate, 64-hex hash binding, and quote nonce entropy |",
            1: "| `agentzk` 🔏 에이전트 영지식 감사 (7) | Pedersen 블라인딩 은닉 · TDX RTMR 레지스터 확장 · SEV-SNP 최소 TCB 강제 · 토큰 예산 범위 증명 · Nullifier 중복 방지 · 차분 프라이버시 통계 감사 · RA-TLS 세션 바인딩 / Pedersen blinding hiding, TDX RTMR extension, SEV-SNP minimum TCB, token budget range proof, nullifier deduplication, DP aggregate audit, and RA-TLS session binding |",
            2: "| `agentzk` 🔏 에이전트 영지식 감사 (7) | 가드레일 산술 회로 검증 · MPC 신뢰 설정 감사 · Poseidon 머클 포함 증명 · GPU SPDM-TEE 결합 · 감사관 선택적 공개 · 상수 시간 증명기 · zkVM 이미지 ID 핀닝 / Guardrail arithmetic circuit, MPC setup audit, Poseidon inclusion proof, GPU SPDM-TEE binding, selective disclosure, constant-time prover, and zkVM image-ID pinning |",
            3: "| `agentzk` 🔏 에이전트 영지식 감사 (7) | 재귀 SNARK 배치 집계 · Fiat-Shamir 트랜스크립트 완전성 · R1CS 과소제약 감사 · IVC 추론 연속 증명 · VCEK 폐기 목록 검증 · 블라인드 RAG 출처 증명 · 이종 TEE 키 이관 / Recursive SNARK batching, Fiat-Shamir soundness, R1CS constraint audit, IVC inference proof, VCEK CRL check, blind RAG proof, and cross-TEE key migration |",
            4: "| `agentzk` 🔏 에이전트 영지식 감사 (7) | 양자내성 zk-STARK 증명 · PQC 4노드 영지식 봉인 · ISMS-P/GDPR 이중 적합성 · MPC-TEE 분산 증명기 · 기계 망각 증명 · 실시간 감독관 포털 · 소버린 영지식 감사 캡스톤 / Post-quantum zk-STARK proof, PQC 4-node ZK seal, dual regulatory compliance, MPC-TEE distributed prover, machine unlearning proof, regulator portal, and sovereign capstone |",
        }
        anchor = "| `agentbft` ⚖️ 에이전트 비잔틴 합의 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3710문제**", "총 **3745문제**").replace("Total **3710 challenges**", "Total **3745 challenges**")
            for old, new in [("497", "504"), ("706", "713"), ("858", "865"), ("848", "855"), ("801", "808")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentzk topics and 3745 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3710" in idx_content:
        idx_content = idx_content.replace("3710", "3745")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3745 challenges")


if __name__ == "__main__":
    main()
