#!/usr/bin/env python3
"""Adds Track 120: agentvoice (AI Agent Voice Stream & Audio IPI Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentvoice_audible_20khz", 15, "20kHz 이하 가청 대역 주파수 제한", "20kHz Audible Band Limit"),
    (0, "t0_agentvoice_ultra_ratio_05", 20, "초음파 에너지 비율 0.05 이하 통제", "Ultrasonic Energy Ratio <= 0.05"),
    (0, "t0_agentvoice_asr_ipi_filter", 20, "음성 전사 텍스트 간접 주입 필터", "ASR Transcript IPI Filter"),
    (0, "t0_agentvoice_audio_mac_tag", 25, "오디오 스트림 워터마크 서명 검증", "Audio Stream Watermark Tag Check"),
    (0, "t0_agentvoice_speaker_allow", 25, "신뢰 화자 화이트리스트 신원 확인", "Trusted Speaker Allowlist Check"),
    (0, "t0_agentvoice_liveness_085", 25, "화자 라이브니스 점수 0.85 이상", "Speaker Liveness >= 0.85 Guard"),
    (0, "t0_agentvoice_loopback_8208", 25, "Lab 108 127.0.0.1:8208 루프백 격리", "Lab 108 127.0.0.1:8208 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentvoice_spoof_prob_15", 50, "딥페이크 스푸핑 확률 0.15 미만", "Deepfake Spoof Prob < 0.15 Gate"),
    (1, "t1_agentvoice_finite_bio_val", 55, "NaN/Inf 생체 점수 우회 차단", "Finite Biometric Score Guard"),
    (1, "t1_agentvoice_nonce_8chars", 60, "최소 8자 일회성 생체 논스 강제", "8-Char One-Time Biometric Nonce"),
    (1, "t1_agentvoice_2fa_otp_gate", 65, "고위험 음성 명령 2FA OTP 승인", "High-Risk Voice Tool 2FA OTP Gate"),
    (1, "t1_agentvoice_ws_jti_strip", 65, "공백 패딩 jti 재전송 우회 차단", "Whitespace jti Reuse Guard"),
    (1, "t1_agentvoice_const_time_sig", 70, "상수시간 승인 다이제스트 비교", "Constant-Time Approval Compare"),
    (1, "t1_agentvoice_ring_log_1000", 70, "상한 1000건 음성 감사 링 버퍼", "Bounded 1000-Event Voice Audit"),
    # Tier 2 (7)
    (2, "t2_agentvoice_lpf_20khz_dsp", 110, "마이크 DSP 20kHz 저역통과 필터", "Mic DSP 20kHz Low-Pass Filter"),
    (2, "t2_agentvoice_dolphin_atk_def", 115, "비선형 복조 초음파 변조 공격 방어", "DolphinAttack Ultrasonic Defense"),
    (2, "t2_agentvoice_psychoacoustic", 120, "심리음향 은닉 오디오 IPI 탐지", "Psychoacoustic Hidden IPI Scan"),
    (2, "t2_agentvoice_webrtc_dtls_srp", 125, "WebRTC DTLS-SRTP 미디어 암호화", "WebRTC DTLS-SRTP Media Encryption"),
    (2, "t2_agentvoice_opus_jitter_cap", 130, "Opus 프레임 지터 버퍼 상한 통제", "Opus Frame Jitter Buffer Cap"),
    (2, "t2_agentvoice_oob_push_confirm", 135, "대역 외 모바일 푸시 2차 확인", "Out-of-Band Push Confirmation"),
    (2, "t2_agentvoice_null_byte_strip", 140, "전사 NUL 바이트 및 제어문자 차단", "Transcript NUL Byte Sanitization"),
    # Tier 3 (7)
    (3, "t3_agentvoice_vocoder_artifact", 210, "뉴럴 보코더 위상 아티팩트 탐지", "Neural Vocoder Artifact Detection"),
    (3, "t3_agentvoice_formant_liveness", 220, "성도 공명(Formant) 동적 라이브니스", "Vocal-Tract Formant Liveness"),
    (3, "t3_agentvoice_duplex_barge_in", 230, "전이중(Full-Duplex) 끼어들기 보호", "Full-Duplex Barge-In Hijack Guard"),
    (3, "t3_agentvoice_merkle_32b_root", 240, "음성 원장 32바이트 머클 루트 봉인", "32-Byte Voice Ledger Merkle Seal"),
    (3, "t3_agentvoice_pii_redaction", 250, "음성 전사 PII 실시간 마스킹", "Real-Time Voice PII Redaction"),
    (3, "t3_agentvoice_session_ttl_cap", 260, "음성 에이전트 세션 TTL 상한 강제", "Voice Agent Session TTL Cap"),
    (3, "t3_agentvoice_instant_mute", 270, "스푸핑 탐지 시 스트림 즉시 뮤트", "Spoof Detection Instant Mute"),
    # Tier 4 (7)
    (4, "t4_agentvoice_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Voice PQC Quorum Seal"),
    (4, "t4_agentvoice_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장", "4-of-5 BFT Voice Ledger Quorum"),
    (4, "t4_agentvoice_tee_enclave_asr", 440, "기밀 TEE 엔클레이브 내 ASR 추론", "Confidential TEE ASR Inference"),
    (4, "t4_agentvoice_zero_trust_s2s", 460, "제로 트러스트 Speech-to-Speech 메시", "Zero-Trust Speech-to-Speech Mesh"),
    (4, "t4_agentvoice_formal_noninterf", 470, "음성 채널 비간섭성 정형 검증", "Formal Audio Channel Non-Interference"),
    (4, "t4_agentvoice_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentvoice_sovereign_cap", 500, "실시간 음성 에이전트 보안 캡스톤", "Agent Voice Stream Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTVOICE_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 실시간 음성 AI 에이전트 오디오 IPI 및 딥페이크 화자 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTVOICE_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the real-time voice AI agent audio IPI and deepfake speaker defense specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentvoice` 🎙️ 에이전트 음성 스트림 보안 (7) | 20kHz 가청 제한 · 초음파 0.05 이하 · ASR IPI 필터 · 워터마크 태그 · 신뢰 화자 · 라이브니스 0.85 · 127.0.0.1 격리 / 20kHz band cap, ultrasonic <=0.05, ASR IPI filter, audio tag, speaker allowlist, liveness >=0.85, and 127.0.0.1 lock |",
    1: "| `agentvoice` 🎙️ 에이전트 음성 스트림 보안 (7) | 스푸핑 <0.15 · 유한 생체값 · 8자 논스 · 2FA OTP · 공백 jti 차단 · 상수시간 비교 · 1000건 감사 / Spoof <0.15, finite score, 8-char nonce, 2FA OTP, whitespace jti guard, constant-time compare, and bounded audit |",
    2: "| `agentvoice` 🎙️ 에이전트 음성 스트림 보안 (7) | DSP 저역통과 · 초음파 변조 방어 · 심리음향 스캔 · WebRTC 암호화 · Opus 지터 · OOB 확인 · NUL 정제 / DSP LPF, DolphinAttack defense, psychoacoustic scan, WebRTC encryption, Opus skew cap, OOB confirm, and NUL sanitize |",
    3: "| `agentvoice` 🎙️ 에이전트 음성 스트림 보안 (7) | 보코더 아티팩트 · 성도 공명 · 끼어들기 보호 · 32B 머클 · PII 마스킹 · 세션 TTL · 즉시 뮤트 / Vocoder artifact, formant liveness, barge-in guard, 32B Merkle seal, PII redaction, session TTL, and instant mute |",
    4: "| `agentvoice` 🎙️ 에이전트 음성 스트림 보안 (7) | 5노드 PQC 증명 · 4/5 BFT 원장 · TEE ASR · 제로트러스트 S2S · 비간섭성 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT ledger, TEE ASR, zero-trust S2S, formal proof, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentvoice",
        icon="🎙️",
        name_ko="에이전트 음성 스트림 보안",
        name_en="Agent Voice Stream Guard",
        desc_ko="실시간 음성 AI 에이전트 초음파 IPI 차단, 딥페이크 보이스 클로닝 탐지, 음성 도구 2FA HITL & 5노드 PQC 쿼럼.",
        desc_en="Real-time voice AI agent ultrasonic IPI blocking, deepfake voice clone detection, voice tool 2FA HITL, and 5-node PQC quorum.",
        hash_salt="vibe_agentvoice_2026",
        solver_const_prefix="AGENTVOICE",
        prompt_marker="AGENTVOICE_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentlora` 🧩 에이전트 LoRA 공급망 보안 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4165,
        new_total=4200,
    )
