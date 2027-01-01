#!/usr/bin/env python3
"""Adds Track 132: agentrtc (Agent WebRTC Signaling & ICE SSRF Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentrtc_origin_allowlist", 15, "허용 WebRTC 시그널링 오리진 화이트리스트", "Allowed WebRTC Signaling Origins"),
    (0, "t0_agentrtc_fp_64hex_pin", 20, "64자 암호화 지문 핀닝 필수 검증", "64-Hex Fingerprint Pinning Check"),
    (0, "t0_agentrtc_media_enc_req", 20, "실시간 미디어 암호화 강제 활성화", "Mandatory Media Stream Encryption"),
    (0, "t0_agentrtc_global_ip_only", 25, "공인 IP 후보만 허용(사설망 차단)", "Global-Only Candidate IP Filter"),
    (0, "t0_agentrtc_tls_relay_req", 25, "암호화 릴레이 프로토콜 강제 적용", "Encrypted Relay Protocol Mandate"),
    (0, "t0_agentrtc_media_hitl_gate", 25, "화면 공유·데이터채널 HITL 게이트", "Media & DataChannel HITL Gate"),
    (0, "t0_agentrtc_loopback_8220", 25, "Lab 120 127.0.0.1:8220 루프백 격리", "Lab 120 127.0.0.1:8220 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentrtc_signal_auth_seal", 50, "시그널링 요청 서명 무결성 검증", "Signaling Request Auth-Seal"),
    (1, "t1_agentrtc_jti_min6", 55, "최소 6자 일회성 RTC·승인 JTI 검증", "Min 6-Char One-Time RTC JTI"),
    (1, "t1_agentrtc_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentrtc_port_range", 65, "릴레이 비특권 포트 범위(1024..65535)", "Unprivileged Relay Port Range"),
    (1, "t1_agentrtc_ctrl_strip", 65, "오리진·지문·승인자 제어문자 정제", "Origin & Approver Ctrl-Char Strip"),
    (1, "t1_agentrtc_kill_switch", 70, "실시간 미디어·브리지 Kill-Switch 무장", "Armed Media Bridge Kill-Switch"),
    (1, "t1_agentrtc_ring_log_1000", 70, "상한 1000건 WebRTC 감사 링 버퍼", "Bounded 1000-Event RTC Audit"),
    # Tier 2 (7)
    (2, "t2_agentrtc_imds_cand_block", 110, "클라우드 메타데이터 후보 주소 차단", "Metadata Candidate Address Block"),
    (2, "t2_agentrtc_plain_relay_deny", 115, "평문 비암호화 릴레이 프로토콜 차단", "Plaintext Relay Protocol Block"),
    (2, "t2_agentrtc_const_time", 120, "상수시간 시그널링·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentrtc_datachannel_hitl", 125, "데이터채널 명령 실행 HITL 게이트", "DataChannel Exec HITL Gate"),
    (2, "t2_agentrtc_ext_peer_hitl", 130, "외부 피어 브리지 연결 HITL 통제", "External Peer Bridge HITL Gate"),
    (2, "t2_agentrtc_sdp_attr_filter", 135, "비정상 SDP 세션 속성 주입 차단", "Malformed SDP Attribute Filter"),
    (2, "t2_agentrtc_blue_telemetry", 140, "시그널링·후보 침해 블루팀 조기 경보", "Blue Team RTC Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentrtc_merkle_32b_root", 210, "RTC 32바이트 머클 루트 무결성 봉인", "32-Byte RTC Merkle Root Seal"),
    (3, "t3_agentrtc_e2ee_insertable", 220, "종단간 삽입형 미디어 프레임 암호화", "E2EE Insertable Media Streams"),
    (3, "t3_agentrtc_ephemeral_keys", 230, "세션 종료 시 미디어 키 즉시 제로화", "Ephemeral Media Key Zeroization"),
    (3, "t3_agentrtc_turn_cred_ttl", 240, "단기 시한부 릴레이 자격증명 발급", "Short-Lived Relay Credential TTL"),
    (3, "t3_agentrtc_circuit_breaker", 250, "연속 사설망 탐침 시 서킷 브레이커", "Private Probe Circuit Breaker"),
    (3, "t3_agentrtc_tenant_sfu_iso", 260, "테넌트별 미디어 SFU 룸 격리", "Per-Tenant SFU Room Isolation"),
    (3, "t3_agentrtc_audit_forensics", 270, "불변 실시간 WebRTC 포렌식 원장", "Immutable RTC Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentrtc_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node RTC PQC Quorum Seal"),
    (4, "t4_agentrtc_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Consensus Seal"),
    (4, "t4_agentrtc_tee_sfu_mixer", 440, "기밀 TEE 미디어 SFU 믹서 격리", "Confidential TEE Media SFU Mixer"),
    (4, "t4_agentrtc_zero_trust_rtc", 460, "제로 트러스트 실시간 P2P 에이전트 메시", "Zero-Trust Real-Time P2P Mesh"),
    (4, "t4_agentrtc_formal_ip_filter", 470, "공인 IP 필터 불변성 정형 검증", "Formal Global-IP Filter Invariant"),
    (4, "t4_agentrtc_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentrtc_sovereign_cap", 500, "에이전트 실시간 시그널링 가드 캡스톤", "Agentic WebRTC Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTRTC_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 실시간 WebRTC 시그널링 지문 핀닝·후보 IP 사설망 차단·HITL Kill-Switch 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTRTC_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the real-time WebRTC signaling fingerprint pinning, candidate IP filter, and HITL kill-switch specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentrtc` 📡 실시간 시그널링 방어 (7) | 오리진 허용목록 · 64자 지문 핀닝 · 미디어 암호화 · 공인 IP 필터 · 암호화 릴레이 · 미디어 HITL · 127.0.0.1 격리 / Origin allowlist, 64-hex pinning, media encryption, global-IP filter, encrypted relay, media HITL, and 127.0.0.1 lock |",
    1: "| `agentrtc` 📡 실시간 시그널링 방어 (7) | 요청 서명 봉인 · 6자 JTI · 공백 jti 차단 · 비특권 포트 · 제어문자 정제 · 킬스위치 · 1000건 원장 / Request auth-seal, 6-char JTI, whitespace jti guard, port range, ctrl-char strip, kill-switch, and bounded log |",
    2: "| `agentrtc` 📡 실시간 시그널링 방어 (7) | 메타데이터 주소 차단 · 평문 릴레이 차단 · 상수시간 비교 · 데이터채널 HITL · 외부피어 HITL · 세션속성 필터 · 블루팀 경보 / Metadata addr block, plaintext relay block, constant-time compare, datachannel HITL, peer HITL, attr filter, and blue alert |",
    3: "| `agentrtc` 📡 실시간 시그널링 방어 (7) | 32B 머클 루트 · 종단간 프레임 암호화 · 미디어 키 제로화 · 단기 릴레이 자격 · 서킷 브레이커 · 룸 격리 · 불변 원장 / 32B Merkle root, E2EE frame stream, media key zeroize, short relay TTL, circuit breaker, room split, and immutable ledger |",
    4: "| `agentrtc` 📡 실시간 시그널링 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · 기밀 TEE 믹서 · 제로트러스트 P2P · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT consensus, TEE media mixer, zero-trust P2P, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentrtc",
        icon="📡",
        name_ko="실시간 시그널링",
        name_en="Agent WebRTC Guard",
        desc_ko="에이전트 WebRTC 시그널링 오리진·지문 핀닝, 사설망 후보 차단, HITL Kill-Switch & 5노드 PQC 쿼럼.",
        desc_en="Agent WebRTC signaling origin/fingerprint pinning, private-IP candidate block, HITL kill-switch, and 5-node PQC quorum.",
        hash_salt="vibe_agentrtc_2027",
        solver_const_prefix="AGENTRTC",
        prompt_marker="AGENTRTC_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentlsp` 🧩 IDE·언어서버 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4585,
        new_total=4620,
    )
