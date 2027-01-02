#!/usr/bin/env python3
"""Adds Track 133: agentsecret (Agent Secret Broker & Keychain Isolation Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentsecret_raw_read_deny", 15, "평문 시크릿 및 키체인 직접 읽기 차단", "Raw Secret & Keychain Read Deny"),
    (0, "t0_agentsecret_dotenv_block", 20, ".env 및 SSH 개인키 경로 접근 차단", ".env & SSH Key Path Block"),
    (0, "t0_agentsecret_jit_broker_req", 20, "JIT 시크릿 브로커 핸들 사용 강제", "JIT Secret Broker Handle Mandate"),
    (0, "t0_agentsecret_ttl_300s_cap", 25, "단기 자격증명 TTL 300초 이하 제한", "Short-Lived Credential TTL <= 300s"),
    (0, "t0_agentsecret_scope_allowlist", 25, "최소 권한 토큰 스코프 허용목록", "Least-Privilege Scope Allowlist"),
    (0, "t0_agentsecret_dlp_redact", 25, "툴 출력 API 키·개인키 DLP 레드액션", "Tool Output Secret DLP Redaction"),
    (0, "t0_agentsecret_loopback_8221", 25, "Lab 121 127.0.0.1:8221 루프백 격리", "Lab 121 127.0.0.1:8221 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentsecret_broker_hmac", 50, "브로커 요청 HMAC-SHA256 무결성 검증", "Broker Request HMAC-SHA256 Verify"),
    (1, "t1_agentsecret_jti_replay", 55, "일회성 브로커 JTI 리플레이 차단", "One-Time Broker JTI Replay Block"),
    (1, "t1_agentsecret_token_bound", 60, "DPoP/mTLS 소유 증명 토큰 바인딩", "DPoP/mTLS Proof-of-Possession Bind"),
    (1, "t1_agentsecret_wildcard_deny", 65, "와일드카드(*) 및 admin 스코프 차단", "Wildcard & Admin Scope Deny"),
    (1, "t1_agentsecret_key_pattern_scan", 65, "sk-ant/AKIA/ghp 패턴 실시간 탐지", "Secret Prefix Pattern Scanner"),
    (1, "t1_agentsecret_spiffe_mtls", 70, "브로커 업스트림 SPIFFE mTLS 강제", "Broker Upstream SPIFFE mTLS"),
    (1, "t1_agentsecret_ring_log_1000", 70, "상한 1000건 시크릿 감사 링 버퍼", "Bounded 1000-Event Secret Audit"),
    # Tier 2 (7)
    (2, "t2_agentsecret_imds_ssrf_block", 110, "169.254.169.254 메타데이터 SSRF 차단", "IMDS 169.254.169.254 SSRF Block"),
    (2, "t2_agentsecret_private_ip_deny", 115, "사설망·루프백 업스트림 프록시 차단", "Private & Loopback Proxy Block"),
    (2, "t2_agentsecret_admin_path_deny", 120, "브로커 내부 /broker/admin 경로 차단", "Internal Broker Admin Path Block"),
    (2, "t2_agentsecret_const_time", 125, "상수시간 브로커·HITL 다이제스트 비교", "Constant-Time HMAC Comparison"),
    (2, "t2_agentsecret_hitl_approval", 130, "고권한 자격증명 교환 HITL 승인 게이트", "High-Privilege Exchange HITL Gate"),
    (2, "t2_agentsecret_zeroize_mem", 135, "세션 종료 시 임시 자격증명 즉시 제로화", "Ephemeral Secret Memory Zeroize"),
    (2, "t2_agentsecret_blue_telemetry", 140, "키체인 열거·DLP 위반 블루팀 경보", "Blue Team Secret Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentsecret_landlock_vault", 210, "Landlock LSM 기반 키체인 IPC 격리", "Landlock LSM Keychain Isolation"),
    (3, "t3_agentsecret_seccomp_ptrace", 220, "Seccomp-BPF ptrace 메모리 덤프 차단", "Seccomp-BPF ptrace Dump Block"),
    (3, "t3_agentsecret_env_scrub", 230, "자식 프로세스 환경변수 시크릿 스크러빙", "Child Process Env Secret Scrub"),
    (3, "t3_agentsecret_circuit_breaker", 240, "연속 DLP 유출 시도 시 세션 즉시 차단", "DLP Leak Circuit Breaker"),
    (3, "t3_agentsecret_tenant_vault", 250, "테넌트별 시크릿 네임스페이스 격리", "Per-Tenant Vault Namespace Split"),
    (3, "t3_agentsecret_audit_hashchain", 260, "불변 SHA-256 해시 체인 감사 원장", "Immutable SHA-256 Audit Chain"),
    (3, "t3_agentsecret_kms_envelope", 270, "HSM/KMS 봉투 암호화 키 래핑", "HSM/KMS Envelope Key Wrapping"),
    # Tier 4 (7)
    (4, "t4_agentsecret_5node_pqc", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Secret PQC Quorum Seal"),
    (4, "t4_agentsecret_bft_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Consensus Seal"),
    (4, "t4_agentsecret_tee_enclave", 440, "기밀 TEE 엔클레이브 시크릿 브로커", "Confidential TEE Secret Broker"),
    (4, "t4_agentsecret_zero_trust_jit", 460, "제로 트러스트 무상태 JIT 자격증명 메시", "Zero-Trust Stateless JIT Mesh"),
    (4, "t4_agentsecret_formal_dlp", 470, "출력 DLP 레드액션 불변성 정형 검증", "Formal Output DLP Invariant"),
    (4, "t4_agentsecret_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentsecret_sovereign_cap", 500, "에이전트 시크릿 브로커 가드 캡스톤", "Agent Secret Broker Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTSECRET_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 시크릿 브로커·OS 키체인 격리·JIT 단기 토큰 및 출력 DLP 레드액션 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTSECRET_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent secret broker, OS keychain isolation, JIT short-lived token, and output DLP redaction specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentsecret` 🔐 시크릿 브로커 방어 (7) | 평문 읽기 차단 · .env/SSH 차단 · 단기발급 브로커 · TTL<=300s · 스코프 허용목록 · DLP 레드액션 · 127.0.0.1 격리 / Raw read deny, .env/SSH block, 단기발급 broker, TTL<=300s, scope allowlist, DLP redaction, and 127.0.0.1 lock |",
    1: "| `agentsecret` 🔐 시크릿 브로커 방어 (7) | 브로커 서명검증 · JTI 리플레이 · PoP-bound/mTLS 바인딩 · 와일드카드 차단 · 시크릿 패턴 스캔 · 워크로드ID mTLS · 상한선 원장 / Broker 서명검증, JTI reuse, PoP-bound/mTLS bind, wildcard deny, prefix scan, 워크로드ID mTLS, and bounded log |",
    2: "| `agentsecret` 🔐 시크릿 브로커 방어 (7) | IMDS SSRF 차단 · 사설망 차단 · 관리자 경로 차단 · 상수시간 비교 · HITL 승인 · 메모리 제로화 · 블루팀 경보 / IMDS SSRF block, private IP block, admin path deny, constant-time compare, HITL gate, memory zeroize, and blue alert |",
    3: "| `agentsecret` 🔐 시크릿 브로커 방어 (7) | Landlock 키체인 격리 · 시스코일필터 디버거 차단 · 환경변수 스크러빙 · 서킷 브레이커 · 테넌트 볼트 · 해시체인 원장 · KMS 봉투 암호화 / Landlock isolation, 시스코일필터 디버거 block, env scrub, circuit breaker, tenant vault, hash chain, and KMS envelope |",
    4: "| `agentsecret` 🔐 시크릿 브로커 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · 기밀 TEE 브로커 · 제로트러스트 단기발급 · 정형 DLP 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT consensus, TEE credential broker, zero-trust 단기발급, formal DLP, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentsecret",
        icon="🔐",
        name_ko="시크릿 브로커",
        name_en="Agent Secret Broker",
        desc_ko="AI 에이전트 OS 키체인/.env 직접 열거 차단, JIT 단기 토큰, 출력 DLP 레드액션 & 5노드 PQC 쿼럼.",
        desc_en="Agent OS keychain/.env raw read block, JIT short-lived tokens, output DLP redaction, and 5-node PQC quorum.",
        hash_salt="vibe_agentsecret_2027",
        solver_const_prefix="AGENTSECRET",
        prompt_marker="AGENTSECRET_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentrtc` 📡 실시간 시그널링 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4620,
        new_total=4655,
    )
