#!/usr/bin/env python3
"""Adds Track 134: agentclip (Agent Clipboard & File-Drop Boundary Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentclip_plaintext_only", 15, "클립보드 평문 전용 모드 강제", "Clipboard Plain-Text Only Mandate"),
    (0, "t0_agentclip_rich_mime_deny", 20, "리치 마크업 클립보드 형식 차단", "Rich Markup Clipboard Format Deny"),
    (0, "t0_agentclip_ttl_60s_cap", 20, "클립보드 버퍼 TTL 60초 이하 제한", "Clipboard Buffer TTL <= 60s Cap"),
    (0, "t0_agentclip_symlink_deny", 25, "드롭 파일 심볼릭 링크 차단", "File-Drop Symbolic Link Block"),
    (0, "t0_agentclip_traversal_deny", 25, "상위 경로 순회 및 절대경로 차단", "Path Traversal & Abs Path Block"),
    (0, "t0_agentclip_ext_allowlist", 25, "안전한 드롭 파일 확장자 허용목록", "Safe File-Drop Extension Allowlist"),
    (0, "t0_agentclip_loopback_8222", 25, "Lab 122 127.0.0.1:8222 루프백 격리", "Lab 122 127.0.0.1:8222 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentclip_ipi_regex_block", 50, "숨겨진 클립보드 지시어 패턴 차단", "Hidden Clipboard Instruction Block"),
    (1, "t1_agentclip_auth_tag_verify", 55, "클립보드 요청 서명 무결성 검증", "Clipboard Request Auth-Tag Verify"),
    (1, "t1_agentclip_jti_reuse_block", 60, "일회성 클립보드 토큰 재사용 차단", "One-Time Clipboard Token Reuse Block"),
    (1, "t1_agentclip_magic_byte_check", 65, "드롭 파일 매직 바이트 일치 검증", "File-Drop Magic-Byte Verification"),
    (1, "t1_agentclip_size_10mb_cap", 65, "드롭 파일 크기 10MB 상한 제한", "File-Drop 10MB Size Limit"),
    (1, "t1_agentclip_attr_strip_req", 70, "드롭 파일 부가 속성 완전 제거", "File-Drop Metadata Strip Mandate"),
    (1, "t1_agentclip_ring_log_cap", 70, "상한 제한 경계 감사 링 버퍼", "Bounded Boundary Audit Ring Log"),
    # Tier 2 (7)
    (2, "t2_agentclip_hidden_css_strip", 110, "비표시 스타일 은닉 프롬프트 차단", "Hidden Style Prompt Injection Block"),
    (2, "t2_agentclip_script_tag_deny", 115, "스크립트 태그 포함 페이로드 차단", "Script Tag Payload Block"),
    (2, "t2_agentclip_backslash_deny", 120, "역슬래시 혼용 경로 우회 차단", "Backslash Path Bypass Block"),
    (2, "t2_agentclip_const_time_cmp", 125, "상수시간 경계 서명 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentclip_hitl_drop_gate", 130, "경계 파일 전송 HITL 승인 게이트", "Boundary Transfer HITL Gate"),
    (2, "t2_agentclip_zeroize_clip", 135, "만료 클립보드 메모리 즉시 제로화", "Expired Clipboard Memory Zeroize"),
    (2, "t2_agentclip_blue_alert", 140, "경계 IPI·탈출 시도 블루팀 경보", "Blue Team Boundary Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentclip_landlock_drop", 210, "Landlock LSM 드롭 디렉터리 격리", "Landlock LSM Drop Dir Isolation"),
    (3, "t3_agentclip_no_follow_open", 220, "O_NOFOLLOW 커널 심볼릭 역참조 차단", "O_NOFOLLOW Kernel Link Block"),
    (3, "t3_agentclip_image_reencode", 230, "이미지 재인코딩으로 부가 청크 제거", "Image Re-Encoding Chunk Scrub"),
    (3, "t3_agentclip_circuit_breaker", 240, "연속 경계 위반 시 전송 서킷 브레이커", "Boundary Violation Circuit Breaker"),
    (3, "t3_agentclip_tenant_inbox", 250, "테넌트별 드롭 인박스 네임스페이스", "Per-Tenant Drop Inbox Namespace"),
    (3, "t3_agentclip_hash_chain_log", 260, "불변 해시 체인 경계 감사 원장", "Immutable Hash-Chain Boundary Log"),
    (3, "t3_agentclip_sandbox_mount", 270, "읽기전용 noexec 드롭 마운트 격리", "Read-Only noexec Drop Mount"),
    # Tier 4 (7)
    (4, "t4_agentclip_5node_pqc", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Boundary PQC Quorum Seal"),
    (4, "t4_agentclip_bft_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Consensus Seal"),
    (4, "t4_agentclip_tee_sanitizer", 440, "기밀 TEE 경계 살균 프록시 격리", "Confidential TEE Sanitizer Proxy"),
    (4, "t4_agentclip_zero_trust_io", 460, "제로 트러스트 호스트↔에이전트 I/O", "Zero-Trust Host-Agent I/O Mesh"),
    (4, "t4_agentclip_formal_path", 470, "경로 탈출 불변성 정형 검증", "Formal Path-Escape Invariant"),
    (4, "t4_agentclip_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentclip_sovereign_cap", 500, "에이전트 클립보드·드롭 가드 캡스톤", "Agent Clipboard & Drop Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTCLIP_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 클립보드 평문 강제·파일 드롭 경로 격리·부가 속성 제거 및 HITL 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTCLIP_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent clipboard plain-text enforcement, file-drop path confinement, attribute scrubbing, and HITL control specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentclip` 📋 클립보드·드롭 방어 (7) | 평문 전환 강제 · 리치형식 차단 · 60초 만료 · 연결파일 차단 · 경로순회 차단 · 확장자 허용목록 · 127.0.0.1 격리 / Plain-text mandate, rich-format deny, 60s expiry, link-file block, path-escape deny, ext allowlist, and 127.0.0.1 lock |",
    1: "| `agentclip` 📋 클립보드·드롭 방어 (7) | 은닉 지시어 차단 · 서명 무결성 · 토큰 재사용 차단 · 매직바이트 검증 · 10MB 상한 · 부가속성 제거 · 유한 원장 / Hidden prompt block, auth-tag check, token reuse block, magic-byte check, 10MB cap, attr strip, and bounded log |",
    2: "| `agentclip` 📋 클립보드·드롭 방어 (7) | 비표시 스타일 차단 · 스크립트 차단 · 역슬래시 차단 · 상수시간 비교 · HITL 승인 · 메모리 제로화 · 블루팀 경보 / Hidden style block, script deny, backslash deny, constant-time compare, HITL gate, zeroize, and blue alert |",
    3: "| `agentclip` 📋 클립보드·드롭 방어 (7) | Landlock 격리 · 커널 역참조 차단 · 이미지 재인코딩 · 서킷 브레이커 · 테넌트 인박스 · 해시체인 원장 · noexec 마운트 / Landlock split, O_NOFOLLOW block, image scrub, circuit breaker, tenant inbox, hash chain, and noexec mount |",
    4: "| `agentclip` 📋 클립보드·드롭 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · 기밀 TEE 프록시 · 제로트러스트 I/O · 정형 경로검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT consensus, TEE sanitizer, zero-trust I/O, formal path, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentclip",
        icon="📋",
        name_ko="클립보드·드롭",
        name_en="Agent Clipboard Guard",
        desc_ko="호스트↔에이전트 클립보드 평문 살균, 파일 드롭 심볼릭 탈출 차단, 메타데이터 제거 & 5노드 PQC 쿼럼.",
        desc_en="Host-agent clipboard plain-text sanitization, file-drop link/path confinement, metadata scrub, and 5-node PQC quorum.",
        hash_salt="vibe_agentclip_2027",
        solver_const_prefix="AGENTCLIP",
        prompt_marker="AGENTCLIP_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentsecret` 🔐 시크릿 브로커 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4655,
        new_total=4690,
    )
