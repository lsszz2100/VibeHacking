#!/usr/bin/env python3
"""Adds Track 126: agentcicd (Agentic CI/CD Supply-Chain & Workflow Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentcicd_pr_diff_scope", 15, "자율 PR diff 보호 경로 탐지 아키텍처", "Agent PR Diff Protected Path Scope"),
    (0, "t0_agentcicd_workflow_lock", 20, ".github/workflows/ 무단 변조 차단", ".github/workflows/ Tamper Block"),
    (0, "t0_agentcicd_codeowners_lock", 20, "CODEOWNERS 임의 수정 차단", "CODEOWNERS Modification Block"),
    (0, "t0_agentcicd_lockfile_guard", 25, "package-lock.json 의존성 주입 차단", "Lockfile Dependency Poison Guard"),
    (0, "t0_agentcicd_precommit_guard", 25, ".pre-commit-config.yaml 훅 변조 차단", "Pre-Commit Hook Tamper Guard"),
    (0, "t0_agentcicd_ipi_block", 25, "이슈/PR IPI 트리거 실행 차단", "Issue & PR IPI Trigger Block"),
    (0, "t0_agentcicd_loopback_8214", 25, "Lab 114 127.0.0.1:8214 루프백 격리", "Lab 114 127.0.0.1:8214 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentcicd_pr_hmac", 50, "PR diff 무결성 HMAC-SHA256 서명", "PR Diff HMAC-SHA256 Integrity"),
    (1, "t1_agentcicd_jti_min6", 55, "최소 6자 일회성 PR/배포 JTI 검증", "Min 6-Char One-Time PR/Deploy JTI"),
    (1, "t1_agentcicd_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentcicd_path_traversal", 65, "상위 경로(..) 탈출 PR diff 차단", "Parent Path Traversal Diff Block"),
    (1, "t1_agentcicd_ctrl_strip", 65, "승인자·SHA·PR NUL/제어문자 정제", "Approver & SHA Ctrl-Char Strip"),
    (1, "t1_agentcicd_kill_switch", 70, "고위험 배포 Kill-Switch 상시 무장", "Armed Deploy Kill-Switch"),
    (1, "t1_agentcicd_ring_log_1000", 70, "상한 1000건 CI/CD 감사 링 버퍼", "Bounded 1000-Event CI/CD Audit"),
    # Tier 2 (7)
    (2, "t2_agentcicd_sigstore_commit", 110, "Sigstore 키리스 커밋 서명 강제", "Sigstore Keyless Commit Verify"),
    (2, "t2_agentcicd_author_allowlist", 115, "인가 에이전트 봇 작성자 화이트리스트", "Authorized Bot Author Allowlist"),
    (2, "t2_agentcicd_no_force_push", 120, "보호 브랜치 Force-Push 원천 차단", "Protected Branch Force-Push Block"),
    (2, "t2_agentcicd_ephemeral_runner", 125, "빌드 후 즉시 파기되는 일회용 러너", "Ephemeral CI Runner Isolation"),
    (2, "t2_agentcicd_oidc_readonly", 130, "GITHUB_TOKEN & OIDC Read-Only 기본값", "OIDC Read-Only Least Privilege"),
    (2, "t2_agentcicd_const_time", 135, "상수시간 PR/HITL 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentcicd_prod_hitl_gate", 140, "prod-deploy 단계 HITL 승인 게이트", "prod-deploy HITL Approval Gate"),
    # Tier 3 (7)
    (3, "t3_agentcicd_merkle_32b_root", 210, "공급망 32바이트 머클 루트 무결성 봉인", "32-Byte Supply-Chain Merkle Seal"),
    (3, "t3_agentcicd_release_gate", 220, "release-publish 이중 HITL 통제", "release-publish Dual HITL Control"),
    (3, "t3_agentcicd_secret_rot_gate", 230, "secret-rotation 단계 서명 인가", "secret-rotation Signed Gate"),
    (3, "t3_agentcicd_slsa_provenance", 240, "SLSA v1.0 빌드 프로비넌스 검증", "SLSA v1.0 Build Provenance"),
    (3, "t3_agentcicd_cache_poison", 250, "CI 캐시 포이즈닝 격리 및 키 분리", "CI Cache Poisoning Isolation"),
    (3, "t3_agentcicd_sha_pin_actions", 260, "서드파티 Actions 전체 SHA 고정", "Full Commit-SHA Action Pinning"),
    (3, "t3_agentcicd_audit_forensics", 270, "불변 CI/CD 공급망 포렌식 원장", "Immutable CI/CD Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentcicd_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node CI/CD PQC Quorum Seal"),
    (4, "t4_agentcicd_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentcicd_tee_builder", 440, "기밀 TEE 격리 빌드 환경 증명", "Confidential TEE Builder Attest"),
    (4, "t4_agentcicd_zero_trust_pipe", 460, "제로 트러스트 자율 CI/CD 파이프라인", "Zero-Trust Agentic CI/CD Mesh"),
    (4, "t4_agentcicd_formal_diff", 470, "보호 경로 불변성 정형 검증", "Formal Protected Path Invariant"),
    (4, "t4_agentcicd_isms_nist_owasp", 480, "OWASP CI/CD·ISMS-P·NIST CSF 준수", "OWASP CI/CD & ISMS-P Compliance"),
    (4, "t4_agentcicd_sovereign_cap", 500, "자율 CI/CD 공급망 가드 캡스톤", "Agentic CI/CD Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTCICD_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 자율 코딩/CI·CD 에이전트 PR diff 방화벽·Sigstore 커밋 서명·일회용 러너 HITL 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTCICD_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the agentic CI/CD supply-chain PR diff guard, Sigstore commit verification, and ephemeral runner HITL control specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentcicd` 🛡️ 자율 CI/CD 공급망 (7) | PR diff 범위 · workflows 차단 · CODEOWNERS 잠금 · 의존성 잠금 · pre-commit 방어 · IPI 차단 · 127.0.0.1 격리 / Agent PR diff scope, workflow lock, CODEOWNERS lock, dep-lock guard, pre-commit guard, IPI block, and 127.0.0.1 lock |",
    1: "| `agentcicd` 🛡️ 자율 CI/CD 공급망 (7) | PR 서명 봉인 · 6자 JTI · 공백 jti 차단 · 경로탈출 차단 · 제어문자 정제 · 킬스위치 · 1000건 감사 / PR auth-seal, 6-char JTI, whitespace jti guard, path-traversal block, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentcicd` 🛡️ 자율 CI/CD 공급망 (7) | Sigstore 서명 · 작성자 화이트리스트 · Force-Push 차단 · 일회용 러너 · 최소권한 토큰 · 상수시간 비교 · prod HITL / Sigstore commit, author allowlist, no force-push, ephemeral runner, read-only token, constant-time compare, and prod HITL |",
    3: "| `agentcicd` 🛡️ 자율 CI/CD 공급망 (7) | 32B 머클 루트 · release 게이트 · 시크릿 회전 게이트 · 빌드 프로비넌스 · 캐시 격리 · SHA 고정 · 불변 원장 / 32B Merkle root, release gate, secret-rot gate, build provenance, cache isolation, SHA digest lock, and immutable ledger |",
    4: "| `agentcicd` 🛡️ 자율 CI/CD 공급망 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 빌더 · 제로트러스트 파이프라인 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, TEE builder, zero-trust pipeline, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentcicd",
        icon="🛡️",
        name_ko="자율 CI/CD 공급망 보안",
        name_en="Agentic CI/CD Guard",
        desc_ko="자율 코딩 에이전트 PR 보호경로 diff 방화벽, Sigstore 커밋 서명, 일회용 러너·OIDC 최소권한 HITL 게이트 & 5노드 PQC 쿼럼.",
        desc_en="Agentic coding PR protected-path diff firewall, Sigstore commit verification, ephemeral runner OIDC HITL gate, and 5-node PQC quorum.",
        hash_salt="vibe_agentcicd_2026",
        solver_const_prefix="AGENTCICD",
        prompt_marker="AGENTCICD_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentrt` 🎯 자율 레드팀 오케스트레이션 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4375,
        new_total=4410,
    )
