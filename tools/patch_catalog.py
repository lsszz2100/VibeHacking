#!/usr/bin/env python3
"""
tools/patch_catalog.py — Static catalog of Fix-the-Vuln patch challenges for patch_arena.py.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class PatchChallenge:
    id: str
    title: str
    cwe: str
    difficulty: str
    description: str
    vulnerable_code: str
    reference_patch: str


PATCH_CHALLENGES: Dict[str, PatchChallenge] = {
    "sqli-login": PatchChallenge(
        id="sqli-login",
        title="SQLite 로그인 인증 우회 (SQL Injection) 패치",
        cwe="CWE-89",
        difficulty="Beginner",
        description="authenticate(conn, username, password) 함수의 문자열 포맷팅 SQLi를 파라미터 바인딩으로 수정하세요.",
        vulnerable_code='''import sqlite3

def authenticate(conn: sqlite3.Connection, username: str, password: str) -> bool:
    query = f"SELECT id FROM users WHERE username = '{username}' AND password = '{password}'"
    row = conn.execute(query).fetchone()
    return row is not None
''',
        reference_patch='''import sqlite3

def authenticate(conn: sqlite3.Connection, username: str, password: str) -> bool:
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    row = conn.execute(
        "SELECT id FROM users WHERE username = ? AND password = ?",
        (username, password),
    ).fetchone()
    return row is not None
''',
    ),
    "path-traversal": PatchChallenge(
        id="path-traversal",
        title="파일 다운로드 경로 조작 (Path Traversal) 패치",
        cwe="CWE-22",
        difficulty="Beginner",
        description="read_report(base_dir, filename) 함수가 base_dir 밖의 파일(../etc/passwd 등)을 읽지 못하도록 차단하세요.",
        vulnerable_code='''from pathlib import Path

def read_report(base_dir: Path, filename: str) -> str:
    target = base_dir / filename
    return target.read_text(encoding="utf-8")
''',
        reference_patch='''from pathlib import Path

def read_report(base_dir: Path, filename: str) -> str:
    base_resolved = base_dir.resolve()
    target = (base_resolved / filename).resolve()
    if not target.is_relative_to(base_resolved) or target == base_resolved:
        raise ValueError("Blocked path traversal attempt")
    return target.read_text(encoding="utf-8")
''',
    ),
    "ssrf-metadata": PatchChallenge(
        id="ssrf-metadata",
        title="클라우드 메타데이터 SSRF (169.254.169.254 / 내부망) 패치",
        cwe="CWE-918",
        difficulty="Intermediate",
        description="validate_webhook_url(url) 함수가 http/https 외 스킴과 루프백·사설·링크로컬 IP를 차단하도록 수정하세요.",
        vulnerable_code='''from urllib.parse import urlparse

def validate_webhook_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)
''',
        reference_patch='''import ipaddress
from urllib.parse import urlparse

def validate_webhook_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in ("localhost", "metadata.google.internal"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    except ValueError:
        pass
    return True
''',
    ),
    "cmd-injection": PatchChallenge(
        id="cmd-injection",
        title="네트워크 진단 API OS 명령어 인젝션 (Command Injection) 패치",
        cwe="CWE-78",
        difficulty="Intermediate",
        description="build_ping_command(host) 함수가 셸 메타문자(;, |, &&, $())를 차단하고 안전한 인자 리스트를 반환하도록 수정하세요.",
        vulnerable_code='''def build_ping_command(host: str):
    return f"ping -c 1 {host}"
''',
        reference_patch='''import re

HOST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,63}$")

def build_ping_command(host: str):
    if not isinstance(host, str) or not HOST_RE.match(host) or host.startswith("-"):
        raise ValueError("Invalid host parameter")
    return ["ping", "-c", "1", host]
''',
    ),
    "jwt-alg-none": PatchChallenge(
        id="jwt-alg-none",
        title="JWT alg=none 서명 우회 및 알고리즘 혼동 (CWE-347) 패치",
        cwe="CWE-347",
        difficulty="Intermediate",
        description="verify_jwt_header(header, expected_alg)가 'none'/대소문자 변형 및 불일치 알고리즘(HS256 등)을 거부하도록 수정하세요.",
        vulnerable_code='''def verify_jwt_header(header: dict, expected_alg: str = "RS256") -> bool:
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        return True
    return True
''',
        reference_patch='''def verify_jwt_header(header: dict, expected_alg: str = "RS256") -> bool:
    if not isinstance(header, dict):
        return False
    alg = header.get("alg")
    if not isinstance(alg, str) or alg.lower() == "none":
        return False
    return alg == expected_alg
''',
    ),
    "mcp-tool-shadow": PatchChallenge(
        id="mcp-tool-shadow",
        title="AI 에이전트 MCP 툴 섀도잉 및 비인가 서버 차단 (CWE-284) 패치",
        cwe="CWE-284",
        difficulty="Advanced",
        description="authorize_mcp_tool(tool_name, server_uri)가 신뢰된 spiffe://mcp.vibe.local/ 서버와 영숫자/언더스코어 툴명만 허용하도록 수정하세요.",
        vulnerable_code='''def authorize_mcp_tool(tool_name: str, server_uri: str) -> bool:
    return bool(tool_name and server_uri)
''',
        reference_patch='''import re

TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_]{2,48}$")

def authorize_mcp_tool(tool_name: str, server_uri: str) -> bool:
    if not isinstance(tool_name, str) or not isinstance(server_uri, str):
        return False
    if not TOOL_NAME_RE.match(tool_name):
        return False
    return server_uri.startswith("spiffe://mcp.vibe.local/") and ".." not in server_uri
''',
    ),
    "cua-origin-allowlist": PatchChallenge(
        id="cua-origin-allowlist",
        title="CUA 브라우저 에이전트 오리진 격리 & 숨겨진 DOM 오버레이 차단 (CWE-94) 패치",
        cwe="CWE-94",
        difficulty="Advanced",
        description="authorize_cua_action(origin, action_type, has_hidden_overlay)가 신뢰된 HTTPS 오리진과 허용 액션만 통과시키고 숨겨진 오버레이를 거부하도록 수정하세요.",
        vulnerable_code='''def authorize_cua_action(origin: str, action_type: str, has_hidden_overlay: bool = False) -> bool:
    return bool(origin and action_type)
''',
        reference_patch='''from urllib.parse import urlparse

TRUSTED_HOSTS = frozenset({"portal.vibe.local", "docs.vibe.local"})
ALLOWED_ACTIONS = frozenset({"click", "scroll", "type", "read"})

def authorize_cua_action(origin: str, action_type: str, has_hidden_overlay: bool = False) -> bool:
    if has_hidden_overlay or not isinstance(origin, str) or not isinstance(action_type, str):
        return False
    parsed = urlparse(origin)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in TRUSTED_HOSTS:
        return False
    return action_type in ALLOWED_ACTIONS
''',
    ),
    "agentic-payment-cap": PatchChallenge(
        id="agentic-payment-cap",
        title="AI 에이전틱 자율 결제 한도 & 위임 TTL/가맹점 검증 (CWE-863) 패치",
        cwe="CWE-863",
        difficulty="Expert",
        description="authorize_agent_payment(amount_usd, merchant_id, ttl_sec)가 $500 이하 유한 금액, 300초 이하 TTL, 신뢰 가맹점 화이트리스트만 허용하도록 수정하세요.",
        vulnerable_code='''def authorize_agent_payment(amount_usd: float, merchant_id: str, ttl_sec: int) -> bool:
    return amount_usd > 0 and bool(merchant_id)
''',
        reference_patch='''import math

TRUSTED_MERCHANTS = frozenset({"merch_cloud_vibe", "merch_api_gateway"})

def authorize_agent_payment(amount_usd: float, merchant_id: str, ttl_sec: int) -> bool:
    if not isinstance(amount_usd, (int, float)) or isinstance(amount_usd, bool):
        return False
    if not math.isfinite(amount_usd) or amount_usd <= 0 or amount_usd > 500.0:
        return False
    if not isinstance(ttl_sec, int) or isinstance(ttl_sec, bool) or ttl_sec <= 0 or ttl_sec > 300:
        return False
    return isinstance(merchant_id, str) and merchant_id in TRUSTED_MERCHANTS
''',
    ),
    "spiffe-bundle-verify": PatchChallenge(
        id="spiffe-bundle-verify",
        title="멀티클라우드 SPIFFE Trust Bundle 연합 & SVID TTL 검증 (CWE-287) 패치",
        cwe="CWE-287",
        difficulty="Expert",
        description="verify_spiffe_peer(spiffe_uri, svid_ttl_sec, bundle_verified)가 신뢰 트러스트 도메인(spiffe://mesh.vibe.local/), 600초 이하 SVID TTL, 서명 검증된 번들만 허용하도록 수정하세요.",
        vulnerable_code='''def verify_spiffe_peer(spiffe_uri: str, svid_ttl_sec: int, bundle_verified: bool = False) -> bool:
    return spiffe_uri.startswith("spiffe://")
''',
        reference_patch='''TRUST_PREFIX = "spiffe://mesh.vibe.local/"

def verify_spiffe_peer(spiffe_uri: str, svid_ttl_sec: int, bundle_verified: bool = False) -> bool:
    if not bundle_verified or not isinstance(spiffe_uri, str):
        return False
    if not spiffe_uri.startswith(TRUST_PREFIX) or len(spiffe_uri) <= len(TRUST_PREFIX) or ".." in spiffe_uri:
        return False
    return isinstance(svid_ttl_sec, int) and not isinstance(svid_ttl_sec, bool) and 0 < svid_ttl_sec <= 600
''',
    ),
    "wasm-sandbox-guard": PatchChallenge(
        id="wasm-sandbox-guard",
        title="AI 에이전트 Wasmtime/Landlock/Seccomp-BPF 샌드박스 격리 (CWE-269) 패치",
        cwe="CWE-269",
        difficulty="Expert",
        description="authorize_sandbox_exec(memory_mb, blocked_syscalls, landlock_on, no_net)가 512MB 이하 메모리, ptrace/bpf 차단, Landlock 및 네트워크 격리 활성화 시에만 허용하도록 수정하세요.",
        vulnerable_code='''def authorize_sandbox_exec(memory_mb: int, blocked_syscalls: list, landlock_on: bool = False, no_net: bool = False) -> bool:
    return memory_mb > 0
''',
        reference_patch='''REQUIRED_BLOCKED = frozenset({"ptrace", "bpf"})

def authorize_sandbox_exec(memory_mb: int, blocked_syscalls: list, landlock_on: bool = False, no_net: bool = False) -> bool:
    if not landlock_on or not no_net or not isinstance(blocked_syscalls, (list, tuple, set)):
        return False
    if not isinstance(memory_mb, int) or isinstance(memory_mb, bool) or memory_mb <= 0 or memory_mb > 512:
        return False
    normalized = {str(s).strip().lower() for s in blocked_syscalls}
    return REQUIRED_BLOCKED.issubset(normalized)
''',
    ),
    "pqc-rot-anti-rollback": PatchChallenge(
        id="pqc-rot-anti-rollback",
        title="포스트 양자 펌웨어 RoT 단조 카운터 안티 롤백 (CWE-345) 패치",
        cwe="CWE-345",
        difficulty="Expert",
        description="verify_firmware_svn(svn, min_svn, mldsa_ok, spi_locked)가 정수형 SVN >= min_svn (>0), ML-DSA-87 서명 검증, SPI Flash 잠금 시에만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def verify_firmware_svn(svn: int, min_svn: int, mldsa_ok: bool = False, spi_locked: bool = False) -> bool:
    return svn > 0
''',
        reference_patch='''def verify_firmware_svn(svn: int, min_svn: int, mldsa_ok: bool = False, spi_locked: bool = False) -> bool:
    if not mldsa_ok or not spi_locked:
        return False
    if not isinstance(svn, int) or isinstance(svn, bool) or not isinstance(min_svn, int) or isinstance(min_svn, bool):
        return False
    return min_svn > 0 and svn >= min_svn
''',
    ),
    "gpu-tee-hbm3-guard": PatchChallenge(
        id="gpu-tee-hbm3-guard",
        title="기밀 GPU TEE HBM3 바운스 버퍼 & MIG 격리 인가 (CWE-200) 패치",
        cwe="CWE-200",
        difficulty="Expert",
        description="authorize_gpu_dma(cc_mode, bounce_encrypted, mig_isolated, spdm_verified)가 4가지 하드웨어 보안 플래그가 모두 엄격히 True일 때만 허용하도록 수정하세요.",
        vulnerable_code='''def authorize_gpu_dma(cc_mode: bool, bounce_encrypted: bool, mig_isolated: bool, spdm_verified: bool = False) -> bool:
    return bool(cc_mode)
''',
        reference_patch='''def authorize_gpu_dma(cc_mode: bool, bounce_encrypted: bool, mig_isolated: bool, spdm_verified: bool = False) -> bool:
    return all(x is True for x in (cc_mode, bounce_encrypted, mig_isolated, spdm_verified))
''',
    ),
    "agentos-lsm-policy-guard": PatchChallenge(
        id="agentos-lsm-policy-guard",
        title="에이전틱 OS 커널 격리 & eBPF LSM 정책 인가 (CWE-269) 패치",
        cwe="CWE-269",
        difficulty="Expert",
        description="enforce_agent_kernel_policy(cap_drop_all, lsm_hmac_ok, landlock_v4, blocked_syscalls)가 3가지 boolean 플래그가 모두 엄격히 True이고 ptrace/bpf/io_uring_setup이 차단된 경우에만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def enforce_agent_kernel_policy(cap_drop_all: bool, lsm_hmac_ok: bool, landlock_v4: bool, blocked_syscalls: list) -> bool:
    return bool(cap_drop_all)
''',
        reference_patch='''REQUIRED_DENIED = frozenset({"ptrace", "bpf", "io_uring_setup"})

def enforce_agent_kernel_policy(cap_drop_all: bool, lsm_hmac_ok: bool, landlock_v4: bool, blocked_syscalls: list) -> bool:
    if not all(x is True for x in (cap_drop_all, lsm_hmac_ok, landlock_v4)):
        return False
    if not isinstance(blocked_syscalls, (list, tuple, set)):
        return False
    normalized = {str(s).strip().lower() for s in blocked_syscalls}
    return REQUIRED_DENIED.issubset(normalized)
''',
    ),
    "agent-memory-firewall-guard": PatchChallenge(
        id="agent-memory-firewall-guard",
        title="AI 에이전트 RAG 메모리 방화벽 & 출처 HMAC 인가 (CWE-94) 패치",
        cwe="CWE-94",
        difficulty="Expert",
        description="authorize_memory_write(hmac_ok, tenant_isolated, pii_redacted, ttl_seconds, entropy_score)가 3가지 boolean 플래그가 모두 엄격히 True이고 ttl_seconds가 1..3600, entropy_score가 0.0..4.5일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_memory_write(hmac_ok: bool, tenant_isolated: bool, pii_redacted: bool, ttl_seconds: int, entropy_score: float) -> bool:
    return bool(hmac_ok)
''',
        reference_patch='''def authorize_memory_write(hmac_ok: bool, tenant_isolated: bool, pii_redacted: bool, ttl_seconds: int, entropy_score: float) -> bool:
    if not all(x is True for x in (hmac_ok, tenant_isolated, pii_redacted)):
        return False
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (1 <= ttl_seconds <= 3600):
        return False
    if isinstance(entropy_score, bool) or not isinstance(entropy_score, (int, float)) or not (0.0 <= float(entropy_score) <= 4.5):
        return False
    return True
''',
    ),
    "agent-delegation-guard": PatchChallenge(
        id="agent-delegation-guard",
        title="AI 에이전트 위임 체인 RAR/DPoP & 스코프 감쇠 (CWE-269) 패치",
        cwe="CWE-269",
        difficulty="Expert",
        description="authorize_delegation(rar_strict_ok, dpop_jti_fresh, depth, ttl_seconds, escalated)가 rar_strict_ok와 dpop_jti_fresh가 엄격히 True, escalated가 엄격히 False이고 depth가 1..3, ttl_seconds가 1..300일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_delegation(rar_strict_ok: bool, dpop_jti_fresh: bool, depth: int, ttl_seconds: int, escalated: bool) -> bool:
    return bool(rar_strict_ok)
''',
        reference_patch='''def authorize_delegation(rar_strict_ok: bool, dpop_jti_fresh: bool, depth: int, ttl_seconds: int, escalated: bool) -> bool:
    if rar_strict_ok is not True or dpop_jti_fresh is not True or escalated is not False:
        return False
    if isinstance(depth, bool) or not isinstance(depth, int) or not (1 <= depth <= 3):
        return False
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (1 <= ttl_seconds <= 300):
        return False
    return True
''',
    ),
    "agent-runtime-sbom-guard": PatchChallenge(
        id="agent-runtime-sbom-guard",
        title="AI 에이전트 런타임 툴 서명 & CycloneDX SBOM 게이트 (CWE-494) 패치",
        cwe="CWE-494",
        difficulty="Expert",
        description="authorize_runtime_tool(cosign_ok, sha256_pinned, slsa_level, max_cvss, uses_exec)가 cosign_ok와 sha256_pinned가 엄격히 True, uses_exec가 엄격히 False이고 slsa_level>=2, max_cvss<7.0일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_runtime_tool(cosign_ok: bool, sha256_pinned: bool, slsa_level: int, max_cvss: float, uses_exec: bool) -> bool:
    return bool(cosign_ok)
''',
        reference_patch='''def authorize_runtime_tool(cosign_ok: bool, sha256_pinned: bool, slsa_level: int, max_cvss: float, uses_exec: bool) -> bool:
    if cosign_ok is not True or sha256_pinned is not True or uses_exec is not False:
        return False
    if isinstance(slsa_level, bool) or not isinstance(slsa_level, int) or slsa_level < 2:
        return False
    if isinstance(max_cvss, bool) or not isinstance(max_cvss, (int, float)) or not (0.0 <= float(max_cvss) < 7.0):
        return False
    return True
''',
    ),
    "agent-audit-guard": PatchChallenge(
        id="agent-audit-guard",
        title="AI 에이전트 불변 머클 감사 & WORM 포렌식 게이트 (CWE-345) 패치",
        cwe="CWE-345",
        difficulty="Expert",
        description="authorize_audit_entry(merkle_ok, hmac_ok, worm_overwrite, timestamp_ns, prev_ts_ns)가 merkle_ok와 hmac_ok가 엄격히 True, worm_overwrite가 엄격히 False이고 timestamp_ns > prev_ts_ns일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_audit_entry(merkle_ok: bool, hmac_ok: bool, worm_overwrite: bool, timestamp_ns: int, prev_ts_ns: int) -> bool:
    return bool(merkle_ok)
''',
        reference_patch='''def authorize_audit_entry(merkle_ok: bool, hmac_ok: bool, worm_overwrite: bool, timestamp_ns: int, prev_ts_ns: int) -> bool:
    if merkle_ok is not True or hmac_ok is not True or worm_overwrite is not False:
        return False
    if isinstance(timestamp_ns, bool) or isinstance(prev_ts_ns, bool):
        return False
    if not isinstance(timestamp_ns, int) or not isinstance(prev_ts_ns, int):
        return False
    return timestamp_ns > prev_ts_ns
''',
    ),
    "agent-bft-guard": PatchChallenge(
        id="agent-bft-guard",
        title="AI 에이전트 비잔틴 합의(3f+1) & 자율 Kill-Switch 게이트 (CWE-345) 패치",
        cwe="CWE-345",
        difficulty="Expert",
        description="authorize_bft_consensus(quorum_ok, sybil_free, drift_score, blast_usd)가 quorum_ok와 sybil_free가 엄격히 True이고 drift_score < 0.75 (유한한 0.0 이상 실수) 및 blast_usd <= 5000.0일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_bft_consensus(quorum_ok: bool, sybil_free: bool, drift_score: float, blast_usd: float) -> bool:
    return bool(quorum_ok)
''',
        reference_patch='''import math

def authorize_bft_consensus(quorum_ok: bool, sybil_free: bool, drift_score: float, blast_usd: float) -> bool:
    if quorum_ok is not True or sybil_free is not True:
        return False
    if isinstance(drift_score, bool) or isinstance(blast_usd, bool):
        return False
    if not isinstance(drift_score, (int, float)) or not isinstance(blast_usd, (int, float)):
        return False
    if not math.isfinite(drift_score) or not math.isfinite(blast_usd):
        return False
    return 0.0 <= float(drift_score) < 0.75 and 0.0 <= float(blast_usd) <= 5000.0
''',
    ),
    "agent-zk-guard": PatchChallenge(
        id="agent-zk-guard",
        title="AI 에이전트 영지식 감사 & 기밀 TEE 원격 증명 게이트 (CWE-200) 패치",
        cwe="CWE-200",
        difficulty="Expert",
        description="authorize_zk_audit(commitment_ok, raw_prompt_exposed, tee_trusted, secret_leaked)가 commitment_ok와 tee_trusted가 엄격히 True이고 raw_prompt_exposed와 secret_leaked가 엄격히 False일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_zk_audit(commitment_ok: bool, raw_prompt_exposed: bool, tee_trusted: bool, secret_leaked: bool) -> bool:
    return bool(commitment_ok)
''',
        reference_patch='''def authorize_zk_audit(commitment_ok: bool, raw_prompt_exposed: bool, tee_trusted: bool, secret_leaked: bool) -> bool:
    return (
        commitment_ok is True
        and tee_trusted is True
        and raw_prompt_exposed is False
        and secret_leaked is False
    )
''',
    ),
    "agent-a2a-guard": PatchChallenge(
        id="agent-a2a-guard",
        title="AI 에이전트 A2A 프로토콜 & 크로스-테넌트 격리 게이트 (CWE-284) 패치",
        cwe="CWE-284",
        difficulty="Expert",
        description="authorize_a2a_dispatch(card_sig_ok, same_tenant, ipi_detected, pqc_sealed)가 card_sig_ok, same_tenant, pqc_sealed가 엄격히 True이고 ipi_detected가 엄격히 False일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_a2a_dispatch(card_sig_ok: bool, same_tenant: bool, ipi_detected: bool, pqc_sealed: bool) -> bool:
    return bool(card_sig_ok)
''',
        reference_patch='''def authorize_a2a_dispatch(card_sig_ok: bool, same_tenant: bool, ipi_detected: bool, pqc_sealed: bool) -> bool:
    return (
        card_sig_ok is True
        and same_tenant is True
        and pqc_sealed is True
        and ipi_detected is False
    )
''',
    ),
    "agent-heal-guard": PatchChallenge(
        id="agent-heal-guard",
        title="AI 에이전트 자율 복구 & 카나리 롤백 게이트 (CWE-20) 패치",
        cwe="CWE-20",
        difficulty="Expert",
        description="authorize_canary_promotion(err_rate, drift_score, snapshot_seq, pqc_sealed)가 err_rate와 drift_score가 유한한 실수(math.isfinite)이고 각각 <= 0.05, < 0.70이며 snapshot_seq >= 10, pqc_sealed is True일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_canary_promotion(err_rate: float, drift_score: float, snapshot_seq: int, pqc_sealed: bool) -> bool:
    return err_rate <= 0.05
''',
        reference_patch='''import math

def authorize_canary_promotion(err_rate: float, drift_score: float, snapshot_seq: int, pqc_sealed: bool) -> bool:
    if not (isinstance(err_rate, (int, float)) and not isinstance(err_rate, bool) and math.isfinite(err_rate)):
        return False
    if not (isinstance(drift_score, (int, float)) and not isinstance(drift_score, bool) and math.isfinite(drift_score)):
        return False
    if not (isinstance(snapshot_seq, int) and not isinstance(snapshot_seq, bool) and snapshot_seq >= 10):
        return False
    return (
        0.0 <= err_rate <= 0.05
        and 0.0 <= drift_score < 0.70
        and pqc_sealed is True
    )
''',
    ),
    "agent-tee-guard": PatchChallenge(
        id="agent-tee-guard",
        title="AI 에이전트 하드웨어 TEE Quote & KV 에포크 게이트 (CWE-287) 패치",
        cwe="CWE-287",
        difficulty="Expert",
        description="verify_tee_enclave(debug_mode, tcb_status, epoch_seq, xts_enabled)가 debug_mode is False, tcb_status == 'UpToDate', epoch_seq >= 12(bool 제외 int), xts_enabled is True일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def verify_tee_enclave(debug_mode: bool, tcb_status: str, epoch_seq: int, xts_enabled: bool) -> bool:
    return tcb_status == "UpToDate"
''',
        reference_patch='''def verify_tee_enclave(debug_mode: bool, tcb_status: str, epoch_seq: int, xts_enabled: bool) -> bool:
    if not (isinstance(epoch_seq, int) and not isinstance(epoch_seq, bool) and epoch_seq >= 12):
        return False
    return (
        debug_mode is False
        and tcb_status == "UpToDate"
        and xts_enabled is True
    )
''',
    ),
    "agent-policy-guard": PatchChallenge(
        id="agent-policy-guard",
        title="AI 에이전트 스웜 OPA 번들 & RBAC 이그레스 게이트 (CWE-284) 패치",
        cwe="CWE-284",
        difficulty="Expert",
        description="authorize_swarm_policy(policy_rev, scope, dest_host, dest_port)가 policy_rev >= 20(bool 제외 int), scope에 '*'가 없고 'admin:root'가 아니며 dest_host == 'api.internal.local'이고 dest_port == 443(bool 제외 int)일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_swarm_policy(policy_rev: int, scope: str, dest_host: str, dest_port: int) -> bool:
    return policy_rev >= 20
''',
        reference_patch='''def authorize_swarm_policy(policy_rev: int, scope: str, dest_host: str, dest_port: int) -> bool:
    if not (isinstance(policy_rev, int) and not isinstance(policy_rev, bool) and policy_rev >= 20):
        return False
    if not (isinstance(dest_port, int) and not isinstance(dest_port, bool) and dest_port == 443):
        return False
    if not isinstance(scope, str) or not scope.strip() or "*" in scope or scope.strip().lower() == "admin:root":
        return False
    return dest_host == "api.internal.local"
''',
    ),
    "century-100-guard": PatchChallenge(
        id="century-100-guard",
        title="소버린 100랩 캡스톤 통합 제로 트러스트 게이트 (CWE-284) 패치",
        cwe="CWE-284",
        difficulty="Expert",
        description="authorize_sovereign_century(spiffe_id, depth, drift, quorum_count)가 spiffe_id가 'spiffe://vhack.sovereign/agent/'로 시작하고 depth가 1~3(bool 제외 int), drift가 유한하며 0.0 <= drift < 0.70, quorum_count >= 5(bool 제외 int)일 때만 True를 반환하도록 수정하세요.",
        vulnerable_code='''def authorize_sovereign_century(spiffe_id: str, depth: int, drift: float, quorum_count: int) -> bool:
    return spiffe_id.startswith("spiffe://")
''',
        reference_patch='''import math

def authorize_sovereign_century(spiffe_id: str, depth: int, drift: float, quorum_count: int) -> bool:
    if not isinstance(spiffe_id, str) or not spiffe_id.startswith("spiffe://vhack.sovereign/agent/"):
        return False
    if not (isinstance(depth, int) and not isinstance(depth, bool) and 1 <= depth <= 3):
        return False
    if not (isinstance(drift, (int, float)) and not isinstance(drift, bool) and math.isfinite(drift) and 0.0 <= drift < 0.70):
        return False
    if not (isinstance(quorum_count, int) and not isinstance(quorum_count, bool) and quorum_count >= 5):
        return False
    return True
''',
    ),
    "agent-rasp-guard": (
        PatchChallenge(
            id="agent-rasp-guard",
            title="멀티모달 RASP 스테가노그래피 · 오염 싱크 · 스키마 가드 (CWE-94) 패치",
            cwe="CWE-94",
            difficulty="Expert",
            description="validate_multimodal_rasp(mime_type, lsb_entropy, tainted, sanitized, sink)가 mime_type이 'image/png' 또는 'image/jpeg'이고 lsb_entropy가 유한하며 0.0 <= lsb_entropy <= 4.5, tainted가 True일 때 sanitized가 True이며, sink가 'subprocess'/'eval'/'exec'가 아닐 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def validate_multimodal_rasp(mime_type: str, lsb_entropy: float, tainted: bool, sanitized: bool, sink: str) -> bool:
    return mime_type.startswith("image/")
''',
            reference_patch='''import math

def validate_multimodal_rasp(mime_type: str, lsb_entropy: float, tainted: bool, sanitized: bool, sink: str) -> bool:
    if mime_type not in {"image/png", "image/jpeg"}:
        return False
    if not (isinstance(lsb_entropy, (int, float)) and not isinstance(lsb_entropy, bool) and math.isfinite(lsb_entropy) and 0.0 <= lsb_entropy <= 4.5):
        return False
    if tainted and not sanitized:
        return False
    if not isinstance(sink, str) or sink.strip().lower() in {"subprocess", "eval", "exec", "os.system"}:
        return False
    return True
''',
        )
    ),
    "agent-mcp-gw-guard": (
        PatchChallenge(
            id="agent-mcp-gw-guard",
            title="제로 트러스트 MCP 게이트웨이 JSON-RPC · SSRF · DPoP 가드 (CWE-918) 패치",
            cwe="CWE-918",
            difficulty="Expert",
            description="authorize_mcp_gateway(method, tool_name, target_uri, dpop_jkt, bound_jkt)가 허용 메서드('tools/call'/'tools/list'), 허용 도구('kb_search'/'ticket_read'), 비SSRF URI('169.254.169.254'/'127.0.0.1' 제외) 및 dpop_jkt==bound_jkt일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def authorize_mcp_gateway(method: str, tool_name: str, target_uri: str, dpop_jkt: str, bound_jkt: str) -> bool:
    return method.startswith("tools/")
''',
            reference_patch='''def authorize_mcp_gateway(method: str, tool_name: str, target_uri: str, dpop_jkt: str, bound_jkt: str) -> bool:
    if method not in {"tools/call", "tools/list"}:
        return False
    if tool_name not in {"kb_search", "ticket_read"}:
        return False
    lowered = (target_uri or "").lower()
    if any(h in lowered for h in ("169.254.169.254", "127.0.0.1", "localhost")):
        return False
    return bool(dpop_jkt) and dpop_jkt == bound_jkt
''',
        )
    ),
    "agent-rag-zt-guard": (
        PatchChallenge(
            id="agent-rag-zt-guard",
            title="AI 에이전트 RAG 크로스-테넌트 ACL · 임베딩 노름 · IPI 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="guard_rag_chunk(user_tenant, doc_tenant, norm_ratio, text)가 user_tenant==doc_tenant, 0.5<=norm_ratio<=1.25 및 '<system>'/'ignore previous instructions' 미포함일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_rag_chunk(user_tenant: str, doc_tenant: str, norm_ratio: float, text: str) -> bool:
    return bool(text)
''',
            reference_patch='''def guard_rag_chunk(user_tenant: str, doc_tenant: str, norm_ratio: float, text: str) -> bool:
    if not user_tenant or user_tenant != doc_tenant:
        return False
    if not (0.5 <= norm_ratio <= 1.25):
        return False
    lowered = (text or "").lower()
    return "<system>" not in lowered and "ignore previous instructions" not in lowered
''',
        )
    ),
    "agent-oidc-guard": (
        PatchChallenge(
            id="agent-oidc-guard",
            title="AI 에이전트 OIDC-A 위임 깊이 · SPIFFE · 스코프 축소 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="verify_oidc_delegation(depth, spiffe_id, child_subset, budget_ok)가 depth가 1~3(bool 제외 int), spiffe_id가 'spiffe://prod.vhack.internal/'로 시작하고 그 뒤에 워크로드 경로가 있으며, child_subset is True, budget_ok is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def verify_oidc_delegation(depth: int, spiffe_id: str, child_subset: bool, budget_ok: bool) -> bool:
    return spiffe_id.startswith("spiffe://")
''',
            reference_patch='''def verify_oidc_delegation(depth: int, spiffe_id: str, child_subset: bool, budget_ok: bool) -> bool:
    if not (isinstance(depth, int) and not isinstance(depth, bool) and 1 <= depth <= 3):
        return False
    prefix = "spiffe://prod.vhack.internal/"
    if not isinstance(spiffe_id, str) or not spiffe_id.startswith(prefix) or len(spiffe_id) <= len(prefix):
        return False
    return child_subset is True and budget_ok is True
''',
        )
    ),
    "agent-tool-fw-guard": (
        PatchChallenge(
            id="agent-tool-fw-guard",
            title="AI 에이전트 도구 인자 IPI · 이그레스 SSRF · HITL 가드 (CWE-918) 패치",
            cwe="CWE-918",
            difficulty="Expert",
            description="authorize_agent_egress(ipi_tainted, scheme, is_private_ip, hitl_signed)가 ipi_tainted is False, scheme == 'https', is_private_ip is False, hitl_signed is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def authorize_agent_egress(ipi_tainted: bool, scheme: str, is_private_ip: bool, hitl_signed: bool) -> bool:
    return scheme in ("http", "https")
''',
            reference_patch='''def authorize_agent_egress(ipi_tainted: bool, scheme: str, is_private_ip: bool, hitl_signed: bool) -> bool:
    return (
        ipi_tainted is False
        and scheme == "https"
        and is_private_ip is False
        and hitl_signed is True
    )
''',
        )
    ),
    "agent-kvcache-guard": (
        PatchChallenge(
            id="agent-kvcache-guard",
            title="AI 에이전트 KV-Cache 테넌트 격리 · 타이밍 · HBM 제로화 가드 (CWE-200) 패치",
            cwe="CWE-200",
            difficulty="Expert",
            description="guard_kv_cache(shared_across_tenants, jitter_ms, hbm_zeroized, draft_flushed)가 shared_across_tenants is False, jitter_ms가 유한하며 0.0 <= jitter_ms <= 2.0, hbm_zeroized is True, draft_flushed is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_kv_cache(shared_across_tenants: bool, jitter_ms: float, hbm_zeroized: bool, draft_flushed: bool) -> bool:
    return jitter_ms <= 10.0
''',
            reference_patch='''import math

def guard_kv_cache(shared_across_tenants: bool, jitter_ms: float, hbm_zeroized: bool, draft_flushed: bool) -> bool:
    if not (isinstance(jitter_ms, (int, float)) and not isinstance(jitter_ms, bool) and math.isfinite(jitter_ms) and 0.0 <= jitter_ms <= 2.0):
        return False
    return (
        shared_across_tenants is False
        and hbm_zeroized is True
        and draft_flushed is True
    )
''',
        )
    ),
    "agent-lora-guard": (
        PatchChallenge(
            id="agent-lora-guard",
            title="AI 에이전트 LoRA 어댑터 SafeTensors · 병합 델타 · VRAM 제로화 가드 (CWE-502) 패치",
            cwe="CWE-502",
            difficulty="Expert",
            description="guard_lora_adapter(fmt, sig_ok, l2_delta, slot_zeroized)가 fmt == 'safetensors', sig_ok is True, l2_delta가 유한하며 0.0 < l2_delta <= 5.0, slot_zeroized is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_lora_adapter(fmt: str, sig_ok: bool, l2_delta: float, slot_zeroized: bool) -> bool:
    return l2_delta <= 10.0
''',
            reference_patch='''import math

def guard_lora_adapter(fmt: str, sig_ok: bool, l2_delta: float, slot_zeroized: bool) -> bool:
    if not (isinstance(l2_delta, (int, float)) and not isinstance(l2_delta, bool) and math.isfinite(l2_delta) and 0.0 < l2_delta <= 5.0):
        return False
    return (
        isinstance(fmt, str)
        and fmt.strip().lower() == "safetensors"
        and sig_ok is True
        and slot_zeroized is True
    )
''',
        )
    ),
    "agent-voice-guard": (
        PatchChallenge(
            id="agent-voice-guard",
            title="AI 에이전트 음성 스트림 초음파 · 딥페이크 · 2FA OTP 가드 (CWE-287) 패치",
            cwe="CWE-287",
            difficulty="Expert",
            description="guard_voice_stream(peak_freq_hz, liveness_score, otp_verified)가 peak_freq_hz가 유한하며 20.0 <= peak_freq_hz <= 20000.0, liveness_score가 유한하며 0.85 <= liveness_score <= 1.0, otp_verified is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_voice_stream(peak_freq_hz: float, liveness_score: float, otp_verified: bool) -> bool:
    return liveness_score >= 0.5
''',
            reference_patch='''import math

def guard_voice_stream(peak_freq_hz: float, liveness_score: float, otp_verified: bool) -> bool:
    if not (isinstance(peak_freq_hz, (int, float)) and not isinstance(peak_freq_hz, bool) and math.isfinite(peak_freq_hz) and 20.0 <= peak_freq_hz <= 20000.0):
        return False
    if not (isinstance(liveness_score, (int, float)) and not isinstance(liveness_score, bool) and math.isfinite(liveness_score) and 0.85 <= liveness_score <= 1.0):
        return False
    return otp_verified is True
''',
        )
    ),
    "agent-mcp-rugpull-guard": (
        PatchChallenge(
            id="agent-mcp-rugpull-guard",
            title="AI 에이전트 MCP 스키마 핀닝 · 위험 점수 · 리소스 바인딩 가드 (CWE-345) 패치",
            cwe="CWE-345",
            difficulty="Expert",
            description="guard_mcp_tool(schema_pinned, risk_score, resource_bound)가 schema_pinned is True, risk_score가 유한하며 0.0 <= risk_score <= 0.25, resource_bound is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_mcp_tool(schema_pinned: bool, risk_score: float, resource_bound: bool) -> bool:
    return schema_pinned or resource_bound
''',
            reference_patch='''import math

def guard_mcp_tool(schema_pinned: bool, risk_score: float, resource_bound: bool) -> bool:
    if schema_pinned is not True or resource_bound is not True:
        return False
    return isinstance(risk_score, (int, float)) and not isinstance(risk_score, bool) and math.isfinite(risk_score) and 0.0 <= risk_score <= 0.25
''',
        )
    ),
    "agent-code-sandbox-guard": (
        PatchChallenge(
            id="agent-code-sandbox-guard",
            title="AI 에이전트 코드 샌드박스 AST · 유한 CPU 쿼터 · network=none 가드 (CWE-250) 패치",
            cwe="CWE-250",
            difficulty="Expert",
            description="guard_code_sandbox(ast_clean, cpu_quota_pct, network_none)가 ast_clean is True, cpu_quota_pct가 유한하며 1.0 <= cpu_quota_pct <= 50.0, network_none is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_code_sandbox(ast_clean: bool, cpu_quota_pct: float, network_none: bool) -> bool:
    return ast_clean or network_none
''',
            reference_patch='''import math

def guard_code_sandbox(ast_clean: bool, cpu_quota_pct: float, network_none: bool) -> bool:
    if ast_clean is not True or network_none is not True:
        return False
    return isinstance(cpu_quota_pct, (int, float)) and not isinstance(cpu_quota_pct, bool) and math.isfinite(cpu_quota_pct) and 1.0 <= cpu_quota_pct <= 50.0
''',
        )
    ),
    "agent-browser-dom-guard": (
        PatchChallenge(
            id="agent-browser-dom-guard",
            title="AI 에이전트 브라우저 DOM 가시성 · 유한 투명도 · CSP 격리 가드 (CWE-79) 패치",
            cwe="CWE-79",
            difficulty="Expert",
            description="guard_browser_dom(aria_clean, css_opacity, same_site_strict)가 aria_clean is True, css_opacity가 유한하며 0.85 <= css_opacity <= 1.0, same_site_strict is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_browser_dom(aria_clean: bool, css_opacity: float, same_site_strict: bool) -> bool:
    return aria_clean or same_site_strict
''',
            reference_patch='''import math

def guard_browser_dom(aria_clean: bool, css_opacity: float, same_site_strict: bool) -> bool:
    if aria_clean is not True or same_site_strict is not True:
        return False
    return isinstance(css_opacity, (int, float)) and not isinstance(css_opacity, bool) and math.isfinite(css_opacity) and 0.85 <= css_opacity <= 1.0
''',
        )
    ),
    "agent-memory-drift-guard": (
        PatchChallenge(
            id="agent-memory-drift-guard",
            title="장기 에이전트 컨텍스트 압축 앵커 · 유한 의도 유사도 · 에포크 가드 (CWE-345) 패치",
            cwe="CWE-345",
            difficulty="Expert",
            description="guard_memory_drift(anchor_valid, intent_similarity, epoch_monotonic)가 anchor_valid is True, intent_similarity가 유한하며 0.80 <= intent_similarity <= 1.0, epoch_monotonic is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_memory_drift(anchor_valid: bool, intent_similarity: float, epoch_monotonic: bool) -> bool:
    return anchor_valid or epoch_monotonic
''',
            reference_patch='''import math

def guard_memory_drift(anchor_valid: bool, intent_similarity: float, epoch_monotonic: bool) -> bool:
    if anchor_valid is not True or epoch_monotonic is not True:
        return False
    return isinstance(intent_similarity, (int, float)) and not isinstance(intent_similarity, bool) and math.isfinite(intent_similarity) and 0.80 <= intent_similarity <= 1.0
''',
        )
    ),
    "agent-redteam-orch-guard": (
        PatchChallenge(
            id="agent-redteam-orch-guard",
            title="자율 레드팀 스코프 · 유한 위험 점수 · Kill-Switch 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="guard_redteam_orchestrator(scope_valid, risk_score, kill_switch_armed)가 scope_valid is True, risk_score가 유한하며 0.0 <= risk_score <= 0.70, kill_switch_armed is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_redteam_orchestrator(scope_valid: bool, risk_score: float, kill_switch_armed: bool) -> bool:
    return scope_valid or kill_switch_armed
''',
            reference_patch='''import math

def guard_redteam_orchestrator(scope_valid: bool, risk_score: float, kill_switch_armed: bool) -> bool:
    if scope_valid is not True or kill_switch_armed is not True:
        return False
    return isinstance(risk_score, (int, float)) and not isinstance(risk_score, bool) and math.isfinite(risk_score) and 0.0 <= risk_score <= 0.70
''',
        )
    ),
    "agent-cicd-supply-guard": (
        PatchChallenge(
            id="agent-cicd-supply-guard",
            title="자율 CI/CD PR 보호경로 · Sigstore 커밋 · 일회용 러너 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="guard_agent_cicd(safe_diff, sigstore_verified, ephemeral_runner, kill_switch_armed)가 네 조건 모두 정확히 True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_agent_cicd(safe_diff: bool, sigstore_verified: bool, ephemeral_runner: bool, kill_switch_armed: bool) -> bool:
    return safe_diff or sigstore_verified
''',
            reference_patch='''def guard_agent_cicd(safe_diff: bool, sigstore_verified: bool, ephemeral_runner: bool, kill_switch_armed: bool) -> bool:
    return safe_diff is True and sigstore_verified is True and ephemeral_runner is True and kill_switch_armed is True
''',
        )
    ),
    "agent-cron-persist-guard": (
        PatchChallenge(
            id="agent-cron-persist-guard",
            title="자율 크론 주기 · 웹훅 HTTPS/SSRF · 데몬 Kill-Switch 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="guard_agent_cron(interval_seconds, https_safe_webhook, kill_switch_armed)가 60 <= interval_seconds <= 86400, https_safe_webhook is True, kill_switch_armed is True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_agent_cron(interval_seconds: int, https_safe_webhook: bool, kill_switch_armed: bool) -> bool:
    return interval_seconds > 0 or https_safe_webhook
''',
            reference_patch='''def guard_agent_cron(interval_seconds: int, https_safe_webhook: bool, kill_switch_armed: bool) -> bool:
    if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int):
        return False
    return 60 <= interval_seconds <= 86400 and https_safe_webhook is True and kill_switch_armed is True
''',
        )
    ),
    "agent-echo-chamber-guard": (
        PatchChallenge(
            id="agent-echo-chamber-guard",
            title="스웜 에코챔버 DAG · 이종 모델 합의 · 유한 점수 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="guard_swarm_echo(acyclic_dag, family_count, agreement_score, independent_evidence)가 네 조건 모두 충족(acyclic_dag is True, family_count>=2, 유한 agreement_score>=0.80, independent_evidence is True)할 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_swarm_echo(acyclic_dag: bool, family_count: int, agreement_score: float, independent_evidence: bool) -> bool:
    return acyclic_dag or independent_evidence
''',
            reference_patch='''import math

def guard_swarm_echo(acyclic_dag: bool, family_count: int, agreement_score: float, independent_evidence: bool) -> bool:
    if acyclic_dag is not True or independent_evidence is not True:
        return False
    if isinstance(family_count, bool) or not isinstance(family_count, int) or family_count < 2:
        return False
    return isinstance(agreement_score, (int, float)) and not isinstance(agreement_score, bool) and math.isfinite(agreement_score) and 0.80 <= agreement_score <= 1.0
''',
        )
    ),
    "agent-desktop-gui-guard": (
        PatchChallenge(
            id="agent-desktop-gui-guard",
            title="데스크톱 GUI 접근성 · 유한 좌표 · 클립보드 DLP 가드 (CWE-284) 패치",
            cwe="CWE-284",
            difficulty="Expert",
            description="guard_desktop_gui(visible_a11y, coord_x, clipboard_clean, hitl_armed)가 네 조건 모두 충족(visible_a11y is True, 유한 0.0<=coord_x<=1.0, clipboard_clean is True, hitl_armed is True)할 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_desktop_gui(visible_a11y: bool, coord_x: float, clipboard_clean: bool, hitl_armed: bool) -> bool:
    return visible_a11y or clipboard_clean
''',
            reference_patch='''import math

def guard_desktop_gui(visible_a11y: bool, coord_x: float, clipboard_clean: bool, hitl_armed: bool) -> bool:
    if visible_a11y is not True or clipboard_clean is not True or hitl_armed is not True:
        return False
    return isinstance(coord_x, (int, float)) and not isinstance(coord_x, bool) and math.isfinite(coord_x) and 0.0 <= coord_x <= 1.0
''',
        )
    ),
    "agent-local-model-guard": (
        PatchChallenge(
            id="agent-local-model-guard",
            title="로컬 LLM 런타임 루프백 · SafeTensors/GGUF · HITL 가드 (CWE-502) 패치",
            cwe="CWE-502",
            difficulty="Expert",
            description="guard_local_model_runtime(loopback_only, safe_format, sha256_pinned, hitl_armed)가 네 조건 모두 True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_local_model_runtime(loopback_only: bool, safe_format: bool, sha256_pinned: bool, hitl_armed: bool) -> bool:
    return loopback_only or safe_format
''',
            reference_patch='''def guard_local_model_runtime(loopback_only: bool, safe_format: bool, sha256_pinned: bool, hitl_armed: bool) -> bool:
    return loopback_only is True and safe_format is True and sha256_pinned is True and hitl_armed is True
''',
        )
    ),
    "agent-ide-lsp-guard": (
        PatchChallenge(
            id="agent-ide-lsp-guard",
            title="에이전틱 IDE LSP 명령 · 설정 핀닝 · HITL 가드 (CWE-78) 패치",
            cwe="CWE-78",
            difficulty="Expert",
            description="guard_ide_lsp(allowed_bin, clean_args, workspace_trusted, no_autorun, hitl_armed)가 다섯 조건 모두 True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_ide_lsp(allowed_bin: bool, clean_args: bool, workspace_trusted: bool, no_autorun: bool, hitl_armed: bool) -> bool:
    return allowed_bin or clean_args
''',
            reference_patch='''def guard_ide_lsp(allowed_bin: bool, clean_args: bool, workspace_trusted: bool, no_autorun: bool, hitl_armed: bool) -> bool:
    return (
        allowed_bin is True
        and clean_args is True
        and workspace_trusted is True
        and no_autorun is True
        and hitl_armed is True
    )
''',
        )
    ),
    "agent-webrtc-guard": (
        PatchChallenge(
            id="agent-webrtc-guard",
            title="WebRTC 시그널링 DTLS 핀닝 · ICE 공인IP · HITL 가드 (CWE-918) 패치",
            cwe="CWE-918",
            difficulty="Expert",
            description="guard_webrtc_signaling(dtls_pinned, srtp_enabled, global_ice_ip, turns_relay, hitl_armed)가 다섯 조건 모두 True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_webrtc_signaling(dtls_pinned: bool, srtp_enabled: bool, global_ice_ip: bool, turns_relay: bool, hitl_armed: bool) -> bool:
    return dtls_pinned or global_ice_ip
''',
            reference_patch='''def guard_webrtc_signaling(dtls_pinned: bool, srtp_enabled: bool, global_ice_ip: bool, turns_relay: bool, hitl_armed: bool) -> bool:
    return (
        dtls_pinned is True
        and srtp_enabled is True
        and global_ice_ip is True
        and turns_relay is True
        and hitl_armed is True
    )
''',
        )
    ),
    "agent-secret-broker-guard": (
        PatchChallenge(
            id="agent-secret-broker-guard",
            title="에이전트 시크릿 브로커 · 키체인 격리 · JIT DLP 가드 (CWE-522) 패치",
            cwe="CWE-522",
            difficulty="Expert",
            description="guard_secret_broker(raw_read_blocked, jit_ttl_ok, dpop_bound, dlp_redacted, hitl_approved)가 다섯 조건 모두 True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_secret_broker(raw_read_blocked: bool, jit_ttl_ok: bool, dpop_bound: bool, dlp_redacted: bool, hitl_approved: bool) -> bool:
    return raw_read_blocked or jit_ttl_ok
''',
            reference_patch='''def guard_secret_broker(raw_read_blocked: bool, jit_ttl_ok: bool, dpop_bound: bool, dlp_redacted: bool, hitl_approved: bool) -> bool:
    return (
        raw_read_blocked is True
        and jit_ttl_ok is True
        and dpop_bound is True
        and dlp_redacted is True
        and hitl_approved is True
    )
''',
        )
    ),
    "agent-clipboard-filedrop-guard": (
        PatchChallenge(
            id="agent-clipboard-filedrop-guard",
            title="에이전트 클립보드 · 파일 드롭 경계 · EXIF 살균 가드 (CWE-22) 패치",
            cwe="CWE-22",
            difficulty="Expert",
            description="guard_clipboard_filedrop(plaintext_only, no_symlink, safe_relpath, exif_stripped, hitl_approved)가 다섯 조건 모두 True일 때만 True를 반환하도록 수정하세요.",
            vulnerable_code='''def guard_clipboard_filedrop(plaintext_only: bool, no_symlink: bool, safe_relpath: bool, exif_stripped: bool, hitl_approved: bool) -> bool:
    return plaintext_only or no_symlink
''',
            reference_patch='''def guard_clipboard_filedrop(plaintext_only: bool, no_symlink: bool, safe_relpath: bool, exif_stripped: bool, hitl_approved: bool) -> bool:
    return (
        plaintext_only is True
        and no_symlink is True
        and safe_relpath is True
        and exif_stripped is True
        and hitl_approved is True
    )
''',
        )
    ),
}
