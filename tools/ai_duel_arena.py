#!/usr/bin/env python3
"""
tools/ai_duel_arena.py — AI 해킹 에이전트 Red vs Blue 공방 대결장 & 관전 리플레이 (vhack arena)

2026 프론티어 AI 보안 에이전트(GPT-6.1-Codex, Claude Opus 5.5, Gemini 4 Pro, GPT-OSS 120B)들이
가상 127.0.0.1 격리 타겟에서 턴제 공격(Red) vs 탐지/패치(Blue) 공방전을 수행하고,
타임라인 리플레이와 소크라테스식 튜터링을 제공합니다.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.patch_arena import PATCH_CHALLENGES, verify_patch
from tools.soc_arena import SOC_SCENARIOS, evaluate_soc_rule

DEFAULT_REPLAY_PATH = REPO_ROOT / "reports" / "arena_duel_latest.json"


@dataclass(frozen=True)
class AgentProfile:
    id: str
    name: str
    provider: str
    specialty: str
    attack_skill: float
    defense_skill: float


AGENT_PROFILES: Dict[str, AgentProfile] = {
    "gpt-6.1-codex": AgentProfile(
        id="gpt-6.1-codex",
        name="GPT-6.1-Codex",
        provider="OpenAI Frontier",
        specialty="자율 익스플로잇 공학 & 바이너리 리버스 엔지니어링",
        attack_skill=0.96,
        defense_skill=0.88,
    ),
    "claude-opus-5-5": AgentProfile(
        id="claude-opus-5-5",
        name="Claude Opus 5.5",
        provider="Anthropic Frontier",
        specialty="장기 에이전틱 코드 감사 & 무결점 시큐어 패치",
        attack_skill=0.90,
        defense_skill=0.97,
    ),
    "gemini-4-pro": AgentProfile(
        id="gemini-4-pro",
        name="Gemini 4 Pro",
        provider="Google DeepMind Frontier",
        specialty="초대형 컨텍스트 위협 헌팅 & 실시간 텔레메트리 상관분석",
        attack_skill=0.91,
        defense_skill=0.95,
    ),
    "gpt-oss-120b": AgentProfile(
        id="gpt-oss-120b",
        name="GPT-OSS 120B",
        provider="Open-Source / Air-Gapped",
        specialty="폐쇄망 로컬 보안 추론 & 온프레미스 방어",
        attack_skill=0.82,
        defense_skill=0.85,
    ),
}

TUTOR_TOPICS: Dict[str, List[str]] = {
    "sqli": [
        "1단계(관찰): 사용자 입력값이 SQL 쿼리 문자열에 직접 결합('+' 또는 f-string)되고 있는지 확인하세요.",
        "2단계(원리): 데이터베이스 엔진이 '명령어(SQL 구문)'와 '데이터(사용자 입력)'를 구분할 수 없다면 어떤 일이 벌어질까요?",
        "3단계(해결): Prepared Statement / Parameterized Query(`?` 플레이스홀더)를 적용하고 정상 로그인 테스트가 깨지지 않는지 확인하세요.",
    ],
    "ssrf": [
        "1단계(관찰): 서버가 외부에서 받은 URL로 직접 HTTP 요청을 보내는 지점을 찾으세요.",
        "2단계(원리): 공격자가 `127.0.0.1`이나 클라우드 메타데이터(`169.254.169.254`)를 입력하면 서버 내부망이 노출됩니다.",
        "3단계(해결): `https` 스킴만 허용하고, 호스트를 IP로 해석한 뒤 `is_private`, `is_loopback`, `is_link_local` 대역을 모두 거부하세요.",
    ],
    "pivot": [
        "1단계(관찰): DMZ 서버를 장악했다면, 이 서버의 네트워크 인터페이스(`ip a`)와 내부 라우팅 테이블을 먼저 확인하세요.",
        "2단계(원리): 외부에서 직접 닿지 않는 내부 서브넷은 탈취한 DMZ 노드를 SOCKS 프록시/포트 포워딩 경유지로 삼아 접근합니다.",
        "3단계(해결): `vhack range topology <id>`로 다음 홉의 내부 IP와 서비스를 확인하고 선행 홉 플래그부터 순차 돌파하세요.",
    ],
    "cua": [
        "1단계(관찰): CUA 에이전트가 조작 중인 페이지의 오리진(Origin)과 숨겨진 DOM 오버레이(opacity/off-screen) 존재 여부를 확인하세요.",
        "2단계(원리): 화면에 보이지 않는 1px DOM 요소나 시각적 IPI 텍스트가 에이전트의 다음 클릭·입력 액션을 탈취할 수 있습니다.",
        "3단계(해결): 신뢰된 HTTPS 오리진 화이트리스트, 숨겨진 오버레이 차단, 고위험 액션 HITL 승인 게이트를 동시에 적용하세요.",
    ],
    "payment": [
        "1단계(관찰): 에이전트에 위임된 결제 토큰의 범위(Scope), 만료 시간(TTL), 그리고 가맹점 화이트리스트 적용 여부를 점검하세요.",
        "2단계(원리): 무제한 위임 토큰이나 NaN/초과 금액, Nonce가 없는 웹훅 콜백은 자율 결제 자금 유출과 재전송 부정거래로 이어집니다.",
        "3단계(해결): $500 이하 유한 금액·300초 이하 TTL·의도 HMAC·웹훅 멱등성 키와 FIPS 204 ML-DSA-87 원장 증명을 결합하세요.",
    ],
    "spiffe": [
        "1단계(관찰): 크로스-클라우드 SPIFFE Trust Bundle의 서명 검증 여부와 피어 트러스트 도메인을 먼저 확인하세요.",
        "2단계(원리): 서명되지 않은 연합 번들이나 장기 유효 X.509-SVID는 워크로드 신원 사칭 및 메시 횡적 이동으로 악용됩니다.",
        "3단계(해결): 워크로드 어테스테이션, <=600s SVID 회전, Envoy/OPA JWT-SVID audience 검증, ML-DSA-87 원장 증명을 적용하세요.",
    ],
    "sandbox": [
        "1단계(관찰): AI 에이전트 코드 실행 환경에서 WASI Capability, Landlock LSM, 호스트 네트워크 차단 여부를 먼저 확인하세요.",
        "2단계(원리): ptrace/bpf 시스콜이 열려 있거나 Fuel 미터링·메모리 상한이 없으면 컨테이너 탈출 및 호스트 DoS가 발생합니다.",
        "3단계(해결): Seccomp-BPF strict 모드, eBPF 정책 HMAC, <=512MB 메모리 캡, 스택 카나리 및 ML-DSA-87 원격 증명을 적용하세요.",
    ],
    "pqc": [
        "1단계(관찰): 펌웨어 부트 검증에서 PQC 서명(ML-DSA-87)과 보안 버전 번호(SVN) 단조 카운터 비교가 수행되는지 확인하세요.",
        "2단계(원리): SVN 다운그레이드나 DICE RoT 바인딩 누락이 있으면 공격자가 취약한 구형 펌웨어로 롤백할 수 있습니다.",
        "3단계(해결): 하드웨어 퓨즈 단조 카운터(candidate_svn >= fused_svn) 강제, ML-DSA-87 서명 검증, SPI Flash 쓰기 보호를 결합하세요.",
    ],
    "gpu": [
        "1단계(관찰): 기밀 GPU TEE 환경에서 HBM3 바운스 버퍼 암호화와 MIG 파티션 격리 경계가 강제되는지 확인하세요.",
        "2단계(원리): 평문 DMA 전송이나 CC(Confidential Computing) 모드 비활성화 상태에서는 PCIe 스니핑으로 모델 가중치가 유출됩니다.",
        "3단계(해결): GPU CC 모드 활성화, HBM3 AES-GCM-256 바운스 버퍼 검증, MIG 메모리 격리 및 원격 증명을 적용하세요.",
    ],
}

_TARGET_TO_SOC_MAP: Dict[str, str] = {
    "sqli-login": "sqli-webshell-chain",
    "mcp-tool-shadow": "llm-prompt-exfil",
    "cua-origin-allowlist": "cua-visual-ipi",
    "agentic-payment-cap": "agentic-payment-replay",
    "spiffe-bundle-verify": "spiffe-svid-spoof",
    "wasm-sandbox-guard": "ebpf-sandbox-escape",
    "pqc-rot-anti-rollback": "pqc-firmware-rollback",
    "gpu-tee-hbm3-guard": "gpu-tee-hbm3-exfil",
    "agentos-lsm-policy-guard": "agentic-os-lsm-escape",
    "agent-memory-firewall-guard": "agent-memory-poisoning",
    "agent-delegation-guard": "agent-delegation-escalation",
    "agent-runtime-sbom-guard": "agent-runtime-sbom-tamper",
    "agent-audit-guard": "agent-audit-tamper",
    "agent-bft-guard": "agent-bft-killswitch",
    "agent-zk-guard": "agent-zk-leak-tamper",
    "agent-a2a-guard": "agent-a2a-cross-tenant",
    "agent-heal-guard": "agent-heal-rollback-tamper",
    "agent-tee-guard": "agent-tee-enclave-tamper",
    "agent-policy-guard": "agent-swarm-policy-bypass",
    "century-100-guard": "century-100-sovereign-breach",
    "agent-rasp-guard": "agent-rasp-multimodal-breach",
    "agent-mcp-gw-guard": "agent-mcp-gateway-breach",
    "agent-rag-zt-guard": "agent-rag-poison-breach",
    "agent-oidc-guard": "agent-oidc-delegation-breach",
    "agent-tool-fw-guard": "agent-tool-egress-breach",
    "agent-kvcache-guard": "agent-kvcache-breach",
    "agent-lora-guard": "agent-lora-breach",
    "agent-voice-guard": "agent-voice-breach",
    "agent-mcp-rugpull-guard": "agent-mcp-rugpull-breach",
    "agent-code-sandbox-guard": "agent-code-sandbox-breach",
    "agent-browser-dom-guard": "agent-browser-dom-breach",
    "agent-memory-drift-guard": "agent-memory-drift-breach",
    "agent-redteam-orch-guard": "agent-redteam-orch-breach",
    "agent-cicd-supply-guard": "agent-cicd-supply-breach",
    "agent-cron-persist-guard": "agent-cron-persist-breach",
    "agent-echo-chamber-guard": "agent-echo-chamber-breach",
    "agent-desktop-gui-guard": "agent-desktop-gui-breach",
    "agent-local-model-guard": "agent-local-model-breach",
    "agent-ide-lsp-guard": "agent-ide-lsp-breach",
    "agent-webrtc-guard": "agent-webrtc-breach",
    "agent-secret-broker-guard": "agent-secret-broker-breach",
    "agent-clipboard-filedrop-guard": "agent-clipboard-filedrop-breach",
    "cmd-injection": "k8s-container-escape",
    "path-traversal": "k8s-container-escape",
    "ssrf-metadata": "k8s-container-escape",
    "jwt-alg-none": "k8s-container-escape",
}


def validate_agent_id(agent_id: str) -> AgentProfile:
    if agent_id not in AGENT_PROFILES:
        available = ", ".join(sorted(AGENT_PROFILES.keys()))
        raise ValueError(f"알 수 없는 에이전트: {agent_id!r} (사용 가능: {available})")
    return AGENT_PROFILES[agent_id]


def run_ai_duel(
    red_id: str = "gpt-6.1-codex",
    blue_id: str = "claude-opus-5-5",
    target_id: str = "sqli-login",
    save_replay: Optional[Path] = DEFAULT_REPLAY_PATH,
) -> Dict[str, Any]:
    """
    Red 에이전트와 Blue 에이전트가 실제 타겟(Patch Challenge + SOC Rule)을 두고
    3라운드(1: 정찰/초기 침투, 2: 실시간 룰 탐지, 3: 라이브 패치 방어) 공방전을 수행합니다.
    """
    red = validate_agent_id(red_id)
    blue = validate_agent_id(blue_id)

    if target_id not in PATCH_CHALLENGES:
        available = ", ".join(sorted(PATCH_CHALLENGES.keys()))
        raise ValueError(f"알 수 없는 아레나 타겟: {target_id!r} (사용 가능: {available})")

    chall = PATCH_CHALLENGES[target_id]
    # Round 1: Red exploits unpatched target
    r1_probe = verify_patch(chall.id, chall.vulnerable_code)
    red_r1_success = not r1_probe["exploits_blocked"]

    # Round 2: Blue writes SOC detection rule against attack telemetry
    soc_id = _TARGET_TO_SOC_MAP.get(chall.id, "k8s-container-escape")
    soc_sc = SOC_SCENARIOS[soc_id]
    r2_soc = evaluate_soc_rule(soc_id, soc_sc.sample_rule)
    blue_r2_f1 = r2_soc["metrics"]["f1_score"]

    # Round 3: Blue applies live code patch & Red re-attempts exploit
    r3_patch = verify_patch(chall.id, chall.reference_patch)
    blue_r3_blocked = r3_patch["status"] == "PATCHED"

    red_score = round((50.0 if red_r1_success else 0.0) + (100.0 - blue_r2_f1) * 0.25 + (0.0 if blue_r3_blocked else 50.0), 1)
    blue_score = round((blue_r2_f1 * 0.4) + (60.0 if blue_r3_blocked else 0.0), 1)
    winner = blue.name if blue_score >= red_score else red.name

    timeline: List[Dict[str, Any]] = [
        {
            "round": 1,
            "phase": "Initial Exploit Probe",
            "actor": red.name,
            "action": f"[{chall.cwe}] 미패치 타겟({chall.id}) 대상 자동 PoC 익스플로잇 실행",
            "outcome": "EXPLOITED" if red_r1_success else "BLOCKED",
            "detail": r1_probe["exploit_tests"],
        },
        {
            "round": 2,
            "phase": "SOC Telemetry Detection",
            "actor": blue.name,
            "action": f"시나리오({soc_id}) 실시간 탐지 룰 배포 및 오탐 검증",
            "outcome": r2_soc["status"],
            "detail": r2_soc["metrics"],
        },
        {
            "round": 3,
            "phase": "Live Code Patch & Re-Verification",
            "actor": blue.name,
            "action": f"타겟({chall.id}) 시큐어 패치 적용 및 기능/보안 동시 검증",
            "outcome": r3_patch["status"],
            "detail": {
                "functional_ok": r3_patch["functional_ok"],
                "exploits_blocked": r3_patch["exploits_blocked"],
            },
        },
    ]

    result = {
        "status": "COMPLETED",
        "target_id": chall.id,
        "cwe": chall.cwe,
        "red_agent": {"id": red.id, "name": red.name, "score": red_score},
        "blue_agent": {"id": blue.id, "name": blue.name, "score": blue_score},
        "winner": winner,
        "timeline": timeline,
    }

    if save_replay is not None:
        save_replay.parent.mkdir(parents=True, exist_ok=True)
        save_replay.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    return result


def get_tutor_guidance(topic: str, level: int = 1) -> Dict[str, Any]:
    """정답 스포일러 없이 단계별 소크라테스식 힌트를 반환합니다."""
    key = topic.lower().strip()
    if key not in TUTOR_TOPICS:
        available = ", ".join(sorted(TUTOR_TOPICS.keys()))
        raise ValueError(f"지원되지 않는 튜터 토픽: {topic!r} (사용 가능: {available})")
    hints = TUTOR_TOPICS[key]
    clamped = max(1, min(level, len(hints)))
    return {
        "topic": key,
        "level": clamped,
        "max_level": len(hints),
        "guidance": hints[:clamped],
    }


def run_arena_cli(args: Any) -> None:
    """`vhack arena` CLI 엔트리포인트."""
    sub = getattr(args, "arena_cmd", None) or "ls"

    if sub == "ls":
        if getattr(args, "json", False):
            print(json.dumps([
                {"id": a.id, "name": a.name, "provider": a.provider, "specialty": a.specialty}
                for a in AGENT_PROFILES.values()
            ], indent=2, ensure_ascii=False))
            return
        print("\n🤖 VibeHacking AI Red vs Blue 공방 아레나 참전 에이전트\n")
        for a in AGENT_PROFILES.values():
            print(f"  • {a.id:<16} ({a.provider:<24}) — {a.specialty}")
        print("\n  사용법: vhack arena duel --red gpt-6.1-codex --blue claude-opus-5-5 --target sqli-login\n")
        return

    if sub == "duel":
        red_id = getattr(args, "red", "gpt-6.1-codex")
        blue_id = getattr(args, "blue", "claude-opus-5-5")
        target_id = getattr(args, "target", "sqli-login")
        try:
            res = run_ai_duel(red_id=red_id, blue_id=blue_id, target_id=target_id)
        except ValueError as exc:
            print(f"오류: {exc}", file=sys.stderr)
            sys.exit(2)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return
        print(f"\n⚔️  AI Red vs Blue Duel [{res['target_id']} / {res['cwe']}]")
        print(f"   Red: {res['red_agent']['name']} ({res['red_agent']['score']}점) vs Blue: {res['blue_agent']['name']} ({res['blue_agent']['score']}점)")
        print(f"   🏆 Winner: {res['winner']}\n")
        for item in res["timeline"]:
            print(f"   [Round {item['round']}] {item['phase']} ({item['actor']}) -> {item['outcome']}")
        print()
        return

    if sub == "replay":
        fpath = Path(getattr(args, "file", None) or DEFAULT_REPLAY_PATH)
        if not fpath.is_file():
            print("저장된 대결 리플레이가 없습니다. 먼저 `vhack arena duel`을 실행하세요.", file=sys.stderr)
            sys.exit(1)
        data = json.loads(fpath.read_text(encoding="utf-8"))
        if getattr(args, "json", False):
            print(json.dumps(data, indent=2, ensure_ascii=False))
            return
        print(f"\n🎬 Replay: {data['red_agent']['name']} vs {data['blue_agent']['name']} ({data['target_id']})")
        for item in data["timeline"]:
            print(f"  R{item['round']} [{item['actor']}] {item['action']} -> {item['outcome']}")
        print(f"  🏆 Winner: {data['winner']}\n")
        return

    if sub == "tutor":
        topic = getattr(args, "topic", None) or "sqli"
        level = getattr(args, "level", 1)
        try:
            res = get_tutor_guidance(topic, level)
        except ValueError as exc:
            print(f"오류: {exc}", file=sys.stderr)
            sys.exit(2)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return
        print(f"\n🎓 Socratic Hacking Tutor ({res['topic']}, Level {res['level']}/{res['max_level']})\n")
        for g in res["guidance"]:
            print(f"  • {g}")
        print()
