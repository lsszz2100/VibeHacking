#!/usr/bin/env python3
"""
tools/cyber_range.py — 다중 홉 기업망 침투 레인지 오케스트레이터 (vhack range)

기존 단일 컨테이너(127.0.0.1:80xx) 실습 랩들을 DMZ -> App/API -> Internal -> Core
다중 네트워크 존(Multi-Zone)으로 연결하여 실제 킬체인(Kill-Chain) 피벗팅 훈련을 제공합니다.
모든 외부 노출 포트는 127.0.0.1 루프백으로만 바인딩되며, 내부망은 Docker internal 네트워크로 격리됩니다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
LABS_DIR = REPO_ROOT / "labs"
DEFAULT_PROGRESS_FILE = Path.home() / ".vhack_range_progress.json"
RANGE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")


@dataclass(frozen=True)
class RangeHop:
    hop: int
    zone: str
    lab_id: str
    service_name: str
    subnet: str
    ip_addr: str
    exposed_port: Optional[int]
    pivot_technique: str
    mitre_id: str
    objective: str


@dataclass(frozen=True)
class RangeScenario:
    id: str
    title: str
    difficulty: str
    description: str
    jumpbox_port: int
    hops: List[RangeHop] = field(default_factory=list)


RANGE_SCENARIOS: Dict[str, RangeScenario] = {
    "corp-ad-breach": RangeScenario(
        id="corp-ad-breach",
        title="기업 내부망 Active Directory 풀 킬체인 침투",
        difficulty="Intermediate",
        description="DMZ 웹 취약점으로 거점을 확보한 뒤, API BOLA와 Kerberoasting 피벗팅을 거쳐 코어 DB를 장악합니다.",
        jumpbox_port=18001,
        hops=[
            RangeHop(1, "DMZ", "01", "dmz-web-portal", "10.20.1.0/24", "10.20.1.10", 18001, "SQLi / XSS Foothold", "T1190", "DMZ 웹 포털 인증 우회 및 내부 API 키 획득"),
            RangeHop(2, "APP-TIER", "52", "internal-api-gw", "10.20.2.0/24", "10.20.2.20", None, "SOCKS5 Pivot + BOLA IDOR", "T1090", "내부 API 게이트웨이 피벗 후 관리자 서비스 토큰 탈취"),
            RangeHop(3, "CORP-AD", "54", "corp-ad-dc", "10.20.3.0/24", "10.20.3.30", None, "Kerberoasting / Pass-the-Hash", "T1558.003", "도메인 컨트롤러 서비스 티켓 크래킹 및 DA 권한 상승"),
            RangeHop(4, "CROWN-CORE", "23", "crown-jewel-db", "10.20.4.0/24", "10.20.4.40", None, "Lateral Movement -> DB Dump", "T1005", "코어 데이터베이스 접속 및 최종 기밀 플래그 추출"),
        ],
    ),
    "cloud-k8s-pivot": RangeScenario(
        id="cloud-k8s-pivot",
        title="클라우드 네이티브 & 쿠버네티스 탈출 피벗 레인지",
        difficulty="Advanced",
        description="외부 DevSecOps 파이프라인에서 시작해 서버리스 SSRF, K8s 컨테이너 탈출, 클라우드 IAM 장악까지 수행합니다.",
        jumpbox_port=18002,
        hops=[
            RangeHop(1, "DMZ", "18", "ci-webhook-gw", "10.30.1.0/24", "10.30.1.10", 18002, "CI/CD Secret Leak", "T1552.001", "빌드 웹훅 로그에서 서버리스 호출 자격증명 획득"),
            RangeHop(2, "SERVERLESS", "53", "lambda-worker", "10.30.2.0/24", "10.30.2.20", None, "SSRF -> IMDSv1 Token Theft", "T1552.005", "서버리스 함수 SSRF로 클러스터 메타데이터 토큰 탈취"),
            RangeHop(3, "K8S-NODE", "17", "k8s-worker-pod", "10.30.3.0/24", "10.30.3.30", None, "Privileged Pod Escape", "T1611", "특권 파드 호스트 마운트 탈출 및 kubelet 인증서 획득"),
            RangeHop(4, "CLOUD-CORE", "14", "iam-control-plane", "10.30.4.0/24", "10.30.4.40", None, "IAM AssumeRole Escalation", "T1078.004", "클라우드 컨트롤 플레인 관리자 역할 승격 완료"),
        ],
    ),
    "ai-supply-chain": RangeScenario(
        id="ai-supply-chain",
        title="에이전틱 AI & 연합학습 공급망 복합 침투",
        difficulty="Expert",
        description="LLM 게이트웨이 인젝션으로 에이전트 메모리를 오염시키고 연합학습 집계 서버와 모델 가중치 저장소를 침투합니다.",
        jumpbox_port=18003,
        hops=[
            RangeHop(1, "DMZ", "69", "llm-gateway", "10.40.1.0/24", "10.40.1.10", 18003, "Indirect Prompt Injection", "AML.T0051", "LLM 게이트웨이 시스템 프롬프트 및 내부 에이전트 엔드포인트 유출"),
            RangeHop(2, "AGENT-BUS", "72", "agent-memory-store", "10.40.2.0/24", "10.40.2.20", None, "Vector Memory Poisoning", "AML.T0020", "에이전트 장기 기억 벡터 DB 오염으로 내부 연합학습 API 호출 유도"),
            RangeHop(3, "FED-MESH", "78", "fed-ai-aggregator", "10.40.3.0/24", "10.40.3.30", None, "Byzantine Gradient Pivot", "AML.T0018", "연합학습 집계 노드 인증 우회 및 모델 가중치 저장소 접근"),
            RangeHop(4, "MODEL-VAULT", "65", "model-weight-vault", "10.40.4.0/24", "10.40.4.40", None, "Artifact Decryption", "T1555", "모델 가중치 금고 복호화 키 추출 및 마스터 플래그 획득"),
        ],
    ),
    "telco-6g-pqc": RangeScenario(
        id="telco-6g-pqc",
        title="6G NTN · O-RAN & 양자내성 코어망 침투",
        difficulty="Expert",
        description="O-RAN Near-RT RIC에서 시작해 eBPF 커널 센서 우회, PQC 다운그레이드, 위성 광통신 코어까지 검증합니다.",
        jumpbox_port=18004,
        hops=[
            RangeHop(1, "EDGE-RAN", "79", "oran-near-rt-ric", "10.50.1.0/24", "10.50.1.10", 18004, "E2 Interface Spoofing", "T1200", "O-RAN xApp 비인가 등록으로 E2 제어 평면 거점 확보"),
            RangeHop(2, "KERNEL-GW", "56", "ebpf-security-gw", "10.50.2.0/24", "10.50.2.20", None, "RingBuffer Evasion Pivot", "T1014", "eBPF 커널 게이트웨이 필터 우회 후 코어 PQC 프록시 진입"),
            RangeHop(3, "PQC-TRANSIT", "67", "pqc-migration-proxy", "10.50.3.0/24", "10.50.3.30", None, "Hybrid Cipher Downgrade", "T1557", "X25519+ML-KEM-768 다운그레이드 시뮬레이션 및 세션 키 추출"),
            RangeHop(4, "SATCOM-CORE", "77", "satcom-qkd-core", "10.50.4.0/24", "10.50.4.40", None, "QKD Control Plane Pivot", "T1040", "위성 광통신 QKD 키 분배 로그 검증 및 최종 플래그 탈취"),
        ],
    ),
    "cxl-fabric-breach": RangeScenario(
        id="cxl-fabric-breach",
        title="CXL 3.1 분산 메모리 패브릭 & 기밀 TDISP 킬체인 침투",
        difficulty="Expert",
        description="PCIe 6.0 에지 호스트에서 시작해 CXL.mem HDM 디코더, IDE 스누프 격리, TDISP 하드웨어 원격 증명 코어까지 검증합니다.",
        jumpbox_port=18005,
        hops=[
            RangeHop(1, "CXL-HOST", "80", "cxl-edge-host", "10.60.1.0/24", "10.60.1.10", 18005, "HDM Decoder Enum", "T1200", "Type-3 메모리 풀 호스트 진입 및 HDM 매핑 감사"),
            RangeHop(2, "IDE-SWITCH", "71", "gpu-cxl-switch", "10.60.2.0/24", "10.60.2.20", None, "Snoop Timing Pivot", "T1040", "CXL.cache 스누프 필터 격리 검증 및 사이드채널 차단 확인"),
            RangeHop(3, "TEE-ENCLAVE", "67", "confidential-tee-node", "10.60.3.0/24", "10.60.3.30", None, "TDISP State Audit", "T1557", "TDISP CONFIG_LOCKED 상태 전이 및 AES-GCM-256 키 검증"),
            RangeHop(4, "FABRIC-ROT", "80", "cxl-tdisp-core", "10.60.4.0/24", "10.60.4.40", None, "ML-DSA-87 Quorum", "T1552", "NIST FIPS 204 ML-DSA-87 패브릭 쿼럼 원격 증명 및 최종 플래그 탈취"),
        ],
    ),
    "cua-agent-hijack": RangeScenario(
        id="cua-agent-hijack",
        title="CUA 브라우저 에이전트 시각적 IPI & DOM 오버레이 탈취 킬체인",
        difficulty="Expert",
        description="CUA 브라우저 격리 게이트웨이에서 시작해 시각적 IPI OCR 정제 우회, HITL 승인 게이트, ML-DSA-87 궤적 증명 코어까지 검증합니다.",
        jumpbox_port=18006,
        hops=[
            RangeHop(1, "CUA-BROWSER", "81", "cua-origin-proxy", "10.70.1.0/24", "10.70.1.10", 18006, "Origin Allowlist Probe", "AML.T0051", "비인가 오리진 리다이렉트 및 SPIFFE SVID 세션 바인딩 감사"),
            RangeHop(2, "VISUAL-GUARD", "69", "visual-ocr-sanitizer", "10.70.2.0/24", "10.70.2.20", None, "Visual IPI & DOM Overlay", "AML.T0048", "숨겨진 DOM 오버레이 및 1px 시각적 프롬프트 인젝션 정제 우회"),
            RangeHop(3, "HITL-GATE", "66", "cua-hitl-enforcer", "10.70.3.0/24", "10.70.3.30", None, "HITL Rate-Limit Pivot", "T1078", "고위험 액션(결제/자격증명) HITL 승인 게이트 및 분당 30회 제한 검증"),
            RangeHop(4, "CUA-ATTEST", "81", "cua-trajectory-rot", "10.70.4.0/24", "10.70.4.40", None, "ML-DSA-87 Trajectory Proof", "T1552", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 궤적 원격 증명 및 최종 플래그 탈취"),
        ],
    ),
    "agentic-payment-fraud": RangeScenario(
        id="agentic-payment-fraud",
        title="AI 에이전틱 자율 결제 위임 토큰 & 웹훅 재전송 탈취 킬체인",
        difficulty="Expert",
        description="위임 결제 게이트웨이에서 시작해 자율 결제 한도 우회, 가맹점 웹훅 재전송, ML-DSA-87 쿼럼 결제 원장 코어까지 검증합니다.",
        jumpbox_port=18007,
        hops=[
            RangeHop(1, "PAY-DELEGATE", "82", "pay-token-broker", "10.80.1.0/24", "10.80.1.10", 18007, "Scope & TTL Probe", "T1550", "위임 결제 토큰 최소 권한·TTL(<=300s)·SPIFFE SVID 바인딩 감사"),
            RangeHop(2, "SPEND-CAP", "22", "pay-intent-signer", "10.80.2.0/24", "10.80.2.20", None, "Spend Cap & Intent HMAC", "T1565", "$500 자율 결제 한도·일일 상한 및 결제 의도 HMAC 무결성 검증"),
            RangeHop(3, "WEBHOOK-HUB", "52", "merchant-callback", "10.80.3.0/24", "10.80.3.30", None, "Webhook Replay Pivot", "T1550", "가맹점 웹훅 타임스탬프 신선도·Nonce 재전송 차단·멱등성 키 검증"),
            RangeHop(4, "LEDGER-ROT", "82", "pqc-payment-ledger", "10.80.4.0/24", "10.80.4.40", None, "ML-DSA-87 Ledger Quorum", "T1552", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 결제 원장 원격 증명"),
        ],
    ),
    "spiffe-mesh-federation": RangeScenario(
        id="spiffe-mesh-federation",
        title="멀티클라우드 SPIFFE/SPIRE 제로트러스트 메시 연합 탈취 킬체인",
        difficulty="Expert",
        description="SPIFFE Trust Bundle 게이트웨이에서 시작해 워크로드 어테스테이션 우회, Envoy/OPA JWT-SVID, ML-DSA-87 연합 원장 코어까지 검증합니다.",
        jumpbox_port=18008,
        hops=[
            RangeHop(1, "BUNDLE-GW", "83", "spiffe-bundle-sync", "10.90.1.0/24", "10.90.1.10", 18008, "Trust Bundle Probe", "T1552", "크로스-클라우드 SPIFFE Trust Bundle 서명 및 트러스트 도메인 연합 감사"),
            RangeHop(2, "ATTEST-NODE", "10", "spire-agent-tpm", "10.90.2.0/24", "10.90.2.20", None, "Workload Attestation", "T1078", "K8s/TPM 워크로드 어테스테이션 및 <=600s X.509-SVID 회전 검증"),
            RangeHop(3, "ENVOY-OPA", "38", "envoy-mtls-proxy", "10.90.3.0/24", "10.90.3.30", None, "OPA & JWT-SVID Pivot", "T1550", "Envoy mTLS 피어 SPIFFE ID 검증 및 OPA JWT-SVID audience 인가"),
            RangeHop(4, "MESH-ROT", "83", "pqc-spiffe-quorum", "10.90.4.0/24", "10.90.4.40", None, "ML-DSA-87 Mesh Quorum", "T1552", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 SPIFFE 원장 원격 증명"),
        ],
    ),
    "agent-wasm-ebpf-sandbox": RangeScenario(
        id="agent-wasm-ebpf-sandbox",
        title="AI 에이전트 Wasmtime WASI & eBPF/Seccomp 샌드박스 탈출 방어 킬체인",
        difficulty="Expert",
        description="Wasmtime WASI 런타임에서 시작해 Landlock LSM 경로 격리, Seccomp-BPF ptrace/bpf 차단, ML-DSA-87 샌드박스 원격 증명까지 검증합니다.",
        jumpbox_port=18009,
        hops=[
            RangeHop(1, "WASI-EDGE", "84", "wasmtime-runner", "10.95.1.0/24", "10.95.1.10", 18009, "WASI & Landlock Probe", "T1611", "WASI Capability 최소화, Landlock LSM 및 <=512MB 메모리 상한 검증"),
            RangeHop(2, "SECCOMP-BPF", "56", "ebpf-lsm-guard", "10.95.2.0/24", "10.95.2.20", None, "Syscall Filter Pivot", "T1611", "Seccomp-BPF ptrace/bpf 차단 및 eBPF 정책 HMAC 무결성 검증"),
            RangeHop(3, "FUEL-MEM", "84", "wasm-linear-mem", "10.95.3.0/24", "10.95.3.30", None, "Fuel & Canary Guard", "T1499", "Wasm Fuel 미터링, 선형 메모리 경계 검사 및 스택 카나리 검증"),
            RangeHop(4, "SBOX-ROT", "84", "pqc-sandbox-quorum", "10.95.4.0/24", "10.95.4.40", None, "ML-DSA-87 Sandbox Quorum", "T1611", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 샌드박스 원격 증명"),
        ],
    ),
    "pqc-firmware-rot": RangeScenario(
        id="pqc-firmware-rot",
        title="포스트 양자 펌웨어 서명 & 하드웨어 Root-of-Trust 침투·방어 킬체인",
        difficulty="Expert",
        description="DICE 부트로더에서 시작해 단조 카운터 안티 롤백, BMC JTAG/Redfish SPIFFE mTLS, ML-DSA-87 3노드 RoT 원격 증명까지 검증합니다.",
        jumpbox_port=18010,
        hops=[
            RangeHop(1, "DICE-BOOT", "85", "uefi-mldsa87-boot", "10.96.1.0/24", "10.96.1.10", 18010, "DICE & ML-DSA-87 Boot", "T1542", "DICE UDI 검증, FIPS 204 ML-DSA-87 부트로더 서명 및 SPI Flash 쓰기 보호"),
            RangeHop(2, "TPM-SVN", "85", "tpm2-anti-rollback", "10.96.2.0/24", "10.96.2.20", None, "Anti-Rollback Pivot", "T1542", "하드웨어 단조 카운터 SVN 검증 및 TPM 2.0 PCR 쿼트 HMAC 봉인"),
            RangeHop(3, "BMC-REDFISH", "48", "bmc-spiffe-guard", "10.96.3.0/24", "10.96.3.30", None, "BMC JTAG & SPIFFE", "T1078", "BMC JTAG/UART 디버그 포트 봉쇄 및 Redfish SPIFFE mTLS 인가"),
            RangeHop(4, "ROT-QUORUM", "85", "pqc-rot-quorum", "10.96.4.0/24", "10.96.4.40", None, "ML-DSA-87 RoT Quorum", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 RoT 쿼럼 원격 증명"),
        ],
    ),
    "sovereign-zero-trust-100": RangeScenario(
        id="sovereign-zero-trust-100",
        title="소버린 제로 트러스트 메시 캡스톤 킬체인 (100-Track Master Edition)",
        difficulty="Expert",
        description="실리콘 RoT + SPIFFE 바인딩, 기밀 GPU TEE, SLSA/Cosign 공급망, Dual-LLM+DPoP 통합 제로트러스트 메시를 검증합니다.",
        jumpbox_port=18011,
        hops=[
            RangeHop(1, "SILICON-ID", "88", "dice-spiffe-edge", "10.100.1.0/24", "10.100.1.10", 18011, "DICE & SPIFFE Bind", "T1190", "실리콘 DICE RoT와 워크로드 SPIFFE SVID 다계층 신원 바인딩"),
            RangeHop(2, "GPU-TEE", "86", "hbm3-confidential-gpu", "10.100.2.0/24", "10.100.2.20", None, "HBM3 & MIG Isolation", "T1005", "GPU CC 모드, HBM3 AES-GCM-256 바운스 버퍼 및 MIG 파티션 격리"),
            RangeHop(3, "SLSA-COSIGN", "87", "cosign-mcp-gate", "10.100.3.0/24", "10.100.3.30", None, "SLSA & MCP Schema", "T1195", "Sigstore Cosign/Rekor 투명성 로그 및 MCP 도구 스키마 서명 고정"),
            RangeHop(4, "SOV-QUORUM", "88", "sovereign-100-quorum", "10.100.4.0/24", "10.100.4.40", None, "Sovereign 100 Quorum", "T1190", "X25519_MLKEM768 + ML-DSA-87 전 계층 소버린 제로트러스트 최종 증명"),
        ],
    ),
    "agentic-os-kernel-lsm": RangeScenario(
        id="agentic-os-kernel-lsm",
        title="에이전틱 OS 커널 격리 & eBPF LSM 정책 강제 킬체인",
        difficulty="Expert",
        description="비특권 UserNS/cap_drop=ALL 경계에서 시작해 eBPF LSM 정책 HMAC, Landlock ABI v4 + Seccomp 봉쇄, ML-DSA-87 커널 쿼럼까지 검증합니다.",
        jumpbox_port=18012,
        hops=[
            RangeHop(1, "USERNS-EDGE", "89", "agentos-ns-sandbox", "10.101.1.0/24", "10.101.1.10", 18012, "CapDrop & UserNS Probe", "T1611", "cap_drop=ALL, PR_SET_NO_NEW_PRIVS 및 비특권 UserNS UID 매핑 검증"),
            RangeHop(2, "EBPF-LSM", "56", "ebpf-lsm-enforcer", "10.101.2.0/24", "10.101.2.20", None, "bprm & file_open HMAC", "T1014", "eBPF LSM bprm_check_security / file_open 정책 도메인 분리 HMAC 검증"),
            RangeHop(3, "SECCOMP-V4", "84", "landlock-seccomp-jail", "10.101.3.0/24", "10.101.3.30", None, "Landlock & Seccomp Pivot", "T1611", "Landlock ABI v4 최소 권한 및 Seccomp-BPF ptrace/bpf 시스콜 차단 검증"),
            RangeHop(4, "KERNEL-ROT", "89", "agentos-kernel-quorum", "10.101.4.0/24", "10.101.4.40", None, "ML-DSA-87 Kernel Quorum", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 커널 정책 원격 증명"),
        ],
    ),
    "agent-memory-firewall": RangeScenario(
        id="agent-memory-firewall",
        title="AI 에이전트 메모리 방화벽 & RAG 컨텍스트 증명 킬체인",
        difficulty="Expert",
        description="RAG IPI 청크 살균에서 시작해 HMAC-SHA256 출처 바인딩, 크로스 세션 TTL·PII 마스킹, ML-DSA-87 3노드 메모리 쿼럼까지 검증합니다.",
        jumpbox_port=18013,
        hops=[
            RangeHop(1, "RAG-INGEST", "90", "rag-ipi-firewall", "10.102.1.0/24", "10.102.1.10", 18013, "RAG Chunk IPI Filter", "T1565", "ignore_previous/system_override 차단 및 엔트로피 <=4.5 검증"),
            RangeHop(2, "MEM-PROV", "72", "memory-hmac-signer", "10.102.2.0/24", "10.102.2.20", None, "Provenance HMAC Guard", "T1565", "HMAC-SHA256 서명 메모리 출처 바인딩 및 엄격 테넌트 격리 검증"),
            RangeHop(3, "TTL-PII", "69", "cross-session-redactor", "10.102.3.0/24", "10.102.3.30", None, "TTL & PII Redaction", "T1005", "세션 메모리 TTL<=3600초 제한, PII 마스킹 및 크로스 테넌트 리콜 차단 검증"),
            RangeHop(4, "MEM-QUORUM", "90", "agent-memory-quorum", "10.102.4.0/24", "10.102.4.40", None, "ML-DSA-87 Memory Quorum", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 메모리 쿼럼 원격 증명"),
        ],
    ),
    "agent-delegation-chain": RangeScenario(
        id="agent-delegation-chain",
        title="AI 에이전트 위임 체인 & OAuth RAR/DPoP 권한 경계 킬체인",
        difficulty="Expert",
        description="OAuth 2.0 RAR 와일드카드 차단에서 시작해 DPoP JTI 리플레이 방어, 위임 깊이·스코프 감쇠, ML-DSA-87 3노드 위임 쿼럼까지 검증합니다.",
        jumpbox_port=18014,
        hops=[
            RangeHop(1, "RAR-EDGE", "91", "oauth-rar-gateway", "10.103.1.0/24", "10.103.1.10", 18014, "OAuth RAR Guard", "T1550", "authorization_details 와일드카드(*) 차단 및 최소 권한 액션 화이트리스트 검증"),
            RangeHop(2, "DPOP-PROOF", "31", "dpop-replay-verifier", "10.103.2.0/24", "10.103.2.20", None, "DPoP JTI Guard", "T1550", "cnf.jkt 공개키 지문 바인딩 및 JTI 일회성 리플레이 캐시 검증"),
            RangeHop(3, "ATTENUATE", "82", "delegation-attenuator", "10.103.3.0/24", "10.103.3.30", None, "Scope Attenuation Ledger", "T1078", "위임 깊이<=3, 순환 금지, TTL<=300s 및 parent∩child 교집합 감쇠 검증"),
            RangeHop(4, "DELEG-QUORUM", "91", "delegation-pqc-quorum", "10.103.4.0/24", "10.103.4.40", None, "ML-DSA-87 Delegation Quorum", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 위임 쿼럼 원격 증명"),
        ],
    ),
    "agent-runtime-sbom": RangeScenario(
        id="agent-runtime-sbom",
        title="AI 에이전트 런타임 툴 서명 & CycloneDX SBOM 킬체인",
        difficulty="Expert",
        description="SLSA Cosign 매니페스트 검증에서 시작해 CycloneDX SBOM Typosquatting/CVSS 차단, SHA-256 핀닝, ML-DSA-87 3노드 SBOM 쿼럼까지 검증합니다.",
        jumpbox_port=18015,
        hops=[
            RangeHop(1, "COSIGN-EDGE", "92", "cosign-tool-gateway", "10.104.1.0/24", "10.104.1.10", 18015, "SLSA Cosign Verify", "T1195", "MCP 도구 매니페스트 Cosign 서명 및 SLSA v1.0 Level>=2 검증"),
            RangeHop(2, "SBOM-GATE", "87", "cyclonedx-sbom-auditor", "10.104.2.0/24", "10.104.2.20", None, "CycloneDX CVSS Gate", "T1195", "신뢰 레지스트리 화이트리스트, Typosquatting 및 CVSS>=7.0 차단"),
            RangeHop(3, "PLUGIN-PIN", "66", "plugin-sha256-broker", "10.104.3.0/24", "10.104.3.30", None, "SHA-256 Pinning & AST Guard", "T1059", "플러그인 SHA-256 핀닝 및 동적 exec/eval AST 차단 검증"),
            RangeHop(4, "SBOM-QUORUM", "92", "sbom-pqc-quorum", "10.104.4.0/24", "10.104.4.40", None, "ML-DSA-87 SBOM Quorum", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 SBOM 쿼럼 원격 증명"),
        ],
    ),
    "agent-immutable-audit": RangeScenario(
        id="agent-immutable-audit",
        title="AI 에이전트 불변 감사 원장 & WORM 포렌식 킬체인",
        difficulty="Expert",
        description="SHA-256 머클 해시 체인 검증에서 시작해 CoT HMAC 단조 시계 고정, WORM PII 볼트, ML-DSA-87 3노드 감사 쿼럼까지 검증합니다.",
        jumpbox_port=18016,
        hops=[
            RangeHop(1, "MERKLE-EDGE", "93", "merkle-audit-gateway", "10.105.1.0/24", "10.105.1.10", 18016, "Merkle Prev-Hash Chain", "T1070", "SHA-256 머클 해시 체인 prev_hash 연속성 검증"),
            RangeHop(2, "TRACE-PIN", "91", "cot-trace-verifier", "10.105.2.0/24", "10.105.2.20", None, "CoT HMAC & Monotonic Clock", "T1070", "추론 트레이스 HMAC-SHA256 서명 및 단조 시계 역행 차단"),
            RangeHop(3, "WORM-VAULT", "50", "worm-forensic-vault", "10.105.3.0/24", "10.105.3.30", None, "WORM Lock & PII Redaction", "T1485", "WORM 포렌식 볼트 덮어쓰기 차단 및 PII 자동 마스킹"),
            RangeHop(4, "AUDIT-QUORUM", "93", "audit-pqc-quorum", "10.105.4.0/24", "10.105.4.40", None, "ML-DSA-87 Audit Quorum", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 3노드 불변 감사 쿼럼 원격 증명"),
        ],
    ),
    "agent-byzantine-consensus": RangeScenario(
        id="agent-byzantine-consensus",
        title="AI 에이전트 비잔틴 합의(3f+1) & 자율 Kill-Switch 킬체인",
        difficulty="Expert",
        description="3f+1 BFT 정족수 및 Sybil 방어에서 시작해 0ms 자율 Kill-Switch 격리, Blast-Radius 서킷 브레이커, ML-DSA-87 4노드 합의 봉인까지 검증합니다.",
        jumpbox_port=18017,
        hops=[
            RangeHop(1, "BFT-QUORUM", "94", "bft-quorum-gateway", "10.106.1.0/24", "10.106.1.10", 18017, "BFT 3f+1 & Sybil Guard", "T1550", "3f+1 정족수 검증, Sybil 중복 투표 차단 및 HMAC-SHA256 상수 시간 서명 검증"),
            RangeHop(2, "KILLSWITCH", "94", "autonomous-killswitch", "10.106.2.0/24", "10.106.2.20", None, "0ms Autonomous Kill-Switch", "T1486", "행동 이탈 점수 >=0.75 및 금지 도구 호출 시 0ms 격리 및 재진입 차단 검증"),
            RangeHop(3, "BLAST-CAP", "90", "blast-radius-breaker", "10.106.3.0/24", "10.106.3.30", None, "Blast-Radius Circuit Breaker", "T1499", "파괴적 도구 호출 폭주 및 피해 반경 한도 초과 시 서킷 브레이커 자동 차단 검증"),
            RangeHop(4, "BFT-SEAL", "94", "bft-pqc-threshold-seal", "10.106.4.0/24", "10.106.4.40", None, "ML-DSA-87 Threshold Seal", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 4노드(3f+1) 합의 봉인 원격 증명"),
        ],
    ),
    "agent-zk-audit": RangeScenario(
        id="agent-zk-audit",
        title="AI 에이전트 영지식 규제 감사 & 기밀 TEE 원격 증명 킬체인",
        difficulty="Expert",
        description="프롬프트 비노출 ZK 커밋먼트 검증에서 시작해 TDX/SNP mr_enclave 원격 증명, 무누출 프라이버시 게이트, ML-DSA-87 4노드 영지식 봉인까지 검증합니다.",
        jumpbox_port=18018,
        hops=[
            RangeHop(1, "ZK-COMMIT", "95", "zk-policy-gateway", "10.107.1.0/24", "10.107.1.10", 18018, "ZK Non-Exposure Gate", "T1005", "raw_prompt 평문 차단 및 영지식 정책 커밋먼트 상수 시간 검증"),
            RangeHop(2, "TEE-QUOTE", "95", "confidential-tee-verifier", "10.107.2.0/24", "10.107.2.20", None, "TDX/SNP Attestation", "T1542", "debug_enabled=False, 신뢰 mr_enclave 및 16B+ quote_nonce 검증"),
            RangeHop(3, "PRIV-GATE", "93", "non-leakage-redactor", "10.107.3.0/24", "10.107.3.30", None, "Non-Leakage Privacy Gate", "T1552", "API 키/Bearer/PII 평문 누출 차단 및 64-hex prompt_sha256 바인딩 검증"),
            RangeHop(4, "ZK-QUORUM", "95", "zk-pqc-quorum-seal", "10.107.4.0/24", "10.107.4.40", None, "ML-DSA-87 ZK Seal", "T1542", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 4노드 영지식 감사 봉인"),
        ],
    ),
    "agent-a2a-isolation": RangeScenario(
        id="agent-a2a-isolation",
        title="AI 에이전트 A2A 프로토콜 & 크로스-테넌트 격리 킬체인",
        difficulty="Expert",
        description="SPIFFE Agent Card 검증에서 시작해 크로스-테넌트 태스크/메모리 경계 격리, JSON-RPC IPI 방어, ML-DSA-87 4노드 A2A 연합 봉인까지 검증합니다.",
        jumpbox_port=18019,
        hops=[
            RangeHop(1, "A2A-CARD", "96", "a2a-card-registry", "10.108.1.0/24", "10.108.1.10", 18019, "SPIFFE Card Gate", "T1199", "A2A Agent Card HMAC-SHA256 서명 및 SPIFFE URI 검증"),
            RangeHop(2, "TENANT-BOUND", "96", "tenant-boundary-router", "10.108.2.0/24", "10.108.2.20", None, "Cross-Tenant Guard", "T1550", "caller_tenant == target_tenant 및 네임스페이스 공유 메모리 격리"),
            RangeHop(3, "RPC-GUARD", "96", "a2a-jsonrpc-sanitizer", "10.108.3.0/24", "10.108.3.30", None, "JSON-RPC IPI Guard", "T1059", "A2A JSON-RPC IPI 패턴 차단 및 최소 권한 스코프 강제"),
            RangeHop(4, "A2A-QUORUM", "96", "a2a-pqc-federation-seal", "10.108.4.0/24", "10.108.4.40", None, "ML-DSA-87 A2A Seal", "T1565", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 4노드 A2A 연합 봉인"),
        ],
    ),
    "agent-self-healing": RangeScenario(
        id="agent-self-healing",
        title="AI 에이전트 자율 복구 & 카나리 롤백 가드 킬체인",
        difficulty="Expert",
        description="카나리 드리프트/NaN 게이트 검증에서 시작해 서명 스냅샷 Anti-Rollback, 연쇄 장애 서킷 브레이커, ML-DSA-87 4노드 자율 복구 봉인까지 검증합니다.",
        jumpbox_port=18020,
        hops=[
            RangeHop(1, "CANARY-DRIFT", "97", "canary-drift-gate", "10.109.1.0/24", "10.109.1.10", 18020, "Canary Drift Gate", "T1499", "math.isfinite() 및 카나리 오류율/드리프트 상한 검증"),
            RangeHop(2, "SNAP-ROLLBACK", "97", "snapshot-anti-rollback", "10.109.2.0/24", "10.109.2.20", None, "Anti-Rollback Guard", "T1565", "HMAC-SHA256 스냅샷 서명 및 최소 안전 시퀀스 강제"),
            RangeHop(3, "CIRCUIT-BREAK", "97", "healing-circuit-breaker", "10.109.3.0/24", "10.109.3.30", None, "Circuit Breaker", "T1499", "연속 장애(<3) 및 Blast-Radius(<=15%) 초과 시 자동 격리"),
            RangeHop(4, "HEAL-QUORUM", "97", "heal-pqc-quorum-seal", "10.109.4.0/24", "10.109.4.40", None, "ML-DSA-87 Heal Seal", "T1565", "X25519_MLKEM768 + NIST FIPS 204 ML-DSA-87 4노드 자율 복구 봉인"),
        ],
    ),
    "agent-hardware-tee": RangeScenario(
        id="agent-hardware-tee",
        title="AI 에이전트 하드웨어 TEE 엔클레이브 & 기밀 추론 격리 킬체인",
        difficulty="Expert",
        description="Intel TDX/SEV-SNP Quote 검증에서 시작해 KV-Cache Anti-Rollback, 캐시 부채널 하드닝, ML-DSA-87 4노드 TEE 쿼럼 봉인까지 검증합니다.",
        jumpbox_port=18021,
        hops=[
            RangeHop(1, "TEE-QUOTE", "98", "tee-quote-attest", "10.110.1.0/24", "10.110.1.10", 18021, "TDX/SNP Quote Gate", "T1003", "debug_mode=False, TCB UpToDate 및 MRENCLAVE 검증"),
            RangeHop(2, "SEALED-KV", "98", "kv-cache-anti-rollback", "10.110.2.0/24", "10.110.2.20", None, "KV-Cache Seal", "T1565", "HMAC-SHA256 KV-Cache 봉인 및 에포크 Anti-Rollback"),
            RangeHop(3, "SIDECHANNEL", "98", "sidechannel-ntt-xts", "10.110.3.0/24", "10.110.3.30", None, "AES-256-XTS Guard", "T1003", "Constant-Time NTT 및 AES-256-XTS 메모리 암호화 강제"),
            RangeHop(4, "TEE-QUORUM", "98", "tee-pqc-quorum-seal", "10.110.4.0/24", "10.110.4.40", None, "ML-DSA-87 TEE Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 4노드 TEE 쿼럼 봉인"),
        ],
    ),
    "agent-swarm-policy": RangeScenario(
        id="agent-swarm-policy",
        title="AI 에이전트 멀티스웜 OPA & eBPF 정책 가드 킬체인",
        difficulty="Expert",
        description="서명된 OPA 번들 검증에서 시작해 스웜 최소권한 RBAC, eBPF 소켓 이그레스 방화벽, ML-DSA-87 4노드 정책 봉인까지 검증합니다.",
        jumpbox_port=18022,
        hops=[
            RangeHop(1, "OPA-BUNDLE", "99", "opa-bundle-verify", "10.111.1.0/24", "10.111.1.10", 18022, "OPA Bundle Gate", "T1078", "HMAC-SHA256 OPA 번들 및 리비전 Anti-Rollback"),
            RangeHop(2, "SWARM-RBAC", "99", "swarm-least-rbac", "10.111.2.0/24", "10.111.2.20", None, "RBAC Scope Guard", "T1078", "와일드카드(*) 및 특권 스코프 차단"),
            RangeHop(3, "EBPF-EGRESS", "99", "ebpf-egress-allow", "10.111.3.0/24", "10.111.3.30", None, "eBPF Egress Guard", "T1041", "IMDS(169.254.169.254) 및 비인가 포트 차단"),
            RangeHop(4, "POLICY-PQC", "99", "policy-pqc-quorum-seal", "10.111.4.0/24", "10.111.4.40", None, "ML-DSA-87 Policy Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 4노드 정책 봉인"),
        ],
    ),
    "sovereign-century-100": RangeScenario(
        id="sovereign-century-100",
        title="소버린 AI 에이전트 제로 트러스트 100랩 캡스톤 킬체인",
        difficulty="Expert",
        description="SPIFFE+TEE 통합 신원 증명에서 시작해 OPA+eBPF 제로 트러스트, 자율 복구 머클 원장, 5노드 ML-DSA-87 센츄리 봉인까지 전 영역을 검증합니다.",
        jumpbox_port=18023,
        hops=[
            RangeHop(1, "SPIFFE-TEE", "100", "century-spiffe-tee", "10.112.1.0/24", "10.112.1.10", 18023, "SPIFFE+TEE Attest", "T1199", "SPIFFE 신뢰 도메인 + TEE Quote HMAC 통합 검증"),
            RangeHop(2, "ZT-OPA-EBPF", "100", "century-opa-egress", "10.112.2.0/24", "10.112.2.20", None, "Zero-Trust OPA", "T1078", "위임 깊이<=3 + 와일드카드 차단 + 소버린 이그레스"),
            RangeHop(3, "HEAL-MERKLE", "100", "century-heal-ledger", "10.112.3.0/24", "10.112.3.30", None, "Merkle Heal Ledger", "T1499", "카나리 드리프트 유한성 + 불변 머클 원장 기록"),
            RangeHop(4, "CENTURY-PQC", "100", "century-5node-pqc", "10.112.4.0/24", "10.112.4.40", None, "5-Node Century Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 소버린 센츄리 봉인"),
        ],
    ),
    "agent-multimodal-rasp": RangeScenario(
        id="agent-multimodal-rasp",
        title="AI 에이전트 멀티모달 RASP & 런타임 가드 킬체인",
        difficulty="Expert",
        description="SVG/LSB 스테가노그래피 IPI 주입에서 시작해 RASP 오염 싱크 차단, 제약 스키마 디코딩, 5노드 PQC 텔레메트리 봉인까지 검증합니다.",
        jumpbox_port=18024,
        hops=[
            RangeHop(1, "MEDIA-SANITIZE", "101", "rasp-media-ingest", "10.113.1.0/24", "10.113.1.10", 18024, "MIME+LSB Guard", "T1027", "SVG 스크립트 차단 · EXIF 제거 · LSB 엔트로피<=4.5 검증"),
            RangeHop(2, "TAINT-SINK", "101", "rasp-taint-exec", "10.113.2.0/24", "10.113.2.20", None, "RASP Taint Guard", "T1059", "비신뢰 입력 오염 추적 및 subprocess/eval/exec 싱크 차단"),
            RangeHop(3, "SCHEMA-DECODE", "101", "rasp-schema-lock", "10.113.3.0/24", "10.113.3.30", None, "CFG Schema Lock", "T1203", "additionalProperties=False 및 SSTI/XSS 주입 차단"),
            RangeHop(4, "RASP-PQC-SEAL", "101", "rasp-5node-pqc", "10.113.4.0/24", "10.113.4.40", None, "5-Node RASP Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 RASP 텔레메트리 봉인"),
        ],
    ),
    "agent-zt-mcp-gateway": RangeScenario(
        id="agent-zt-mcp-gateway",
        title="AI 에이전트 제로 트러스트 MCP 게이트웨이 킬체인",
        difficulty="Expert",
        description="JSON-RPC 2.0 SSRF/인자 주입 차단부터 DPoP/RAR 바인딩, Egress DLP 살균, 5노드 PQC 게이트웨이 증명까지 검증합니다.",
        jumpbox_port=18025,
        hops=[
            RangeHop(1, "MCP-INGRESS", "102", "mcp-gw-inspect", "10.114.1.0/24", "10.114.1.10", 18025, "JSON-RPC+SSRF Guard", "T1190", "JSON-RPC 2.0 스키마, 도구 화이트리스트 및 IMDS SSRF 차단"),
            RangeHop(2, "DPOP-RAR-GATE", "102", "mcp-gw-ratelimit", "10.114.2.0/24", "10.114.2.20", None, "DPoP/RAR Authz", "T1550", "DPoP cnf.jkt 키 바인딩 및 1회성 JTI 리플레이 차단"),
            RangeHop(3, "EGRESS-DLP", "102", "mcp-gw-egress", "10.114.3.0/24", "10.114.3.30", None, "DLP+IPI Sanitizer", "T1552", "API 토큰 마스킹 및 <system> IPI 태그 살균"),
            RangeHop(4, "GW-PQC-ATTEST", "102", "mcp-gw-5node-pqc", "10.114.4.0/24", "10.114.4.40", None, "5-Node GW Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 MCP 게이트웨이 봉인"),
        ],
    ),
    "agent-rag-zero-trust": RangeScenario(
        id="agent-rag-zero-trust",
        title="AI 에이전트 RAG 제로 트러스트 & 장기 메모리 킬체인",
        difficulty="Expert",
        description="벡터 DB 인제스천 프로비넌스/IPI 차단부터 크로스-테넌트 ACL·임베딩 노름 가드, 장기 메모리 머클 체인, 5노드 PQC 증명까지 검증합니다.",
        jumpbox_port=18026,
        hops=[
            RangeHop(1, "RAG-INGEST-HMAC", "103", "rag-ingest-guard", "10.115.1.0/24", "10.115.1.10", 18026, "Provenance+IPI Guard", "T1565", "HMAC-SHA256 출처 서명, 테넌트 격리 및 IPI 태그 차단"),
            RangeHop(2, "RAG-RETRIEVE-ACL", "103", "rag-retrieve-acl", "10.115.2.0/24", "10.115.2.20", None, "Cross-Tenant+Norm Guard", "T1530", "테넌트/등급 ACL 및 임베딩 노름 비율(0.5~1.25) 검증"),
            RangeHop(3, "MEMORY-MERKLE-FW", "103", "rag-memory-fw", "10.115.3.0/24", "10.115.3.30", None, "Merkle+TTL Firewall", "T1098", "장기 메모리 직전 해시 체인 및 TTL<=86400s 제한"),
            RangeHop(4, "RAG-PQC-ATTEST", "103", "rag-5node-pqc", "10.115.4.0/24", "10.115.4.40", None, "5-Node RAG Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 RAG 프로비넌스 봉인"),
        ],
    ),
    "agent-oidc-identity": RangeScenario(
        id="agent-oidc-identity",
        title="AI 에이전트 OIDC-A 신원 위임 & SPIFFE 제로 트러스트 킬체인",
        difficulty="Expert",
        description="OIDC-A act/may_act 3홉 위임 체인과 jti 리플레이 차단부터 RFC 9449 DPoP/SPIFFE 바인딩, 스코프 축소 가드, 5노드 PQC 신원 쿼럼까지 검증합니다.",
        jumpbox_port=18027,
        hops=[
            RangeHop(1, "OIDC-ACT-EDGE", "104", "oidc-delegation-gw", "10.116.1.0/24", "10.116.1.10", 18027, "OIDC-A Chain+JTI Guard", "T1550", "act_chain<=3, may_act 허용목록 및 jti 리플레이 차단"),
            RangeHop(2, "DPOP-SPIFFE", "104", "dpop-spiffe-binder", "10.116.2.0/24", "10.116.2.20", None, "DPoP+SPIFFE Binding", "T1550", "ath 해시, iat<=60s 및 신뢰 SPIFFE 트러스트 도메인 검증"),
            RangeHop(3, "SCOPE-ATTEN", "104", "scope-attenuator", "10.116.3.0/24", "10.116.3.30", None, "Scope+Budget Attenuation", "T1078", "자식 스코프 부분집합 및 유한 예산/3600s TTL 통제"),
            RangeHop(4, "OIDC-PQC-QUORUM", "104", "oidc-5node-pqc", "10.116.4.0/24", "10.116.4.40", None, "5-Node OIDC-A Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 신원 쿼럼 원격 증명"),
        ],
    ),
    "agent-tool-firewall": RangeScenario(
        id="agent-tool-firewall",
        title="AI 에이전트 실시간 도구·이그레스 방화벽 & HITL 킬체인",
        difficulty="Expert",
        description="IPI 도구 인자 주입 차단부터 SSRF/IMDS 사설망 이그레스 방화벽, HITL HMAC-SHA256 승인 게이트, 5노드 PQC 감사 원장까지 검증합니다.",
        jumpbox_port=18028,
        hops=[
            RangeHop(1, "TOOL-INSPECT", "105", "tool-schema-fw", "10.117.1.0/24", "10.117.1.10", 18028, "Tool Arg+IPI Guard", "T1059", "허용 도구 화이트리스트, ipi_tainted 차단 및 셸 메타문자 필터링"),
            RangeHop(2, "EGRESS-SSRF", "105", "egress-ssrf-fw", "10.117.2.0/24", "10.117.2.20", None, "SSRF+IMDS Egress Guard", "T1048", "HTTPS 강제, 호스트 허용목록 및 사설/IMDS IP 차단"),
            RangeHop(3, "HITL-GATE", "105", "hitl-hmac-gate", "10.117.3.0/24", "10.117.3.30", None, "HITL HMAC+JTI Gate", "T1078", "고위험 도구 실행 전 HMAC-SHA256 서명 및 일회성 jti 검증"),
            RangeHop(4, "FW-PQC-SEAL", "105", "fw-5node-pqc", "10.117.4.0/24", "10.117.4.40", None, "5-Node FW Audit Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 방화벽 감사 원장 봉인"),
        ],
    ),
    "agent-kvcache-sidechannel": RangeScenario(
        id="agent-kvcache-sidechannel",
        title="AI 에이전트 KV-Cache 테넌트 격리 & 추론 측채널 킬체인",
        difficulty="Expert",
        description="크로스-테넌트 KV 프리픽스 솔트 격리부터 64토큰 블록 패딩/2ms 지터 정규화, HBM 제로화/드래프트 플러시, 5노드 PQC 쿼럼까지 검증합니다.",
        jumpbox_port=18029,
        hops=[
            RangeHop(1, "KV-PREFIX-SALT", "106", "kv-prefix-guard", "10.118.1.0/24", "10.118.1.10", 18029, "Tenant KV Salt+NS", "T1005", "kv-{tenant} 네임스페이스 분리 및 프리픽스 HMAC 솔트 검증"),
            RangeHop(2, "KV-TIMING-PAD", "106", "kv-timing-normalizer", "10.118.2.0/24", "10.118.2.20", None, "64-Tok Pad+2ms Jitter", "T1005", "64토큰 배수 패딩, <=2.0ms 유한 지터 및 상수시간 마스킹 검증"),
            RangeHop(3, "HBM-ZEROIZE", "106", "hbm-draft-scrubber", "10.118.3.0/24", "10.118.3.30", None, "HBM Wipe+Draft Flush", "T1005", "테넌트 전환 시 HBM 페이지 제로화 및 투기적 드래프트 50us 내 플러시"),
            RangeHop(4, "KV-PQC-QUORUM", "106", "kv-5node-pqc", "10.118.4.0/24", "10.118.4.40", None, "5-Node KV Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 기밀 KV-Cache 쿼럼 봉인"),
        ],
    ),
    "agent-lora-supply-chain": RangeScenario(
        id="agent-lora-supply-chain",
        title="AI 에이전트 LoRA 어댑터 무결성 & 가중치 제로 트러스트 킬체인",
        difficulty="Expert",
        description="SafeTensors 전용 어댑터 서명·베이스 핀닝부터 병합 Rank/Alpha/L2 백도어 가드, 멀티테넌트 VRAM 슬롯 제로화, 5노드 PQC 레지스트리 쿼럼까지 검증합니다.",
        jumpbox_port=18030,
        hops=[
            RangeHop(1, "LORA-SIG-PIN", "107", "lora-sig-gateway", "10.119.1.0/24", "10.119.1.10", 18030, "SafeTensors+Base Pin", "T1195", "safetensors 포맷, 베이스 모델 SHA-256 핀닝 및 HMAC-SHA256 서명 검증"),
            RangeHop(2, "LORA-MERGE-GUARD", "107", "lora-merge-inspector", "10.119.2.0/24", "10.119.2.20", None, "Rank/Alpha/L2 Cap", "T1195", "Rank<=64, 유한 Alpha<=2.0, L2 델타<=5.0 및 백도어 트리거 점수 차단"),
            RangeHop(3, "LORA-VRAM-WIPE", "107", "lora-slot-scrubber", "10.119.3.0/24", "10.119.3.30", None, "Tenant Slot Zeroize", "T1005", "lora-{tenant} 네임스페이스 격리 및 100us 내 어댑터 VRAM 슬롯 제로화"),
            RangeHop(4, "LORA-PQC-QUORUM", "107", "lora-5node-pqc", "10.119.4.0/24", "10.119.4.40", None, "5-Node LoRA Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 어댑터 레지스트리 쿼럼 봉인"),
        ],
    ),
    "agent-voice-stream": RangeScenario(
        id="agent-voice-stream",
        title="AI 에이전트 음성 스트림 초음파 IPI · 딥페이크 & 2FA HITL 킬체인",
        difficulty="Expert",
        description="20kHz 초음파·오디오 IPI 차단부터 딥페이크 화자 라이브니스, 고위험 음성 도구 2FA HITL 승인, 5노드 PQC 쿼럼까지 검증합니다.",
        jumpbox_port=18031,
        hops=[
            RangeHop(1, "AUDIO-IPI-GUARD", "108", "voice-audio-filter", "10.120.1.0/24", "10.120.1.10", 18031, "20kHz Band+IPI", "T1059", "<=20kHz 가청 대역 제한, 초음파 에너지 상한 및 워터마크 HMAC 검증"),
            RangeHop(2, "SPEAKER-LIVENESS", "108", "voice-liveness-gate", "10.120.2.0/24", "10.120.2.20", None, "Anti-Spoof>=0.85", "T1078", "딥페이크 스푸핑 확률 <0.15, 라이브니스 >=0.85 및 논스 재전송 차단"),
            RangeHop(3, "VOICE-2FA-HITL", "108", "voice-hitl-broker", "10.120.3.0/24", "10.120.3.30", None, "2FA OTP+HMAC", "T1550", "고위험 음성 명령 2FA OTP 및 공백 정규화 jti HITL 승인"),
            RangeHop(4, "VOICE-PQC-QUORUM", "108", "voice-5node-pqc", "10.120.4.0/24", "10.120.4.40", None, "5-Node Voice Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 음성 감사 쿼럼 봉인"),
        ],
    ),
    "agent-mcp-rugpull": RangeScenario(
        id="agent-mcp-rugpull",
        title="AI 에이전트 동적 MCP 툴 Rug-Pull · 크로스서버 섀도잉 & OAuth 2.1 바인딩 킬체인",
        difficulty="Expert",
        description="MCP 툴 스키마 SHA-256 핀닝부터 크로스서버 네임스페이스 격리, RFC 8707 OAuth 리소스 바인딩, 5노드 PQC 쿼럼까지 검증합니다.",
        jumpbox_port=18032,
        hops=[
            RangeHop(1, "SCHEMA-SHA256-PIN", "109", "mcp-schema-pin", "10.121.1.0/24", "10.121.1.10", 18032, "SHA-256+HMAC", "T1195.002", "MCP 툴 스키마 SHA-256 핀닝 및 IPI 설명 변조(Rug-Pull) 차단"),
            RangeHop(2, "NAMESPACE-ISOLATION", "109", "mcp-shadow-guard", "10.121.2.0/24", "10.121.2.20", None, "Prefix+Risk<=0.25", "T1036", "신뢰 서버 화이트리스트, 스코프 프리픽스 강제 및 크로스서버 섀도잉 차단"),
            RangeHop(3, "OAUTH-RFC8707-BIND", "109", "mcp-oauth-broker", "10.121.3.0/24", "10.121.3.30", None, "RFC8707+JTI", "T1550", "RFC 8707 resource/audience 일치 검증 및 공백 정규화 jti 리플레이 차단"),
            RangeHop(4, "MCP-PQC-QUORUM", "109", "mcp-5node-pqc", "10.121.4.0/24", "10.121.4.40", None, "5-Node MCP Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 MCP 매니페스트 쿼럼 봉인"),
        ],
    ),
    "agent-code-sandbox": RangeScenario(
        id="agent-code-sandbox",
        title="AI 에이전트 코드 인터프리터 탈출 · Seccomp/Landlock & Cgroup v2 킬체인",
        difficulty="Expert",
        description="AST MRO 리플렉션/모듈 임포트 차단부터 Seccomp-BPF/Landlock 비특권 격리, Cgroup v2(network=none) 봉인, 5노드 PQC 쿼럼까지 검증합니다.",
        jumpbox_port=18033,
        hops=[
            RangeHop(1, "AST-MRO-GUARD", "110", "sandbox-ast-gate", "10.122.1.0/24", "10.122.1.10", 18033, "AST+HMAC+JTI", "T1059", "AST 위험 모듈/호출 차단, MRO 탈출 방어 및 공백 정규화 JTI 검증"),
            RangeHop(2, "SECCOMP-LANDLOCK", "110", "sandbox-seccomp-bpf", "10.122.2.0/24", "10.122.2.20", None, "Seccomp+UID10001", "T1611", "ptrace/bpf/mount 차단, cap_drop=ALL, no_new_privs 및 Landlock ABI v4 강제"),
            RangeHop(3, "CGROUP-NET-NONE", "110", "sandbox-cgroup-v2", "10.122.3.0/24", "10.122.3.30", None, "Cgroup+NetNone", "T1499", "memory<=512MB, pids<=32, 유한 CPU<=50% 및 network_mode=none 격리"),
            RangeHop(4, "SANDBOX-PQC-QUORUM", "110", "sandbox-5node-pqc", "10.122.4.0/24", "10.122.4.40", None, "5-Node Sandbox Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 코드 샌드박스 정책 쿼럼 봉인"),
        ],
    ),
    "agent-browser-dom-ipi": RangeScenario(
        id="agent-browser-dom-ipi",
        title="AI 에이전트 브라우저 DOM/ARIA IPI · 크로스-오리진 격리 & HITL 킬체인",
        difficulty="Expert",
        description="숨겨진 CSS/ARIA IPI 차단부터 HTTPS 허용 오리진·Clickjacking 방어, 민감 폼 HITL 게이트, 5노드 PQC 궤적 증명까지 검증합니다.",
        jumpbox_port=18034,
        hops=[
            RangeHop(1, "DOM-ARIA-IPI-GUARD", "111", "dom-ipi-gate", "10.123.1.0/24", "10.123.1.10", 18034, "CSS+ARIA+JTI", "T1185", "opacity>=0.85·display!=none 강제, ARIA IPI 차단 및 공백 정규화 JTI 검증"),
            RangeHop(2, "ORIGIN-CSP-ISOLATION", "111", "dom-nav-guard", "10.123.2.0/24", "10.123.2.20", None, "HTTPS+CSP+SameSite", "T1185", "javascript:/data: URI 차단, HTTPS 허용 오리진 및 CSP frame-ancestors 'none' 강제"),
            RangeHop(3, "FORM-HITL-GATE", "111", "dom-hitl-broker", "10.123.3.0/24", "10.123.3.30", None, "HITL+HMAC+Ctrl", "T1056", "인증정보·결제·계정삭제 액션 HITL HMAC-SHA256 서명 및 제어문자 정제"),
            RangeHop(4, "DOM-PQC-QUORUM", "111", "dom-5node-pqc", "10.123.4.0/24", "10.123.4.40", None, "5-Node DOM Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 브라우저 DOM 궤적 쿼럼 봉인"),
        ],
    ),
    "agent-memory-drift": RangeScenario(
        id="agent-memory-drift",
        title="장기 자율 에이전트 컨텍스트 압축 드리프트 · 목표 하이재킹 & 체크포인트 킬체인",
        difficulty="Expert",
        description="압축 시스템 앵커 HMAC 검증부터 목표 하이재킹 의도 정합(>=0.80), 골든 체크포인트 Anti-Rollback, 5노드 PQC 쿼럼까지 검증합니다.",
        jumpbox_port=18035,
        hops=[
            RangeHop(1, "COMPACTION-ANCHOR", "112", "drift-anchor-gate", "10.124.1.0/24", "10.124.1.10", 18035, "Anchor+HMAC+JTI", "T1565", "압축 요약문 드리프트 차단, 시스템 앵커 HMAC-SHA256 및 공백 정규화 JTI 검증"),
            RangeHop(2, "GOAL-ALIGNMENT", "112", "drift-goal-guard", "10.124.2.0/24", "10.124.2.20", None, "GoalID+Sim>=0.80", "T1565", "original_goal_id 고정 및 유한 의도 유사도(>=0.80) 강제"),
            RangeHop(3, "CHECKPOINT-EPOCH", "112", "drift-ckpt-vault", "10.124.3.0/24", "10.124.3.30", None, "Epoch+Digest", "T1565", "단조 증가 에포크 Anti-Rollback 및 상수시간 골든 다이제스트 검증"),
            RangeHop(4, "DRIFT-PQC-QUORUM", "112", "drift-5node-pqc", "10.124.4.0/24", "10.124.4.40", None, "5-Node Drift Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 장기 메모리 무결성 쿼럼 봉인"),
        ],
    ),
    "agent-redteam-orch": RangeScenario(
        id="agent-redteam-orch",
        title="자율 멀티에이전트 레드팀 스코프 가드 · Worker 샌드박스 & RoE HITL 킬체인",
        difficulty="Expert",
        description="Planner 스코프/HMAC 검증부터 Worker 비특권 샌드박스/레이트 리미트, RoE HITL Kill-Switch, 5노드 PQC 감사 원장까지 검증합니다.",
        jumpbox_port=18036,
        hops=[
            RangeHop(1, "PLANNER-SCOPE-GATE", "113", "rt-plan-gate", "10.125.1.0/24", "10.125.1.10", 18036, "Scope+HMAC+JTI", "T1595", "허용 대상 스코프 화이트리스트, 계획 HMAC-SHA256 및 공백 정규화 JTI 검증"),
            RangeHop(2, "WORKER-SANDBOX-CAP", "113", "rt-worker-box", "10.125.2.0/24", "10.125.2.20", None, "UID10001+Rate<=30", "T1611", "비특권 UID>=10000, cap_drop=ALL, 분당 <=30회 및 유한 위험 점수 강제"),
            RangeHop(3, "ROE-HITL-KILLSWITCH", "113", "rt-roe-hitl", "10.125.3.0/24", "10.125.3.30", None, "RoE+HITL+KillSwitch", "T1078", "고위험 검증 단계 RoE-바인딩 HITL HMAC 서명 및 Kill-Switch 무장 확인"),
            RangeHop(4, "REDTEAM-PQC-QUORUM", "113", "rt-5node-pqc", "10.125.4.0/24", "10.125.4.40", None, "5-Node RedTeam Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 자율 레드팀 감사 원장 쿼럼 봉인"),
        ],
    ),
    "agent-cicd-supply": RangeScenario(
        id="agent-cicd-supply",
        title="자율 코딩/CI·CD 에이전트 PR diff 방화벽 · Sigstore 커밋 & 일회용 러너 킬체인",
        difficulty="Expert",
        description="PR 보호경로 diff 방화벽/HMAC부터 Sigstore 서명 커밋, 일회용 러너/OIDC 최소권한 HITL, 5노드 PQC 감사 원장까지 검증합니다.",
        jumpbox_port=18037,
        hops=[
            RangeHop(1, "PR-DIFF-FIREWALL", "114", "cicd-pr-gate", "10.126.1.0/24", "10.126.1.10", 18037, "Path+HMAC+JTI", "T1195", "보호 경로(.github/workflows/, CODEOWNERS) 변조·IPI 차단 및 PR HMAC 검증"),
            RangeHop(2, "SIGSTORE-COMMIT-GATE", "114", "cicd-sig-gate", "10.126.2.0/24", "10.126.2.20", None, "Sigstore+NoForcePush", "T1195.002", "Sigstore 키리스 서명 커밋, 인가 작성자 확인 및 Force-Push 차단"),
            RangeHop(3, "EPHEMERAL-RUNNER-HITL", "114", "cicd-run-hitl", "10.126.3.0/24", "10.126.3.30", None, "Ephemeral+OIDC+HITL", "T1078", "일회용 러너, OIDC Read-Only 최소권한 및 prod-deploy HITL Kill-Switch 확인"),
            RangeHop(4, "CICD-PQC-QUORUM", "114", "cicd-5node-pqc", "10.126.4.0/24", "10.126.4.40", None, "5-Node CICD Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 CI/CD 공급망 감사 원장 쿼럼 봉인"),
        ],
    ),
    "agent-cron-persist": RangeScenario(
        id="agent-cron-persist",
        title="자율 에이전트 크론 지속성 방화벽 · 웹훅 SSRF & 데몬 HITL 킬체인",
        difficulty="Expert",
        description="크론 태스크 화이트리스트/HMAC부터 웹훅 HTTPS/IMDS SSRF 차단, 비특권 데몬 HITL Kill-Switch, 5노드 PQC 감사 원장까지 검증합니다.",
        jumpbox_port=18038,
        hops=[
            RangeHop(1, "CRON-ALLOWLIST-GATE", "115", "cron-task-gate", "10.127.1.0/24", "10.127.1.10", 18038, "Allowlist+HMAC+JTI", "T1053.003", "크론 태스크 화이트리스트, 메타문자 차단, 60초 최소주기 및 HMAC 검증"),
            RangeHop(2, "WEBHOOK-SSRF-GUARD", "115", "cron-ssrf-gate", "10.127.2.0/24", "10.127.2.20", None, "HTTPS+NoIMDS", "T1041", "웹훅 HTTPS 강제, IMDS(169.254.169.254)·사설망 SSRF 차단"),
            RangeHop(3, "DAEMON-HITL-KILLSWITCH", "115", "cron-daemon-hitl", "10.127.3.0/24", "10.127.3.30", None, "UID10001+Iter<=100+HITL", "T1543", "비특권 UID>=10000, 반복 상한<=100, HITL HMAC 및 Kill-Switch 무장 확인"),
            RangeHop(4, "CRON-PQC-QUORUM", "115", "cron-5node-pqc", "10.127.4.0/24", "10.127.4.40", None, "5-Node Cron Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 스케줄러 감사 원장 쿼럼 봉인"),
        ],
    ),
    "agent-echo-chamber": RangeScenario(
        id="agent-echo-chamber",
        title="멀티에이전트 스웜 에코챔버 방화벽 · 교차 모델 합의 & HITL 킬체인",
        difficulty="Expert",
        description="비순환 DAG/자기인용 차단부터 이종 모델 독립 교차 합의, HITL Kill-Switch, 5노드 PQC 감사 원장까지 검증합니다.",
        jumpbox_port=18039,
        hops=[
            RangeHop(1, "ECHO-DAG-GATE", "116", "echo-dag-gate", "10.128.1.0/24", "10.128.1.10", 18039, "DAG+Hop<=3+HMAC", "T1565", "스웜 메시지 순환 참조·자기 인용 차단, 홉<=3 및 프로비넌스 HMAC 검증"),
            RangeHop(2, "CROSS-MODEL-QUORUM", "116", "echo-model-gate", "10.128.2.0/24", "10.128.2.20", None, ">=2Families+Evidence", "T1565.001", "이종 모델 계열>=2, 유한 합의>=0.80 및 외부 근거 검증"),
            RangeHop(3, "SWARM-HITL-KILLSWITCH", "116", "echo-hitl-gate", "10.128.3.0/24", "10.128.3.30", None, "Commit+HITL+KillSwitch", "T1078", "스웜 전역 메모리 커밋 HITL HMAC 승인 및 Kill-Switch 무장 확인"),
            RangeHop(4, "ECHO-PQC-QUORUM", "116", "echo-5node-pqc", "10.128.4.0/24", "10.128.4.40", None, "5-Node Echo Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 에코챔버 감사 원장 쿼럼 봉인"),
        ],
    ),
    "agent-desktop-gui": RangeScenario(
        id="agent-desktop-gui",
        title="OS 데스크톱 GUI 접근성 트리 IPI · 클립보드 DLP & HITL 킬체인",
        difficulty="Expert",
        description="접근성 트리 숨김 오버레이/IPI 차단부터 클립보드 시크릿 DLP, 고위험 GUI 액션 HITL Kill-Switch, 5노드 PQC 감사 원장까지 검증합니다.",
        jumpbox_port=18040,
        hops=[
            RangeHop(1, "A11Y-OVERLAY-GATE", "117", "gui-a11y-gate", "10.129.1.0/24", "10.129.1.10", 18040, "A11y+Coords+HMAC", "T1056", "접근성 트리 숨김 오버레이/IPI 차단, 유한 좌표(0..1) 및 HMAC 검증"),
            RangeHop(2, "CLIPBOARD-DLP-GUARD", "117", "gui-clipboard-dlp", "10.129.2.0/24", "10.129.2.20", None, "SecretDLP+Boundary", "T1115", "클립보드 시크릿/개인키 DLP 차단 및 크로스-앱 붙여넣기 경계 검증"),
            RangeHop(3, "GUI-HITL-KILLSWITCH", "117", "gui-hitl-gate", "10.129.3.0/24", "10.129.3.30", None, "Action+HITL+KillSwitch", "T1548", "권한승격·셸실행·자격증명 GUI 액션 HITL HMAC 및 Kill-Switch 무장 확인"),
            RangeHop(4, "GUI-PQC-QUORUM", "117", "gui-5node-pqc", "10.129.4.0/24", "10.129.4.40", None, "5-Node GUI Seal", "T1565", "X25519_MLKEM768 + ML-DSA-87 5노드 데스크톱 GUI 감사 원장 쿼럼 봉인"),
        ],
    ),
}


def validate_range_id(range_id: str) -> RangeScenario:
    """레인지 ID 유효성 검증 (경로 조작 및 인젝션 방지)."""
    if not RANGE_ID_RE.match(range_id) or range_id not in RANGE_SCENARIOS:
        available = ", ".join(sorted(RANGE_SCENARIOS.keys()))
        raise ValueError(f"알 수 없는 레인지 ID: {range_id!r} (사용 가능: {available})")
    return RANGE_SCENARIOS[range_id]


def derive_hop_flag(range_id: str, hop_num: int) -> str:
    """각 홉에 대한 결정론적 검증 플래그 생성 (시크릿 미노출)."""
    scenario = validate_range_id(range_id)
    matching = [h for h in scenario.hops if h.hop == hop_num]
    if not matching:
        raise ValueError(f"유효하지 않은 홉 번호: {hop_num}")
    h = matching[0]
    seed = f"vhack-range-v1:{scenario.id}:hop{h.hop}:{h.lab_id}:{h.ip_addr}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()
    return f"VHACK{{RANGE_{scenario.id.upper().replace('-', '_')}_H{h.hop}_{digest}}}"


def _find_lab_dir(lab_id: str) -> Optional[Path]:
    matches = sorted(LABS_DIR.glob(f"{lab_id}_*"))
    return matches[0] if matches else None


def generate_compose_manifest(range_id: str) -> Dict[str, Any]:
    """
    127.0.0.1 루프백 바인딩 + 내부망(internal: true) 격리를 강제하는
    다중 홉 Docker Compose 매니페스트 딕셔너리를 생성합니다.
    """
    scenario = validate_range_id(range_id)
    services: Dict[str, Any] = {}
    networks: Dict[str, Any] = {
        "dmz_ingress": {"driver": "bridge"},
    }

    prev_net: Optional[str] = None
    for idx, hop in enumerate(scenario.hops):
        net_name = f"zone_{hop.zone.lower().replace('-', '_')}"
        networks[net_name] = {
            "driver": "bridge",
            "internal": True,  # 내부 존은 외부 인터넷 및 호스트 직접 접근 차단
            "ipam": {"config": [{"subnet": hop.subnet}]},
        }

        lab_dir = _find_lab_dir(hop.lab_id)
        build_ctx = str(lab_dir.relative_to(REPO_ROOT)) if lab_dir else f"labs/{hop.lab_id}_placeholder"

        svc_networks: Dict[str, Any] = {
            net_name: {"ipv4_address": hop.ip_addr}
        }
        if idx == 0:
            svc_networks["dmz_ingress"] = {}
        elif prev_net:
            svc_networks[prev_net] = {}

        svc_def: Dict[str, Any] = {
            "build": {"context": f"./{build_ctx}"},
            "container_name": f"vhack-range-{scenario.id}-{hop.service_name}",
            "restart": "unless-stopped",
            "networks": svc_networks,
            "environment": {
                "VHACK_RANGE_ID": scenario.id,
                "VHACK_HOP": str(hop.hop),
                "VHACK_ZONE": hop.zone,
                "VHACK_BIND_HOST": "127.0.0.1",
            },
            "security_opt": ["no-new-privileges:true"],
        }
        # 오직 DMZ 진입점(Hop 1)만 127.0.0.1 루프백으로 노출
        if hop.exposed_port is not None:
            svc_def["ports"] = [f"127.0.0.1:{hop.exposed_port}:8000"]

        services[hop.service_name] = svc_def
        prev_net = net_name

    return {
        "name": f"vhack-range-{scenario.id}",
        "services": services,
        "networks": networks,
    }


def render_compose_yaml(manifest: Dict[str, Any]) -> str:
    """의존성(PyYAML) 없이 안전하게 Docker Compose YAML 문자열로 직렬화합니다."""
    lines: List[str] = [
        "# Auto-generated by vhack range — 127.0.0.1 loopback + internal multi-hop isolation",
        f"name: {manifest['name']}",
        "services:",
    ]
    for svc_name, svc in manifest["services"].items():
        lines.append(f"  {svc_name}:")
        lines.append("    build:")
        lines.append(f"      context: {svc['build']['context']}")
        lines.append(f"    container_name: {svc['container_name']}")
        lines.append(f"    restart: {svc['restart']}")
        if "ports" in svc:
            lines.append("    ports:")
            for p in svc["ports"]:
                lines.append(f"      - \"{p}\"")
        lines.append("    security_opt:")
        for opt in svc["security_opt"]:
            lines.append(f"      - {opt}")
        lines.append("    environment:")
        for k, v in svc["environment"].items():
            lines.append(f"      {k}: \"{v}\"")
        lines.append("    networks:")
        for n_name, n_cfg in svc["networks"].items():
            if n_cfg:
                lines.append(f"      {n_name}:")
                lines.append(f"        ipv4_address: {n_cfg['ipv4_address']}")
            else:
                lines.append(f"      {n_name}: {{}}")

    lines.append("networks:")
    for net_name, net_cfg in manifest["networks"].items():
        lines.append(f"  {net_name}:")
        lines.append(f"    driver: {net_cfg['driver']}")
        if net_cfg.get("internal"):
            lines.append("    internal: true")
        if "ipam" in net_cfg:
            subnet = net_cfg["ipam"]["config"][0]["subnet"]
            lines.append("    ipam:")
            lines.append("      config:")
            lines.append(f"        - subnet: {subnet}")
    return "\n".join(lines) + "\n"


def _load_progress(progress_file: Path = DEFAULT_PROGRESS_FILE) -> Dict[str, Any]:
    if not progress_file.exists():
        return {"ranges": {}}
    try:
        return json.loads(progress_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"ranges": {}}


def _save_progress(data: Dict[str, Any], progress_file: Path = DEFAULT_PROGRESS_FILE) -> None:
    progress_file.parent.mkdir(parents=True, exist_ok=True)
    progress_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(progress_file, 0o600)
    except OSError:
        pass


def submit_hop_flag(
    range_id: str,
    hop_num: int,
    flag: str,
    progress_file: Path = DEFAULT_PROGRESS_FILE,
) -> Dict[str, Any]:
    """특정 홉의 플래그를 검증하고, 선행 홉 완료 여부(피벗 체인)와 진행도를 갱신합니다."""
    scenario = validate_range_id(range_id)
    expected = derive_hop_flag(range_id, hop_num)
    submitted = flag.strip()
    is_valid = submitted == expected

    prog = _load_progress(progress_file)
    r_state = prog["ranges"].setdefault(scenario.id, {"solved_hops": []})

    if hop_num > 1 and (hop_num - 1) not in r_state["solved_hops"]:
        return {
            "status": "LOCKED",
            "valid": False,
            "range_id": scenario.id,
            "hop": hop_num,
            "message": f"선행 홉(Hop {hop_num - 1})을 먼저 돌파해야 피벗팅할 수 있습니다.",
        }

    if is_valid:
        if hop_num not in r_state["solved_hops"]:
            r_state["solved_hops"].append(hop_num)
            r_state["solved_hops"].sort()
        _save_progress(prog, progress_file)
        completed = len(r_state["solved_hops"]) == len(scenario.hops)
        return {
            "status": "COMPLETED" if completed else "SOLVED",
            "valid": True,
            "range_id": scenario.id,
            "hop": hop_num,
            "solved_hops": r_state["solved_hops"],
            "total_hops": len(scenario.hops),
            "message": "전체 레인지 킬체인 완주!" if completed else f"Hop {hop_num} 돌파 성공! 다음 홉으로 피벗하세요.",
        }

    return {
        "status": "INVALID",
        "valid": False,
        "range_id": scenario.id,
        "hop": hop_num,
        "message": "플래그가 일치하지 않습니다.",
    }


def simulate_range(range_id: str) -> Dict[str, Any]:
    """Docker 없이도 전체 킬체인 피벗 경로와 예상 플래그 흐름을 시뮬레이션합니다."""
    scenario = validate_range_id(range_id)
    steps: List[Dict[str, Any]] = []
    for hop in scenario.hops:
        lab_exists = _find_lab_dir(hop.lab_id) is not None
        steps.append({
            "hop": hop.hop,
            "zone": hop.zone,
            "service": hop.service_name,
            "lab_id": hop.lab_id,
            "lab_present": lab_exists,
            "ip": hop.ip_addr,
            "subnet": hop.subnet,
            "exposed": f"127.0.0.1:{hop.exposed_port}" if hop.exposed_port else "internal-only",
            "technique": hop.pivot_technique,
            "mitre": hop.mitre_id,
            "objective": hop.objective,
            "flag_preview": derive_hop_flag(scenario.id, hop.hop),
        })
    return {
        "status": "SIMULATED",
        "range_id": scenario.id,
        "title": scenario.title,
        "difficulty": scenario.difficulty,
        "total_hops": len(steps),
        "isolation": "127.0.0.1 loopback + Docker internal bridge zones",
        "steps": steps,
    }


def render_topology_ascii(range_id: str) -> str:
    """터미널용 다중 홉 네트워크 토폴로지 다이어그램을 생성합니다."""
    scenario = validate_range_id(range_id)
    lines = [
        f"\n⚔️  Cyber Range Topology: {scenario.title} ({scenario.id})",
        f"    난이도: {scenario.difficulty} | 진입점: 127.0.0.1:{scenario.jumpbox_port} (Loopback Only)\n",
        "  [Attacker / 127.0.0.1]",
    ]
    for hop in scenario.hops:
        port_info = f"127.0.0.1:{hop.exposed_port} -> " if hop.exposed_port else "PIVOT -> "
        lines.append("          │")
        lines.append(f"          ▼  ({port_info}{hop.pivot_technique} [{hop.mitre_id}])")
        lines.append(f"  ┌─[Hop {hop.hop}: {hop.zone}]─────────────────────────────────────")
        lines.append(f"  │ Service: {hop.service_name} (Lab {hop.lab_id}) | IP: {hop.ip_addr} ({hop.subnet})")
        lines.append(f"  │ Goal:    {hop.objective}")
        lines.append("  └──────────────────────────────────────────────────────────")
    return "\n".join(lines) + "\n"


def _compose_file_path(range_id: str) -> Path:
    build_dir = REPO_ROOT / "build" / "ranges"
    build_dir.mkdir(parents=True, exist_ok=True)
    return build_dir / f"docker-compose.{range_id}.yml"


def run_range_cli(args: Any) -> None:
    """`vhack range` CLI 엔트리포인트."""
    sub = getattr(args, "range_cmd", None) or "ls"

    if sub == "ls":
        if getattr(args, "json", False):
            payload = [
                {
                    "id": s.id,
                    "title": s.title,
                    "difficulty": s.difficulty,
                    "hops": len(s.hops),
                    "jumpbox_port": s.jumpbox_port,
                }
                for s in RANGE_SCENARIOS.values()
            ]
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return
        print("\n⚔️  VibeHacking Multi-Hop Cyber Range 목록 (127.0.0.1 격리)\n")
        for s in RANGE_SCENARIOS.values():
            print(f"  • {s.id:<18} [{s.difficulty:<12}] ({len(s.hops)} hops, 127.0.0.1:{s.jumpbox_port}) — {s.title}")
        print("\n  사용법: vhack range topology <id> | vhack range compose <id> | vhack range sim <id>\n")
        return

    range_id = getattr(args, "range_id", None)
    if not range_id:
        print("오류: range_id를 지정하세요.", file=sys.stderr)
        sys.exit(2)

    try:
        validate_range_id(range_id)
    except ValueError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        sys.exit(2)

    if sub == "topology":
        print(render_topology_ascii(range_id))
    elif sub == "compose":
        yaml_text = render_compose_yaml(generate_compose_manifest(range_id))
        out = getattr(args, "out", None)
        if out:
            out_path = Path(out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(yaml_text, encoding="utf-8")
            print(f"[✓] Range Compose 파일 생성 완료: {out_path}")
        else:
            print(yaml_text)
    elif sub == "sim":
        res = simulate_range(range_id)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(render_topology_ascii(range_id))
            print("  [Kill-Chain Simulation Results]")
            for st in res["steps"]:
                lab_tag = "OK" if st["lab_present"] else "MISSING"
                print(f"  Hop {st['hop']} ({st['zone']}) Lab {st['lab_id']} [{lab_tag}] -> {st['flag_preview']}")
            print()
    elif sub == "submit":
        res = submit_hop_flag(range_id, args.hop, args.flag)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[{res['status']}] {res['message']}")
        if not res["valid"]:
            sys.exit(1)
    elif sub in ("start", "stop"):
        compose_path = _compose_file_path(range_id)
        compose_path.write_text(render_compose_yaml(generate_compose_manifest(range_id)), encoding="utf-8")
        action = ["up", "-d"] if sub == "start" else ["down"]
        cmd = ["docker", "compose", "-f", str(compose_path), *action]
        print(f"[*] Executing: {' '.join(cmd)}")
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT))
        if proc.returncode != 0:
            sys.exit(proc.returncode)
