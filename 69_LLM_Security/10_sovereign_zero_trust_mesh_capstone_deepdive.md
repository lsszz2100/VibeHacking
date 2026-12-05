# 10. 소버린 제로 트러스트 메시 캡스톤 아키텍처 (Sovereign Zero-Trust Mesh Capstone)

> **연계 실습 랩**: `Lab 88 (SovereignZeroTrustMeshCapstoneLab)` — 포트 `8188` (`vhack lab start 88`)  
> **연계 워게임**: Track 100 `sovereign100` (35문제) & Simulator #54 (`sovereign_100_capstone_sim.html`)

---

## 1. 실리콘에서 에이전트까지 끊김 없는 신뢰 사슬

소버린 제로 트러스트 아키텍처는 단일 계층 방어에 의존하지 않고 **하드웨어 RoT → 커널/샌드박스 → 멀티클라우드 신원 메시 → AI 에이전트 가드레일 → 포스트 양자 암호** 전 계층을 하나로 통합합니다.

```
[DICE Silicon RoT / ML-DSA-87]
        │
        ▼ (SPIFFE/SPIRE X.509-SVID)
[eBPF LSM + Landlock + Wasmtime WASI 0ms Containment]
        │
        ▼ (Dual-LLM + RFC 9449 DPoP)
[X25519_MLKEM768 + ML-DSA-87 3-Node Quorum Attestation]
```

## 2. 통합 검증 4단계
1. **실리콘-워크로드 신원 연쇄**: DICE UDI와 SPIFFE SVID를 바인딩해 위조된 워크로드의 메시 진입을 차단합니다.
2. **커널-Wasm 0ms 봉쇄**: eBPF LSM(`0ms SIGKILL`)과 Wasmtime WASI 최소 권한 프리오픈을 결합합니다.
3. **에이전트 인가 통제**: Dual-LLM IPI 방어와 RFC 9449 DPoP 소유 증명 기반 자율 결제 통제를 적용합니다.
4. **양자내성 3노드 쿼럼**: 전 계층 원격 증명 다이제스트를 3개 이상 독립 검증 노드로 합의합니다.
