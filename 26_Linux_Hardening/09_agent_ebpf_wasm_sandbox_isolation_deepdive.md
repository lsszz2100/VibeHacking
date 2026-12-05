# 09. AI 에이전트 코드 실행 샌드박스 & eBPF/Wasm 격리 보안 심층 해부

> **연계 실습 랩**: `Lab 84 (AgentEbpfWasmSandboxLab)` — 포트 `8184` (`vhack lab start 84`)  
> **연계 워게임**: Track 96 `ebpfwasm` (35문제) & Simulator #50 (`agent_ebpf_wasm_sim.html`)

---

## 1. 에이전트 코드 실행기의 탈출 공격 표면

AI 에이전트가 생성한 Python/Rust/Wasm 코드를 실행할 때 단순 `subprocess` 격리는 `ptrace`, `bpf`, `io_uring`, 심볼릭 링크 탈출, OOM 메모리 고갈 공격에 취약합니다.

## 2. 심층 격리(Defense-in-Depth) 4단계

1. **Wasmtime WASI 최소화 & Landlock LSM**: 필요한 디렉터리만 읽기 전용 프리오픈으로 노출하고, `CLONE_NEWNET` 및 `<=512MB` cgroup v2 메모리 상한을 적용합니다.
2. **Seccomp-BPF & 정책 HMAC 무결성**: `ptrace`, `bpf`, `mount` 등 위험 시스콜을 차단하고 eBPF 정책을 도메인 분리 HMAC-SHA256으로 검증합니다.
3. **Fuel 미터링 & 선형 메모리 가드 페이지**: 무한 루프 DoS를 Fuel 상한으로 끊고 가드 페이지 및 스택 카나리로 JIT/선형 메모리 붕괴를 방어합니다.
4. **PQC 3노드 샌드박스 원격 증명**: 실행 결과와 정책 상태를 `X25519_MLKEM768` + `ML-DSA-87`로 증명합니다.
