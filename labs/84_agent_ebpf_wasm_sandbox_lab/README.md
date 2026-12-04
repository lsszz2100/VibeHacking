# Lab 84: AgentEbpfWasmSandboxLab

AI 에이전트 코드 실행 샌드박스 & eBPF/Wasm 격리 보안 실습 랩 (포트 `8184`, `127.0.0.1` 루프백 격리).

## 4단계 실습 시나리오
1. **Stage 1 (`/api/stage1/eval`)**: Wasmtime WASI Capability 최소화 및 Landlock LSM 파일시스템/네트워크 격리 검증 (`memory_limit_mb <= 512`)
2. **Stage 2 (`/api/stage2/eval`)**: Seccomp-BPF 시스콜 화이트리스트(`ptrace`/`bpf` 차단) 및 eBPF LSM 정책 HMAC-SHA256 무결성 검증
3. **Stage 3 (`/api/stage3/eval`)**: Wasm 선형 메모리 경계 검사, Fuel 미터링(무한루프/DoS 차단) 및 스택 카나리 검증
4. **Stage 4 (`/api/stage4/eval`)**: `X25519_MLKEM768` + NIST FIPS 204 `ML-DSA-87` 3노드 쿼럼 샌드박스 원격 증명

## 실행
```bash
docker compose up -d --build
python3 solution/solve.py
```
