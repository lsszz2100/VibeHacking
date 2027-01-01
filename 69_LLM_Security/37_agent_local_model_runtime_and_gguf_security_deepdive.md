# 로컬 AI 모델 런타임(Ollama/GGUF/vLLM) 루프백 격리 · 무결성 핀닝 & HITL 방어 심층 분석

> **난이도**: Expert (고급) | **연계 실습 랩**: `labs/118_agent_local_model_runtime_guard_lab/` (`127.0.0.1:8218`) | **연계 워게임**: `agentllmrt` (Track 130)

---

## 1. 위협 배경: 에이전트용 로컬 LLM 런타임 노출 및 모델 공급망 RCE

폐쇄망·로컬 에이전트 환경에서 Ollama, vLLM, llama.cpp 같은 추론 런타임이 `0.0.0.0`으로 무인증 개방되거나, 검증되지 않은 `pickle`/`ckpt` 모델 파일을 로드할 때 **원격 모델 탈취 및 역직렬화 RCE**가 발생합니다.

### 주요 공격 시나리오
1. **무인증 `0.0.0.0` 런타임 노출**: 로컬 추론 서버가 `127.0.0.1` 루프백 격리 없이 외부 인터페이스에 바인딩되어 무단 프롬프트 실행 및 모델 덤프가 발생합니다.
2. **Pickle/미검증 레지스트리 공급망 오염**: `safetensors`나 `gguf` 대신 임의 코드 실행이 가능한 `pickle` 포맷이나 비인가 레지스트리의 해시 미검증 가중치를 로드합니다.
3. **고위험 런타임 변경 무단 실행**: 원격 모델 풀(`pull_remote_model`), 툴 스키마 바인딩(`bind_tool_schema`), 가드레일 해제(`unload_guardrail`)가 HITL 승인 없이 실행됩니다.

---

## 2. 4계층 심층 방어 아키텍처 (Lab 118 표준)

| 계층 | 통제 메커니즘 | 핵심 검증 조건 |
|:---|:---|:---|
| **Stage 1: 런타임 바인딩 방화벽** | `127.0.0.1`/`localhost`/`::1` 강제 + 토큰 인증 + `HMAC-SHA256` | `0.0.0.0` 노출 차단, `auth_token_required=True`, 공백 정규화 `jti` 리플레이 방어 |
| **Stage 2: 모델 무결성 핀닝** | `safetensors`/`gguf` 화이트리스트 + 레지스트리 통제 + 64자 SHA-256 | `pickle`/`ckpt` 차단, `huggingface.co`/`ollama.com`/`local` 및 SHA-256 핀닝 |
| **Stage 3: 런타임 HITL & Kill-Switch** | 고위험 액션 화이트리스트 + `HMAC-SHA256` + 제어문자 정제 | 승인 서명 검증, `kill_switch_armed=True` 및 NUL/제어문자 차단 |
| **Stage 4: 5노드 PQC 감사 원장** | `X25519_MLKEM768` + `ML-DSA-87` 쿼럼 봉인 | 고유 감사 노드 `>= 4/5` 정족수 및 32바이트 이상 머클 루트(`audit_merkle_root`) 검증 |

---

## 3. 실전 방어 체크리스트
- [ ] 로컬 LLM 추론 API가 `127.0.0.1` 루프백과 인증 토큰으로 격리되어 있는가?
- [ ] 모델 로딩 시 `safetensors`/`gguf` 포맷과 64자 `SHA-256` 다이제스트 핀닝을 강제하는가?
- [ ] 원격 모델 풀 및 가드레일 해제 전 HITL 서명과 Kill-Switch가 결합되어 있는가?
