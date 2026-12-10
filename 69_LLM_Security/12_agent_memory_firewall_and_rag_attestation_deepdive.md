# 12. AI 에이전트 메모리 방화벽 & RAG 컨텍스트 증명 심층 해부

> **연계 실습 랩**: `Lab 90 (AgentMemoryFirewallLab)` — 포트 `8190` (`vhack lab start 90`)  
> **연계 워게임**: Track 102 `agentmemfw` (35문제) & Simulator #56 (`agent_memory_firewall_sim.html`)

---

## 1. 장기 메모리 오염(Memory Poisoning)과 RAG 간접 프롬프트 주입

자율 AI 에이전트가 장기 메모리(Vector DB, Episodic Cache, RAG Store)를 공유하거나 세션 간 컨텍스트를 유지할 때, 공격자는 외부 문서나 웹 청크에 `ignore_previous` / `system_override` 지시문을 은닉해 **지속적 간접 프롬프트 주입(Persistent IPI)** 및 **크로스 테넌트 PII 유출**을 유발할 수 있습니다.

## 2. 4대 핵심 방어 계층

1. **RAG 벡터 청크 IPI 방화벽 & 엔트로피 임계 통제**: 인제스천 단계에서 명령 재정의 패턴(`ignore_previous`, `system_override`)을 차단하고, 비정상 고엔트로피(`> 4.5`) 난독화 페이로드를 격리합니다.
2. **HMAC-SHA256 서명 메모리 출처(Provenance) 바인딩**: 모든 메모리 쓰기 작업에 도메인 분리 HMAC-SHA256 출처 서명을 부여하고 엄격한 테넌트 네임스페이스 격리를 강제합니다.
3. **크로스 세션 TTL & PII/시크릿 자동 마스킹**: 세션 간 메모리 수명(`<= 3600s`)을 제한하고, 저장/조회 시 PII와 인증 토큰을 마스킹하며 타 테넌트 벡터 리콜을 원천 차단합니다.
4. **기밀 RAG 엔클레이브 PQC 3노드 쿼럼 원격 증명**: `X25519_MLKEM768` + `NIST FIPS 204 ML-DSA-87` 기반으로 3노드 메모리 쿼럼 무결성을 원격 증명합니다.
