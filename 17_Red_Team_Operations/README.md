# 17. 레드팀 작전 (Red_Team_Operations)

> 🎯 **VibeHacking 교재 섹션 17**
> - **CLI 학습**: `python3 vhack.py study 17`
> - **연계 실습 랩**: [Lab 05: 전체 시나리오 통합 랩](../labs/)

## 📚 목차

| 파일 | 제목 / 핵심 내용 |
|:-----|:-----------------|
| [01_red_team_playbook.md](./01_red_team_playbook.md) | **레드팀 운영 플레이북** — 레드팀(Red Team)은 실제 공격자처럼 조직을 공격해 보안 방어 체계의 실효성을 검증하는 전문 팀입니다. 침투 테스트가 특정 시스템의 취약점을 찾는 것에 집중한다면, 레드팀은 목표... |
| [02_phishing_and_social_engineering.md](./02_phishing_and_social_engineering.md) | **피싱 및 사회공학 공격** — 사회공학(Social Engineering)은 기술적 취약점이 아닌 사람의 심리를 이용해 비밀 정보나 시스템 접근을 얻는 공격 기법입니다. 이메일 피싱, 전화 비싱(Vishing), ... |
| [03_api_hacking.md](./03_api_hacking.md) | **API 해킹 완전 가이드** — API 해킹은 REST API, GraphQL, gRPC 등 서비스 간 인터페이스에서 인증 우회, 권한 오용, 데이터 노출, 인젝션 등의 취약점을 찾는 기법입니다. 모든 현대 웹/모바... |
| [04_C2_Infrastructure.md](./04_C2_Infrastructure.md) | **C2(Command and Control) 인프라 구축 및 운영** — 악성코드 없는 경우: |
| [05_red_team_reporting.md](./05_red_team_reporting.md) | **레드팀 리포팅 — 결과 분석·익스플로잇 체인 문서화·경영진 보고서** — 왜 리포팅이 중요한가: |
| [06_red_team_ctf_lab.md](./06_red_team_ctf_lab.md) | **레드팀 운영 CTF 실습 랩** — docker network create redteam-lab --subnet=172.30.0.0/24 |
| [07_autonomous_multi_agent_red_team_orchestration_deepdive.md](./07_autonomous_multi_agent_red_team_orchestration_deepdive.md) | **7 자율 멀티에이전트 레드팀 오케스트레이션 & 거버넌스 (Deepdive #82)** — 전통적인 수동 모의해킹을 넘어, LLM 기반 Planner(전략 수립) – Worker(격리 실행) – Verifier(검증 및 보고) 계층형 멀티에이전트 아키텍처가... |

## 🎯 학습 목표

- 레드팀 운영 플레이북 원리 및 실전 공격/방어 기법 습득
- 피싱 및 사회공학 공격 원리 및 실전 공격/방어 기법 습득
- API 해킹 완전 가이드 원리 및 실전 공격/방어 기법 습득
- C2(Command and Control) 인프라 구축 및 운영 원리 및 실전 공격/방어 기법 습득
- 실무 시나리오 기반 실습 및 자동화 스크립트 작성 역량 강화

## 💡 실습 및 연계 학습

- 터미널에서 전체 내용 읽기: `python3 vhack.py study 17 1`
- 웹 워게임 도전: 브라우저 워게임 콘솔(`wargame/`)에서 관련 트랙 풀이
