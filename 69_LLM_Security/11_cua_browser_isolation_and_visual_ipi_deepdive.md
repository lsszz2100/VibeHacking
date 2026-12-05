# 11. AI Computer-Use Agent(CUA) 브라우저 격리 & 시각적 IPI 방어 심층 해부

> **연계 실습 랩**: `Lab 81 (CuaBrowserIsolationLab)` — 포트 `8181` (`vhack lab start 81`)  
> **연계 워게임**: Track 93 `cuasec` (35문제) & Simulator #47 (`cua_isolation_sim.html`)

---

## 1. 시각적 간접 프롬프트 인젝션(Visual IPI) & DOM 클릭재킹

화면 스크린샷을 보고 마우스·키보드를 직접 조작하는 **CUA(Computer-Use Agent)** 는 웹페이지 내 투명 DOM 오버레이, 1px 숨겨진 텍스트, 악성 이미지 내 삽입된 지시문(Visual IPI)에 의해 세션 쿠키 탈취나 비인가 결제로 유도될 수 있습니다.

## 2. 4대 핵심 방어 계층

1. **오리진 화이트리스트 & SPIFFE SVID 바인딩**: CUA 브라우저 프로필을 일회용(ephemeral)으로 격리하고 허용된 오리진 외 탐색을 차단합니다.
2. **시각적 OCR 정제 & 숨겨진 DOM 오버레이 차단**: `opacity: 0` 또는 화면 밖 오버레이 요소를 렌더링 단계에서 무력화하고 액션 HMAC 무결성을 검증합니다.
3. **HITL(Human-in-the-Loop) 승인 게이트 & 레이트 리미트**: 민감한 상태 변경 작업 전 사용자 승인을 강제하고 분당 액션 횟수를 제한합니다.
4. **실행 궤적 PQC 원격 증명**: `X25519_MLKEM768` + `ML-DSA-87`로 CUA 행동 궤적 감사 로그를 서명합니다.
