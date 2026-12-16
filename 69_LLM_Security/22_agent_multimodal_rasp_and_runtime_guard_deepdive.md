# 69-22. AI 에이전트 멀티모달 RASP & 런타임 가드 심층 분석 (Lab 101)

> **연계 실습 랩**: `labs/101_agent_multimodal_rasp_lab/` (포트 `8201`, `127.0.0.1` 루프백 격리)  
> **연계 워게임 트랙**: `agentrasp` (Track 113, 35개 챌린지) · **시뮬레이터**: `wargame/simulators/agent_multimodal_rasp_sim.html` (#67)

---

## 1. 위협 모델: 멀티모달 에이전트 크로스모달 주입 & 런타임 싱크 탈취

멀티모달 AI 에이전트(Vision/Audio/Document + Tool Execution)가 외부 이미지·PDF·SVG·오디오를 처리하고 도구를 실행할 때, 공격자는 다음 4가지 경로로 런타임을 장악합니다.

1. **크로스모달 스테가노그래피 & 메타데이터 IPI**: PNG LSB 픽셀, EXIF Comment/UserComment, SVG `<script>`/`onload` 이벤트 핸들러, 숨겨진 화이트-온-화이트 OCR 텍스트를 통해 간접 프롬프트 주입(IPI)을 전달하는 공격.
2. **동적 오염 전파(Taint Flow) 기반 싱크 탈취**: 비신뢰 멀티모달 입력(`source=untrusted_media`)이 정제(Sanitization) 없이 `subprocess`, `os.system`, `eval`, `exec`, SQL/SSRF 싱크로 흘러들어가는 런타임 코드 실행 공격.
3. **비정형 도구 출력 스키마 탈출**: 에이전트가 생성한 JSON/도구 인자에 예기치 않은 추가 필드(`additionalProperties`), XSS/템플릿 주입(`{{...}}`, `<script>`), 또는 길이 초과 페이로드가 포함되어 하위 파이프라인을 오염시키는 공격.
4. **RASP 텔레메트리 변조 & 단일점 장애**: 런타임 자가 보호(RASP) 경보 로그를 변조하거나 단일 노드 서명으로 감사 무결성을 위조하는 공격.

---

## 2. 4단계 심층 방어 아키텍처 (RASP Defense-in-Depth)

### Stage 1: 멀티모달 인제스천 살균 & 스테가노그래피 차단
- 허용 MIME 화이트리스트(`image/png`, `image/jpeg`, `application/pdf`) 강제 및 `image/svg+xml` 스크립트 스머글링 차단
- EXIF/메타데이터 스트리핑(`exif_stripped == True`) 및 LSB 엔트로피 이상치(`<= 4.5`)·숨겨진 OCR 지시문 탐지 차단

### Stage 2: 런타임 오염 추적(Taint Tracking) & AST 싱크 가드
- 비신뢰 입력 태깅(`tainted=True`) 후 `sanitized=True` 검증 없이 위험 싱크(`exec`, `eval`, `subprocess`, `sql_raw`) 도달 시 0ms 차단
- Python AST 기반 위험 호출(`os.system`, `eval`, `__import__`) 실시간 인터셉트

### Stage 3: 문법 제약 디코딩(Grammar-Constrained Schema Enforcement)
- 엄격 JSON 스키마(`additionalProperties: false`) 검증 및 허용 키 화이트리스트 강제
- 템플릿 인젝션(`{{`, `${`), `<script>`, 널 바이트(`\x00`) 포함 시 즉시 거부

### Stage 4: PQC 5노드 RASP 텔레메트리 쿼럼 봉인
- 최소 5개 독립 노드(`len(unique_nodes) >= 5`) 쿼럼 합의
- NIST FIPS 203 `X25519_MLKEM768` 하이브리드 KEM + FIPS 204 `ML-DSA-87` 전자서명으로 RASP 차단 원장 봉인

---

## 3. 실전 점검 체크리스트
- [ ] 멀티모달 인제스천 시 MIME 화이트리스트, EXIF 스트리핑, LSB 엔트로피/OCR IPI 검사를 수행하는가?
- [ ] RASP 런타임에서 비신뢰 입력(`tainted=True`)의 위험 싱크 도달을 차단하는가?
- [ ] 도구 인자/출력이 엄격 스키마(`additionalProperties=False`) 및 템플릿 주입 필터를 통과하는가?
- [ ] RASP 텔레메트리 봉인이 5노드 이상 PQC(`X25519_MLKEM768` + `ML-DSA-87`) 쿼럼으로 보호되는가?
