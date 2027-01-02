# 69. LLM 보안 (LLM_Security)

> 🗣️ **VibeHacking 교재 섹션 69**
> - **CLI 학습**: `python3 vhack.py study 69`

## 📚 목차

| 파일 | 제목 / 핵심 내용 |
|:-----|:-----------------|
| [01_llm_security_fundamentals.md](./01_llm_security_fundamentals.md) | **LLM 보안 기초** — 비유: LLM(Large Language Model)은 인터넷에 있는 수조 개의 문장을 읽고, 다음에 올 단어가 무엇인지 확률로 예측하는 통계 기계다. 사람처럼 "이... |
| [02_prompt_injection.md](./02_prompt_injection.md) | **프롬프트 인젝션 공격** — 비유: SQL 인젝션처럼, 사용자가 입력한 텍스트가 LLM의 "명령어 영역"과 구분 없이 처리되어 의도치 않은 동작을 유발하는 공격이다. LLM은 시스템 프롬프트와 ... |
| [03_model_extraction_and_inversion.md](./03_model_extraction_and_inversion.md) | **모델 추출 및 역공학** — 비유: 레스토랑에서 음식을 계속 주문하며 조리법을 역추적하는 것과 같다. 모델에 수천 번의 쿼리를 날려 입력-출력 쌍을 수집하고, 이를 바탕으로 "대리 모델(surr... |
| [04_adversarial_attacks_on_llm.md](./04_adversarial_attacks_on_llm.md) | **LLM 적대적 공격** — 비유: 정지 표지판에 작은 스티커를 붙이면 사람 눈에는 정지 표지판이지만, AI 카메라는 "속도 제한 45" 표지판으로 인식한다. LLM에서도 사람이 인식하기 어려운... |
| [05_llm_security_defense.md](./05_llm_security_defense.md) | **LLM 보안 방어 전략** — 비유: LLM을 은행 금고에 비유하면, 방어 레이어는 금고 앞의 보안 검색대(입력 필터), 은행 직원의 신분 확인(출력 검증), CCTV 로깅(감사 로그)과 같다. ... |
| [06_llm_security_ctf_lab.md](./06_llm_security_ctf_lab.md) | **LLM 보안 CTF 실습 랩** — 이 랩은 실제 LLM API 없이 로컬에서 LLM 보안 공격 기법을 실습한다. llm_ctf.py 스크립트가 챌린지 로직을 시뮬레이션하며, 플래그를 발견하면 SHA-256 해시로 검증한다. |
| [07_mcp_agent_tool_poisoning_and_sandbox_deepdive.md](./07_mcp_agent_tool_poisoning_and_sandbox_deepdive.md) | **제69장 LLM 보안 심층: AI 에이전트 & MCP 툴 포이즈닝·탈취 및 샌드박싱 방어 (Deep-dive)** — 2026년 현재 Claude Opus 5.5, Claude Fable 5.2, GPT-6.1, Gemini 4 Pro, Gemini 3.8 Flash, Gemini Carbon 등 최신 프론티어 AI 에이전트 프레임워크는 단순 질의응답을 넘어 Model Context Protocol (MCP) 및 Function C... |
| [08_ai_agent_sandbox_escape_and_landlock_defense_deepdive.md](./08_ai_agent_sandbox_escape_and_landlock_defense_deepdive.md) | **제69장 LLM 보안 심층: AI 에이전트 탈출 공격·Landlock LSM 비특권 샌드박스 & eBPF 듀얼 런타임 방어 (Deep-dive)** — 2026년 기업 환경에 배포되는 자율 AI 에이전트(Autonomous AI Agents)는 단순한 텍스트 생성을 넘어, Model Context Protocol (MCP) 및 표준 ... |
| [09_agentic_commerce_and_delegated_payment_security_deepdive.md](./09_agentic_commerce_and_delegated_payment_security_deepdive.md) | **AI 에이전틱 커머스 & 자율 결제/권한 위임 보안 심층 분석 (Agentic Commerce & Delegated Payment Security Deep-Dive)** — 자율 AI 에이전트가 사용자를 대신해 상품 탐색, 장바구니 구성, 결제 인가 및 정산 확인까지 수행하는 에이전틱 커머스(Agentic Commerce) 환경에서는 기... |
| [10_sovereign_zero_trust_mesh_capstone_deepdive.md](./10_sovereign_zero_trust_mesh_capstone_deepdive.md) | **소버린 제로 트러스트 메시 캡스톤 아키텍처 (Sovereign Zero-Trust Mesh Capstone)** — 소버린 제로 트러스트 아키텍처는 단일 계층 방어에 의존하지 않고 하드웨어 RoT → 커널/샌드박스 → 멀티클라우드 신원 메시 → AI 에이전트 가드레일 → 포스트 양... |
| [11_cua_browser_isolation_and_visual_ipi_deepdive.md](./11_cua_browser_isolation_and_visual_ipi_deepdive.md) | **AI Computer-Use Agent(CUA) 브라우저 격리 & 시각적 IPI 방어 심층 해부** — 화면 스크린샷을 보고 마우스·키보드를 직접 조작하는 CUA(Computer-Use Agent) 는 웹페이지 내 투명 DOM 오버레이, 1px 숨겨진 텍스트, 악성 이... |
| [12_agent_memory_firewall_and_rag_attestation_deepdive.md](./12_agent_memory_firewall_and_rag_attestation_deepdive.md) | **AI 에이전트 메모리 방화벽 & RAG 컨텍스트 증명 심층 해부** — 장기 메모리 오염(Memory Poisoning)과 RAG 간접 프롬프트 주입 방어, HMAC-SHA256 출처 서명, 크로스 세션 TTL·PII 마스킹 및 PQC 3노드 쿼럼 증명 |
| [13_agent_delegation_chain_and_dpop_rar_deepdive.md](./13_agent_delegation_chain_and_dpop_rar_deepdive.md) | **AI 에이전트 위임 체인 보안 & OAuth 2.0 RAR/DPoP 권한 경계 방어 심층 해부 (Deep Dive)** — 다중 AI 에이전트 시스템(Multi-Agent Orchestrator → Planner → Tool Worker)에서는 사용자(Principal)의 초기 권한이 하... |
| [14_agent_immutable_audit_and_forensic_triage_deepdive.md](./14_agent_immutable_audit_and_forensic_triage_deepdive.md) | **AI 에이전트 불변 감사 원장 & 포렌식 트리아지 심층 해부 (Deepdive #62)** — 자율 AI 에이전트가 코드 실행, API 호출, 결제, 권한 위임을 수행할 때 감사 로그(Audit Ledger)와 추론 트레이스(Reasoning Trace)는 침... |
| [15_agent_byzantine_consensus_and_killswitch_deepdive.md](./15_agent_byzantine_consensus_and_killswitch_deepdive.md) | **AI 에이전트 비잔틴 합의(3f+1) & 자율 Kill-Switch 방어 심층 해부 (Deepdive #63)** — 자율 AI 에이전트가 다중 에이전트 스웜(Multi-Agent Swarm)으로 협업해 프로덕션 인프라 변경, 자금 이체, DB 마이그레이션을 승인할 때 단일 에이전트... |
| [16_agent_zk_audit_and_confidential_attestation_deepdive.md](./16_agent_zk_audit_and_confidential_attestation_deepdive.md) | **AI 에이전트 영지식 규제 감사(ZK-Audit) & 기밀 TEE 원격 증명 심층 해부 (Deepdive #64)** — 금융·의료·국방 분야의 AI 에이전트가 ISMS-P, GDPR, AI 기본법 등 규제 감사를 받을 때, 감사관에게 원본 프롬프트와 고객 컨텍스트를 그대로 제출하면 심... |
| [17_agent_a2a_protocol_and_cross_tenant_isolation_deepdive.md](./17_agent_a2a_protocol_and_cross_tenant_isolation_deepdive.md) | **AI 에이전트 A2A 프로토콜 & 크로스-테넌트 격리 보안 심층 해부 (Deepdive #65)** — 엔터프라이즈 AI 시스템이 단일 에이전트에서 이종 에이전트 간 협력 프로토콜(A2A) 로 진화하면서, 서로 다른 테넌트·조직·클라우드에 속한 에이전트들이 Agent ... |
| [18_agent_self_healing_and_canary_rollback_deepdive.md](./18_agent_self_healing_and_canary_rollback_deepdive.md) | **AI 에이전트 자율 복구(Self-Healing) & 카나리 롤백 가드 심층 해부 (Deepdive #66)** — AI 에이전트 플릿이 장애나 프롬프트 드리프트를 감지해 스스로 이전 상태로 복구(Self-Healing)할 때, 공격자는 복구 메커니즘 자체를 표적으로 삼습니다. |
| [19_agent_hardware_tee_enclave_isolation_deepdive.md](./19_agent_hardware_tee_enclave_isolation_deepdive.md) | **19. AI 에이전트 하드웨어 TEE 엔클레이브 & 기밀 추론 격리 심층 분석 (Lab 98)** — 멀티테넌트 클라우드나 비신뢰 호스트 OS 위에서 AI 에이전트를 실행할 때, 하이퍼바이저 또는 호스트 루트 권한을 장악한 공격자는 다음 4가지 경로로 에이전트 가중치... |
| [20_agent_swarm_mesh_opa_policy_deepdive.md](./20_agent_swarm_mesh_opa_policy_deepdive.md) | **20. AI 에이전트 멀티스웜 정책 엔진 & 실시간 eBPF/OPA 가드 심층 분석 (Lab 99)** — 수십 개의 AI 에이전트가 메시(Mesh) 형태로 협업할 때 단일 에이전트의 탈옥이나 도구 오용은 즉시 전체 스웜으로 확산됩니다. |
| [21_sovereign_agent_century_capstone_deepdive.md](./21_sovereign_agent_century_capstone_deepdive.md) | **21. 소버린 AI 에이전트 제로 트러스트 100랩 캡스톤 심층 분석 (Lab 100)** — Lab 100은 VibeHacking 100개 실전 보안 랩의 정점으로서, 하드웨어 신원 증명(SPIFFE + TEE), 정책/위임(OPA + DPoP + eBPF)... |
| [22_agent_multimodal_rasp_and_runtime_guard_deepdive.md](./22_agent_multimodal_rasp_and_runtime_guard_deepdive.md) | **22. AI 에이전트 멀티모달 RASP & 런타임 가드 심층 분석 (Lab 101)** — 멀티모달 AI 에이전트(Vision/Audio/Document + Tool Execution)가 외부 이미지·PDF·SVG·오디오를 처리하고 도구를 실행할 때, 공격... |
| [23_agent_zero_trust_mcp_gateway_deepdive.md](./23_agent_zero_trust_mcp_gateway_deepdive.md) | **23. AI 에이전트 제로 트러스트 MCP 게이트웨이 & 동적 인가 심층 해부 (Lab 102)** — JSON-RPC 2.0 스키마/SSRF 인스펙션, RAR/DPoP 토큰 바인딩, Egress DLP/IPI 살균 및 5노드 PQC 게이트웨이 증명... |
| [24_agent_rag_zero_trust_and_memory_provenance_deepdive.md](./24_agent_rag_zero_trust_and_memory_provenance_deepdive.md) | **AI 에이전트 RAG 제로 트러스트 & 장기 메모리 프로비넌스 방어 (Deepdive #72)** — 기존 RAG(Retrieval-Augmented Generation)는 정적 지식 베이스 조회에 머물렀으나, 현대 자율 AI 에이전트(Claude Opus 5.5 /... |
| [25_agent_identity_oidc_delegation_and_spiffe_deepdive.md](./25_agent_identity_oidc_delegation_and_spiffe_deepdive.md) | **AI 에이전트 OIDC-A 신원 위임, DPoP/SPIFFE 바인딩 및 양자내성 신원 쿼럼 심층 해부 (Deepdive #73)** — 엔터프라이즈 AI 에이전트가 사용자 대신 하위 에이전트·MCP 도구·클라우드 API를 연쇄 호출할 때, 정적 Bearer 토큰이나 무제한 위임(Delegation)을... |
| [26_agent_tool_egress_firewall_and_hitl_deepdive.md](./26_agent_tool_egress_firewall_and_hitl_deepdive.md) | **AI 에이전트 실시간 도구·이그레스 방화벽 및 HITL 승인 게이트 (Agent Tool & Egress Firewall)** — 자율 AI 에이전트가 외부 API, 데이터베이스, 배포 파이프라인을 직접 호출할 수 있게 되면서 간접 프롬프트 주입(IPI) 한 번으로 다음 3대 치명적 사고가 연쇄... |
| [27_agent_kv_cache_isolation_and_sidechannel_deepdive.md](./27_agent_kv_cache_isolation_and_sidechannel_deepdive.md) | **AI 에이전트 KV-Cache 테넌트 격리 & 추론 측채널 방어 (KV-Cache Isolation & Side-Channel Defense)** — 대규모 AI 에이전트 서빙 환경(vLLM, SGLang, TensorRT-LLM)에서는 추론 지연 시간을 줄이기 위해 Prefix KV-Cache 공유와 투기적 디코... |
| [28_agent_lora_adapter_supply_chain_deepdive.md](./28_agent_lora_adapter_supply_chain_deepdive.md) | **28 AI 에이전트 LoRA 어댑터 무결성 & 가중치 제로 트러스트 공급망 방어 (Deepdive #76)** — 멀티테넌트 AI 에이전트 서빙 인프라에서는 단일 베이스 모델 위에 고객·업무별 LoRA(Low-Rank Adaptation) 어댑터를 동적으로 적재·병합(Hot-Sw... |
| [29_agent_voice_stream_and_audio_ipi_guard_deepdive.md](./29_agent_voice_stream_and_audio_ipi_guard_deepdive.md) | **29 실시간 음성 AI 에이전트 오디오 IPI · 딥페이크 화자 인증 & 음성 도구 인가 (Deepdive #77)** — WebRTC 및 실시간 음성 모델(Speech-to-Speech) 기반 AI 에이전트는 텍스트 가드레일을 우회하는 새로운 오디오 공격 벡터에 노출됩니다. |
| [30_agent_mcp_rug_pull_and_token_binding_deepdive.md](./30_agent_mcp_rug_pull_and_token_binding_deepdive.md) | **30 동적 MCP 툴 스키마 변조(Rug-Pull) · 크로스서버 섀도잉 & OAuth 2.1 리소스 바인딩 (Deepdive #78)** — AI 에이전트가 외부 MCP 서버에 동적으로 연결해 툴(tools/list)을 탐색·호출하는 환경에서는 초기화 이후 발생하는 동적 스키마 변조와 토큰 오용이 치명적인... |
| [31_agent_code_interpreter_sandbox_escape_and_seccomp_deepdive.md](./31_agent_code_interpreter_sandbox_escape_and_seccomp_deepdive.md) | **31 AI 에이전트 코드 인터프리터 탈출 · Seccomp-BPF/Landlock & Cgroup v2 격리 (Deepdive #79)** — AI 에이전트가 Python/Shell 코드를 동적으로 생성·실행하는 코드 인터프리터 환경에서는 단일 탈출 체인이 곧바로 호스트 장악으로 이어집니다. |
| [32_agent_browser_dom_ipi_and_action_firewall_deepdive.md](./32_agent_browser_dom_ipi_and_action_firewall_deepdive.md) | **32 AI 에이전트 브라우저 DOM/ARIA IPI · 크로스-오리진 격리 & HITL 액션 방화벽 (Deepdive #80)** — 웹 브라우저를 직접 조작하는 AI 에이전트(Computer-Use / DOM Autopilot)는 시각적 UI와 DOM/ARIA 트리를 동시에 신뢰하기 때문에 새로운... |
| [33_agent_compaction_goal_hijack_and_memory_drift_deepdive.md](./33_agent_compaction_goal_hijack_and_memory_drift_deepdive.md) | **33 장기 자율 에이전트 컨텍스트 압축 드리프트 · 잠재 목표 하이재킹 & 체크포인트 격리 (Deepdive #81)** — 수십~수백 턴 이상 동작하는 장기 자율 AI 에이전트는 컨텍스트 윈도우 한계를 넘기지 않기 위해 이전 대화를 주기적으로 요약·압축(Compaction)합니다. 공격자... |
| [34_agent_cron_scheduler_persistence_and_webhook_backdoor_deepdive.md](./34_agent_cron_scheduler_persistence_and_webhook_backdoor_deepdive.md) | **자율 에이전트 크론/스케줄러 지속성 탈취 & 웹훅 백도어 방어 심층 분석** — 장기 실행 자율 에이전트가 반복 점검을 위해 크론(Cron) 작업, 백그라운드 데몬, 아웃바운드 웹훅 알림을 자체 등록할 수 있게 되면서, 일회성 프롬프트 주입(IP... |
| [35_agent_swarm_echo_chamber_and_collective_hallucination_deepdive.md](./35_agent_swarm_echo_chamber_and_collective_hallucination_deepdive.md) | **멀티에이전트 스웜 에코챔버 · 집단 환각 연쇄 오염 방어 심층 분석** — 다수의 자율 에이전트가 서로의 출력을 입력으로 재사용(Agent-to-Agent Relay)할 때, 검증되지 않은 단일 에이전트의 환각이나 오염된 컨텍스트가 스웜 전... |
| [36_agent_desktop_gui_and_accessibility_tree_security_deepdive.md](./36_agent_desktop_gui_and_accessibility_tree_security_deepdive.md) | **OS 데스크톱 GUI 에이전트 접근성 트리 IPI · 클립보드 DLP & HITL Kill-Switch 방어 심층 분석** — OS 수준 Computer-Use Agent(CUA)는 Windows UI Automation(UIA), macOS AXUIElement, Linux AT-SPI 접... |
| [37_agent_local_model_runtime_and_gguf_security_deepdive.md](./37_agent_local_model_runtime_and_gguf_security_deepdive.md) | **로컬 AI 모델 런타임(Ollama/GGUF/vLLM) 루프백 격리 · 무결성 핀닝 & HITL 방어 심층 분석** — 폐쇄망·로컬 에이전트 환경에서 Ollama, vLLM, llama.cpp 같은 추론 런타임이 0.0.0.0으로 무인증 개방되거나, 검증되지 않은 pickle/ckpt... |
| [38_agent_ide_extension_and_lsp_command_injection_deepdive.md](./38_agent_ide_extension_and_lsp_command_injection_deepdive.md) | **에이전틱 IDE 확장 · LSP 명령 주입 & 워크스페이스 신뢰 방어 심층 분석** — 자율 코딩 에이전트가 통합된 IDE 환경에서 저장소를 열거나(Workspace Open) 언어 서버(LSP)를 기동할 때, 악성 워크스페이스 설정(.vscode/ta... |
| [39_agent_webrtc_signaling_and_ice_ssrf_security_deepdive.md](./39_agent_webrtc_signaling_and_ice_ssrf_security_deepdive.md) | **에이전트 WebRTC 시그널링 DTLS-SRTP 핀닝 · ICE SSRF & HITL 방어 심층 분석** — 음성·화면 공유 기반 실시간 AI 에이전트가 WebRTC/P2P 시그널링을 수행할 때, 위조된 SDP 시그널링 오리진과 ICE 후보 IP(169.254.169.254... |
| [40_agent_secret_broker_and_keychain_isolation_deepdive.md](./40_agent_secret_broker_and_keychain_isolation_deepdive.md) | **AI 에이전트 시크릿 브로커 · OS 키체인 격리 · JIT 자격증명 방어 심층 해부 (Deep-Dive #91)** — - 에이전트 샌드박스(Landlock LSM + Seccomp-BPF)에서 .env, .ssh/*, .aws/credentials, OS Keychain IPC 소켓... |
| [41_agent_clipboard_and_file_drop_boundary_deepdive.md](./41_agent_clipboard_and_file_drop_boundary_deepdive.md) | **AI 에이전트 클립보드 · 파일 드롭 경계 · EXIF 메타데이터 IPI 방어 심층 해부 (Deep-Dive #92)** — AI 에이전트 클립보드 · 파일 드롭 경계 · EXIF 메타데이터 IPI 방어 심층 해부 (Deep-Dive #92) 원리 및 실전 공격/방어 기법 |

## 🎯 학습 목표

- LLM 보안 기초 원리 및 실전 공격/방어 기법 습득
- 프롬프트 인젝션 공격 원리 및 실전 공격/방어 기법 습득
- 모델 추출 및 역공학 원리 및 실전 공격/방어 기법 습득
- LLM 적대적 공격 원리 및 실전 공격/방어 기법 습득
- 실무 시나리오 기반 실습 및 자동화 스크립트 작성 역량 강화

## 💡 실습 및 연계 학습

- 터미널에서 전체 내용 읽기: `python3 vhack.py study 69 1`
- 웹 워게임 도전: 브라우저 워게임 콘솔(`wargame/`)에서 관련 트랙 풀이
