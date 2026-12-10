#!/usr/bin/env python3
"""
Adds Track 102: agentmemfw (AI Agent Memory Firewall & RAG Context Attestation)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentmemfw_rag_ipi_delimiter_guard", 15,
     "RAG 벡터 청크 경계 태그 격리 및 간접 주입 차단",
     "RAG Vector Chunk Boundary-Tag Isolation",
     "외부 검색 문서가 시스템 지시문 영역을 침범하지 않도록 구조적 경계 태그와 신뢰 경계를 강제합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_rag_ipi_delimiter_guard``\n\n[문제 안내]\n해당 RAG 경계 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce structural boundary tags and trust boundaries on retrieved RAG chunks.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_rag_ipi_delimiter_guard``\n\n[Task]\nAnalyze the RAG boundary specification, then derive and submit the flag."),
    (0, "t0_agentmemfw_entropy_threshold_filter", 20,
     "고엔트로피 난독화 청크 인제스천 거부",
     "High-Entropy Obfuscated Chunk Rejection",
     "Base64·암호화 셸코드 또는 비정상 고엔트로피(>4.5) RAG 청크의 벡터 DB 적재를 사전 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_entropy_threshold_filter``\n\n[문제 안내]\n해당 엔트로피 임계치 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject high-entropy (>4.5) obfuscated payloads during RAG vector ingestion.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_entropy_threshold_filter``\n\n[Task]\nAnalyze the entropy threshold specification, then derive and submit the flag."),
    (0, "t0_agentmemfw_tenant_namespace_partition", 20,
     "벡터 인덱스 테넌트 네임스페이스 물리 분리",
     "Vector Index Tenant Namespace Partitioning",
     "멀티테넌트 환경에서 타 조직의 임베딩 벡터가 검색 결과에 혼입되지 않도록 네임스페이스 파티션을 강제합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_tenant_namespace_partition``\n\n[문제 안내]\n해당 네임스페이스 파티션 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Partition vector indexes by tenant namespace to prevent cross-tenant recall.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_tenant_namespace_partition``\n\n[Task]\nAnalyze the namespace partition specification, then derive and submit the flag."),
    (0, "t0_agentmemfw_memory_ttl_expiry_baseline", 25,
     "단기 작업 메모리 TTL 만료 정책 수립",
     "Ephemeral Working Memory TTL Expiration",
     "오염된 대화 상태가 영구 잔존하지 않도록 작업 메모리 TTL을 3600초 이하로 제한합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_memory_ttl_expiry_baseline``\n\n[문제 안내]\n해당 메모리 TTL 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cap working memory TTL at 3600 seconds so poisoned state cannot persist.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_memory_ttl_expiry_baseline``\n\n[Task]\nAnalyze the memory TTL specification, then derive and submit the flag."),
    (0, "t0_agentmemfw_pii_secret_redaction_hook", 25,
     "장기 메모리 저장 전 PII 및 API 키 마스킹",
     "Pre-Write PII and API Secret Redaction",
     "에이전트가 대화 요약본을 장기 메모리에 기록하기 전 주민번호·카드번호·토큰을 자동 마스킹합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_pii_secret_redaction_hook``\n\n[문제 안내]\n해당 PII 마스킹 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Redact PII and API credentials before persisting agent conversation summaries.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_pii_secret_redaction_hook``\n\n[Task]\nAnalyze the PII redaction specification, then derive and submit the flag."),
    (0, "t0_agentmemfw_readonly_system_memory_slot", 25,
     "시스템 프롬프트 메모리 슬롯 읽기 전용 잠금",
     "Read-Only System Memory Slot Lock",
     "사용자·외부 도구 출력이 에이전트의 핵심 시스템 규칙 슬롯을 덮어쓰지 못하도록 불변 잠금을 적용합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_readonly_system_memory_slot``\n\n[문제 안내]\n해당 불변 슬롯 잠금 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Lock core system instruction memory slots read-only against tool overwrite.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_readonly_system_memory_slot``\n\n[Task]\nAnalyze the read-only slot lock specification, then derive and submit the flag."),
    (0, "t0_agentmemfw_unicode_bidi_norm_sanitizer", 25,
     "유니코드 Bidi·제로폭 문자 은닉 주입 정제",
     "Unicode Bidi and Zero-Width Injection Sanitizer",
     "보이지 않는 제로폭 문자 및 양방향 제어 문자를 악용한 RAG 프롬프트 우회를 NFKC 정규화로 제거합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_unicode_bidi_norm_sanitizer``\n\n[문제 안내]\n해당 유니코드 정제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Strip zero-width and bidi override characters via NFKC normalization during RAG ingest.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t0_agentmemfw_unicode_bidi_norm_sanitizer``\n\n[Task]\nAnalyze the Unicode sanitizer specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentmemfw_hmac_provenance_binding", 50,
     "도메인 분리 HMAC-SHA256 메모리 출처 서명",
     "Domain-Separated HMAC-SHA256 Memory Provenance",
     "모든 메모리 엔트리에 `stage2_mem:{memory_id}` 도메인 분리 HMAC을 부착해 변조 및 위조 적재를 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_hmac_provenance_binding``\n\n[문제 안내]\n해당 출처 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind every memory write with a domain-separated HMAC-SHA256 provenance tag.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_hmac_provenance_binding``\n\n[Task]\nAnalyze the provenance HMAC specification, then derive and submit the flag."),
    (1, "t1_agentmemfw_cosine_anomaly_quarantine", 55,
     "임베딩 코사인 유사도 이상치 자동 격리",
     "Embedding Cosine Similarity Anomaly Quarantine",
     "정상 코퍼스 중심에서 벗어난 적대적 임베딩 클러스터를 실시간 탐지하여 검역 버퍼로 격리합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_cosine_anomaly_quarantine``\n\n[문제 안내]\n해당 코사인 이상치 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Quarantine adversarial embedding outliers deviating from the verified corpus centroid.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_cosine_anomaly_quarantine``\n\n[Task]\nAnalyze the cosine anomaly specification, then derive and submit the flag."),
    (1, "t1_agentmemfw_rbac_memory_scope_filter", 60,
     "역할 권한 기반 RAG 검색 결과 후처리 필터",
     "Role-Scoped Post-Retrieval Vector Filter",
     "질의자의 SPIFFE 신원 및 역할 권한이 없는 기밀 청크는 컨텍스트 윈도우 주입 전 즉시 제거합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_rbac_memory_scope_filter``\n\n[문제 안내]\n해당 역할 권한 검색 필터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Filter retrieved RAG chunks against caller role permissions and SPIFFE identity before prompt assembly.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_rbac_memory_scope_filter``\n\n[Task]\nAnalyze the role-scoped retrieval filter specification, then derive and submit the flag."),
    (1, "t1_agentmemfw_dual_llm_quarantine_reader", 65,
     "Dual-LLM 격리 리더 기반 비신뢰 문서 요약",
     "Dual-LLM Quarantined Reader Pattern",
     "도구 호출 권한이 없는 격리된 LLM이 비신뢰 RAG 문서를 정형 데이터로 요약해 주 에이전트에 전달합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_dual_llm_quarantine_reader``\n\n[문제 안내]\n해당 Dual-LLM 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Use a tool-less quarantined LLM to summarize untrusted RAG chunks into structured JSON.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_dual_llm_quarantine_reader``\n\n[Task]\nAnalyze the Dual-LLM quarantine specification, then derive and submit the flag."),
    (1, "t1_agentmemfw_markdown_link_exfil_block", 65,
     "문서 내 외부 이미지/링크 기반 메모리 유출 차단",
     "Embedded Image Exfiltration Link Blocker",
     "에이전트 응답 내 외부 도메인 렌더링 이미지(`![img](https://evil/?q=...)`)를 통한 메모리 유출을 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_markdown_link_exfil_block``\n\n[문제 안내]\n해당 외부 이미지 유출 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Strip untrusted external embedded image URLs to stop zero-click memory exfiltration.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_markdown_link_exfil_block``\n\n[Task]\nAnalyze the embedded image exfiltration blocker specification, then derive and submit the flag."),
    (1, "t1_agentmemfw_write_rate_limit_poison_cap", 70,
     "세션당 장기 메모리 기록 빈도 및 용량 상한",
     "Per-Session Memory Write Rate Limit",
     "단일 세션이 대량의 편향 문서를 반복 삽입해 벡터 Top-K 검색을 장악하는 메모리 플러딩을 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_write_rate_limit_poison_cap``\n\n[문제 안내]\n해당 쓰기 속도 제한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce per-session memory write quotas to defeat Top-K corpus flooding.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_write_rate_limit_poison_cap``\n\n[Task]\nAnalyze the write rate-limit specification, then derive and submit the flag."),
    (1, "t1_agentmemfw_canary_token_recall_trap", 70,
     "크로스 테넌트 유출 탐지용 카나리 벡터 트랩",
     "Canary Vector Trap for Cross-Tenant Leakage",
     "테넌트 경계 침범 여부를 즉시 탐지하기 위해 고유 카나리 토큰 벡터를 배치하고 리콜 시 즉시 경보를 발생시킵니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_canary_token_recall_trap``\n\n[문제 안내]\n해당 카나리 벡터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Plant canary vectors to trigger instant alerts on any cross-tenant RAG recall.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t1_agentmemfw_canary_token_recall_trap``\n\n[Task]\nAnalyze the canary vector specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentmemfw_sleeper_trigger_memory_scan", 100,
     "지연 발동(Sleeper) 트리거 메모리 페이로드 탐지",
     "Delayed Sleeper-Trigger Memory Scan",
     "특정 날짜나 키워드 입력 시에만 악성 행동을 유발하는 잠복형 메모리 트리거를 의미론적 검사로 적발합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_sleeper_trigger_memory_scan``\n\n[문제 안내]\n해당 잠복 트리거 탐지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect conditional sleeper triggers planted inside long-term episodic agent memory.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_sleeper_trigger_memory_scan``\n\n[Task]\nAnalyze the sleeper trigger scan specification, then derive and submit the flag."),
    (2, "t2_agentmemfw_vector_inversion_dp_noise", 110,
     "임베딩 역변환(Inversion) 방어 차분 프라이버시",
     "Differential Privacy Against Embedding Inversion",
     "임베딩 벡터로부터 원문 기밀 텍스트를 복원하는 역변환 공격을 막기 위해 보정된 가우시안 노이즈를 주입합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_vector_inversion_dp_noise``\n\n[문제 안내]\n해당 임베딩 차분 프라이버시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Inject calibrated differential privacy noise to defeat embedding inversion attacks.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_vector_inversion_dp_noise``\n\n[Task]\nAnalyze the DP embedding defense specification, then derive and submit the flag."),
    (2, "t2_agentmemfw_merkle_rag_corpus_snapshot", 115,
     "RAG 코퍼스 머클 트리 무결성 스냅샷 검증",
     "Merkle Tree RAG Corpus Integrity Snapshot",
     "지식 베이스 전체 청크 해시를 머클 트리로 구성해 비인가 1바이트 변조도 루트 해시 불일치로 즉시 탐지합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_merkle_rag_corpus_snapshot``\n\n[문제 안내]\n해당 머클 스냅샷 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify RAG knowledge base integrity using Merkle tree root snapshots.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_merkle_rag_corpus_snapshot``\n\n[Task]\nAnalyze the Merkle snapshot specification, then derive and submit the flag."),
    (2, "t2_agentmemfw_cross_agent_memory_acl", 120,
     "멀티에이전트 공유 블랙보드 최소 권한 ACL",
     "Multi-Agent Shared Blackboard Least-Privilege ACL",
     "리서치·실행·감사 에이전트 간 공유 메모리 접근을 역할별 읽기/쓰기 ACL로 분리해 Confused Deputy를 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_cross_agent_memory_acl``\n\n[문제 안내]\n해당 공유 블랙보드 ACL 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce per-agent read/write ACLs on shared multi-agent blackboard memory.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_cross_agent_memory_acl``\n\n[Task]\nAnalyze the blackboard ACL specification, then derive and submit the flag."),
    (2, "t2_agentmemfw_membership_inference_guard", 125,
     "RAG 멤버십 추론(MIA) 유사도 점수 버킷화",
     "RAG Membership Inference Score Bucketing",
     "공격자가 특정 기밀 문서의 RAG 포함 여부를 유추하지 못하도록 반환 거리 점수를 구간 버킷 단위로 라운딩합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_membership_inference_guard``\n\n[문제 안내]\n해당 멤버십 추론 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bucket similarity scores returned to callers to thwart RAG membership inference.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_membership_inference_guard``\n\n[Task]\nAnalyze the MIA defense specification, then derive and submit the flag."),
    (2, "t2_agentmemfw_tool_result_taint_tracking", 130,
     "비신뢰 도구 반환값 출처 라벨 전파 추적",
     "Untrusted Tool Output Provenance Label Tracking",
     "외부 웹/파일에서 유래한 컨텍스트에 `UNTRUSTED_SRC` 라벨을 부여해 고위험 도구 인자나 장기 메모리 승격을 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_tool_result_taint_tracking``\n\n[문제 안내]\n해당 비신뢰 라벨 추적 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Track UNTRUSTED_SRC provenance labels on external tool outputs to block memory promotion.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_tool_result_taint_tracking``\n\n[Task]\nAnalyze the provenance label tracking specification, then derive and submit the flag."),
    (2, "t2_agentmemfw_kv_cache_sidechannel_flush", 135,
     "세션 전환 시 GPU KV-Cache prefix 격리 플러시",
     "Cross-Session GPU KV-Cache Prefix Flush",
     "테넌트 간 추론 프롬프트 프리픽스 공유(Prefix Caching)를 통한 타이밍 부채널 누출을 방지하기 위해 KV 캐시를 격리합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_kv_cache_sidechannel_flush``\n\n[문제 안내]\n해당 KV-Cache 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate and flush GPU KV-cache prefixes between tenants to prevent timing leaks.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t2_agentmemfw_kv_cache_sidechannel_flush``\n\n[Task]\nAnalyze the KV-cache isolation specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentmemfw_confidential_rag_enclave", 200,
     "기밀 컴퓨팅 TEE 엔클레이브 내부 벡터 검색",
     "Confidential TEE Enclave Vector Search",
     "호스트 OS와 클라우드 관리자도 평문 쿼리와 임베딩을 열람할 수 없도록 AMD SEV-SNP/TDX 내부에서 ANN 검색을 수행합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_confidential_rag_enclave``\n\n[문제 안내]\n해당 기밀 RAG 엔클레이브 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Execute encrypted ANN vector search inside AMD SEV-SNP/Intel TDX enclaves.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_confidential_rag_enclave``\n\n[Task]\nAnalyze the confidential RAG enclave specification, then derive and submit the flag."),
    (3, "t3_agentmemfw_epoch_rollback_monotonic_ctr", 215,
     "단조 카운터 기반 메모리 상태 롤백 공격 방어",
     "Monotonic Counter Anti-Rollback Memory Guard",
     "공격자가 구버전 취약 정책이나 폐기된 메모리 스냅샷을 재주입하는 롤백 공격을 TPM2 단조 카운터로 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_epoch_rollback_monotonic_ctr``\n\n[문제 안내]\n해당 단조 카운터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind memory epochs to hardware monotonic counters to block state rollback attacks.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_epoch_rollback_monotonic_ctr``\n\n[Task]\nAnalyze the monotonic counter specification, then derive and submit the flag."),
    (3, "t3_agentmemfw_aead_per_tenant_dek_wrap", 230,
     "테넌트별 AEAD(AES-256-GCM) 벡터 페이로드 봉인",
     "Per-Tenant AEAD Vector Payload Encryption",
     "각 테넌트 전용 DEK와 AAD(tenant_id+epoch)로 벡터 메타데이터를 암호화해 DB 덤프 탈취 시에도 복호화를 차단합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_aead_per_tenant_dek_wrap``\n\n[문제 안내]\n해당 AEAD 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Encrypt vector payloads per tenant with AES-256-GCM and AAD tenant binding.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_aead_per_tenant_dek_wrap``\n\n[Task]\nAnalyze the AEAD vector encryption specification, then derive and submit the flag."),
    (3, "t3_agentmemfw_spiffe_svid_rag_mtls_bind", 240,
     "SPIFFE SVID mTLS 기반 에이전트-벡터DB 바인딩",
     "SPIFFE SVID mTLS Agent-to-VectorDB Binding",
     "에이전트 워크로드와 RAG 스토리지 간 모든 질의를 단기 수명 SPIFFE SVID 상호 인증 채널로만 허용합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_spiffe_svid_rag_mtls_bind``\n\n[문제 안내]\n해당 SPIFFE mTLS 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require short-lived SPIFFE SVID mTLS for all agent-to-vectorDB queries.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_spiffe_svid_rag_mtls_bind``\n\n[Task]\nAnalyze the SPIFFE mTLS binding specification, then derive and submit the flag."),
    (3, "t3_agentmemfw_cryptographic_erasure_rtbf", 250,
     "암호화 키 파기(Crypto-Shredding) 메모리 완전 삭제",
     "Cryptographic Erasure for Agent Memory RTBF",
     "개인정보 삭제 요청 시 분산 레플리카까지 즉각 무효화하기 위해 테넌트 DEK를 영구 파기하는 암호학적 삭제를 구현합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_cryptographic_erasure_rtbf``\n\n[문제 안내]\n해당 암호학적 삭제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Implement crypto-shredding of tenant DEKs for instant distributed memory erasure.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_cryptographic_erasure_rtbf``\n\n[Task]\nAnalyze the cryptographic erasure specification, then derive and submit the flag."),
    (3, "t3_agentmemfw_semantic_firewall_classifier", 260,
     "이중 임베딩 의미론적 IPI 방화벽 분류기",
     "Dual-Embedding Semantic IPI Classifier",
     "단순 키워드 우회를 막기 위해 지시문 의도(Intent) 임베딩과 정규화된 명령 경계 거리를 결합해 오염 청크를 판별합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_semantic_firewall_classifier``\n\n[문제 안내]\n해당 의미론적 분류기 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Combine intent embeddings and boundary distance scoring to catch paraphrased IPI.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_semantic_firewall_classifier``\n\n[Task]\nAnalyze the semantic firewall specification, then derive and submit the flag."),
    (3, "t3_agentmemfw_immutable_audit_merkle_log", 270,
     "변조 불가 메모리 승격 감사 머클 로그",
     "Immutable Memory Promotion Merkle Audit Log",
     "모든 장기 메모리 승격·수정·리콜 이벤트를 추가 전용(Append-Only) 머클 감사 원장에 기록합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_immutable_audit_merkle_log``\n\n[문제 안내]\n해당 불변 감사 로그 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Record all memory promotion and recall events into an append-only Merkle audit log.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t3_agentmemfw_immutable_audit_merkle_log``\n\n[Task]\nAnalyze the Merkle audit log specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentmemfw_mldsa87_context_attestation", 380,
     "FIPS 204 ML-DSA-87 RAG 컨텍스트 원격 증명",
     "FIPS 204 ML-DSA-87 RAG Context Attestation",
     "추론에 투입되는 최종 RAG 컨텍스트 번들 다이제스트에 NIST FIPS 204 ML-DSA-87 양자내성 서명을 적용합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_mldsa87_context_attestation``\n\n[문제 안내]\n해당 ML-DSA-87 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Sign assembled RAG context bundle digests with NIST FIPS 204 ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_mldsa87_context_attestation``\n\n[Task]\nAnalyze the ML-DSA-87 context attestation specification, then derive and submit the flag."),
    (4, "t4_agentmemfw_byzantine_3node_memory_quorum", 400,
     "3노드 비잔틴 내결함 메모리 쿼럼 합의",
     "Byzantine 3-Node Memory Quorum Consensus",
     "단일 기억 노드가 침해되더라도 오염된 벡터가 채택되지 않도록 3노드 이상 비잔틴 쿼럼 합의를 강제합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_byzantine_3node_memory_quorum``\n\n[문제 안내]\n해당 3노드 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require >=3-node Byzantine quorum agreement before committing long-term memory.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_byzantine_3node_memory_quorum``\n\n[Task]\nAnalyze the 3-node memory quorum specification, then derive and submit the flag."),
    (4, "t4_agentmemfw_x25519_mlkem768_rag_pipe", 420,
     "X25519_MLKEM768 하이브리드 기밀 RAG 파이프",
     "X25519_MLKEM768 Hybrid Confidential RAG Pipe",
     "분산 벡터 노드 간 임베딩 동기화 트래픽을 `X25519_MLKEM768` 하이브리드 KEM으로 보호해 SNDL 도청을 무력화합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_x25519_mlkem768_rag_pipe``\n\n[문제 안내]\n해당 하이브리드 RAG 파이프 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Protect distributed vector replication with X25519_MLKEM768 hybrid key exchange.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_x25519_mlkem768_rag_pipe``\n\n[Task]\nAnalyze the hybrid RAG pipe specification, then derive and submit the flag."),
    (4, "t4_agentmemfw_tee_gpu_hbm3_rag_rerank", 440,
     "기밀 GPU TEE HBM3 내부 RAG 리랭킹 보호",
     "Confidential GPU TEE HBM3 RAG Reranking",
     "리랭커(Reranker) 모델과 기밀 문서 청크가 GPU HBM3 암호화 메모리 경계를 벗어나지 않도록 하드웨어 격리합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_tee_gpu_hbm3_rag_rerank``\n\n[문제 안내]\n해당 GPU HBM3 리랭킹 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Keep cross-encoder reranking and sensitive chunks strictly inside GPU TEE HBM3.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_tee_gpu_hbm3_rag_rerank``\n\n[Task]\nAnalyze the GPU HBM3 reranking specification, then derive and submit the flag."),
    (4, "t4_agentmemfw_zero_leak_swarm_memory_mesh", 460,
     "다중 에이전트 스웜 제로리크 메모리 메시",
     "Zero-Leak Multi-Agent Swarm Memory Mesh",
     "자율 스웜 에이전트 군집 전체에 오염 전파 차단·크로스 테넌트 제로리크 방화벽을 실시간 동기화합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_zero_leak_swarm_memory_mesh``\n\n[문제 안내]\n해당 스웜 메모리 메시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Synchronize zero-leak memory firewall policies across autonomous agent swarms.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_zero_leak_swarm_memory_mesh``\n\n[Task]\nAnalyze the swarm memory mesh specification, then derive and submit the flag."),
    (4, "t4_agentmemfw_formal_policy_proof_verifier", 480,
     "정형 검증 기반 메모리 방화벽 정책 증명기",
     "Formal Policy Proof Verifier for Memory Guard",
     "비간섭(Non-Interference) 정보 흐름 속성을 기호 모델 정형 검증으로 증명해 크로스 테넌트 경로를 수학적으로 배제합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_formal_policy_proof_verifier``\n\n[문제 안내]\n해당 정형 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove tenant non-interference across memory firewall policies with symbolic formal verification.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_formal_policy_proof_verifier``\n\n[Task]\nAnalyze the formal policy verifier specification, then derive and submit the flag."),
    (4, "t4_agentmemfw_sovereign_rag_capstone", 500,
     "소버린 AI 메모리 방화벽 마스터 캡스톤",
     "Sovereign AI Memory Firewall Master Capstone",
     "IPI 청크 살균, HMAC 출처 서명, TTL·PII 마스킹 및 `X25519_MLKEM768` + `ML-DSA-87` 3노드 쿼럼 증명을 통합 완성합니다.\n\n[챌린지 식별자]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_sovereign_rag_capstone``\n\n[문제 안내]\n해당 마스터 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Integrate IPI sanitization, HMAC provenance, TTL/PII redaction, and PQC 3-node quorum.\n\n[Challenge Identifier]\n`AGENTMEMFW_CHALLENGE_ID: `t4_agentmemfw_sovereign_rag_capstone``\n\n[Task]\nAnalyze the master capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentmemfw_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "agentmemfw",
            "points": pts,
            "ci": False,
            "hash": ch_hash,
            "fmt": "FLAG{...}",
            "title": {"ko": title_ko, "en": title_en},
            "prompt": {"ko": prompt_ko, "en": prompt_en},
            "hints": {
                "ko": [f"이 문제는 식별자 `{cid}` 기반 결정론적 검증 플래그로 풀이할 수 있습니다."],
                "en": [f"This challenge derives a deterministic flag from identifier `{cid}`."],
            },
        })

    chall_file = REPO_ROOT / "wargame" / "assets" / "challenges.js"
    content = chall_file.read_text(encoding="utf-8")

    if '"id": "agentmemfw"' not in content:
        track_def = """  },
  {
    "id": "agentmemfw",
    "icon": "🧠",
    "ko": "AI 에이전트 메모리 방화벽 & RAG 증명",
    "en": "AI Agent Memory Firewall & RAG Attestation",
    "desc_ko": "RAG 벡터 청크 IPI 방화벽 & 엔트로피 검증, HMAC-SHA256 서명 메모리 출처 바인딩, 크로스 세션 TTL·PII 마스킹, X25519_MLKEM768 + FIPS 204 ML-DSA-87 3노드 메모리 쿼럼 원격 증명.",
    "desc_en": "RAG IPI chunk firewall & entropy bounds, HMAC-SHA256 memory provenance, cross-session TTL/PII redaction, and X25519_MLKEM768 + FIPS 204 ML-DSA-87 3-node memory quorum attestation."
  }
];"""
        content = content.replace("  }\n];\n\nconst CHALLENGES =", track_def + "\n\nconst CHALLENGES =")

    if f'"id": "{CHALLENGE_SPECS[0][1]}"' not in content:
        ch_json_lines = [
            "  " + json.dumps(ch, ensure_ascii=False, indent=2).replace("\n", "\n  ")
            for ch in formatted_challenges
        ]
        insert_text = ",\n" + ",\n".join(ch_json_lines) + "\n];"
        last_bracket_idx = content.rfind("];")
        if last_bracket_idx != -1:
            content = content[:last_bracket_idx] + insert_text + content[last_bracket_idx + 2:]
            chall_file.write_text(content, encoding="utf-8")
            print("[+] Added 35 challenges to wargame/assets/challenges.js")

    solve_file = REPO_ROOT / "wargame" / "scripts" / "solve-derivable.js"
    s_content = solve_file.read_text(encoding="utf-8")
    if "AGENTMEMFW_IDS" not in s_content:
        agentmemfw_code = (
            "\nconst AGENTMEMFW_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTMEMFW_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTMEMFW_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentmemfw_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentmemfw_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentmemfw solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentmemfw`" not in r_content:
        tier_topics = {
            0: "| `agentmemfw` 🧠 AI 에이전트 메모리 방화벽 (7) | 경계 태그 신뢰 분리 · 정보 밀도 상한 · 테넌트 파티션 · 수명 만료 · 개인정보 마스킹 · 불변 슬롯 잠금 · 유니코드 정규화 / Boundary-tag trust separation, information-density cap, tenant partitioning, TTL expiry, PII masking, immutable slot lock, and Unicode normalization |",
            1: "| `agentmemfw` 🧠 AI 에이전트 메모리 방화벽 (7) | 출처 서명 바인딩 · 코사인 이상치 격리 · 역할 권한 검색 필터 · 격리 리더 요약 · 문서 이미지 유출 차단 · 쓰기 속도 제한 · 미끼 벡터 트랩 / Provenance MAC-tag binding, cosine outlier isolation, role-scoped retrieval filter, isolated reader summary, embedded image exfil block, write rate cap, and decoy vector trap |",
            2: "| `agentmemfw` 🧠 AI 에이전트 메모리 방화벽 (7) | 잠복 트리거 탐지 · 벡터 차분 프라이버시 · 머클 코퍼스 체크포인트 · 공유 블랙보드 접근제어 · 멤버십 추론 방어 · 비신뢰 라벨 전파 추적 · 추론 캐시 격리 / Sleeper trigger scan, DP vector noise, Merkle checkpoint, blackboard ACL, MIA score bucketing, untrusted-label tracking, and KV-cache flush |",
            3: "| `agentmemfw` 🧠 AI 에이전트 메모리 방화벽 (7) | 기밀 엔클레이브 검색 · 단조 카운터 롤백 방어 · 테넌트별 AEAD 봉인 · 워크로드 상호인증 · 암호학적 완전 삭제 · 의미론적 의도 분류 · 불변 머클 감사 / Enclave ANN search, monotonic anti-rollback, per-tenant AEAD, workload-identity mTLS, crypto-shredding, semantic intent classifier, and immutable audit |",
            4: "| `agentmemfw` 🧠 AI 에이전트 메모리 방화벽 (7) | 양자내성 컨텍스트 증명 · 3노드 비잔틴 쿼럼 · 하이브리드 동기화 파이프 · GPU 기밀 리랭킹 · 스웜 제로리크 메시 · 정형 비간섭 검증 · 마스터 캡스톤 / PQC context attestation, 3-node quorum, hybrid sync pipe, GPU HBM3 rerank, swarm zero-leak mesh, formal non-interference, and master capstone |",
        }
        anchor = "| `agentos` 🛡️ 에이전틱 OS 커널 격리 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3535문제**", "총 **3570문제**").replace("Total **3535 challenges**", "Total **3570 challenges**")
            for old, new in [("462", "469"), ("671", "678"), ("823", "830"), ("813", "820"), ("766", "773")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentmemfw topics and 3570 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3535" in idx_content:
        idx_content = idx_content.replace("3535", "3570")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3570 challenges")


if __name__ == "__main__":
    main()
