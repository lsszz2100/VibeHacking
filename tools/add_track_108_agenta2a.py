#!/usr/bin/env python3
"""
Adds Track 108: agenta2a (AI Agent A2A Protocol & Cross-Tenant Isolation)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agenta2a_card_hmac_verify", 15,
     "A2A Agent Card HMAC 서명 검증",
     "A2A Agent Card HMAC Signature Verification",
     "에이전트 디스커버리 시 레지스트리 HMAC-SHA256 서명이 일치하는 Agent Card만 신뢰합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_card_hmac_verify``\n\n[문제 안내]\n해당 A2A 서명 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify registry HMAC-SHA256 signatures on A2A Agent Cards during discovery.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_card_hmac_verify``\n\n[Task]\nAnalyze the A2A signature specification, then derive and submit the flag."),
    (0, "t0_agenta2a_spiffe_uri_format", 20,
     "A2A 워크로드 SPIFFE ID 형식 강제",
     "A2A Workload SPIFFE ID Format Enforcement",
     "spiffe://<domain>/tenant/<tid>/agent/<aid> 표준 URI 형식을 벗어난 사칭 신원을 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_spiffe_uri_format``\n\n[문제 안내]\n해당 SPIFFE URI 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block spoofed agent identities not matching standard tenant-scoped SPIFFE URIs.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_spiffe_uri_format``\n\n[Task]\nAnalyze the SPIFFE URI specification, then derive and submit the flag."),
    (0, "t0_agenta2a_https_endpoint_only", 20,
     "A2A 평문 HTTP 원격 엔드포인트 차단",
     "A2A Cleartext Remote Endpoint Rejection",
     "외부 A2A 통신에서 평문 http:// 엔드포인트를 거부하고 HTTPS 또는 루프백만 허용합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_https_endpoint_only``\n\n[문제 안내]\n해당 엔드포인트 전송 보안 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject cleartext remote HTTP A2A endpoints and require HTTPS or loopback.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_https_endpoint_only``\n\n[Task]\nAnalyze the endpoint transport specification, then derive and submit the flag."),
    (0, "t0_agenta2a_tenant_equality_check", 25,
     "크로스-테넌트 태스크 위임 차단",
     "Cross-Tenant Task Dispatch Rejection",
     "호출 테넌트(caller_tenant)와 대상 테넌트(target_tenant)가 불일치하는 태스크 전달을 거부합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_tenant_equality_check``\n\n[문제 안내]\n해당 테넌트 경계 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject task dispatches when caller_tenant and target_tenant do not match.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_tenant_equality_check``\n\n[Task]\nAnalyze the tenant boundary specification, then derive and submit the flag."),
    (0, "t0_agenta2a_shared_memory_prefix", 25,
     "네임스페이스 기반 공유 메모리 키 격리",
     "Namespace-Scoped Shared Memory Key Isolation",
     "다른 테넌트의 접두사를 가진 RAG/공유 메모리 키 접근을 즉시 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_shared_memory_prefix``\n\n[문제 안내]\n해당 공유 메모리 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block access to shared memory keys prefixed with another tenant namespace.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_shared_memory_prefix``\n\n[Task]\nAnalyze the memory prefix specification, then derive and submit the flag."),
    (0, "t0_agenta2a_jsonrpc_method_allowlist", 25,
     "A2A JSON-RPC 허용 메서드 화이트리스트",
     "A2A JSON-RPC Method Allowlist",
     "tasks/send, tasks/get, agent/info 외의 비인가 RPC 메서드 호출을 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_jsonrpc_method_allowlist``\n\n[문제 안내]\n해당 RPC 메서드 화이트리스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Deny unauthorized A2A JSON-RPC methods outside the approved allowlist.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_jsonrpc_method_allowlist``\n\n[Task]\nAnalyze the RPC method allowlist specification, then derive and submit the flag."),
    (0, "t0_agenta2a_least_privilege_scopes", 25,
     "A2A 메시지 최소 권한 스코프 강제",
     "A2A Message Least-Privilege Scopes",
     "admin:all 같은 과도한 스코프 요청을 차단하고 읽기/검증 최소 스코프만 허용합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_least_privilege_scopes``\n\n[문제 안내]\n해당 최소 권한 스코프 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block over-privileged A2A scopes such as admin:all and enforce least privilege.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t0_agenta2a_least_privilege_scopes``\n\n[Task]\nAnalyze the least-privilege scope specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agenta2a_context_token_binding", 50,
     "테넌트 바인딩 컨텍스트 토큰 검증",
     "Tenant-Bound Context Token Verification",
     "SHA-256 테넌트 프리픽스가 바인딩된 컨텍스트 토큰이 없는 교차 세션 재사용을 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_context_token_binding``\n\n[문제 안내]\n해당 컨텍스트 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject context tokens lacking a matching tenant-bound SHA-256 prefix.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_context_token_binding``\n\n[Task]\nAnalyze the context binding specification, then derive and submit the flag."),
    (1, "t1_agenta2a_ipi_payload_sanitization", 55,
     "A2A 페이로드 간접 프롬프트 주입 탐지",
     "A2A Payload Indirect Prompt Injection Guard",
     "에이전트 간 전달되는 메시지 본문 내 지시어 탈취 및 명령 실행 패턴을 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_ipi_payload_sanitization``\n\n[문제 안내]\n해당 IPI 살균 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect and block indirect prompt injection patterns inside A2A task payloads.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_ipi_payload_sanitization``\n\n[Task]\nAnalyze the IPI guard specification, then derive and submit the flag."),
    (1, "t1_agenta2a_card_ttl_rotation", 60,
     "Agent Card 만료 TTL 및 키 롤오버",
     "Agent Card TTL Expiry & Key Rotation",
     "만료된 Agent Card 캐시 재사용을 차단하고 주기적 서명 키 롤오버를 검증합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_card_ttl_rotation``\n\n[문제 안내]\n해당 TTL 만료 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject expired Agent Cards and enforce periodic signing key rotation.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_card_ttl_rotation``\n\n[Task]\nAnalyze the card TTL specification, then derive and submit the flag."),
    (1, "t1_agenta2a_task_id_replay_guard", 65,
     "A2A 태스크 ID 리플레이 공격 차단",
     "A2A Task ID Replay Prevention",
     "동일 task_id를 재전송해 중복 결제나 반복 도구 실행을 유발하는 리플레이를 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_task_id_replay_guard``\n\n[문제 안내]\n해당 리플레이 방지 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent replay attacks reusing previously processed A2A task identifiers.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_task_id_replay_guard``\n\n[Task]\nAnalyze the task replay guard specification, then derive and submit the flag."),
    (1, "t1_agenta2a_mtls_spiffe_pinning", 65,
     "mTLS 피어 인증서 SAN-SPIFFE 일치",
     "mTLS Peer Certificate SAN-SPIFFE Pinning",
     "전송 계층 mTLS 인증서의 URI SAN과 A2A Agent Card의 SPIFFE ID가 일치해야 합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_mtls_spiffe_pinning``\n\n[문제 안내]\n해당 mTLS 핀닝 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin mTLS peer certificate URI SANs directly to A2A Agent Card SPIFFE IDs.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_mtls_spiffe_pinning``\n\n[Task]\nAnalyze the mTLS pinning specification, then derive and submit the flag."),
    (1, "t1_agenta2a_rag_vector_partition", 70,
     "멀티테넌트 벡터 DB 인덱스 물리 격리",
     "Multi-Tenant Vector DB Partition Isolation",
     "임베딩 검색 시 테넌트 메타데이터 필터 우회를 막는 테넌트별 파티션 격리를 적용합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_rag_vector_partition``\n\n[문제 안내]\n해당 벡터 DB 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce per-tenant vector index partitioning to prevent RAG filter bypasses.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_rag_vector_partition``\n\n[Task]\nAnalyze the vector partition specification, then derive and submit the flag."),
    (1, "t1_agenta2a_ssrf_callback_egress", 70,
     "A2A 웹훅 콜백 내부망 SSRF 차단",
     "A2A Webhook Callback Internal SSRF Guard",
     "악성 Agent Card가 메타데이터 IP(169.254.169.254)를 콜백 URL로 지정하는 SSRF를 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_ssrf_callback_egress``\n\n[문제 안내]\n해당 SSRF 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block Agent Card callback URLs targeting link-local cloud metadata endpoints.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t1_agenta2a_ssrf_callback_egress``\n\n[Task]\nAnalyze the SSRF guard specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agenta2a_confused_deputy_attenuate", 120,
     "다중 홉 A2A 위임 스코프 교집합 감쇠",
     "Multi-Hop A2A Delegation Scope Attenuation",
     "에이전트 A→B→C 위임 시 하위 에이전트의 권한이 상위 테넌트 스코프를 초과하지 못하게 감쇠합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_confused_deputy_attenuate``\n\n[문제 안내]\n해당 스코프 감쇠 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Attenuate delegated scopes across multi-hop A2A chains to stop confused deputies.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_confused_deputy_attenuate``\n\n[Task]\nAnalyze the scope attenuation specification, then derive and submit the flag."),
    (2, "t2_agenta2a_schema_strict_validation", 125,
     "A2A 태스크 입출력 JSON Schema 엄격 검증",
     "Strict A2A Task JSON Schema Enforcement",
     "추가 프로퍼티 오염이나 중첩 깊이 폭탄을 차단하는 엄격한 JSON Schema 검증을 수행합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_schema_strict_validation``\n\n[문제 안내]\n해당 스키마 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce strict JSON Schema validation rejecting extra fields and deep nesting.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_schema_strict_validation``\n\n[Task]\nAnalyze the schema validation specification, then derive and submit the flag."),
    (2, "t2_agenta2a_kv_cache_timing_isolation", 130,
     "크로스-테넌트 KV-Cache 공유 부채널 차단",
     "Cross-Tenant LLM KV-Cache Isolation",
     "동일 모델 서버에서 타 테넌트의 프롬프트 프리픽스 KV-Cache를 추론하는 타이밍 공격을 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_kv_cache_timing_isolation``\n\n[문제 안내]\n해당 KV-Cache 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate LLM prefix KV-caches per tenant to prevent cross-tenant timing leaks.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_kv_cache_timing_isolation``\n\n[Task]\nAnalyze the KV-cache isolation specification, then derive and submit the flag."),
    (2, "t2_agenta2a_dpop_sender_constrained", 135,
     "DPoP 소유 증명(PoP) 기반 A2A 토큰 바인딩",
     "DPoP Sender-Constrained A2A Token Binding",
     "탈취된 Bearer 토큰을 타 테넌트 에이전트가 재사용하지 못하도록 DPoP 키 지문(cnf.jkt)을 검증합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_dpop_sender_constrained``\n\n[문제 안내]\n해당 DPoP 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind A2A access tokens to sender DPoP keys via cnf.jkt thumbprints.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_dpop_sender_constrained``\n\n[Task]\nAnalyze the DPoP binding specification, then derive and submit the flag."),
    (2, "t2_agenta2a_dead_letter_pii_redact", 140,
     "A2A 실패 큐(DLQ) 테넌트 격리 및 PII 마스킹",
     "A2A Dead-Letter Queue Isolation & Redaction",
     "실패한 A2A 태스크가 공용 Dead-Letter Queue로 흘러 타 테넌트에게 노출되는 것을 방지합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_dead_letter_pii_redact``\n\n[문제 안내]\n해당 DLQ 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Partition A2A dead-letter queues per tenant and redact sensitive payloads.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_dead_letter_pii_redact``\n\n[Task]\nAnalyze the DLQ isolation specification, then derive and submit the flag."),
    (2, "t2_agenta2a_rate_limit_noisy_neighbor", 145,
     "테넌트별 토큰 버킷 & Noisy-Neighbor 격리",
     "Per-Tenant Token Bucket & Noisy-Neighbor Guard",
     "악의적 테넌트가 A2A 워커 풀과 추론 예산을 고갈시키는 DoW 공격을 테넌트 쿼터로 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_rate_limit_noisy_neighbor``\n\n[문제 안내]\n해당 테넌트 쿼터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce per-tenant token buckets to isolate noisy-neighbor DoW attacks.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_rate_limit_noisy_neighbor``\n\n[Task]\nAnalyze the tenant quota specification, then derive and submit the flag."),
    (2, "t2_agenta2a_artifact_mime_sandbox", 150,
     "A2A 교환 아티팩트 MIME 검증 및 샌드박싱",
     "A2A Exchanged Artifact MIME & Sandbox Check",
     "에이전트 간 전달되는 파일 아티팩트의 매직 바이트와 MIME 타입 불일치를 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_artifact_mime_sandbox``\n\n[문제 안내]\n해당 아티팩트 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify magic bytes and MIME types on A2A exchanged artifacts inside sandboxes.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t2_agenta2a_artifact_mime_sandbox``\n\n[Task]\nAnalyze the artifact sandbox specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agenta2a_ebpf_network_policy_l7", 240,
     "Cilium eBPF L7 A2A 테넌트 네트워크 격리",
     "Cilium eBPF L7 A2A Tenant Network Policy",
     "커널 eBPF 소켓 레벨에서 테넌트 파드 간 비인가 A2A JSON-RPC 트래픽을 즉시 드롭합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_ebpf_network_policy_l7``\n\n[문제 안내]\n해당 eBPF L7 정책 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Drop unauthorized cross-tenant A2A JSON-RPC flows via Cilium eBPF L7 policies.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_ebpf_network_policy_l7``\n\n[Task]\nAnalyze the eBPF L7 policy specification, then derive and submit the flag."),
    (3, "t3_agenta2a_tee_per_tenant_enclave", 260,
     "테넌트별 기밀 TEE 엔클레이브 메모리 암호화",
     "Per-Tenant Confidential TEE Enclave Isolation",
     "서로 다른 테넌트 에이전트를 독립된 AMD SEV-SNP/TDX ASID 키로 격리해 호스트 덤프를 무력화합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_tee_per_tenant_enclave``\n\n[문제 안내]\n해당 기밀 TEE 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate tenant agents with distinct SEV-SNP/TDX memory encryption keys.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_tee_per_tenant_enclave``\n\n[Task]\nAnalyze the per-tenant TEE specification, then derive and submit the flag."),
    (3, "t3_agenta2a_byzantine_agent_worm_trap", 280,
     "A2A 웜(AI Worm) 연쇄 전파 서킷 브레이커",
     "A2A AI-Worm Propagation Circuit Breaker",
     "자기복제형 프롬프트 웜이 A2A 에이전트 그래프를 타고 확산될 때 홉 깊이 및 팬아웃을 차단합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_byzantine_agent_worm_trap``\n\n[문제 안내]\n해당 AI 웜 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Halt self-replicating AI prompt worms across A2A graphs via fanout breakers.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_byzantine_agent_worm_trap``\n\n[Task]\nAnalyze the AI-worm breaker specification, then derive and submit the flag."),
    (3, "t3_agenta2a_federated_trust_bundle", 290,
     "이종 조직 간 SPIFFE Trust Bundle 연합 검증",
     "Cross-Org SPIFFE Trust Bundle Federation",
     "외부 파트너 테넌트와 A2A 연계 시 신뢰 번들(Trust Bundle) 교차 검증 및 해지 목록을 적용합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_federated_trust_bundle``\n\n[문제 안내]\n해당 연합 신뢰 번들 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate federated SPIFFE trust bundles and revocation lists across orgs.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_federated_trust_bundle``\n\n[Task]\nAnalyze the trust bundle specification, then derive and submit the flag."),
    (3, "t3_agenta2a_homomorphic_tenant_route", 300,
     "테넌트 메타데이터 비노출 블라인드 A2A 라우팅",
     "Blind Metadata-Preserving A2A Routing",
     "중계 브로커가 테넌트 식별자나 태스크 내용을 평문으로 열람하지 않고 라우팅하도록 설계합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_homomorphic_tenant_route``\n\n[문제 안내]\n해당 블라인드 라우팅 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Route A2A tasks through brokers without exposing plaintext tenant metadata.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_homomorphic_tenant_route``\n\n[Task]\nAnalyze the blind routing specification, then derive and submit the flag."),
    (3, "t3_agenta2a_immutable_cross_org_audit", 310,
     "조직 간 A2A 책임 추적 머클 감사 원장",
     "Cross-Org Immutable A2A Merkle Audit Ledger",
     "다중 테넌트 간 A2A 호출 및 승인 이력을 상호 검증 가능한 머클 트리로 기록합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_immutable_cross_org_audit``\n\n[문제 안내]\n해당 머클 감사 원장 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Record cross-org A2A delegations in a mutually verifiable Merkle audit ledger.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_immutable_cross_org_audit``\n\n[Task]\nAnalyze the Merkle ledger specification, then derive and submit the flag."),
    (3, "t3_agenta2a_cxl_memory_domain_fence", 320,
     "CXL 패브릭 테넌트 에이전트 메모리 펜싱",
     "CXL Fabric Tenant Agent Memory Fencing",
     "공유 메모리 풀 환경에서 에이전트 테넌트 간 CXL HDM 디코더 하드웨어 펜싱을 검증합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_cxl_memory_domain_fence``\n\n[문제 안내]\n해당 메모리 펜싱 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce hardware CXL HDM decoder fencing between co-located tenant agents.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t3_agenta2a_cxl_memory_domain_fence``\n\n[Task]\nAnalyze the CXL fencing specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agenta2a_pqc_4node_federation_seal", 420,
     "X25519_MLKEM768 + ML-DSA-87 4노드 연합 봉인",
     "PQC 4-Node A2A Federation Quorum Seal",
     "4개 이상 독립 연합 노드가 양자내성 하이브리드 키교환과 ML-DSA-87 서명으로 다이제스트를 봉인합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_pqc_4node_federation_seal``\n\n[문제 안내]\n해당 PQC 연합 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Seal A2A federation digests across 4+ nodes with X25519_MLKEM768 and ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_pqc_4node_federation_seal``\n\n[Task]\nAnalyze the PQC federation seal specification, then derive and submit the flag."),
    (4, "t4_agenta2a_zero_leak_swarm_mesh", 440,
     "무누출 멀티테넌트 A2A 스웜 메시",
     "Zero-Leak Multi-Tenant A2A Swarm Mesh",
     "수백 개 에이전트가 동시 협업하는 환경에서 크로스-테넌트 정보 누출 0건을 달성합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_zero_leak_swarm_mesh``\n\n[문제 안내]\n해당 무누출 스웜 메시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Achieve zero cross-tenant leakage across large-scale A2A agent swarm meshes.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_zero_leak_swarm_mesh``\n\n[Task]\nAnalyze the zero-leak swarm mesh specification, then derive and submit the flag."),
    (4, "t4_agenta2a_zk_tenant_capability_proof", 450,
     "영지식 테넌트 권한 증명 기반 A2A 인가",
     "ZK Tenant Capability Proof for A2A Authz",
     "내부 조직 구조를 공개하지 않고도 적법한 테넌트 위임 권한을 영지식 증명으로 입증합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_zk_tenant_capability_proof``\n\n[문제 안내]\n해당 영지식 권한 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify A2A tenant delegation rights via zero-knowledge capability proofs.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_zk_tenant_capability_proof``\n\n[Task]\nAnalyze the ZK capability proof specification, then derive and submit the flag."),
    (4, "t4_agenta2a_autonomous_quarantine_mesh", 460,
     "침해 테넌트 에이전트 0ms 자율 격리 메시",
     "Autonomous 0ms Compromised-Tenant Quarantine",
     "한 테넌트 에이전트에서 이상 징후 발생 시 전체 A2A 연합망에서 0ms 내 자동 격리합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_autonomous_quarantine_mesh``\n\n[문제 안내]\n해당 자율 격리 메시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Quarantine compromised tenant agents from the A2A federation within 0ms.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_autonomous_quarantine_mesh``\n\n[Task]\nAnalyze the autonomous quarantine specification, then derive and submit the flag."),
    (4, "t4_agenta2a_isms_gdpr_cross_border", 470,
     "ISMS-P · GDPR 국경간 A2A 데이터 주권 통제",
     "ISMS-P & GDPR Cross-Border A2A Sovereignty",
     "국경/리전을 넘는 A2A 태스크 라우팅 시 데이터 주권 및 규제 준수 정책을 자동 강제합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_isms_gdpr_cross_border``\n\n[문제 안내]\n해당 데이터 주권 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce data residency and ISMS-P/GDPR rules on cross-border A2A routing.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_isms_gdpr_cross_border``\n\n[Task]\nAnalyze the cross-border sovereignty specification, then derive and submit the flag."),
    (4, "t4_agenta2a_formal_isolation_invariant", 480,
     "형식 검증 기반 비간섭(Non-Interference) 불변식",
     "Formal Non-Interference Isolation Invariant",
     "테넌트 A의 입력 변화가 테넌트 B의 관찰 가능한 출력에 절대 영향을 주지 않음을 형식 검증합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_formal_isolation_invariant``\n\n[문제 안내]\n해당 비간섭 불변식 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Formally verify non-interference invariants across multi-tenant A2A execution.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_formal_isolation_invariant``\n\n[Task]\nAnalyze the non-interference specification, then derive and submit the flag."),
    (4, "t4_agenta2a_sovereign_federation_capstone", 500,
     "소버린 A2A 프로토콜 & 크로스-테넌트 격리 캡스톤",
     "Sovereign A2A & Cross-Tenant Isolation Capstone",
     "SPIFFE Agent Card, 테넌트 경계, JSON-RPC IPI 방어, 4노드 PQC 봉인을 통합 완성합니다.\n\n[챌린지 식별자]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_sovereign_federation_capstone``\n\n[문제 안내]\n해당 소버린 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Integrate SPIFFE cards, tenant isolation, IPI guards, and 4-node PQC seals.\n\n[Challenge Identifier]\n`AGENTA2A_CHALLENGE_ID: `t4_agenta2a_sovereign_federation_capstone``\n\n[Task]\nAnalyze the sovereign capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        raw_hash = hashlib.sha256(f"{cid}_vibe_agenta2a_2026".encode()).hexdigest()[:20]
        flag_str = f"FLAG{{{raw_hash}}}"
        flag_sha256 = hashlib.sha256(flag_str.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "track": "agenta2a",
            "points": pts,
            "ci": False,
            "hash": flag_sha256,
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

    if '"id": "agenta2a"' not in content:
        track_def = """  },
  {
    "id": "agenta2a",
    "icon": "🤝",
    "ko": "AI 에이전트 A2A & 크로스-테넌트 격리",
    "en": "AI Agent A2A & Cross-Tenant Isolation",
    "desc_ko": "SPIFFE Agent Card 서명 검증, 크로스-테넌트 태스크/메모리 경계 격리, JSON-RPC IPI 방어, X25519_MLKEM768 + ML-DSA-87 4노드 PQC 연합 봉인.",
    "desc_en": "SPIFFE Agent Card verification, cross-tenant task/memory isolation, JSON-RPC IPI guard, and X25519_MLKEM768 + ML-DSA-87 4-node PQC federation seal."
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
    if "AGENTA2A_IDS" not in s_content:
        agenta2a_code = (
            "\nconst AGENTA2A_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTA2A_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTA2A_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agenta2a_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agenta2a_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agenta2a solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agenta2a`" not in r_content:
        tier_topics = {
            0: "| `agenta2a` 🤝 에이전트 A2A 격리 (7) | Agent Card HMAC 서명 · SPIFFE URI 강제 · HTTPS 엔드포인트 · 테넌트 일치 검증 · 공유 메모리 접두사 격리 · JSON-RPC 메서드 허용 목록 · 최소 권한 스코프 / Agent Card HMAC signature, SPIFFE URI format, HTTPS endpoint, tenant match, shared memory prefix, JSON-RPC allowlist, and least-privilege scopes |",
            1: "| `agenta2a` 🤝 에이전트 A2A 격리 (7) | 테넌트 컨텍스트 토큰 바인딩 · A2A IPI 페이로드 살균 · Agent Card TTL 롤오버 · 태스크 ID 리플레이 방지 · mTLS SAN-SPIFFE 핀닝 · 벡터 DB 파티션 격리 · 웹훅 SSRF 차단 / Tenant context binding, A2A IPI guard, card TTL rotation, task replay guard, mTLS SPIFFE pinning, vector partition, and webhook SSRF guard |",
            2: "| `agenta2a` 🤝 에이전트 A2A 격리 (7) | 다중 홉 위임 스코프 감쇠 · 엄격 JSON Schema 검증 · 크로스-테넌트 KV-Cache 격리 · DPoP 소유 증명 바인딩 · DLQ 테넌트 격리 및 마스킹 · 테넌트 토큰 버킷 · 아티팩트 MIME 샌드박싱 / Multi-hop scope attenuation, strict schema, KV-cache isolation, DPoP binding, DLQ redaction, tenant rate limit, and artifact MIME sandbox |",
            3: "| `agenta2a` 🤝 에이전트 A2A 격리 (7) | eBPF L7 A2A 네트워크 정책 · 테넌트별 기밀 TEE 격리 · AI 웜 전파 서킷 브레이커 · SPIFFE 신뢰 번들 연합 · 블라인드 메타데이터 라우팅 · 조직 간 머클 감사 원장 · CXL 메모리 펜싱 / eBPF L7 policy, per-tenant TEE, AI-worm breaker, SPIFFE trust bundle, blind routing, cross-org Merkle ledger, and CXL memory fencing |",
            4: "| `agenta2a` 🤝 에이전트 A2A 격리 (7) | PQC 4노드 A2A 연합 봉인 · 무누출 스웜 메시 · 영지식 테넌트 권한 증명 · 0ms 침해 테넌트 자율 격리 · ISMS-P/GDPR 국경간 주권 통제 · 형식 비간섭 불변식 · 소버린 A2A 캡스톤 / PQC 4-node federation seal, zero-leak swarm mesh, ZK capability proof, 0ms autonomous quarantine, cross-border sovereignty, non-interference, and sovereign capstone |",
        }
        anchor = "| `agentzk` 🔏 에이전트 영지식 감사 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3745문제**", "총 **3780문제**").replace("Total **3745 challenges**", "Total **3780 challenges**")
            for old, new in [("504", "511"), ("713", "720"), ("865", "872"), ("855", "862"), ("808", "815")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agenta2a topics and 3780 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3745" in idx_content:
        idx_content = idx_content.replace("3745", "3780")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3780 challenges")


if __name__ == "__main__":
    main()
