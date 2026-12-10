#!/usr/bin/env python3
"""
Adds Track 103: agentdeleg (AI Agent Delegation Chain & OAuth RAR/DPoP Guard)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentdeleg_rar_action_allowlist", 15,
     "OAuth RAR 세분화 액션 화이트리스트 검증",
     "OAuth RAR Fine-Grained Action Allowlist",
     "authorization_details 내 허용된 최소 권한 액션만 통과시키고 와일드카드(*)를 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_rar_action_allowlist``\n\n[문제 안내]\n해당 RAR 액션 경계 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce least-privilege RAR actions and reject wildcard (*) scopes.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_rar_action_allowlist``\n\n[Task]\nAnalyze the RAR allowlist specification, then derive and submit the flag."),
    (0, "t0_agentdeleg_rar_location_pinning", 20,
     "RAR 리소스 URI 위치 고정 검증",
     "RAR Resource Location URI Pinning",
     "위임 토큰의 locations 배열을 사전 등록된 신뢰 API 엔드포인트로만 제한합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_rar_location_pinning``\n\n[문제 안내]\n해당 리소스 위치 고정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin RAR locations to pre-registered trusted API resource URIs.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_rar_location_pinning``\n\n[Task]\nAnalyze the location pinning specification, then derive and submit the flag."),
    (0, "t0_agentdeleg_dpop_thumbprint_match", 20,
     "DPoP 공개키 지문 cnf.jkt 바인딩",
     "DPoP Public Key Thumbprint cnf.jkt Binding",
     "토큰의 cnf.jkt 지문과 호출 에이전트의 DPoP 증명 공개키 지문을 상수 시간 비교합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_dpop_thumbprint_match``\n\n[문제 안내]\n해당 지문 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify DPoP cnf.jkt thumbprint equality using constant-time comparison.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_dpop_thumbprint_match``\n\n[Task]\nAnalyze the thumbprint binding specification, then derive and submit the flag."),
    (0, "t0_agentdeleg_short_ttl_baseline", 25,
     "에이전트 위임 토큰 단기 TTL 300초 상한",
     "Short-Lived Agent Delegation TTL Cap",
     "탈취 피해 반경을 줄이기 위해 위임 토큰의 최대 유효 수명을 300초 이하로 제한합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_short_ttl_baseline``\n\n[문제 안내]\n해당 위임 TTL 상한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cap delegated agent token TTL at 300 seconds to limit blast radius.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_short_ttl_baseline``\n\n[Task]\nAnalyze the TTL cap specification, then derive and submit the flag."),
    (0, "t0_agentdeleg_depth_limit_three", 25,
     "다중 에이전트 위임 체인 깊이 3홉 제한",
     "Multi-Agent Delegation Depth Limit (<=3)",
     "오케스트레이터에서 하위 워커로 이어지는 연쇄 위임 깊이를 최대 3홉으로 제한합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_depth_limit_three``\n\n[문제 안내]\n해당 위임 깊이 제한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce a maximum delegation chain depth of 3 hops across sub-agents.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_depth_limit_three``\n\n[Task]\nAnalyze the depth limit specification, then derive and submit the flag."),
    (0, "t0_agentdeleg_cycle_chain_reject", 25,
     "순환 에이전트 위임 루프 탐지 및 차단",
     "Cyclic Agent Delegation Loop Rejection",
     "위임 체인 내 동일 에이전트 ID가 중복 등장하는 순환 위임을 즉시 거부합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_cycle_chain_reject``\n\n[문제 안내]\n해당 순환 위임 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject delegation chains containing duplicate agent identifiers (cycles).\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_cycle_chain_reject``\n\n[Task]\nAnalyze the cycle rejection specification, then derive and submit the flag."),
    (0, "t0_agentdeleg_bearer_downgrade_deny", 25,
     "일반 Bearer 토큰 다운그레이드 거부",
     "Plain Bearer Token Downgrade Rejection",
     "DPoP 발신자 제약이 누락된 일반 Bearer 위임 요청을 고위험 엔드포인트에서 거부합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_bearer_downgrade_deny``\n\n[문제 안내]\n해당 다운그레이드 거부 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Reject plain Bearer fallback on sender-constrained DPoP endpoints.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t0_agentdeleg_bearer_downgrade_deny``\n\n[Task]\nAnalyze the downgrade rejection specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentdeleg_dpop_jti_replay_cache", 50,
     "DPoP JTI 일회성 캐시 기반 리플레이 방어",
     "DPoP JTI One-Time Replay Cache",
     "동일한 jti 식별자를 가진 DPoP 증명의 재전송을 HTTP 409 상태로 즉시 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_dpop_jti_replay_cache``\n\n[문제 안내]\n해당 JTI 리플레이 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block replayed DPoP proofs sharing a seen jti identifier with HTTP 409.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_dpop_jti_replay_cache``\n\n[Task]\nAnalyze the JTI replay cache specification, then derive and submit the flag."),
    (1, "t1_agentdeleg_dpop_htm_htu_binding", 55,
     "DPoP HTTP 메서드 및 대상 URI 교차 검증",
     "DPoP htm and htu Claim Binding",
     "DPoP 증명 내부의 htm/htu 클레임이 실제 요청 메서드 및 정규화 URI와 일치하는지 검증합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_dpop_htm_htu_binding``\n\n[문제 안내]\n해당 htm/htu 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate DPoP htm and htu claims against the exact HTTP method and target URI.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_dpop_htm_htu_binding``\n\n[Task]\nAnalyze the htm/htu binding specification, then derive and submit the flag."),
    (1, "t1_agentdeleg_scope_intersection_attenuation", 60,
     "하위 위임 시 부모-자식 스코프 교집합 감쇠",
     "Parent-Child Scope Intersection Attenuation",
     "서브에이전트 위임 시 권한이 확장되지 않도록 parent∩child 교집합만 유효 스코프로 부여합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_scope_intersection_attenuation``\n\n[문제 안내]\n해당 스코프 감쇠 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Attenuate sub-agent privileges strictly to the parent∩child scope intersection.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_scope_intersection_attenuation``\n\n[Task]\nAnalyze the scope attenuation specification, then derive and submit the flag."),
    (1, "t1_agentdeleg_iat_clock_skew_window", 65,
     "DPoP 발급 시각 iat 60초 스큐 창 검증",
     "DPoP iat 60-Second Clock Skew Window",
     "사전 생성된 DPoP 증명 악용을 막기 위해 iat 타임스탬프를 현재 시각 기준 ±60초로 제한합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_iat_clock_skew_window``\n\n[문제 안내]\n해당 시간 창 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce a ±60s freshness window on DPoP proof iat timestamps.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_iat_clock_skew_window``\n\n[Task]\nAnalyze the iat skew window specification, then derive and submit the flag."),
    (1, "t1_agentdeleg_rar_datatype_classification", 65,
     "RAR 데이터 분류 등급 기반 접근 통제",
     "RAR Data-Type Classification Enforcement",
     "authorization_details의 datatypes 필드에 따라 기밀 PII 접근 요청을 격리 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_rar_datatype_classification``\n\n[문제 안내]\n해당 데이터 분류 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce RAR datatypes classification checks before releasing sensitive records.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_rar_datatype_classification``\n\n[Task]\nAnalyze the datatype classification specification, then derive and submit the flag."),
    (1, "t1_agentdeleg_rfc8693_act_claim_audit", 70,
     "RFC 8693 토큰 교환 act 중첩 클레임 감사",
     "RFC 8693 Token Exchange Nested act Claim",
     "OAuth 2.0 Token Exchange 시 원 사용자(sub)와 대리 실행 에이전트(act)의 중첩 사슬을 보존합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_rfc8693_act_claim_audit``\n\n[문제 안내]\n해당 RFC 8693 act 클레임 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Preserve nested act actor chains alongside principal sub across RFC 8693 exchanges.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_rfc8693_act_claim_audit``\n\n[Task]\nAnalyze the RFC 8693 act claim specification, then derive and submit the flag."),
    (1, "t1_agentdeleg_confused_deputy_audience", 70,
     "대상 aud 단일 서비스 고정으로 혼동된 대리인 방어",
     "Single-Audience Pinning Against Confused Deputy",
     "위임 토큰의 aud 클레임을 단일 대상 마이크로서비스로 고정해 교차 서비스 토큰 재사용을 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_confused_deputy_audience``\n\n[문제 안내]\n해당 단일 aud 고정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin token aud to a single target service to stop confused deputy replay.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t1_agentdeleg_confused_deputy_audience``\n\n[Task]\nAnalyze the single-audience pinning specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentdeleg_hmac_ledger_chain_link", 100,
     "HMAC-SHA256 위임 원장 홉별 무결성 서명",
     "HMAC-SHA256 Per-Hop Delegation Ledger",
     "각 위임 홉의 체인, 유효 스코프, TTL을 HMAC-SHA256으로 서명해 중간 홉 변조를 탐지합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_hmac_ledger_chain_link``\n\n[문제 안내]\n해당 위임 원장 서명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Sign each delegation hop's chain, scopes, and TTL with HMAC-SHA256.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_hmac_ledger_chain_link``\n\n[Task]\nAnalyze the ledger signing specification, then derive and submit the flag."),
    (2, "t2_agentdeleg_dpop_nonce_challenge_flow", 110,
     "서버 발급 DPoP-Nonce 챌린지 순환 검증",
     "Server-Issued DPoP-Nonce Challenge Flow",
     "서버가 주기적으로 순환 발급하는 DPoP-Nonce를 증명에 포함시켜 사전 서명 공격을 무력화합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_dpop_nonce_challenge_flow``\n\n[문제 안내]\n해당 DPoP-Nonce 순환 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require rotating server-issued DPoP-Nonce values to prevent pre-signed proofs.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_dpop_nonce_challenge_flow``\n\n[Task]\nAnalyze the DPoP-Nonce specification, then derive and submit the flag."),
    (2, "t2_agentdeleg_spiffe_svid_bound_token", 115,
     "SPIFFE SVID 워크로드 신원과 OAuth 토큰 교차 바인딩",
     "SPIFFE SVID and OAuth Token Cross-Binding",
     "에이전트 mTLS SPIFFE ID와 위임 토큰의 호출자 신원이 일치할 때만 API 실행을 허용합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_spiffe_svid_bound_token``\n\n[문제 안내]\n해당 SPIFFE 교차 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind caller mTLS SPIFFE SVID identity to the delegated OAuth token.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_spiffe_svid_bound_token``\n\n[Task]\nAnalyze the SPIFFE binding specification, then derive and submit the flag."),
    (2, "t2_agentdeleg_macaroon_caveat_attenuation", 120,
     "Macaroon First-Party Caveat 단조 권한 축소",
     "Macaroon Caveat Monotonic Attenuation",
     "오프라인 환경에서도 검증 가능한 연쇄 HMAC Caveat을 추가해 하위 에이전트 권한을 단조 축소합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_macaroon_caveat_attenuation``\n\n[문제 안내]\n해당 Macaroon Caveat 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Append chained HMAC caveats to monotonically narrow sub-agent capabilities.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_macaroon_caveat_attenuation``\n\n[Task]\nAnalyze the Macaroon caveat specification, then derive and submit the flag."),
    (2, "t2_agentdeleg_hitl_stepup_high_value", 125,
     "고위험 위임 작업 시 HITL Step-Up 재인증 게이트",
     "HITL Step-Up Re-Authentication Gate",
     "위임 체인이 고위험 상태 변경을 요청할 때 사람의 명시적 WebAuthn 승인을 강제합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_hitl_stepup_high_value``\n\n[문제 안내]\n해당 HITL Step-Up 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require human WebAuthn step-up approval for high-risk delegated mutations.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_hitl_stepup_high_value``\n\n[Task]\nAnalyze the HITL step-up specification, then derive and submit the flag."),
    (2, "t2_agentdeleg_cascade_revocation_fanout", 130,
     "루트 토큰 철회 시 하위 위임 체인 즉시 연쇄 무효화",
     "Cascading Root-to-Leaf Delegation Revocation",
     "최상위 세션이 해지되면 파생된 모든 하위 에이전트 위임 토큰을 1초 이내에 연쇄 폐기합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_cascade_revocation_fanout``\n\n[문제 안내]\n해당 연쇄 폐기 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cascade root session revocation to all derived sub-agent tokens within 1s.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_cascade_revocation_fanout``\n\n[Task]\nAnalyze the cascading revocation specification, then derive and submit the flag."),
    (2, "t2_agentdeleg_gnap_key_bound_grant", 135,
     "GNAP RFC 9635 키 바인딩 에이전트 권한 협상",
     "GNAP RFC 9635 Key-Bound Agent Grant",
     "차세대 인증 프로토콜 GNAP 기반 에이전트 키 증명 및 동적 권한 협상 파이프라인을 검증합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_gnap_key_bound_grant``\n\n[문제 안내]\n해당 GNAP 권한 협상 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate GNAP RFC 9635 key-bound grant negotiation for autonomous agents.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t2_agentdeleg_gnap_key_bound_grant``\n\n[Task]\nAnalyze the GNAP grant specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentdeleg_biscuit_datalog_policy", 200,
     "Biscuit Datalog 기반 오프라인 위임 정책 검증",
     "Biscuit Datalog Offline Delegation Policy",
     "Datalog 논리 술어가 내장된 Biscuit 토큰으로 네트워크 조회 없이 다중 홉 권한을 정형 검증합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_biscuit_datalog_policy``\n\n[문제 안내]\n해당 Biscuit Datalog 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify multi-hop delegation offline using Biscuit Datalog policy predicates.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_biscuit_datalog_policy``\n\n[Task]\nAnalyze the Biscuit Datalog specification, then derive and submit the flag."),
    (3, "t3_agentdeleg_tee_enclave_key_sealing", 210,
     "기밀 TEE 엔클레이브 내부 DPoP 개인키 봉인",
     "TEE-Sealed Ephemeral DPoP Private Key",
     "에이전트의 DPoP 서명 개인키가 호스트 메모리에 평문 노출되지 않도록 TEE 엔클레이브에 봉인합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_tee_enclave_key_sealing``\n\n[문제 안내]\n해당 TEE 키 봉인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Seal agent DPoP signing keys inside a hardware TEE enclave against host scraping.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_tee_enclave_key_sealing``\n\n[Task]\nAnalyze the TEE key sealing specification, then derive and submit the flag."),
    (3, "t3_agentdeleg_cross_cloud_federation_trust", 220,
     "멀티클라우드 OIDC 페더레이션 위임 신뢰 경계",
     "Cross-Cloud OIDC Federation Trust Boundary",
     "클라우드 간 워크로드 아이덴티티 페더레이션 시 발급자(iss)와 테넌트 클레임을 엄격히 격리합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_cross_cloud_federation_trust``\n\n[문제 안내]\n해당 페더레이션 신뢰 경계 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce strict iss and tenant claim isolation across multi-cloud OIDC federation.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_cross_cloud_federation_trust``\n\n[Task]\nAnalyze the federation trust boundary specification, then derive and submit the flag."),
    (3, "t3_agentdeleg_toctou_rar_hash_pinning", 230,
     "RAR 페이로드 실행 시점 TOCTOU 해시 고정",
     "Execution-Time RAR Payload TOCTOU Pinning",
     "승인 시점의 RAR 파라미터와 실제 도구 실행 시점의 인자 SHA-256 해시를 대조해 변조를 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_toctou_rar_hash_pinning``\n\n[문제 안내]\n해당 TOCTOU 해시 고정 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Pin SHA-256 of approved RAR parameters against execution-time tool arguments.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_toctou_rar_hash_pinning``\n\n[Task]\nAnalyze the TOCTOU pinning specification, then derive and submit the flag."),
    (3, "t3_agentdeleg_par_pushed_auth_request", 240,
     "PAR RFC 9126 백채널 인가 요청 무결성 보호",
     "PAR RFC 9126 Back-Channel Request Integrity",
     "브라우저/프롬프트 경로 변조를 차단하기 위해 백채널 Pushed Authorization Request를 강제합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_par_pushed_auth_request``\n\n[문제 안내]\n해당 PAR 백채널 보호 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Mandate RFC 9126 PAR back-channel submission to prevent front-channel tampering.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_par_pushed_auth_request``\n\n[Task]\nAnalyze the PAR integrity specification, then derive and submit the flag."),
    (3, "t3_agentdeleg_jarm_signed_auth_response", 250,
     "JARM 서명 인가 응답으로 리다이렉트 주입 방어",
     "JARM Signed Authorization Response Guard",
     "인가 서버의 응답 파라미터를 JWS 서명(JARM)으로 감싸 중간자 코드 주입을 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_jarm_signed_auth_response``\n\n[문제 안내]\n해당 JARM 서명 응답 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify JARM JWS-signed authorization responses against redirect injection.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_jarm_signed_auth_response``\n\n[Task]\nAnalyze the JARM guard specification, then derive and submit the flag."),
    (3, "t3_agentdeleg_zero_knowledge_delegation_proof", 260,
     "영지식 위임 증명을 통한 프라이버시 보존 감사",
     "Zero-Knowledge Delegation Proof Auditing",
     "원 사용자의 민감 속성을 노출하지 않고도 위임 체인의 정책 준수 여부를 영지식으로 검증합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_zero_knowledge_delegation_proof``\n\n[문제 안내]\n해당 영지식 위임 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit delegation chain policy compliance via zero-knowledge proofs without PII exposure.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t3_agentdeleg_zero_knowledge_delegation_proof``\n\n[Task]\nAnalyze the ZK delegation proof specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentdeleg_pqc_mldsa87_quorum_ledger", 350,
     "X25519_MLKEM768 + ML-DSA-87 3노드 위임 쿼럼 증명",
     "X25519_MLKEM768 + ML-DSA-87 3-Node Quorum",
     "3개 이상 독립 검증 노드가 PQC 하이브리드 서명으로 에이전트 위임 원장을 최종 승인합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_pqc_mldsa87_quorum_ledger``\n\n[문제 안내]\n해당 PQC 위임 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Attest the agent delegation ledger across 3 independent nodes using X25519_MLKEM768 + ML-DSA-87.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_pqc_mldsa87_quorum_ledger``\n\n[Task]\nAnalyze the PQC quorum attestation specification, then derive and submit the flag."),
    (4, "t4_agentdeleg_byzantine_orchestrator_tol", 375,
     "침해된 오케스트레이터 가정 하 비잔틴 위임 내성",
     "Byzantine-Resilient Delegation Under Compromised Orchestrator",
     "오케스트레이터 1개 노드가 탈취되더라도 f<n/3 쿼럼 검증으로 무단 권한 위임을 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_byzantine_orchestrator_tol``\n\n[문제 안내]\n해당 비잔틴 위임 내성 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent unauthorized delegation even with a compromised orchestrator via BFT quorum.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_byzantine_orchestrator_tol``\n\n[Task]\nAnalyze the Byzantine delegation resilience specification, then derive and submit the flag."),
    (4, "t4_agentdeleg_formal_lattice_attenuation", 400,
     "권한 격자(Lattice) 기반 단조 감쇠 정형 증명",
     "Formal Permission Lattice Monotonic Attenuation",
     "위임 체인 전 구간에서 권한 집합이 부분 순서 격자(≤)를 위반하지 않음을 정형 검증합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_formal_lattice_attenuation``\n\n[문제 안내]\n해당 정형 격자 감쇠 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Formally prove monotonic permission attenuation over a security lattice.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_formal_lattice_attenuation``\n\n[Task]\nAnalyze the formal lattice attenuation specification, then derive and submit the flag."),
    (4, "t4_agentdeleg_hardware_spdm_dpop_binding", 425,
     "SPDM 1.3 하드웨어 RoT와 DPoP 키 결합",
     "Hardware SPDM 1.3 RoT and DPoP Key Binding",
     "가속기·서버 하드웨어 RoT(SPDM 1.3) 측정값과 DPoP 공개키를 단일 증명 체인으로 결속합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_hardware_spdm_dpop_binding``\n\n[문제 안내]\n해당 하드웨어 RoT 결합 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind SPDM 1.3 hardware RoT measurements directly to agent DPoP signing keys.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_hardware_spdm_dpop_binding``\n\n[Task]\nAnalyze the SPDM-DPoP binding specification, then derive and submit the flag."),
    (4, "t4_agentdeleg_cross_swarm_capability_mesh", 450,
     "자율 에이전트 스웜 간 최소 권한 Capability 메시",
     "Cross-Swarm Least-Privilege Capability Mesh",
     "이종 에이전트 스웜 간 협업 시 명시적 Capability 토큰 교환만으로 동적 최소 권한을 부여합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_cross_swarm_capability_mesh``\n\n[문제 안내]\n해당 스웜 Capability 메시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce explicit capability-token exchange across heterogeneous agent swarms.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_cross_swarm_capability_mesh``\n\n[Task]\nAnalyze the capability mesh specification, then derive and submit the flag."),
    (4, "t4_agentdeleg_ebpf_socket_token_enforcement", 475,
     "커널 eBPF 소켓 계층 위임 토큰 인라인 집행",
     "Kernel eBPF Inline Delegation Token Enforcement",
     "커널 eBPF sock_ops/lsm 훅에서 미인가 위임 에이전트의 아웃바운드 API 패킷을 0ms 차단합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_ebpf_socket_token_enforcement``\n\n[문제 안내]\n해당 커널 eBPF 집행 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Drop unauthorized delegated agent egress in-kernel via eBPF LSM/sock_ops hooks.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_ebpf_socket_token_enforcement``\n\n[Task]\nAnalyze the eBPF inline enforcement specification, then derive and submit the flag."),
    (4, "t4_agentdeleg_sovereign_delegation_capstone", 500,
     "소버린 AI 에이전트 위임 거버넌스 마스터 캡스톤",
     "Sovereign Agentic Delegation Governance Capstone",
     "RAR, DPoP, Macaroon/Biscuit 감쇠, PQC 3노드 쿼럼을 결합한 전사 위임 방어 아키텍처를 완성합니다.\n\n[챌린지 식별자]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_sovereign_delegation_capstone``\n\n[문제 안내]\n해당 마스터 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign end-to-end RAR + DPoP + Attenuation + PQC Quorum architecture.\n\n[Challenge Identifier]\n`AGENTDELEG_CHALLENGE_ID: `t4_agentdeleg_sovereign_delegation_capstone``\n\n[Task]\nAnalyze the master capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []
    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentdeleg_2026".encode()).hexdigest()[:20]
        flag = f"FLAG{{{flag_hash}}}"
        flag_sha256 = hashlib.sha256(flag.encode()).hexdigest()

        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "agentdeleg",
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

    if '"id": "agentdeleg"' not in content:
        track_def = """  },
  {
    "id": "agentdeleg",
    "icon": "🔑",
    "ko": "AI 에이전트 위임 체인 & RAR/DPoP 방어",
    "en": "AI Agent Delegation Chain & RAR/DPoP Guard",
    "desc_ko": "OAuth 2.0 RAR(RFC 9396) 와일드카드 차단, DPoP(RFC 9449) cnf.jkt 및 JTI 리플레이 방어, 위임 깊이(<=3) 감쇠 원장, X25519_MLKEM768 + ML-DSA-87 3노드 위임 쿼럼 증명.",
    "desc_en": "OAuth 2.0 RAR (RFC 9396) wildcard blocking, DPoP (RFC 9449) cnf.jkt & JTI replay defense, delegation depth (<=3) attenuation ledger, and X25519_MLKEM768 + ML-DSA-87 3-node quorum attestation."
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
    if "AGENTDELEG_IDS" not in s_content:
        agentdeleg_code = (
            "\nconst AGENTDELEG_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTDELEG_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTDELEG_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentdeleg_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentdeleg_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentdeleg solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentdeleg`" not in r_content:
        tier_topics = {
            0: "| `agentdeleg` 🔑 에이전트 위임 체인 방어 (7) | 세부 액션 허용목록 · 리소스 위치 고정 · 증명 지문 일치 · 단기 만료 상한 · 3홉 깊이 제한 · 순환 위임 거부 · 일반 토큰 다운그레이드 차단 / Fine-grained action allowlist, resource URI pinning, thumbprint match, short TTL cap, 3-hop depth limit, cycle rejection, and plain bearer downgrade block |",
            1: "| `agentdeleg` 🔑 에이전트 위임 체인 방어 (7) | 일회성 식별자 리플레이 캐시 · 메서드·경로 교차 검증 · 교집합 권한 감쇠 · 시간 스큐 창 · 데이터 등급 분류 · 중첩 대리 클레임 감사 · 단일 대상 고정 / One-time JTI replay cache, method/URI binding, intersection attenuation, clock skew window, datatype classification, nested actor audit, and single-audience pinning |",
            2: "| `agentdeleg` 🔑 에이전트 위임 체인 방어 (7) | 홉별 무결성 원장 서명 · 서버 발급 챌린지 순환 · 워크로드 신원 교차 바인딩 · 단조 축소 조건부 토큰 · 고위험 재인증 게이트 · 즉시 연쇄 폐기 · 키 결합 협상 / Per-hop ledger HMAC, rotating server nonce challenge, workload SVID binding, monotonic caveat attenuation, step-up gate, cascading revocation, and key-bound grant |",
            3: "| `agentdeleg` 🔑 에이전트 위임 체인 방어 (7) | 오프라인 논리 술어 정책 · 하드웨어 엔클레이브 키 봉인 · 멀티클라우드 신뢰 경계 · 실행 시점 해시 고정 · 백채널 요청 보호 · 서명 인가 응답 · 영지식 위임 감사 / Offline predicate policy, enclave key sealing, cross-cloud trust boundary, execution-time hash pinning, back-channel request guard, signed auth response, and ZK audit |",
            4: "| `agentdeleg` 🔑 에이전트 위임 체인 방어 (7) | 양자내성 3노드 쿼럼 원장 · 비잔틴 오케스트레이터 내성 · 정형 권한 격자 감쇠 · 하드웨어 측정값 키 결합 · 스웜 간 최소 권한 메시 · 커널 인라인 토큰 집행 · 소버린 위임 캡스톤 / PQC 3-node quorum ledger, Byzantine orchestrator resilience, formal lattice attenuation, hardware measurement binding, cross-swarm capability mesh, kernel inline enforcement, and sovereign capstone |",
        }
        anchor = "| `agentmemfw` 🧠 AI 에이전트 메모리 방화벽 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3570문제**", "총 **3605문제**").replace("Total **3570 challenges**", "Total **3605 challenges**")
            for old, new in [("469", "476"), ("678", "685"), ("830", "837"), ("820", "827"), ("773", "780")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentdeleg topics and 3605 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3570" in idx_content:
        idx_content = idx_content.replace("3570", "3605")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3605 challenges")


if __name__ == "__main__":
    main()
