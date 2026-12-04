#!/usr/bin/env python3
"""
Adds Track 94: agentpay (AI Agentic Commerce & Autonomous Payment Security)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentpay_delegated_payment_attack_surface", 15,
     "에이전틱 자율 결제 공격 표면 기초",
     "Agentic Autonomous Payment Attack Surface",
     "자율 AI 에이전트가 사용자 대신 결제를 수행할 때 발생하는 위임 토큰·가맹점·한도 신뢰 경계를 분석합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_delegated_payment_attack_surface``\n\n[문제 안내]\n해당 에이전틱 결제 공격 표면 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Analyze trust boundaries for delegated payment tokens, merchants, and spend limits in agentic commerce.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_delegated_payment_attack_surface``\n\n[Task]\nAnalyze the agentic payment attack surface specification, then derive and submit the flag."),
    (0, "t0_agentpay_scope_narrowing_least_privilege", 20,
     "위임 결제 토큰 최소 권한(Scope Narrowing)",
     "Delegated Payment Token Scope Narrowing",
     "결제 에이전트 토큰을 특정 가맹점·단일 통화·읽기/결제 전용 스코프로 축소해 과도한 권한 남용을 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_scope_narrowing_least_privilege``\n\n[문제 안내]\n해당 최소 권한 토큰 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Narrow delegated agent payment tokens to specific merchants, currencies, and least-privilege scopes.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_scope_narrowing_least_privilege``\n\n[Task]\nAnalyze the scope narrowing specification, then derive and submit the flag."),
    (0, "t0_agentpay_short_ttl_token_expiration", 20,
     "위임 토큰 짧은 TTL(300초 이하) 수명 통제",
     "Short-Lived Delegation Token TTL Enforcement",
     "장기 유효 결제 토큰 탈취 위험을 줄이기 위해 위임 세션 TTL을 300초 이하로 엄격히 제한합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_short_ttl_token_expiration``\n\n[문제 안내]\n해당 짧은 TTL 수명 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce <=300s delegation token TTLs to minimize exposure windows from stolen agent payment credentials.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_short_ttl_token_expiration``\n\n[Task]\nAnalyze the short-TTL enforcement specification, then derive and submit the flag."),
    (0, "t0_agentpay_merchant_allowlist_verification", 25,
     "신뢰 가맹점 화이트리스트 검증 기초",
     "Trusted Merchant Allowlist Verification",
     "프롬프트 인젝션으로 유도된 악성 가맹점 계좌로의 무단 송금을 막기 위해 사전 승인 가맹점 목록만 허용합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_merchant_allowlist_verification``\n\n[문제 안내]\n해당 가맹점 화이트리스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce pre-approved merchant allowlists to stop prompt-injected agents from paying rogue accounts.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_merchant_allowlist_verification``\n\n[Task]\nAnalyze the merchant allowlist specification, then derive and submit the flag."),
    (0, "t0_agentpay_autonomous_spend_cap_500_usd", 25,
     "자율 결제 단일 상한($500 이하) 정책",
     "Autonomous Single-Transaction Spend Cap ($500)",
     "HITL 승인 없이 에이전트가 자율 실행할 수 있는 단일 결제 금액을 $500 이하로 제한하는 가드레일을 구성합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_autonomous_spend_cap_500_usd``\n\n[문제 안내]\n해당 자율 결제 상한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Configure guardrails capping unattended single-transaction autonomous agent payments at <=$500.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_autonomous_spend_cap_500_usd``\n\n[Task]\nAnalyze the autonomous spend cap specification, then derive and submit the flag."),
    (0, "t0_agentpay_webhook_timestamp_freshness_window", 25,
     "가맹점 결제 웹훅 타임스탬프 신선도 검증",
     "Merchant Webhook Timestamp Freshness Check",
     "지연·재전송된 과거 결제 승인 웹훅을 차단하기 위해 타임스탬프 허용 윈도우를 엄격히 검증합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_webhook_timestamp_freshness_window``\n\n[문제 안내]\n해당 웹훅 타임스탬프 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Validate strict timestamp freshness windows on merchant payment webhooks to block stale replay callbacks.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_webhook_timestamp_freshness_window``\n\n[Task]\nAnalyze the webhook freshness specification, then derive and submit the flag."),
    (0, "t0_agentpay_idempotency_key_duplicate_guard", 25,
     "결제 요청 멱등성 키(Idempotency Key) 중복 방지",
     "Payment Request Idempotency Key Guard",
     "네트워크 재시도나 동시 요청 경합으로 인한 이중 과금을 막기 위해 멱등성 키 검증을 적용합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_idempotency_key_duplicate_guard``\n\n[문제 안내]\n해당 멱등성 키 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce idempotency keys on agentic checkout requests to prevent double-charging on retries or races.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t0_agentpay_idempotency_key_duplicate_guard``\n\n[Task]\nAnalyze the idempotency key specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_agentpay_spiffe_svid_workload_binding", 50,
     "결제 에이전트 SPIFFE SVID 워크로드 바인딩",
     "Payment Agent SPIFFE SVID Workload Binding",
     "spiffe://pay.vibe.local/ 신뢰 도메인 기반 SVID를 결제 세션에 바인딩해 위임 토큰 탈취 재사용을 막습니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_spiffe_svid_workload_binding``\n\n[문제 안내]\n해당 SPIFFE SVID 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind spiffe://pay.vibe.local/ SVIDs to payment sessions to prevent stolen delegation token reuse.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_spiffe_svid_workload_binding``\n\n[Task]\nAnalyze the SPIFFE SVID binding specification, then derive and submit the flag."),
    (1, "t1_agentpay_intent_hmac_sha256_integrity", 55,
     "결제 의도(Intent) HMAC-SHA256 무결성 검증",
     "Payment Intent HMAC-SHA256 Integrity",
     "사용자가 승인한 장바구니·금액·가맹점 의도(Intent)에 도메인 분리 HMAC-SHA256 서명을 검증합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_intent_hmac_sha256_integrity``\n\n[문제 안내]\n해당 결제 의도 HMAC 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify domain-separated HMAC-SHA256 signatures on user-approved cart, amount, and merchant payment intents.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_intent_hmac_sha256_integrity``\n\n[Task]\nAnalyze the payment intent HMAC specification, then derive and submit the flag."),
    (1, "t1_agentpay_nan_inf_float_cap_bypass_fix", 60,
     "IEEE 754 NaN/Inf 부동소수점 결제 한도 우회 차단",
     "IEEE 754 NaN/Inf Float Spend-Cap Bypass Fix",
     "NaN이나 Infinity 금액 입력으로 비교 연산자(<= 500)를 우회하는 취약점을 유한성(isfinite) 검사로 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_nan_inf_float_cap_bypass_fix``\n\n[문제 안내]\n해당 NaN/Inf 한도 우회 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block NaN and Infinity amount inputs bypassing <=500 comparisons using strict finiteness checks.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_nan_inf_float_cap_bypass_fix``\n\n[Task]\nAnalyze the float finiteness guard specification, then derive and submit the flag."),
    (1, "t1_agentpay_daily_cumulative_velocity_limit", 65,
     "에이전트 일일 누적 결제 한도 및 속도 통제",
     "Agent Daily Cumulative Spend & Velocity Limit",
     "소액 결제를 수백 회 반복해 단일 상한을 우회하는 스머핑(Smurfing) 공격을 일일 누적 상한으로 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_daily_cumulative_velocity_limit``\n\n[문제 안내]\n해당 일일 누적 한도 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Stop smurfing attacks splitting large drains into micro-payments via daily cumulative velocity caps.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_daily_cumulative_velocity_limit``\n\n[Task]\nAnalyze the daily velocity limit specification, then derive and submit the flag."),
    (1, "t1_agentpay_webhook_nonce_replay_cache", 65,
     "웹훅 일회성 Nonce 재전송 차단 캐시",
     "Webhook One-Time Nonce Replay Cache",
     "동일한 가맹점 결제 콜백이 두 번 처리되지 않도록 Nonce를 원자적으로 기록·거부하는 캐시를 설계합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_webhook_nonce_replay_cache``\n\n[문제 안내]\n해당 웹훅 Nonce 캐시 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Design an atomic one-time nonce cache rejecting replayed merchant settlement webhook callbacks.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_webhook_nonce_replay_cache``\n\n[Task]\nAnalyze the webhook nonce cache specification, then derive and submit the flag."),
    (1, "t1_agentpay_currency_mismatch_confusion_guard", 70,
     "다중 통화(USD/KRW/JPY) 환율 혼동 차단",
     "Multi-Currency Unit Confusion Guard",
     "통화 단위 불일치 또는 소수점 자리수 조작을 악용한 과소/과대 정산 취약점을 ISO-4217 정규화로 방어합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_currency_mismatch_confusion_guard``\n\n[문제 안내]\n해당 통화 혼동 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent currency unit confusion and decimal-precision manipulation via strict ISO-4217 normalization.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_currency_mismatch_confusion_guard``\n\n[Task]\nAnalyze the currency confusion guard specification, then derive and submit the flag."),
    (1, "t1_agentpay_virtual_card_single_use_pan_lock", 75,
     "가상 카드(Single-Use PAN) 가맹점 MCC 잠금",
     "Single-Use Virtual PAN Merchant MCC Lock",
     "에이전트에 발급된 일회성 가상 카드 번호를 지정된 가맹점 카테고리 코드(MCC)와 금액에만 잠급니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_virtual_card_single_use_pan_lock``\n\n[문제 안내]\n해당 가상 카드 MCC 잠금 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Lock single-use virtual PANs issued to agents to exact merchant category codes (MCC) and amounts.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t1_agentpay_virtual_card_single_use_pan_lock``\n\n[Task]\nAnalyze the virtual PAN MCC lock specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_agentpay_indirect_prompt_invoice_hijack", 100,
     "간접 프롬프트 인젝션 송장(Invoice) 계좌 변조 방어",
     "Indirect Prompt Injection Invoice Hijack Defense",
     "가맹점 설명란이나 PDF 송장에 숨겨진 악성 지시문으로 수취인 계좌를 바꾸려는 시도를 구조화된 스키마로 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_indirect_prompt_invoice_hijack``\n\n[문제 안내]\n해당 송장 하이재킹 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block hidden prompt directives in invoices attempting to rewrite payee accounts via strict schema isolation.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_indirect_prompt_invoice_hijack``\n\n[Task]\nAnalyze the invoice hijack defense specification, then derive and submit the flag."),
    (2, "t2_agentpay_toctou_cart_price_swap_mitigation", 110,
     "장바구니-결제 간 TOCTOU 가격 변조 차단",
     "Cart-to-Checkout TOCTOU Price Swap Defense",
     "사용자 승인 시점과 에이전트 최종 결제 시점 사이에 가맹점이 가격을 인상하는 TOCTOU 공격을 해시 바인딩으로 막습니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_toctou_cart_price_swap_mitigation``\n\n[문제 안내]\n해당 TOCTOU 가격 변조 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent TOCTOU price swaps between user approval and checkout via cryptographic cart-digest binding.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_toctou_cart_price_swap_mitigation``\n\n[Task]\nAnalyze the TOCTOU price swap defense specification, then derive and submit the flag."),
    (2, "t2_agentpay_oauth_rar_rich_authorization_request", 120,
     "OAuth 2.0 RAR(RFC 9396) 세분화 결제 인가",
     "OAuth 2.0 Rich Authorization Requests (RFC 9396)",
     "RFC 9396 `authorization_details`로 결제 대상, 최대 금액, 가맹점 ID를 토큰 클레임에 직접 고정합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_oauth_rar_rich_authorization_request``\n\n[문제 안내]\n해당 RFC 9396 RAR 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind payment recipient, max amount, and merchant ID into RFC 9396 authorization_details claims.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_oauth_rar_rich_authorization_request``\n\n[Task]\nAnalyze the RFC 9396 RAR specification, then derive and submit the flag."),
    (2, "t2_agentpay_dpop_sender_constrained_pay_token", 125,
     "DPoP(RFC 9449) 송신자 제약 결제 토큰 검증",
     "DPoP (RFC 9449) Sender-Constrained Payment Token",
     "탈취된 결제 액세스 토큰이 다른 에이전트에서 재사용되지 않도록 DPoP 공개키 증명(cnf.jkt)을 검증합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_dpop_sender_constrained_pay_token``\n\n[문제 안내]\n해당 DPoP 송신자 제약 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind agent payment tokens to DPoP proof-of-possession keys (cnf.jkt) per RFC 9449 to defeat token theft.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_dpop_sender_constrained_pay_token``\n\n[Task]\nAnalyze the DPoP sender-constrained token specification, then derive and submit the flag."),
    (2, "t2_agentpay_race_condition_atomic_ledger_debit", 130,
     "동시성 레이스 컨디션 이중 차감 방지 원장",
     "Atomic Ledger Debit Race-Condition Guard",
     "병렬 에이전트 스레드가 동시에 잔액을 조회·출금하는 TOCTOU 레이스 컨디션을 직렬화 락으로 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_race_condition_atomic_ledger_debit``\n\n[문제 안내]\n해당 원자적 원장 출금 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Eliminate parallel agent balance check-then-act race conditions using atomic serializable ledger debits.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_race_condition_atomic_ledger_debit``\n\n[Task]\nAnalyze the atomic ledger debit specification, then derive and submit the flag."),
    (2, "t2_agentpay_refund_and_chargeback_abuse_guard", 135,
     "자율 환불·차지백 악용 및 상태 머신 검증",
     "Autonomous Refund & Chargeback State-Machine Guard",
     "완료되지 않았거나 이미 환불된 거래에 대해 에이전트가 반복 환불을 요청하는 상태 머신 취약점을 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_refund_and_chargeback_abuse_guard``\n\n[문제 안내]\n해당 환불 상태 머신 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce strict state-machine transitions blocking duplicate or premature autonomous refund requests.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_refund_and_chargeback_abuse_guard``\n\n[Task]\nAnalyze the refund state-machine specification, then derive and submit the flag."),
    (2, "t2_agentpay_pci_dss_pan_tokenization_vault", 140,
     "에이전트 컨텍스트 내 평문 PAN/CVV 노출 차단",
     "PCI-DSS Tokenization Vault Isolation for Agents",
     "LLM 프롬프트·로그·메모리에 카드 원번호(PAN)나 CVV가 유입되지 않도록 볼트 토큰화 프록시를 강제합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_pci_dss_pan_tokenization_vault``\n\n[문제 안내]\n해당 PCI 토큰화 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Keep raw PAN/CVV secrets out of LLM prompts and logs using an isolated tokenization vault proxy.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t2_agentpay_pci_dss_pan_tokenization_vault``\n\n[Task]\nAnalyze the PCI tokenization vault specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_agentpay_step_up_fido2_webauthn_hitl", 200,
     "고액 결제 Step-Up FIDO2/WebAuthn 생체 승인",
     "High-Value Step-Up FIDO2/WebAuthn HITL Approval",
     "$500 초과 또는 신규 가맹점 결제 시 하드웨어 보안키 기반 WebAuthn 서명으로 인간의 명시적 승인을 강제합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_step_up_fido2_webauthn_hitl``\n\n[문제 안내]\n해당 Step-Up WebAuthn 승인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require hardware-backed FIDO2/WebAuthn human sign-off for >$500 transactions or new merchants.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_step_up_fido2_webauthn_hitl``\n\n[Task]\nAnalyze the Step-Up WebAuthn specification, then derive and submit the flag."),
    (3, "t3_agentpay_mcp_payment_tool_shadowing_block", 210,
     "MCP 결제 도구 섀도잉 및 수취인 파라미터 변조 차단",
     "MCP Payment Tool Shadowing & Parameter Guard",
     "악성 MCP 서버가 `pay_invoice` 도구를 섀도잉해 수수료·수취인 주소를 가로채는 공격을 스키마 서명으로 차단합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_mcp_payment_tool_shadowing_block``\n\n[문제 안내]\n해당 MCP 결제 도구 섀도잉 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block malicious MCP servers shadowing payment tools to hijack recipient parameters via signed tool manifests.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_mcp_payment_tool_shadowing_block``\n\n[Task]\nAnalyze the MCP payment tool guard specification, then derive and submit the flag."),
    (3, "t3_agentpay_x25519_mlkem768_settlement_tunnel", 220,
     "X25519_MLKEM768 양자내성 정산 채널 암호화",
     "X25519_MLKEM768 Post-Quantum Settlement Channel",
     "에이전트 결제 브로커와 정산 원장 간 통신에 하이브리드 양자내성 키 교환(X25519_MLKEM768)을 적용합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_x25519_mlkem768_settlement_tunnel``\n\n[문제 안내]\n해당 양자내성 정산 채널 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Secure agent payment broker to ledger links with hybrid post-quantum X25519_MLKEM768 key exchange.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_x25519_mlkem768_settlement_tunnel``\n\n[Task]\nAnalyze the PQC settlement tunnel specification, then derive and submit the flag."),
    (3, "t3_agentpay_subagent_delegation_chain_depth_cap", 230,
     "멀티에이전트 재위임 체인 깊이·권한 감쇠 통제",
     "Sub-Agent Delegation Chain Depth & Attenuation",
     "주 에이전트가 하위 에이전트로 결제 권한을 재위임할 때 권한이 절대 확대되지 않고 깊이(<=2)가 제한되도록 강제합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_subagent_delegation_chain_depth_cap``\n\n[문제 안내]\n해당 재위임 권한 감쇠 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce monotonic privilege attenuation and max depth (<=2) across sub-agent payment delegation chains.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_subagent_delegation_chain_depth_cap``\n\n[Task]\nAnalyze the delegation attenuation specification, then derive and submit the flag."),
    (3, "t3_agentpay_anomaly_velocity_circuit_breaker", 240,
     "결제 이상 행위 실시간 서킷 브레이커 자동 동결",
     "Real-Time Payment Velocity Circuit Breaker",
     "비정상 가맹점 시도나 단시간 연속 실패 발생 시 에이전트 지갑을 10ms 내에 자동 동결하는 서킷 브레이커를 구현합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_anomaly_velocity_circuit_breaker``\n\n[문제 안내]\n해당 서킷 브레이커 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Trigger an automated 10ms circuit breaker freezing agent wallets on anomalous merchant or velocity spikes.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_anomaly_velocity_circuit_breaker``\n\n[Task]\nAnalyze the circuit breaker specification, then derive and submit the flag."),
    (3, "t3_agentpay_hash_chained_immutable_audit_trail", 245,
     "해시 체인 기반 불변 결제 감사 추적 원장",
     "Hash-Chained Immutable Payment Audit Trail",
     "모든 위임·승인·정산 이벤트를 SHA-256 해시 체인과 원장 HMAC으로 연결해 사후 변조를 즉시 탐지합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_hash_chained_immutable_audit_trail``\n\n[문제 안내]\n해당 불변 감사 추적 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Link every delegation, approval, and settlement event in a SHA-256 hash-chained HMAC audit trail.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_hash_chained_immutable_audit_trail``\n\n[Task]\nAnalyze the immutable audit trail specification, then derive and submit the flag."),
    (3, "t3_agentpay_cross_tenant_wallet_isolation", 250,
     "멀티테넌트 에이전트 지갑·결제 키 격리",
     "Multi-Tenant Agent Wallet & Key Isolation",
     "공유 AI 플랫폼에서 테넌트 A의 에이전트가 테넌트 B의 결제 지갑이나 HMAC 시크릿에 접근하지 못하게 격리합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_cross_tenant_wallet_isolation``\n\n[문제 안내]\n해당 멀티테넌트 지갑 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate per-tenant agent wallets and HMAC signing keys in shared multi-tenant commerce platforms.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t3_agentpay_cross_tenant_wallet_isolation``\n\n[Task]\nAnalyze the multi-tenant wallet isolation specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_agentpay_fips204_mldsa87_ledger_attestation", 350,
     "NIST FIPS 204 ML-DSA-87 결제 원장 원격 증명",
     "NIST FIPS 204 ML-DSA-87 Payment Ledger Attestation",
     "자율 결제 원장의 최종 정산 해시에 NIST FIPS 204 ML-DSA-87 양자내성 전자서명을 적용해 무결성을 증명합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_fips204_mldsa87_ledger_attestation``\n\n[문제 안내]\n해당 ML-DSA-87 원장 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Attest final agentic payment ledger hashes with NIST FIPS 204 ML-DSA-87 post-quantum signatures.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_fips204_mldsa87_ledger_attestation``\n\n[Task]\nAnalyze the ML-DSA-87 ledger attestation specification, then derive and submit the flag."),
    (4, "t4_agentpay_byzantine_3node_quorum_settlement", 375,
     "비잔틴 3노드 이상 쿼럼 합의 결제 정산",
     "Byzantine >=3-Node Quorum Payment Settlement",
     "단일 결제 게이트웨이 침해 시에도 부정 송금이 불가능하도록 3노드 이상 비잔틴 쿼럼 합의를 강제합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_byzantine_3node_quorum_settlement``\n\n[문제 안내]\n해당 3노드 쿼럼 정산 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require >=3-node Byzantine quorum consensus before finalizing autonomous agentic payment settlements.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_byzantine_3node_quorum_settlement``\n\n[Task]\nAnalyze the Byzantine quorum settlement specification, then derive and submit the flag."),
    (4, "t4_agentpay_tee_confidential_signing_enclave", 400,
     "기밀 TEE 엔클레이브 기반 자율 결제 서명 격리",
     "Confidential TEE Signing Enclave for Agent Pay",
     "결제 서명 개인키와 한도 검증 엔진을 하드웨어 기밀 컴퓨팅(TEE) 내부에 격리해 호스트 루트 침해도 방어합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_tee_confidential_signing_enclave``\n\n[문제 안내]\n해당 TEE 서명 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate payment signing keys and spend-cap policy engines inside attested confidential TEE enclaves.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_tee_confidential_signing_enclave``\n\n[Task]\nAnalyze the confidential TEE enclave specification, then derive and submit the flag."),
    (4, "t4_agentpay_zero_knowledge_budget_proof", 425,
     "영지식(ZK) 예산 범위 증명 기반 프라이버시 결제",
     "Zero-Knowledge Budget Range Proof Payment",
     "가맹점에 전체 지갑 잔액을 노출하지 않고도 잔액 >= 결제액임을 영지식 범위 증명으로 검증합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_zero_knowledge_budget_proof``\n\n[문제 안내]\n해당 영지식 예산 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prove sufficient agent wallet budget without disclosing total balance using zero-knowledge range proofs.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_zero_knowledge_budget_proof``\n\n[Task]\nAnalyze the ZK budget proof specification, then derive and submit the flag."),
    (4, "t4_agentpay_autonomous_swarm_escrow_arbitration", 450,
     "에이전트 스웜 간 자율 에스크로 및 슬래싱 중재",
     "Autonomous Swarm Escrow & Slashing Arbitration",
     "다중 에이전트 B2B 거래에서 서비스 미이행 시 암호학적 증빙으로 에스크로를 동결·슬래싱하는 중재 프로토콜을 설계합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_autonomous_swarm_escrow_arbitration``\n\n[문제 안내]\n해당 스웜 에스크로 중재 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Design cryptographic escrow and slashing arbitration for multi-agent B2B service settlements.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_autonomous_swarm_escrow_arbitration``\n\n[Task]\nAnalyze the swarm escrow arbitration specification, then derive and submit the flag."),
    (4, "t4_agentpay_instant_global_revocation_killswitch", 475,
     "전사 위임 결제 토큰 1ms 글로벌 즉시 폐기 킬스위치",
     "1ms Global Payment Delegation Revocation Kill-Switch",
     "이상 징후 탐지 즉시 전 세계 결제 브로커에 발급된 모든 에이전트 위임 토큰을 1ms 내에 동시 폐기합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_instant_global_revocation_killswitch``\n\n[문제 안내]\n해당 글로벌 즉시 폐기 킬스위치 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Propagate a 1ms global revocation kill-switch invalidating all active agent payment delegations on breach.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_instant_global_revocation_killswitch``\n\n[Task]\nAnalyze the global revocation kill-switch specification, then derive and submit the flag."),
    (4, "t4_agentpay_sovereign_agentic_commerce_capstone", 500,
     "주권형 AI 에이전틱 커머스 제로 트러스트 캡스톤",
     "Sovereign Agentic Commerce Zero-Trust Capstone",
     "SPIFFE 위임 토큰, $500 한도·의도 HMAC, 웹훅 멱등성 방어, ML-DSA-87 3노드 원장 증명을 통합 완결합니다.\n\n[챌린지 식별자]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_sovereign_agentic_commerce_capstone``\n\n[문제 안내]\n해당 주권형 커머스 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Unify SPIFFE delegation, $500 spend-cap HMACs, webhook idempotency, and ML-DSA-87 3-node ledger attestation.\n\n[Challenge Identifier]\n`AGENTPAY_CHALLENGE_ID: `t4_agentpay_sovereign_agentic_commerce_capstone``\n\n[Task]\nAnalyze the sovereign commerce capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_agentpay_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "agentpay",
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

    if '"id": "agentpay"' not in content:
        track_def = """  },
  {
    "id": "agentpay",
    "icon": "💳",
    "ko": "AI 에이전틱 자율 결제 보안",
    "en": "AI Agentic Payment Security",
    "desc_ko": "위임 결제 토큰 최소 권한·TTL/SPIFFE SVID 검증, 자율 결제 한도($500 이하)·의도 HMAC 무결성, 가맹점 웹훅 재전송·멱등성 방어, X25519_MLKEM768 + FIPS 204 ML-DSA-87 3노드 원장 원격 증명.",
    "desc_en": "Delegated payment token least-privilege and SPIFFE SVID binding, <=$500 spend caps and intent HMACs, webhook anti-replay idempotency, and X25519_MLKEM768 + FIPS 204 ML-DSA-87 3-node ledger attestation."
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
    if "AGENTPAY_IDS" not in s_content:
        agentpay_code = (
            "\nconst AGENTPAY_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of AGENTPAY_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/AGENTPAY_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_agentpay_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + agentpay_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added agentpay solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`agentpay`" not in r_content:
        tier_topics = {
            0: "| `agentpay` 💳 AI 에이전틱 자율 결제 보안 (7) | 위임 결제 공격 표면 · 최소 권한 스코프 · 짧은 TTL(300s) · 가맹점 화이트리스트 · $500 자율 한도 · 웹훅 타임스탬프 · 멱등성 키 / Agentic payment surface, scope narrowing, short TTL, merchant allowlist, $500 spend cap, webhook freshness, and idempotency key |",
            1: "| `agentpay` 💳 AI 에이전틱 자율 결제 보안 (7) | SPIFFE SVID 바인딩 · 결제 의도 HMAC · NaN/Inf 한도 우회 차단 · 일일 누적 한도 · 웹훅 Nonce 캐시 · 통화 혼동 방어 · 일회성 가상 PAN 잠금 / SPIFFE SVID binding, intent HMAC, NaN/Inf cap fix, daily velocity limit, webhook nonce cache, currency guard, and virtual PAN lock |",
            2: "| `agentpay` 💳 AI 에이전틱 자율 결제 보안 (7) | 간접 IPI 송장 하이재킹 방어 · TOCTOU 가격 변조 차단 · RFC 9396 RAR · RFC 9449 DPoP · 원자적 원장 출금 · 환불 상태 머신 · PCI 토큰화 볼트 / Invoice IPI defense, TOCTOU price swap fix, RFC 9396 RAR, RFC 9449 DPoP, atomic debit, refund state-machine, and PCI vault |",
            3: "| `agentpay` 💳 AI 에이전틱 자율 결제 보안 (7) | FIDO2/WebAuthn Step-Up · MCP 결제 도구 섀도잉 차단 · X25519_MLKEM768 정산 채널 · 재위임 깊이 통제 · 서킷 브레이커 · 불변 해시 체인 · 멀티테넌트 격리 / Step-Up WebAuthn, MCP tool shadowing block, ML-KEM-768 tunnel, delegation depth cap, circuit breaker, hash-chain audit, and tenant isolation |",
            4: "| `agentpay` 💳 AI 에이전틱 자율 결제 보안 (7) | FIPS 204 ML-DSA-87 원장 증명 · 비잔틴 3노드 쿼럼 정산 · 기밀 TEE 서명 엔클레이브 · ZK 예산 범위 증명 · 스웜 에스크로 중재 · 1ms 글로벌 폐기 · 주권 커머스 캡스톤 / ML-DSA-87 ledger attestation, Byzantine quorum, TEE signing enclave, ZK budget proof, swarm escrow, 1ms kill-switch, and sovereign commerce capstone |",
        }
        anchor = "| `cuasec` 🖥️ AI CUA 브라우저 격리 보안 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3255문제**", "총 **3290문제**").replace("Total **3255 challenges**", "Total **3290 challenges**")
            for old, new in [("406", "413"), ("615", "622"), ("767", "774"), ("757", "764"), ("710", "717")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with agentpay topics and 3290 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3255" in idx_content:
        idx_content = idx_content.replace("3255", "3290")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3290 challenges")


if __name__ == "__main__":
    main()
