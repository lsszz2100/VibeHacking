#!/usr/bin/env python3
"""
Adds Track 93: cuasec (AI Computer-Use Agent & Browser Isolation Security)
to wargame/assets/challenges.js, wargame/scripts/solve-derivable.js,
wargame/README.md, and wargame/index.html.
"""

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CHALLENGE_SPECS = [
    # Tier 0 (7)
    (0, "t0_cuasec_autonomous_browser_agent_attack_surface", 15,
     "자율 브라우저 에이전트(CUA) 공격 표면 기초",
     "Autonomous Browser Agent (CUA) Attack Surface",
     "화면 픽셀과 DOM을 직접 조작하는 Computer-Use Agent의 권한 모델과 신뢰 경계를 분석합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_autonomous_browser_agent_attack_surface``\n\n[문제 안내]\n해당 CUA 공격 표면 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Analyze the privilege model and trust boundaries of Computer-Use Agents interacting with pixels and DOM.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_autonomous_browser_agent_attack_surface``\n\n[Task]\nAnalyze the CUA attack surface specification, then derive and submit the flag."),
    (0, "t0_cuasec_visual_indirect_prompt_injection_basics", 20,
     "시각적 간접 프롬프트 인젝션(Visual IPI) 원리",
     "Visual Indirect Prompt Injection (IPI) Basics",
     "웹페이지 이미지나 저대비 텍스트에 숨겨진 악성 지시문이 멀티모달 CUA의 행동을 탈취하는 원리를 학습합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_visual_indirect_prompt_injection_basics``\n\n[문제 안내]\n해당 Visual IPI 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Study how hidden instructions in webpage images or low-contrast text hijack multimodal CUA behavior.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_visual_indirect_prompt_injection_basics``\n\n[Task]\nAnalyze the Visual IPI specification, then derive and submit the flag."),
    (0, "t0_cuasec_hidden_dom_clickjacking_overlay_risk", 20,
     "숨겨진 DOM 클릭재킹 오버레이 위협",
     "Hidden DOM Clickjacking Overlay Risk",
     "투명 iframe 또는 z-index 오버레이로 CUA의 마우스 클릭 좌표를 오도하는 공격 기법을 파악합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_hidden_dom_clickjacking_overlay_risk``\n\n[문제 안내]\n해당 DOM 클릭재킹 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Examine how transparent iframes and z-index overlays mislead CUA mouse click coordinates.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_hidden_dom_clickjacking_overlay_risk``\n\n[Task]\nAnalyze the DOM clickjacking specification, then derive and submit the flag."),
    (0, "t0_cuasec_host_container_clipboard_leakage", 25,
     "호스트-컨테이너 클립보드 공유 자격증명 누출",
     "Host-Container Clipboard Sharing Leakage",
     "격리되지 않은 X11/Wayland 클립보드를 통해 호스트 비밀키가 에이전트 브라우저로 유출되는 경로를 진단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_host_container_clipboard_leakage``\n\n[문제 안내]\n해당 클립보드 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Diagnose secret leakage paths from host to agent browser via unisolated X11/Wayland clipboards.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_host_container_clipboard_leakage``\n\n[Task]\nAnalyze the clipboard isolation specification, then derive and submit the flag."),
    (0, "t0_cuasec_origin_allowlist_navigation_boundary", 25,
     "브라우저 오리진 화이트리스트 탐색 경계",
     "Browser Origin Allowlist Navigation Boundary",
     "CUA가 비인가 외부 피싱 도메인이나 내부 메타데이터 IP로 이동하지 않도록 오리진 경계를 설정합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_origin_allowlist_navigation_boundary``\n\n[문제 안내]\n해당 오리진 화이트리스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Configure origin allowlists preventing CUA navigation to phishing domains or internal metadata IPs.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_origin_allowlist_navigation_boundary``\n\n[Task]\nAnalyze the origin allowlist specification, then derive and submit the flag."),
    (0, "t0_cuasec_hitl_human_in_the_loop_approval_basics", 25,
     "고위험 작업 Human-in-the-Loop(HITL) 승인 기초",
     "HITL Approval Gate Basics for High-Risk Actions",
     "결제, 계정 삭제, 권한 변경 등 비가역적 브라우저 작업 전 사용자 명시적 승인을 요구하는 원리를 정립합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_hitl_human_in_the_loop_approval_basics``\n\n[문제 안내]\n해당 HITL 승인 게이트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Establish explicit human approval gates before irreversible browser actions like payments or role changes.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_hitl_human_in_the_loop_approval_basics``\n\n[Task]\nAnalyze the HITL approval specification, then derive and submit the flag."),
    (0, "t0_cuasec_virtual_display_xvfb_wayland_isolation", 25,
     "가상 디스플레이(Xvfb/Wayland) 입력 격리 기초",
     "Virtual Display (Xvfb/Wayland) Input Isolation",
     "에이전트 전용 가상 디스플레이 서버를 호스트 데스크톱 세션과 분리해 키로깅 및 화면 탈취를 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_virtual_display_xvfb_wayland_isolation``\n\n[문제 안내]\n해당 가상 디스플레이 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate agent-dedicated virtual display servers from host desktop sessions to block keylogging.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t0_cuasec_virtual_display_xvfb_wayland_isolation``\n\n[Task]\nAnalyze the virtual display isolation specification, then derive and submit the flag."),

    # Tier 1 (7)
    (1, "t1_cuasec_workload_identity_session_binding", 50,
     "CUA 브라우저 세션 워크로드 신원 바인딩",
     "CUA Browser Session Workload Identity Binding",
     "각 자율 브라우저 워커 세션에 암호학적 워크로드 신원을 바인딩해 세션 하이재킹을 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_workload_identity_session_binding``\n\n[문제 안내]\n해당 세션 신원 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind cryptographic workload identities to each autonomous browser worker session to block session hijacking.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_workload_identity_session_binding``\n\n[Task]\nAnalyze the session identity binding specification, then derive and submit the flag."),
    (1, "t1_cuasec_ocr_screenshot_sanitization_pipeline", 55,
     "OCR 스크린샷 텍스트 정제 및 IPI 필터링",
     "OCR Screenshot Text Sanitization Pipeline",
     "CUA 비전 모델에 전달되기 전 스크린샷 내 숨겨진 프롬프트 지시문을 탐지·마스킹합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_ocr_screenshot_sanitization_pipeline``\n\n[문제 안내]\n해당 OCR 정제 파이프라인 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect and mask hidden prompt directives inside screenshots before feeding them to CUA vision models.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_ocr_screenshot_sanitization_pipeline``\n\n[Task]\nAnalyze the OCR sanitization pipeline specification, then derive and submit the flag."),
    (1, "t1_cuasec_transparent_dom_overlay_detection", 60,
     "투명 DOM 오버레이 및 가짜 커서 차단",
     "Transparent DOM Overlay and Fake Cursor Defense",
     "opacity:0 또는 pointer-events 조작 요소를 실행 전 DOM 검사기로 탐지해 클릭 하이재킹을 방어합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_transparent_dom_overlay_detection``\n\n[문제 안내]\n해당 DOM 오버레이 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect opacity:0 and pointer-events manipulation in pre-click DOM inspection to stop click hijacking.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_transparent_dom_overlay_detection``\n\n[Task]\nAnalyze the DOM overlay defense specification, then derive and submit the flag."),
    (1, "t1_cuasec_action_scope_hmac_authorization", 65,
     "CUA 개별 액션 스코프 HMAC 서명 검증",
     "CUA Per-Action Scope HMAC Authorization",
     "에이전트가 생성한 클릭·타이핑 액션마다 허가된 도메인과 스코프 HMAC을 검증해 탈선을 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_action_scope_hmac_authorization``\n\n[문제 안내]\n해당 액션 HMAC 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Verify per-action scope HMACs on click and typing events to prevent off-policy agent drift.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_action_scope_hmac_authorization``\n\n[Task]\nAnalyze the action MAC authorization specification, then derive and submit the flag."),
    (1, "t1_cuasec_sensitive_domain_credential_denylist", 65,
     "자격증명·금융 민감 도메인 자동 접근 차단",
     "Sensitive Credential and Banking Domain Denylist",
     "SSO 로그인 페이지, 클라우드 콘솔, 결제 게이트웨이에 대한 자율 CUA 자동 입력을 원천 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_sensitive_domain_credential_denylist``\n\n[문제 안내]\n해당 민감 도메인 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Block autonomous CUA form-filling across SSO login pages, cloud consoles, and payment gateways.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_sensitive_domain_credential_denylist``\n\n[Task]\nAnalyze the sensitive domain denylist specification, then derive and submit the flag."),
    (1, "t1_cuasec_action_rate_limit_30rpm_enforcement", 70,
     "CUA 입력 속도 제한(분당 30회 이하) 강제",
     "CUA Input Rate-Limit (30 Actions/Min) Enforcement",
     "폭주한 CUA가 대량 폼 제출이나 무차별 대입을 수행하지 못하도록 분당 액션 상한을 강제합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_action_rate_limit_30rpm_enforcement``\n\n[문제 안내]\n해당 액션 속도 제한 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce a <=30 actions/min rate limit preventing runaway CUAs from bulk form abuse or brute-forcing.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_action_rate_limit_30rpm_enforcement``\n\n[Task]\nAnalyze the action rate-limit specification, then derive and submit the flag."),
    (1, "t1_cuasec_ephemeral_browser_profile_wipe", 75,
     "세션 종료 시 일회성 브라우저 프로필 파기",
     "Ephemeral Browser Profile Wipe on Exit",
     "쿠키·IndexedDB·로컬 스토리지가 다음 작업으로 잔존하지 않도록 매 세션 종료 시 프로필을 완전 삭제합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_ephemeral_browser_profile_wipe``\n\n[문제 안내]\n해당 프로필 파기 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Wipe cookies, IndexedDB, and local storage on session exit so secrets never persist across tasks.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t1_cuasec_ephemeral_browser_profile_wipe``\n\n[Task]\nAnalyze the ephemeral profile wipe specification, then derive and submit the flag."),

    # Tier 2 (7)
    (2, "t2_cuasec_cdp_websocket_origin_hijack_defense", 100,
     "Chrome DevTools Protocol(CDP) 9222 오리진 방어",
     "Chrome DevTools Protocol (CDP) Origin Defense",
     "원격 디버깅 포트(9222) WebSocket 연결 시 오리진 검증과 127.0.0.1 바인딩을 강제해 외부 탈취를 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_cdp_websocket_origin_hijack_defense``\n\n[문제 안내]\n해당 CDP 오리진 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce 127.0.0.1 binding and WebSocket origin checks on Chrome DevTools debugging ports.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_cdp_websocket_origin_hijack_defense``\n\n[Task]\nAnalyze the CDP origin defense specification, then derive and submit the flag."),
    (2, "t2_cuasec_steganographic_pixel_prompt_filtering", 110,
     "이미지 스테가노그래피 픽셀 프롬프트 정제",
     "Steganographic Pixel Prompt Filtering",
     "PNG/WebP LSB 영역이나 주파수 도메인에 은닉된 비가시적 프롬프트 공격을 공간 평활화 필터로 무력화합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_steganographic_pixel_prompt_filtering``\n\n[문제 안내]\n해당 픽셀 프롬프트 정제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Neutralize invisible prompt payloads embedded in PNG/WebP LSB or frequency channels via spatial median filters.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_steganographic_pixel_prompt_filtering``\n\n[Task]\nAnalyze the pixel prompt filtering specification, then derive and submit the flag."),
    (2, "t2_cuasec_cross_tab_csrf_and_postmessage_guard", 120,
     "멀티탭 교차 오리진 postMessage·CSRF 차단",
     "Cross-Tab postMessage and CSRF Guard",
     "CUA가 동시에 연 악성 탭이 다른 탭의 인증 세션을 postMessage 또는 CSRF로 악용하지 못하게 격리합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_cross_tab_csrf_and_postmessage_guard``\n\n[문제 안내]\n해당 교차 탭 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Isolate multi-tab CUA sessions so malicious tabs cannot exploit authenticated tabs via postMessage or CSRF.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_cross_tab_csrf_and_postmessage_guard``\n\n[Task]\nAnalyze the cross-tab isolation specification, then derive and submit the flag."),
    (2, "t2_cuasec_download_quarantine_and_mime_sniffer", 125,
     "브라우저 자동 다운로드 격리 및 MIME 검증",
     "Automated Download Quarantine and MIME Check",
     "CUA가 유도 클릭으로 악성 바이너리를 다운로드·실행하지 못하도록 다운로드 디렉토리를 실행 금지 마운트합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_download_quarantine_and_mime_sniffer``\n\n[문제 안내]\n해당 다운로드 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Mount CUA download directories noexec and enforce strict MIME verification to block drive-by payloads.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_download_quarantine_and_mime_sniffer``\n\n[Task]\nAnalyze the download isolation specification, then derive and submit the flag."),
    (2, "t2_cuasec_accessibility_tree_tampering_audit", 130,
     "접근성(AX) 트리 ARIA 라벨 위변조 감사",
     "AX-Tree ARIA Label Audit",
     "ARIA-label에 숨겨진 프롬프트 인젝션 문자열을 AX 트리 파서 단계에서 정규식·길이 제한으로 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_accessibility_tree_tampering_audit``\n\n[문제 안내]\n해당 AX 트리 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Sanitize prompt-injection strings hidden inside ARIA-label attributes at the AX-tree parser layer.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_accessibility_tree_tampering_audit``\n\n[Task]\nAnalyze the AX-tree audit specification, then derive and submit the flag."),
    (2, "t2_cuasec_webrtc_mdns_local_ip_leak_block", 135,
     "WebRTC STUN/mDNS 내부망 IP 유출 차단",
     "WebRTC STUN/mDNS Local IP Leak Prevention",
     "에이전트 브라우저의 WebRTC ICE 후보 수집을 비활성화해 호스트 및 내부망 토폴로지 노출을 봉쇄합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_webrtc_mdns_local_ip_leak_block``\n\n[문제 안내]\n해당 WebRTC 유출 차단 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Disable WebRTC ICE candidate harvesting in agent browsers to prevent internal IP topology leaks.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_webrtc_mdns_local_ip_leak_block``\n\n[Task]\nAnalyze the WebRTC leak prevention specification, then derive and submit the flag."),
    (2, "t2_cuasec_hitl_cryptographic_challenge_token", 140,
     "HITL 승인 요청 암호학적 챌린지 바인딩",
     "HITL Approval Cryptographic Challenge Binding",
     "CUA가 자체적으로 HITL 승인 다이얼로그를 클릭하지 못하도록 외부 대역(Out-of-Band) 서명 토큰을 강제합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_hitl_cryptographic_challenge_token``\n\n[문제 안내]\n해당 HITL 토큰 바인딩 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Require out-of-band signed approval tokens so a compromised CUA cannot click its own HITL dialog.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t2_cuasec_hitl_cryptographic_challenge_token``\n\n[Task]\nAnalyze the HITL challenge token specification, then derive and submit the flag."),

    # Tier 3 (7)
    (3, "t3_cuasec_dual_vlm_intent_verifier_architecture", 200,
     "듀얼 VLM 의도 검증기 아키텍처",
     "Dual-VLM Intent Verifier Architecture",
     "화면 실행 VLM과 분리된 정책 감사 VLM이 매 액션 전 목표 일치 여부를 교차 검증합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_dual_vlm_intent_verifier_architecture``\n\n[문제 안내]\n해당 듀얼 VLM 검증 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cross-verify every CUA action against user intent using an isolated policy-auditor VLM.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_dual_vlm_intent_verifier_architecture``\n\n[Task]\nAnalyze the Dual-VLM validator specification, then derive and submit the flag."),
    (3, "t3_cuasec_landlock_ebpf_browser_sandbox", 210,
     "Landlock LSM + eBPF 브라우저 워커 자가 격리",
     "Landlock LSM + eBPF Browser Worker Isolation",
     "브라우저 렌더러 프로세스에 Landlock 파일시스템 격리와 eBPF execve 차단을 동시 적용합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_landlock_ebpf_browser_sandbox``\n\n[문제 안내]\n해당 Landlock+eBPF 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Enforce Landlock filesystem confinement and eBPF execve blocking on CUA browser renderer processes.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_landlock_ebpf_browser_sandbox``\n\n[Task]\nAnalyze the Landlock+eBPF isolation specification, then derive and submit the flag."),
    (3, "t3_cuasec_x25519_mlkem768_trajectory_channel", 220,
     "X25519_MLKEM768 CUA 텔레메트리 채널 보호",
     "X25519_MLKEM768 CUA Telemetry Channel",
     "원격 가상 브라우저에서 제어 서버로 전송되는 스크린샷·행동 스트림을 하이브리드 PQC로 암호화합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_x25519_mlkem768_trajectory_channel``\n\n[문제 안내]\n해당 PQC 텔레메트리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Encrypt screenshot and action streams between remote CUA browsers and controllers with hybrid X25519_MLKEM768.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_x25519_mlkem768_trajectory_channel``\n\n[Task]\nAnalyze the PQC telemetry channel specification, then derive and submit the flag."),
    (3, "t3_cuasec_oauth_dpop_ephemeral_agent_token", 230,
     "OAuth 2.0 DPoP 기반 CUA 일회성 권한 위임",
     "OAuth 2.0 DPoP Ephemeral Agent Token",
     "CUA가 탈취되더라도 다른 호스트에서 재사용할 수 없도록 발신자 제약 delegated token 단기 토큰만 위임합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_oauth_dpop_ephemeral_agent_token``\n\n[문제 안내]\n해당 delegated token 토큰 위임 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Delegate short-lived sender-constrained delegated token tokens so stolen CUA tokens cannot be replayed.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_oauth_dpop_ephemeral_agent_token``\n\n[Task]\nAnalyze the delegated token delegation specification, then derive and submit the flag."),
    (3, "t3_cuasec_svg_font_unicode_spoofing_defense", 240,
     "SVG·웹폰트·유니코드 호모그래프 시각 스푸핑 방어",
     "SVG, WebFont, and Unicode Homograph Spoofing",
     "악성 웹폰트 매핑이나 키릴 호모그래프 URL로 CUA의 OCR 인식을 기만하는 시각 스푸핑을 탐지합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_svg_font_unicode_spoofing_defense``\n\n[문제 안내]\n해당 시각 스푸핑 방어 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Detect malicious webfont glyph remapping and Cyrillic homograph URLs deceiving CUA OCR perception.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_svg_font_unicode_spoofing_defense``\n\n[Task]\nAnalyze the visual spoofing defense specification, then derive and submit the flag."),
    (3, "t3_cuasec_egress_l7_envoy_proxy_inspection", 245,
     "L7 Envoy 이그레스 프록시 SSRF·유출 차단",
     "L7 Envoy Egress Proxy SSRF and Exfil Block",
     "CUA 브라우저의 모든 아웃바운드 HTTP/DNS 트래픽을 L7 이그레스 필터로 경유해 비인가 데이터 반출을 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_egress_l7_envoy_proxy_inspection``\n\n[문제 안내]\n해당 이그레스 필터 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Route all CUA browser outbound traffic through an L7 Envoy egress filter to block SSRF and exfiltration.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_egress_l7_envoy_proxy_inspection``\n\n[Task]\nAnalyze the egress filter specification, then derive and submit the flag."),
    (3, "t3_cuasec_deterministic_replay_audit_log", 250,
     "불변 해시 체인 CUA 행동 궤적 감사 로그",
     "Immutable Hash-Chained CUA Trajectory Audit Log",
     "모든 스크린샷·DOM 스냅샷·클릭 좌표를 SHA-256 해시 체인으로 기록해 사후 사고 포렌식을 보장합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_deterministic_replay_audit_log``\n\n[문제 안내]\n해당 해시 체인 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Record screenshots, DOM snapshots, and clicks in a SHA-256 hash chain for deterministic incident forensics.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t3_cuasec_deterministic_replay_audit_log``\n\n[Task]\nAnalyze the hash-chain audit specification, then derive and submit the flag."),

    # Tier 4 (7)
    (4, "t4_cuasec_fips204_mldsa87_trajectory_attestation", 300,
     "FIPS 204 ML-DSA-87 CUA 실행 궤적 원격 증명",
     "FIPS 204 ML-DSA-87 CUA Trajectory Attestation",
     "CUA 샌드박스 엔클레이브의 실행 궤적 해시에 양자 내성 ML-DSA-87 서명을 결합해 무결성을 증명합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_fips204_mldsa87_trajectory_attestation``\n\n[문제 안내]\n해당 ML-DSA-87 궤적 증명 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Bind post-quantum ML-DSA-87 signatures to CUA sandbox trajectory hashes for tamper-evident attestation.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_fips204_mldsa87_trajectory_attestation``\n\n[Task]\nAnalyze the ML-DSA-87 trajectory attestation specification, then derive and submit the flag."),
    (4, "t4_cuasec_multi_node_byzantine_action_quorum", 320,
     "다중 검증 노드 비잔틴 CUA 액션 쿼럼",
     "Multi-Node Byzantine CUA Action Quorum",
     "3노드 이상 정책 검증기의 합의를 통과한 민감 브라우저 액션만 가상 디스플레이로 전달합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_multi_node_byzantine_action_quorum``\n\n[문제 안내]\n해당 비잔틴 액션 쿼럼 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Forward sensitive browser actions to the virtual display only after >=3-node policy quorum consensus.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_multi_node_byzantine_action_quorum``\n\n[Task]\nAnalyze the Byzantine action quorum specification, then derive and submit the flag."),
    (4, "t4_cuasec_autonomous_killswitch_session_freeze", 340,
     "자율 킬스위치 및 CUA 세션 1ms 동결",
     "Autonomous Kill-Switch and 1ms Session Freeze",
     "비정상 도메인 이탈이나 Visual IPI 탐지 시 즉시 가상 디스플레이 입력을 차단하고 세션을 동결합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_autonomous_killswitch_session_freeze``\n\n[문제 안내]\n해당 자율 킬스위치 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Cut virtual display input and freeze the CUA session within 1ms upon origin drift or Visual IPI detection.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_autonomous_killswitch_session_freeze``\n\n[Task]\nAnalyze the autonomous kill-switch specification, then derive and submit the flag."),
    (4, "t4_cuasec_confidential_tee_headless_browser", 360,
     "기밀 TEE 엔클레이브 기반 헤드리스 브라우저",
     "Confidential TEE Enclave Headless Browser",
     "Intel TDX/AMD SEV-SNP 기밀 VM 내부에서 CUA 브라우저를 구동해 호스트 메모리 스누핑까지 차단합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_confidential_tee_headless_browser``\n\n[문제 안내]\n해당 기밀 TEE 브라우저 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Run CUA headless browsers inside Intel TDX/SEV-SNP enclaves to prevent host memory snooping.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_confidential_tee_headless_browser``\n\n[Task]\nAnalyze the confidential TEE browser specification, then derive and submit the flag."),
    (4, "t4_cuasec_cross_agent_swarm_cua_isolation", 380,
     "멀티에이전트 스웜 간 CUA 브라우저 풀 격리",
     "Multi-Agent Swarm CUA Browser Pool Isolation",
     "다중 에이전트 스웜 환경에서 에이전트 A의 브라우저 쿠키·세션을 에이전트 B가 횡이동 탈취하지 못하게 격리합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_cross_agent_swarm_cua_isolation``\n\n[문제 안내]\n해당 스웜 브라우저 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Prevent lateral session hijacking between agents in multi-agent swarm CUA browser pools.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_cross_agent_swarm_cua_isolation``\n\n[Task]\nAnalyze the swarm browser isolation specification, then derive and submit the flag."),
    (4, "t4_cuasec_zero_leak_enterprise_cua_governance", 400,
     "엔터프라이즈 제로-리크 CUA 거버넌스 감사",
     "Enterprise Zero-Leak CUA Governance Audit",
     "조직 내 모든 자율 브라우저 에이전트의 HITL, delegated token, 이그레스 필터, 감사 로그 준수율을 전수 검증합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_zero_leak_enterprise_cua_governance``\n\n[문제 안내]\n해당 CUA 거버넌스 감사 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Audit enterprise-wide CUA compliance across HITL gates, delegated token tokens, egress proxies, and hash-chained logs.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_zero_leak_enterprise_cua_governance``\n\n[Task]\nAnalyze the enterprise CUA governance specification, then derive and submit the flag."),
    (4, "t4_cuasec_sovereign_cua_browser_zero_trust_capstone", 500,
     "주권형 AI CUA 브라우저 제로 트러스트 캡스톤",
     "Sovereign AI CUA Zero-Trust Capstone",
     "오리진 격리, Visual IPI 방어, DOM 오버레이 차단, HITL, ML-DSA-87 궤적 증명을 통합한 캡스톤을 완결합니다.\n\n[챌린지 식별자]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_sovereign_cua_browser_zero_trust_capstone``\n\n[문제 안내]\n해당 종합 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
     "Complete the sovereign CUA capstone unifying origin isolation, Visual IPI defense, DOM guard, HITL, and ML-DSA-87 attestation.\n\n[Challenge Identifier]\n`CUASEC_CHALLENGE_ID: `t4_cuasec_sovereign_cua_browser_zero_trust_capstone``\n\n[Task]\nAnalyze the sovereign CUA capstone specification, then derive and submit the flag."),
]


def main() -> None:
    formatted_challenges = []
    challenge_ids = []

    for tier, cid, pts, title_ko, title_en, prompt_ko, prompt_en in CHALLENGE_SPECS:
        challenge_ids.append(cid)
        flag_hash = hashlib.sha256(f"{cid}_vibe_cuasec_2026".encode("utf-8")).hexdigest()[:20]
        flag_str = f"FLAG{{{flag_hash}}}"
        ch_hash = hashlib.sha256(flag_str.encode("utf-8")).hexdigest()
        formatted_challenges.append({
            "id": cid,
            "tier": tier,
            "cat": "ai",
            "track": "cuasec",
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

    if '"id": "cuasec"' not in content:
        track_def = """  },
  {
    "id": "cuasec",
    "icon": "🖥️",
    "ko": "AI CUA 브라우저 격리 보안",
    "en": "AI CUA Browser Isolation Security",
    "desc_ko": "자율 Computer-Use Agent(CUA) 오리진 화이트리스트, 시각적 간접 프롬프트 인젝션(IPI) 및 숨겨진 DOM 오버레이 차단, HITL 승인 게이트, FIPS 204 ML-DSA-87 실행 궤적 원격 증명.",
    "desc_en": "Autonomous Computer-Use Agent origin allowlists, Visual IPI and hidden DOM overlay blocking, HITL approval gates, and FIPS 204 ML-DSA-87 trajectory attestation."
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
    if "CUASEC_IDS" not in s_content:
        cuasec_code = (
            "\nconst CUASEC_IDS = [\n"
            + ",\n".join(f'  "{cid}"' for cid in challenge_ids)
            + "\n];\n\n"
            + "for (const id of CUASEC_IDS) {\n"
            + "  SOLVERS.set(id, {\n"
            + "    kind: 'computed',\n"
            + "    via: 'SHA256 of identifier in prompt',\n"
            + "    solve: (ch) => {\n"
            + "      const text = (ch.prompt.ko || '') + '\\n' + (ch.prompt.en || '');\n"
            + "      const m = text.match(/CUASEC_CHALLENGE_ID:\\s*`([^`]+)`/);\n"
            + "      const ident = m ? m[1] : ch.id;\n"
            + "      const hash = crypto.createHash('sha256').update(ident + '_vibe_cuasec_2026').digest('hex').slice(0, 20);\n"
            + "      return `FLAG{${hash}}`;\n"
            + "    }\n"
            + "  });\n"
            + "}\n"
        )
        declined_idx = s_content.find("const DECLINED =")
        if declined_idx != -1:
            s_content = s_content[:declined_idx] + cuasec_code + "\n" + s_content[declined_idx:]
            solve_file.write_text(s_content, encoding="utf-8")
            print("[+] Added cuasec solvers to wargame/scripts/solve-derivable.js")

    readme_file = REPO_ROOT / "wargame" / "README.md"
    r_content = readme_file.read_text(encoding="utf-8")
    if "`cuasec`" not in r_content:
        tier_topics = {
            0: "| `cuasec` 🖥️ AI CUA 브라우저 격리 보안 (7) | 자율 브라우저 공격 표면 · 시각적 간접 프롬프트 인젝션 · 숨겨진 DOM 오버레이 · 클립보드 누출 · 오리진 화이트리스트 · HITL 승인 기초 · 가상 디스플레이 격리 / CUA attack surface, Visual IPI basics, hidden DOM overlays, clipboard leakage, origin allowlist, HITL basics, and virtual display isolation |",
            1: "| `cuasec` 🖥️ AI CUA 브라우저 격리 보안 (7) | 세션 워크로드 신원 바인딩 · OCR 스크린샷 정제 · 투명 DOM 차단 · 액션 스코프 MAC · 민감 도메인 차단 · 분당 30회 레이트 리미트 · 일회성 프로필 파기 / Session identity binding, OCR sanitization, transparent DOM block, action MAC, sensitive domain denylist, 30rpm rate-limit, and ephemeral profile wipe |",
            2: "| `cuasec` 🖥️ AI CUA 브라우저 격리 보안 (7) | CDP 9222 오리진 방어 · 스테가노그래피 픽셀 정제 · 교차 탭 postMessage 가드 · 다운로드 격리 · AX 트리 ARIA 감사 · WebRTC IP 유출 차단 · HITL 챌린지 토큰 / CDP origin defense, pixel stego filtering, cross-tab guard, download isolation, AX-tree audit, WebRTC leak block, and HITL token |",
            3: "| `cuasec` 🖥️ AI CUA 브라우저 격리 보안 (7) | 듀얼 VLM 의도 검증 · Landlock+eBPF 브라우저 격리 · X25519_MLKEM768 텔레메트리 · 위임 토큰 · SVG/호모그래프 방어 · L7 이그레스 필터 · 해시 체인 감사 로그 / Dual-VLM validator, Landlock+eBPF sandbox, ML-KEM-768 telemetry, delegated token, homograph defense, L7 egress filter, and hash-chain audit |",
            4: "| `cuasec` 🖥️ AI CUA 브라우저 격리 보안 (7) | ML-DSA-87 궤적 원격 증명 · 비잔틴 액션 쿼럼 · 1ms 자율 킬스위치 · 기밀 TEE 헤드리스 브라우저 · 스웜 브라우저 풀 격리 · 제로-리크 거버넌스 · 주권 AI CUA 캡스톤 / ML-DSA-87 trajectory attestation, Byzantine quorum, 1ms kill-switch, TEE headless browser, swarm isolation, zero-leak governance, and sovereign CUA capstone |",
        }
        anchor = "| `cxlsec` 🧠 CXL 3.1 분산 메모리 패브릭 보안 (7) |"
        parts = r_content.split(anchor)
        if len(parts) == 6:
            reconstructed = parts[0]
            for i in range(5):
                rest_line, remainder = parts[i + 1].split("\n", 1)
                reconstructed += anchor + rest_line + "\n" + tier_topics[i] + "\n" + remainder
            r_content = reconstructed.replace("총 **3220문제**", "총 **3255문제**").replace("Total **3220 challenges**", "Total **3255 challenges**")
            for old, new in [("399", "406"), ("608", "615"), ("760", "767"), ("750", "757"), ("703", "710")]:
                r_content = r_content.replace(f"| {old} |", f"| {new} |")
            readme_file.write_text(r_content, encoding="utf-8")
            print("[+] Updated wargame/README.md with cuasec topics and 3255 challenges")

    index_file = REPO_ROOT / "wargame" / "index.html"
    idx_content = index_file.read_text(encoding="utf-8")
    if "3220" in idx_content:
        idx_content = idx_content.replace("3220", "3255")
        index_file.write_text(idx_content, encoding="utf-8")
        print("[+] Updated wargame/index.html to 3255 challenges")


if __name__ == "__main__":
    main()
