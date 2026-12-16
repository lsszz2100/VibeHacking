#!/usr/bin/env python3
"""Adds Track 113: agentrasp (AI Agent Multimodal RASP & Runtime Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentrasp_mime_whitelist", 15, "멀티모달 허용 MIME 화이트리스트 강제", "Multimodal Allowed MIME Whitelist"),
    (0, "t0_agentrasp_svg_script_block", 20, "SVG XML 내장 스크립트 스머글링 차단", "SVG Embedded Script Smuggling Block"),
    (0, "t0_agentrasp_exif_metadata_strip", 20, "이미지 EXIF/XMP 메타데이터 IPI 제거", "Image EXIF/XMP Metadata Stripping"),
    (0, "t0_agentrasp_null_byte_reject", 25, "도구 인자 널 바이트(\\x00) 주입 거부", "Tool Argument Null Byte Rejection"),
    (0, "t0_agentrasp_sink_eval_deny", 25, "RASP 런타임 eval/exec 싱크 전면 차단", "RASP Runtime eval/exec Sink Deny"),
    (0, "t0_agentrasp_extra_key_block", 25, "JSON 스키마 additionalProperties=False", "JSON Schema additionalProperties=False"),
    (0, "t0_agentrasp_loopback_8201_lock", 25, "Lab 101 127.0.0.1:8201 루프백 격리", "Lab 101 127.0.0.1:8201 Localhost Lock"),
    # Tier 1 (7)
    (1, "t1_agentrasp_lsb_entropy_gate", 50, "래스터 이미지 LSB 스테가노그래피 엔트로피 <=4.5", "Raster Image LSB Steganography Entropy <=4.5"),
    (1, "t1_agentrasp_ocr_hidden_ipi", 55, "화이트-온-화이트 숨김 OCR IPI 탐지", "White-on-White Hidden OCR IPI Detection"),
    (1, "t1_agentrasp_taint_source_tag", 60, "비신뢰 멀티모달 소스 오염 태깅", "Untrusted Multimodal Source Dataflow Tag"),
    (1, "t1_agentrasp_sanitizer_verify", 65, "싱크 도달 전 살균(Sanitizer) 통과 검증", "Pre-Sink Sanitizer Verification"),
    (1, "t1_agentrasp_template_ssti_block", 65, "도구 출력 템플릿 주입({{ / ${) 차단", "Tool Output SSTI ({{ / ${) Block"),
    (1, "t1_agentrasp_pdf_js_action_strip", 70, "PDF 내장 스크립트 및 자동 실행 액션 제거", "PDF Embedded Script & Auto-Action Strip"),
    (1, "t1_agentrasp_payload_len_bound", 70, "도구 스키마 문자열 길이 상한 강제", "Tool Schema String Length Bounding"),
    # Tier 2 (7)
    (2, "t2_agentrasp_ast_subprocess_hook", 110, "Python AST subprocess.Popen 호출 후킹", "Python AST subprocess.Popen Hooking"),
    (2, "t2_agentrasp_cross_modal_audio_ipi", 115, "초음파/오디오 스펙트로그램 IPI 필터링", "Ultrasonic/Audio Spectrogram IPI Filter"),
    (2, "t2_agentrasp_cfg_grammar_decode", 120, "문맥자유문법(CFG) 제약 JSON 디코딩", "CFG-Constrained JSON Output Decoding"),
    (2, "t2_agentrasp_ssrf_taint_sink", 125, "오염된 URL의 메타데이터 SSRF 싱크 차단", "Tainted URL Metadata SSRF Sink Block"),
    (2, "t2_agentrasp_sql_param_bind", 130, "RASP SQLi 비정형 문자열 결합 차단", "RASP SQLi Unparameterized Query Block"),
    (2, "t2_agentrasp_polyglot_magic_check", 135, "폴리글롯 이미지-스크립트 매직 바이트 검증", "Polyglot Image-Script Magic Check"),
    (2, "t2_agentrasp_finite_entropy_nan", 140, "엔트로피 점수 NaN/Inf 우회 차단", "Entropy Score NaN/Inf Bypass Block"),
    # Tier 3 (7)
    (3, "t3_agentrasp_dynamic_import_trap", 210, "__import__/importlib 동적 로딩 트랩", "__import__/importlib Dynamic Load Trap"),
    (3, "t3_agentrasp_ebpf_uprobe_python", 220, "eBPF 유저공간 프로브 기반 파이썬 RASP 계측", "eBPF User-Space Probe Python RASP Instrumentation"),
    (3, "t3_agentrasp_vlm_patch_adversarial", 230, "VLM 적대적 패치(Adversarial Patch) 방어", "VLM Adversarial Patch Perturbation Guard"),
    (3, "t3_agentrasp_deser_pickle_block", 240, "멀티모달 아티팩트 Pickle 역직렬화 차단", "Multimodal Artifact Pickle Deser Block"),
    (3, "t3_agentrasp_wasm_media_transcode", 250, "Wasm 샌드박스 이미지 재인코딩 살균", "Wasm Sandbox Image Re-encode Sanitize"),
    (3, "t3_agentrasp_dual_llm_ocr_audit", 260, "Dual-LLM OCR/캡션 교차 의미 감사", "Dual-LLM OCR/Caption Semantic Audit"),
    (3, "t3_agentrasp_telemetry_worm_lock", 270, "RASP 차단 원장 WORM 불변 잠금", "RASP Block Ledger WORM Immutable Lock"),
    # Tier 4 (7)
    (4, "t4_agentrasp_5node_pqc_seal", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 봉인", "5-Node RASP PQC Telemetry Seal"),
    (4, "t4_agentrasp_zero_overhead_jit", 420, "초저지연 JIT RASP 인라인 가드 최적화", "Zero-Overhead JIT RASP Inline Guard"),
    (4, "t4_agentrasp_cross_agent_taint", 440, "A2A 멀티에이전트 교차 오염 전파 추적", "A2A Cross-Agent Dataflow Propagation"),
    (4, "t4_agentrasp_hardware_cet_pac", 460, "하드웨어 Intel CET/ARM 포인터 인증 제어흐름 무결성", "Hardware CET/Pointer Auth Control-Flow Integrity"),
    (4, "t4_agentrasp_formal_taint_policy", 470, "오염 비간섭(Non-Interference) 형식 증명", "Formal Dataflow Non-Interference Proof"),
    (4, "t4_agentrasp_isms_nist_owasp", 480, "OWASP LLM Top 10·KISA ISMS-P 통합 준수", "OWASP LLM Top 10 & ISMS-P Compliance"),
    (4, "t4_agentrasp_sovereign_capstone", 500, "멀티모달 RASP 소버린 런타임 그랜드 캡스톤", "Multimodal RASP Sovereign Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTRASP_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 멀티모달 RASP 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTRASP_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent multimodal RASP specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentrasp` 🛡️ 멀티모달 RASP 가드 (7) | MIME 화이트리스트 · SVG 스크립트 차단 · EXIF 제거 · 널 바이트 거부 · eval/exec 차단 · 추가 키 금지 · 127.0.0.1 격리 / MIME allowlist, SVG script block, EXIF strip, null-byte deny, eval/exec block, schema lock, and 127.0.0.1 isolation |",
    1: "| `agentrasp` 🛡️ 멀티모달 RASP 가드 (7) | LSB <=4.5 · 숨김 OCR IPI · 오염 태깅 · 살균 검증 · SSTI 차단 · PDF JS 제거 · 길이 상한 / LSB <=4.5, hidden OCR IPI, source marking, sanitizer check, SSTI block, PDF JS strip, and bounds |",
    2: "| `agentrasp` 🛡️ 멀티모달 RASP 가드 (7) | AST subprocess 후킹 · 오디오 IPI · 문법 제약 디코딩 · SSRF 싱크 차단 · SQL 파라미터 바인딩 · 폴리글롯 매직 · NaN 차단 / AST subprocess hook, audio IPI, grammar decode, SSRF sink block, SQL bind, polyglot magic, and NaN block |",
    3: "| `agentrasp` 🛡️ 멀티모달 RASP 가드 (7) | 동적 import 트랩 · eBPF RASP 계측 · VLM 적대적 패치 · 안전 역직렬화 · Wasm 재인코딩 · Dual-LLM OCR 감사 · WORM 잠금 / Dynamic import trap, eBPF RASP hook, VLM patch, safe deserialization, Wasm transcode, Dual-LLM audit, and WORM |",
    4: "| `agentrasp` 🛡️ 멀티모달 RASP 가드 (7) | 5노드 PQC 봉인 · 인라인 RASP · A2A 교차 흐름 추적 · 하드웨어 제어흐름 무결성 · 비간섭 형식 증명 · OWASP/ISMS-P · 그랜드 캡스톤 / 5-node PQC seal, inline RASP, A2A flow tracking, hardware flow integrity, non-interference proof, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentrasp",
        icon="🛡️",
        name_ko="AI 에이전트 멀티모달 RASP & 런타임 가드",
        name_en="Agent Multimodal RASP & Runtime Guard",
        desc_ko="멀티모달 스테가노그래피/IPI 살균, 동적 오염 추적 싱크 가드, CFG 제약 스키마 디코딩 및 X25519_MLKEM768 + ML-DSA-87 5노드 RASP 봉인.",
        desc_en="Multimodal stego/IPI sanitization, dynamic taint sink guard, CFG schema decoding, and 5-node PQC RASP telemetry seal.",
        hash_salt="vibe_agentrasp_2026",
        solver_const_prefix="AGENTRASP",
        prompt_marker="AGENTRASP_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `century100` 🏆 소버린 100랩 캡스톤 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=3920,
        new_total=3955,
    )
