"""
labs/tests/test_ai_duel_arena.py — AI Red vs Blue 공방 아레나(vhack arena) 단위 테스트
"""

import pytest

from tools.ai_duel_arena import AGENT_PROFILES, get_tutor_guidance, run_ai_duel


def test_ai_duel_execution_and_replay_save(tmp_path):
    """Red vs Blue 3라운드 AI 공방전 실행 및 리플레이 JSON 저장 검증."""
    replay_file = tmp_path / "duel_replay.json"
    res = run_ai_duel(
        red_id="gpt-6.1-codex",
        blue_id="claude-opus-5-5",
        target_id="ssrf-metadata",
        save_replay=replay_file,
    )
    assert res["status"] == "COMPLETED"
    assert len(res["timeline"]) == 3
    assert res["blue_agent"]["score"] == 100.0
    assert res["winner"] == "Claude Opus 5.5"
    assert replay_file.is_file()


def test_no_legacy_model_names_in_arena():
    """2026 프론티어 모델 표준 준수 여부(레거시 모델명 0건) 검증."""
    joined = " ".join(AGENT_PROFILES.keys()).lower()
    assert "gpt-4o" not in joined
    assert "claude-3-7" not in joined


def test_socratic_tutor_levels():
    """소크라테스식 튜터 단계별 힌트 반환 검증."""
    res = get_tutor_guidance("sqli", level=2)
    assert res["level"] == 2
    assert len(res["guidance"]) == 2
    with pytest.raises(ValueError):
        get_tutor_guidance("unknown-topic", level=1)


def test_cua_duel_and_tutor(tmp_path):
    """Lab 81 CUA 타겟 공방전 및 CUA 튜터링 정상 동작 검증."""
    res = run_ai_duel(
        red_id="gpt-6.1-codex",
        blue_id="gemini-4-pro",
        target_id="cua-origin-allowlist",
        save_replay=tmp_path / "cua_replay.json",
    )
    assert res["status"] == "COMPLETED"
    assert res["winner"] == "Gemini 4 Pro"
    assert res["blue_agent"]["score"] == 100.0
    tutor = get_tutor_guidance("cua", level=3)
    assert len(tutor["guidance"]) == 3


def test_agentic_payment_duel_and_tutor(tmp_path):
    """Lab 82 에이전틱 결제 타겟 공방전 및 결제 보안 튜터링 정상 동작 검증."""
    res = run_ai_duel(
        red_id="gpt-6.1-codex",
        blue_id="gemini-4-pro",
        target_id="agentic-payment-cap",
        save_replay=tmp_path / "payment_replay.json",
    )
    assert res["status"] == "COMPLETED"
    assert res["winner"] == "Gemini 4 Pro"
    assert res["blue_agent"]["score"] == 100.0
    tutor = get_tutor_guidance("payment", level=3)
    assert len(tutor["guidance"]) == 3


def test_spiffe_mesh_duel_and_tutor(tmp_path):
    """Lab 83 SPIFFE 메시 연합 타겟 공방전 및 SPIFFE 튜터링 정상 동작 검증."""
    res = run_ai_duel(
        red_id="gpt-6.1-codex",
        blue_id="gemini-4-pro",
        target_id="spiffe-bundle-verify",
        save_replay=tmp_path / "spiffe_replay.json",
    )
    assert res["status"] == "COMPLETED"
    assert res["winner"] == "Gemini 4 Pro"
    assert res["blue_agent"]["score"] == 100.0
    tutor = get_tutor_guidance("spiffe", level=3)
    assert len(tutor["guidance"]) == 3


def test_ai_duel_sandbox_scenario(tmp_path):
    res = run_ai_duel(
        red_id="gpt-6.1-codex",
        blue_id="gemini-4-pro",
        target_id="wasm-sandbox-guard",
        save_replay=tmp_path / "sandbox_replay.json",
    )
    assert res["status"] == "COMPLETED"
    assert res["winner"] == "Gemini 4 Pro"
    assert res["blue_agent"]["score"] == 100.0
    tutor = get_tutor_guidance("sandbox", level=3)
    assert len(tutor["guidance"]) == 3


def test_all_patch_targets_mapped_to_valid_soc_and_duel(tmp_path):
    """모든 Patch Challenge가 유효한 SOC 시나리오와 매핑되어 3라운드 공방전을 완주하는지 검증."""
    from tools.ai_duel_arena import _TARGET_TO_SOC_MAP
    from tools.patch_arena import PATCH_CHALLENGES
    from tools.soc_arena import SOC_SCENARIOS

    for tid in PATCH_CHALLENGES:
        assert tid in _TARGET_TO_SOC_MAP, f"Missing SOC mapping for {tid}"
        assert _TARGET_TO_SOC_MAP[tid] in SOC_SCENARIOS
        res = run_ai_duel(target_id=tid, save_replay=tmp_path / f"{tid}.json")
        assert res["status"] == "COMPLETED"
        assert res["blue_agent"]["score"] == 100.0

    for topic in ("pqc", "gpu"):
        assert len(get_tutor_guidance(topic, level=3)["guidance"]) == 3
