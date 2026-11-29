"""
labs/tests/test_soc_arena.py — 실시간 SOC 블루팀 방어 아레나(vhack soc) 단위 테스트
"""

import pytest

from tools.soc_arena import SOC_SCENARIOS, evaluate_soc_rule, validate_soc_scenario


def test_soc_sample_rules_achieve_perfect_f1():
    """모든 SOC 시나리오의 모범 탐지 룰이 TP 100%, FP 0, F1 100%를 달성하는지 검증."""
    assert len(SOC_SCENARIOS) >= 4
    for sid, sc in SOC_SCENARIOS.items():
        assert validate_soc_scenario(sid) == sc
        res = evaluate_soc_rule(sid, sc.sample_rule)
        assert res["status"] == "PERFECT"
        assert res["metrics"]["fp"] == 0
        assert res["metrics"]["fn"] == 0
        assert res["metrics"]["f1_score"] == 100.0


def test_soc_overbroad_rule_penalized_for_fp():
    """너무 광범위한 룰은 False Positive로 인해 점수가 하락하는지 검증."""
    res = evaluate_soc_rule("sqli-webshell-chain", "payload~=/select/i")
    assert res["metrics"]["fp"] >= 1
    assert res["metrics"]["precision"] < 100.0


def test_soc_compound_and_rule():
    """AND 복합 조건 룰 평가 검증."""
    res = evaluate_soc_rule("c2-dns-beacon", "action=DNS_TXT AND payload~=/c2-relay/i")
    assert res["status"] == "PERFECT"
    assert res["metrics"]["tp"] == 2
    assert res["metrics"]["fp"] == 0


def test_soc_invalid_rule_rejected():
    """잘못된 필드명이나 정규식 문법 오류 시 ValueError 발생 검증."""
    with pytest.raises(ValueError):
        evaluate_soc_rule("sqli-webshell-chain", "unknown_field=abc")
    with pytest.raises(ValueError):
        evaluate_soc_rule("sqli-webshell-chain", "payload~=/[unclosed/")
