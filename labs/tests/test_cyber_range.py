"""
labs/tests/test_cyber_range.py — 다중 홉 기업망 침투 레인지(vhack range) 단위 테스트
"""

import json
import pytest

from tools.cyber_range import (
    RANGE_SCENARIOS,
    derive_hop_flag,
    generate_compose_manifest,
    render_compose_yaml,
    render_topology_ascii,
    simulate_range,
    submit_hop_flag,
    validate_range_id,
)


def test_range_scenarios_integrity():
    """모든 레인지 시나리오가 4개 이상의 다중 홉과 유효한 랩 참조를 가지는지 검증."""
    assert len(RANGE_SCENARIOS) >= 4
    for rid, sc in RANGE_SCENARIOS.items():
        assert validate_range_id(rid) == sc
        assert len(sc.hops) >= 4
        assert sc.jumpbox_port >= 18000
        for idx, hop in enumerate(sc.hops, start=1):
            assert hop.hop == idx
            if idx == 1:
                assert hop.exposed_port == sc.jumpbox_port
            else:
                assert hop.exposed_port is None


def test_compose_loopback_and_internal_isolation():
    """생성된 Compose 매니페스트가 127.0.0.1 바인딩과 internal: true 격리를 강제하는지 검증."""
    for rid in RANGE_SCENARIOS:
        manifest = generate_compose_manifest(rid)
        yaml_text = render_compose_yaml(manifest)
        assert "0.0.0.0" not in yaml_text
        assert "127.0.0.1:" in yaml_text
        assert "internal: true" in yaml_text
        assert "no-new-privileges:true" in yaml_text

        # 오직 1개(DMZ) 서비스만 포트를 노출하고 나머지는 내부 전용이어야 함
        exposed_services = [s for s in manifest["services"].values() if "ports" in s]
        assert len(exposed_services) == 1
        assert exposed_services[0]["ports"][0].startswith("127.0.0.1:")


def test_pivot_chain_flag_submission(tmp_path):
    """선행 홉 돌파 없이 다음 홉 제출 시 LOCKED 차단 및 순차 돌파 시 COMPLETED 검증."""
    prog = tmp_path / "range_progress.json"
    rid = "corp-ad-breach"

    # Hop 1 미완료 상태에서 Hop 2 제출 시 LOCKED
    f2 = derive_hop_flag(rid, 2)
    locked = submit_hop_flag(rid, 2, f2, progress_file=prog)
    assert locked["status"] == "LOCKED"
    assert locked["valid"] is False

    # 잘못된 플래그 거부
    bad = submit_hop_flag(rid, 1, "VHACK{WRONG}", progress_file=prog)
    assert bad["status"] == "INVALID"
    assert bad["valid"] is False

    # 순차 돌파
    for hop in range(1, 5):
        res = submit_hop_flag(rid, hop, derive_hop_flag(rid, hop), progress_file=prog)
        assert res["valid"] is True
        if hop < 4:
            assert res["status"] == "SOLVED"
        else:
            assert res["status"] == "COMPLETED"


def test_simulate_and_topology_rendering():
    """시뮬레이션 및 ASCII 토폴로지 렌더링 정상 동작 검증."""
    sim = simulate_range("ai-supply-chain")
    assert sim["status"] == "SIMULATED"
    assert sim["total_hops"] == 4
    assert all(st["lab_present"] for st in sim["steps"])

    topo = render_topology_ascii("telco-6g-pqc")
    assert "127.0.0.1:18004" in topo
    assert "oran-near-rt-ric" in topo


def test_invalid_range_id_rejected():
    """경로 조작 또는 미등록 레인지 ID 차단 검증."""
    with pytest.raises(ValueError):
        validate_range_id("../etc/passwd")
    with pytest.raises(ValueError):
        validate_range_id("unknown-range")
