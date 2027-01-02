#!/usr/bin/env python3
"""Tests for VibeHacking Terminal Native Wargame Client (wargame/cli.py)."""

import os
import sys
import tempfile
import hashlib
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from wargame.cli import (
    load_wargame_db,
    verify_flag,
    submit_flag_cli,
    search_challenges,
    load_user_progress,
    save_user_progress,
    PROGRESS_FILE
)


def test_load_wargame_db():
    tiers, tracks, challenges = load_wargame_db()
    assert len(tiers) == 5
    assert len(tracks) == 134
    assert len(challenges) == 4690
    assert any(t["id"] == "agentclip" for t in tracks)
    assert any(t["id"] == "agentsecret" for t in tracks)
    assert any(t["id"] == "agentrtc" for t in tracks)
    assert any(t["id"] == "agentlsp" for t in tracks)
    assert any(t["id"] == "agentllmrt" for t in tracks)
    assert any(t["id"] == "agentgui" for t in tracks)
    assert any(t["id"] == "agentecho" for t in tracks)
    assert any(t["id"] == "agentcron" for t in tracks)
    assert any(t["id"] == "agentcicd" for t in tracks)
    assert any(t["id"] == "agentrt" for t in tracks)
    assert any(t["id"] == "agentdrift" for t in tracks)
    assert any(t["id"] == "agentdom" for t in tracks)
    assert any(t["id"] == "agentcodesbx" for t in tracks)
    assert any(t["id"] == "agentmcprp" for t in tracks)
    assert any(t["id"] == "agentvoice" for t in tracks)
    assert any(t["id"] == "agentlora" for t in tracks)
    assert any(t["id"] == "agentkvcache" for t in tracks)
    assert any(t["id"] == "agentfw" for t in tracks)
    assert any(t["id"] == "century100" for t in tracks)
    assert any(t["id"] == "agentmcpgw" for t in tracks)
    assert any(t["id"] == "agentrasp" for t in tracks)
    assert any(t["id"] == "agentpolicy" for t in tracks)
    assert any(t["id"] == "agenttee" for t in tracks)
    assert any(t["id"] == "agentheal" for t in tracks)
    assert any(t["id"] == "agenta2a" for t in tracks)
    assert any(t["id"] == "agentzk" for t in tracks)
    assert any(t["id"] == "agentbft" for t in tracks)
    assert any(t["id"] == "agentaudit" for t in tracks)
    assert any(t["id"] == "agentsig" for t in tracks)
    assert any(t["id"] == "agentdeleg" for t in tracks)
    assert any(t["id"] == "agentmemfw" for t in tracks)
    assert any(t["id"] == "agentos" for t in tracks)
    assert any(t["id"] == "spiffemesh" for t in tracks)
    assert any(t["id"] == "cxlsec" for t in tracks)
    assert any(t["id"] == "oransec" for t in tracks)
    assert any(t["id"] == "fedsec" for t in tracks)
    assert any(t["id"] == "satcomqkd" for t in tracks)
    assert any(t["id"] == "neuromorphicsnn" for t in tracks)
    assert any(t["id"] == "photonicpuf" for t in tracks)
    assert any(t["id"] == "quantumnn" for t in tracks)
    assert any(t["id"] == "qkdmesh" for t in tracks)
    assert any(t["id"] == "agentmem" for t in tracks)
    assert any(t["id"] == "gpusec" for t in tracks)
    assert any(t["id"] == "kernelzero" for t in tracks)
    assert any(t["id"] == "weightsec" for t in tracks)
    assert any(t["id"] == "swarmsentry" for t in tracks)
    assert any(t["id"] == "teeai" for t in tracks)
    assert any(t["id"] == "aisbox" for t in tracks)
    assert any(t["id"] == "aimcp" for t in tracks)
    assert any(t["id"] == "autosec" for t in tracks)
    assert any(t["id"] == "lsmsec" for t in tracks)
    assert any(t["id"] == "pqctls" for t in tracks)
    assert any(t["id"] == "ztnaapi" for t in tracks)
    assert any(t["id"] == "quantumcrypt" for t in tracks)
    assert any(t["id"] == "teeconfidential" for t in tracks)
    assert any(t["id"] == "hypervisor" for t in tracks)
    assert any(t["id"] == "antire" for t in tracks)
    assert any(t["id"] == "ebpfsec" for t in tracks)
    assert any(t["id"] == "pqcmigrate" for t in tracks)
    assert any(t["id"] == "agentcodesbx" for t in tracks)
    assert any(t["id"] == "adgraph" for t in tracks)
    assert any(t["id"] == "carcan" for t in tracks)
    assert any(t["id"] == "apisec" for t in tracks)
    assert any(t["id"] == "sochunt" for t in tracks)
    assert any(t["id"] == "fuzzing" for t in tracks)
    assert any(t["id"] == "airedteam" for t in tracks)
    assert any(t["id"] == "wifisec" for t in tracks)
    assert any(t["id"] == "netinfra" for t in tracks)
    assert any(t["id"] == "adcs" for t in tracks)
    assert any(t["id"] == "oauth" for t in tracks)
    assert any(t["id"] == "bgp" for t in tracks)
    assert any(t["id"] == "kisa" for t in tracks)
    assert any(t["id"] == "osintrecon" for t in tracks)
    assert any(t["id"] == "cloudiam" for t in tracks)
    assert any(t["id"] == "blehack" for t in tracks)
    assert any(t["id"] == "edrbypass" for t in tracks)
    assert any(t["id"] == "cryptanalysis" for t in tracks)
    assert any(t["id"] == "dfir" for t in tracks)
    assert any(t["id"] == "sbom" for t in tracks)
    assert any(t["id"] == "serverless" for t in tracks)
    assert any(t["id"] == "cloudir" for t in tracks)
    assert any(t["id"] == "extsec" for t in tracks)
    assert any(t["id"] == "pqc" for t in tracks)
    assert any(t["id"] == "linuxhard" for t in tracks)
    assert any(t["id"] == "agentmcp" for t in tracks)
    assert any(t["id"] == "sansdfir" for t in tracks)
    assert any(t["id"] == "ebpfruntime" for t in tracks)
    assert any(t["id"] == "c2tunnel" for t in tracks)


def test_verify_flag_logic():
    _, _, challenges = load_wargame_db()
    # Test carcan first challenge
    ch = next(c for c in challenges if c["id"] == "t0_carcan_can_bus_arbitration_id")
    
    # Calculate correct flag
    ident = "carcan_can_bus_arbitration_id_v1"
    h20 = hashlib.sha256(ident.encode("utf-8")).hexdigest()[:20]
    correct_flag = f"FLAG{{{h20}}}"

    assert verify_flag(ch, correct_flag) is True
    assert verify_flag(ch, "FLAG{wrong_flag}") is False

    # Test apisec first challenge
    ch_api = next(c for c in challenges if c["id"] == "t0_apisec_rest_methods")
    ident_api = "apisec_rest_methods_v1"
    h20_api = hashlib.sha256(ident_api.encode("utf-8")).hexdigest()[:20]
    flag_api = f"FLAG{{{h20_api}}}"
    assert verify_flag(ch_api, flag_api) is True

    # Test sochunt first challenge
    ch_soc = next(c for c in challenges if c["id"] == "t0_sochunt_soc_tiers")
    ident_soc = "sochunt_soc_tiers_v1"
    h20_soc = hashlib.sha256(ident_soc.encode("utf-8")).hexdigest()[:20]
    # Test adcs first challenge
    ch_adcs = next(c for c in challenges if c["id"] == "t0_adcs_pki_architecture")
    ident_adcs = "adcs_pki_architecture_v1"
    h20_adcs = hashlib.sha256(ident_adcs.encode("utf-8")).hexdigest()[:20]
    flag_adcs = f"FLAG{{{h20_adcs}}}"
    assert verify_flag(ch_adcs, flag_adcs) is True

    # Test blehack first challenge
    ch_ble = next(c for c in challenges if c["id"] == "t0_blehack_gatt_architecture")
    ident_ble = "blehack_gatt_architecture_profile_v1"
    h20_ble = hashlib.sha256(ident_ble.encode("utf-8")).hexdigest()[:20]
    flag_ble = f"FLAG{{{h20_ble}}}"
    assert verify_flag(ch_ble, flag_ble) is True

    # Test sbom first challenge
    ch_sbom = next(c for c in challenges if c["id"] == "t0_sbom_ecosystem_manifest_basics")
    ident_sbom = "sbom_ecosystem_manifest_basics_v1"
    h20_sbom = hashlib.sha256(ident_sbom.encode("utf-8")).hexdigest()[:20]
    flag_sbom = f"FLAG{{{h20_sbom}}}"
    assert verify_flag(ch_sbom, flag_sbom) is True

    # Test sansdfir first challenge
    ch_dfir = next(c for c in challenges if c["id"] == "t0_sansdfir_fundamentals_evidence_of_execution")
    ident_dfir = "sansdfir_fundamentals_evidence_of_execution_v1"
    h20_dfir = hashlib.sha256(ident_dfir.encode("utf-8")).hexdigest()[:20]
    flag_dfir = f"FLAG{{{h20_dfir}}}"
    assert verify_flag(ch_dfir, flag_dfir) is True

    assert verify_flag(ch, "") is False


def test_submit_flag_cli(monkeypatch, tmp_path):
    # Mock progress file
    mock_progress_file = tmp_path / "mock_progress.json"
    import wargame.cli
    monkeypatch.setattr(wargame.cli, "PROGRESS_FILE", mock_progress_file)

    # 1. Non-existent challenge
    ok, msg = submit_flag_cli("non_existent_chal", "FLAG{xyz}")
    assert ok is False
    assert "찾을 수 없습니다" in msg

    # 2. Correct submission
    ident = "carcan_can_bus_arbitration_id_v1"
    h20 = hashlib.sha256(ident.encode("utf-8")).hexdigest()[:20]
    correct_flag = f"FLAG{{{h20}}}"

    ok, msg = submit_flag_cli("t0_carcan_can_bus_arbitration_id", correct_flag)
    assert ok is True
    assert "정답입니다" in msg

    # 3. Already solved
    ok2, msg2 = submit_flag_cli("t0_carcan_can_bus_arbitration_id", correct_flag)
    assert ok2 is True
    assert "이미 해결한 문제" in msg2

    # Verify progress written
    prog = load_user_progress()
    assert "t0_carcan_can_bus_arbitration_id" in prog["solved"]
    assert prog["total_score"] > 0


def test_search_challenges(capsys):
    search_challenges("arbitration")
    out = capsys.readouterr().out
    assert "검색 결과" in out
    assert "carcan" in out.lower() or "arbitration" in out.lower()
