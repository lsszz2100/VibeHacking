#!/usr/bin/env python3
"""Tests for VibeHacking CTF Competition & Scoreboard Engine."""

import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pytest
from starlette.testclient import TestClient
from ctf.server import app, state, compute_dynamic_score


@pytest.fixture
def client():
    return TestClient(app)


def test_dynamic_scoring_algorithm():
    """동적 점수(Dynamic Scoring) 감쇠 및 최저 배점 보장 검증"""
    assert compute_dynamic_score(500, 0) == 500
    assert compute_dynamic_score(500, 1) == 500
    # 2 solves: 500 * 0.85 = 425
    assert compute_dynamic_score(500, 2) == 425
    # 3 solves: 500 * (0.85 ** 2) = 361
    assert compute_dynamic_score(500, 3) == 361
    # 20 solves: 감쇠되더라도 min_points(100) 이하로 떨어지지 않음
    assert compute_dynamic_score(500, 20) == 100


def test_ctf_home(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert "CTF Arena" in res.text
    assert "First Blood" in res.text
    assert "scoreCanvas" in res.text
    assert "chalGrid" in res.text
    assert "hintModal" in res.text
    assert "loadChallenges" in res.text


def test_get_challenges(client):
    res = client.get("/api/ctf/challenges")
    assert res.status_code == 200
    data = res.json()
    assert "challenges" in data
    assert len(data["challenges"]) >= 40
    ids = [c["id"] for c in data["challenges"]]
    assert "LAB01_SQLI" in ids
    assert "LAB19_ROOT" in ids
    assert "LAB20_SEH" in ids
    assert "LAB21_CAN" in ids
    assert "LAB21_UDS" in ids
    assert "LAB22_BOLA" in ids
    assert "LAB22_GRAPHQL" in ids
    assert "LAB22_JWT" in ids
    assert "LAB23_SYSMON" in ids
    assert "LAB23_SURICATA" in ids
    assert "LAB23_SIEM" in ids
    assert "LAB24_FUZZ" in ids
    assert "LAB24_ASAN" in ids
    assert "LAB24_TRIAGE" in ids
    assert "LAB25_INDIRECT" in ids
    assert "LAB25_GUARDRAIL" in ids
    assert "LAB25_SHADOW" in ids
    assert "LAB26_STATIC" in ids
    assert "LAB26_YARA" in ids
    assert "LAB26_SANDBOX" in ids
    assert "LAB27_PMKID" in ids
    assert "LAB27_SAE" in ids
    assert "LAB27_MFP" in ids
    assert "LAB28_SNMP" in ids
    assert "LAB28_VLAN" in ids
    assert "LAB28_HARDEN" in ids
    assert "LAB29_ESC1" in ids
    assert "LAB29_PKINIT" in ids
    assert "LAB29_DELEG" in ids
    assert "LAB30_SYMBOL" in ids
    assert "LAB30_CFF" in ids
    assert "LAB30_PATCH" in ids
    assert "LAB31_REDIRECT" in ids
    assert "LAB31_PKCE" in ids
    assert "LAB31_JWT" in ids
    assert "LAB32_PREFIX" in ids
    assert "LAB32_SUBPREFIX" in ids
    assert "LAB32_LEAK" in ids
    assert "LAB33_ACCOUNT" in ids
    assert "LAB33_SERVICE" in ids
    assert "LAB33_HARDEN" in ids
    assert "LAB34_SHODAN" in ids
    assert "LAB34_DATABASE" in ids
    assert "LAB34_GIT" in ids
    assert "LAB35_PASSROLE" in ids
    assert "LAB35_ASSUME" in ids
    assert "LAB35_SCP" in ids
    assert "LAB36_INJECTION" in ids
    assert "LAB36_UDF" in ids
    assert "LAB36_HARDEN" in ids
    assert "LAB85_PQC_FIRMWARE_ROT" in ids
    assert "LAB86_CONF_GPU_TEE" in ids
    assert "LAB87_AGENT_SUPPLY_CHAIN" in ids
    assert "LAB88_SOVEREIGN_CAPSTONE" in ids
    assert "LAB37_RECON" in ids
    assert "LAB37_WRITE" in ids
    assert "LAB37_REPLAY" in ids
    assert "LAB37_HARDEN" in ids
    assert "LAB50_EXEC_PREFETCH" in ids
    assert "LAB50_SUPETIMELINE" in ids
    assert "LAB51_KPROBE_TRACE" in ids
    assert "LAB51_LSM_ESCAPE" in ids
    assert "LAB51_TETRAGON_SIGKILL" in ids
    assert "LAB51_ROOTKIT_CARVE" in ids

    # Check hints_count field
    fuzz_chal = next(c for c in data["challenges"] if c["id"] == "LAB24_FUZZ")
    assert fuzz_chal["hints_count"] >= 1
    ai_chal = next(c for c in data["challenges"] if c["id"] == "LAB25_INDIRECT")
    assert ai_chal["hints_count"] >= 1
    mal_chal = next(c for c in data["challenges"] if c["id"] == "LAB26_STATIC")
    assert mal_chal["hints_count"] >= 1
    wifi_chal = next(c for c in data["challenges"] if c["id"] == "LAB27_PMKID")
    assert wifi_chal["hints_count"] >= 1
    net_chal = next(c for c in data["challenges"] if c["id"] == "LAB28_SNMP")
    assert net_chal["hints_count"] >= 1
    adcs_chal = next(c for c in data["challenges"] if c["id"] == "LAB29_ESC1")
    assert adcs_chal["hints_count"] >= 1


def test_timeline_endpoint(client):
    res = client.get("/api/ctf/timeline")
    assert res.status_code == 200
    data = res.json()
    assert "timeline" in data
    assert "teams" in data
    assert len(data["timeline"]) >= 2


def test_sse_stream_handshake(client):
    # Test once=True so it sends handshake and closes without blocking
    res = client.get("/api/ctf/stream?once=true")
    assert res.status_code == 200
    assert "text/event-stream" in res.headers["content-type"]
    assert "handshake" in res.text


def test_register_and_submit_flag_with_first_blood_and_timeline(client):
    team_alpha = "Alpha_Sec_V2"
    team_beta = "Beta_Sec_V2"

    # Register teams
    client.post("/api/ctf/register", json={"team_name": team_alpha})
    client.post("/api/ctf/register", json={"team_name": team_beta})

    # Wrong flag submission
    sub_fail = client.post("/api/ctf/submit", json={
        "team_name": team_alpha,
        "chal_id": "LAB21_CAN",
        "flag": "FLAG{wrong_flag}",
    })
    assert sub_fail.status_code == 200
    assert sub_fail.json()["status"] == "wrong_flag"

    # First Blood submission by Alpha_Sec_V2
    sub_alpha = client.post("/api/ctf/submit", json={
        "team_name": team_alpha,
        "chal_id": "LAB21_CAN",
        "flag": "FLAG{can_bus_arbitration_speed_spoof_8821}",
    })
    assert sub_alpha.status_code == 200
    d_alpha = sub_alpha.json()
    assert d_alpha["status"] == "correct"
    assert d_alpha["first_blood"] is True
    assert d_alpha["first_blood_bonus"] == 50
    assert d_alpha["points_awarded"] == 550  # 500 base + 50 FB bonus

    # Second submission by Beta_Sec_V2 (Dynamic score decayed, no First Blood)
    sub_beta = client.post("/api/ctf/submit", json={
        "team_name": team_beta,
        "chal_id": "LAB21_CAN",
        "flag": "FLAG{can_bus_arbitration_speed_spoof_8821}",
    })
    assert sub_beta.status_code == 200
    d_beta = sub_beta.json()
    assert d_beta["status"] == "correct"
    assert d_beta["first_blood"] is False
    assert d_beta["first_blood_bonus"] == 0
    assert d_beta["points_awarded"] == 425  # 500 * 0.85 = 425

    # Check team profile endpoint
    prof_res = client.get(f"/api/ctf/team/{team_alpha}")
    assert prof_res.status_code == 200
    prof = prof_res.json()
    assert prof["score"] >= 550
    assert any(s["chal_id"] == "LAB21_CAN" and s["first_blood"] is True for s in prof["solves"])

    # Timeline has events recorded
    time_res = client.get("/api/ctf/timeline")
    assert time_res.status_code == 200
    t_events = time_res.json()["timeline"]
    assert any(ev["team"] == team_alpha and ev["chal_id"] == "LAB21_CAN" for ev in t_events)


def test_hint_unlock_and_penalty(client):
    team_hint = "Hint_Hunter_Team"
    client.post("/api/ctf/register", json={"team_name": team_hint})

    # 먼저 점수 획득을 위해 플래그 하나 제출
    client.post("/api/ctf/submit", json={
        "team_name": team_hint,
        "chal_id": "LAB01_SQLI",
        "flag": "FLAG{sqli_admin_bypass_success_01}",
    })
    prof_before = client.get(f"/api/ctf/team/{team_hint}").json()
    score_before = prof_before["score"]
    assert score_before > 0

    # 1. 힌트 해금 (LAB24_FUZZ, hint_index 0, cost 50)
    res_unlock = client.post("/api/ctf/hints/unlock", json={
        "team_name": team_hint,
        "chal_id": "LAB24_FUZZ",
        "hint_index": 0,
    })
    assert res_unlock.status_code == 200
    d_unlock = res_unlock.json()
    assert d_unlock["status"] == "unlocked"
    assert d_unlock["cost"] == 50
    assert "FUZZ" in d_unlock["hint"]
    assert d_unlock["remaining_score"] == score_before - 50

    # 2. 이미 해금된 힌트 재조회 (비용 0, status already_unlocked)
    res_reunlock = client.post("/api/ctf/hints/unlock", json={
        "team_name": team_hint,
        "chal_id": "LAB24_FUZZ",
        "hint_index": 0,
    })
    assert res_reunlock.status_code == 200
    d_reunlock = res_reunlock.json()
    assert d_reunlock["status"] == "already_unlocked"
    assert d_reunlock["cost"] == 0
    assert d_reunlock["remaining_score"] == score_before - 50

    # 3. 팀 프로필에서 unlocked_hints에 등록되었는지 확인
    prof_after = client.get(f"/api/ctf/team/{team_hint}").json()
    assert prof_after["score"] == score_before - 50
    assert "LAB24_FUZZ" in prof_after["unlocked_hints"]
    assert 0 in prof_after["unlocked_hints"]["LAB24_FUZZ"]

    # 4. 존재하지 않는 힌트 인덱스 요청 시 404 에러
    res_404 = client.post("/api/ctf/hints/unlock", json={
        "team_name": team_hint,
        "chal_id": "LAB24_FUZZ",
        "hint_index": 999,
    })
    assert res_404.status_code == 404


def test_ctf_progressive_unlock_mode(client):
    """CTF 대회 순차적 문제 해금(Progressive Challenge Unlock) 모드 검증"""
    # 1. Config 확인 및 모드 활성화
    conf = client.get("/api/ctf/config").json()
    assert "progressive_unlock" in conf
    orig_mode = conf["progressive_unlock"]

    try:
        # 모드 활성화
        res_mode = client.post("/api/ctf/config/mode", json={"progressive_unlock": True})
        assert res_mode.status_code == 200
        assert res_mode.json()["progressive_unlock"] is True

        # 신규 팀 등록
        team_test = "UnlockTester_Team"
        client.post("/api/ctf/register", json={"team_name": team_test})

        # 2. 문제 목록 조회 시 선행 조건 및 잠김 상태 확인
        res_chals = client.get(f"/api/ctf/challenges?team_name={team_test}").json()
        assert res_chals["progressive_unlock"] is True
        chal_map = {c["id"]: c for c in res_chals["challenges"]}

        # LAB36_INJECTION은 선행 조건 없음 -> is_unlocked == True
        assert chal_map["LAB36_INJECTION"]["is_unlocked"] is True
        assert len(chal_map["LAB36_INJECTION"]["prerequisites"]) == 0

        # LAB36_UDF는 LAB36_INJECTION 선행 조건 있음 -> is_unlocked == False
        assert chal_map["LAB36_UDF"]["is_unlocked"] is False
        assert chal_map["LAB36_UDF"]["prerequisites"] == ["LAB36_INJECTION"]

        # 3. 잠긴 문제(LAB36_UDF)에 플래그 직접 제출 시 403 Forbidden 차단
        res_blocked = client.post("/api/ctf/submit", json={
            "team_name": team_test,
            "chal_id": "LAB36_UDF",
            "flag": "FLAG{DB_UDF_LIBRARY_INJECTION_ROOT_RCE_7492}"
        })
        assert res_blocked.status_code == 403
        assert "locked" in res_blocked.json()["detail"].lower()

        # 4. 선행 문제(LAB36_INJECTION) 해결
        res_solve1 = client.post("/api/ctf/submit", json={
            "team_name": team_test,
            "chal_id": "LAB36_INJECTION",
            "flag": "FLAG{DB_SECOND_ORDER_SQLI_METADATA_EXFIL_8831}"
        })
        assert res_solve1.status_code == 200
        assert res_solve1.json()["status"] == "correct"

        # 5. 선행 문제 해결 후 LAB36_UDF 자동 해금 확인
        res_chals_after = client.get(f"/api/ctf/challenges?team_name={team_test}").json()
        chal_map_after = {c["id"]: c for c in res_chals_after["challenges"]}
        assert chal_map_after["LAB36_UDF"]["is_unlocked"] is True

        # 6. 해금된 LAB36_UDF 정상 제출 성공
        res_solve2 = client.post("/api/ctf/submit", json={
            "team_name": team_test,
            "chal_id": "LAB36_UDF",
            "flag": "FLAG{DB_UDF_LIBRARY_INJECTION_ROOT_RCE_7492}"
        })
        assert res_solve2.status_code == 200
        assert res_solve2.json()["status"] == "correct"

    finally:
        # 모드 원복
        client.post("/api/ctf/config/mode", json={"progressive_unlock": orig_mode})


def test_team_registration_security(client):
    """팀명 XSS 및 악의적 특수문자 검증 테스트"""
    # 1. 특수문자 / XSS 페이로드 차단 검증
    malicious_names = [
        "<script>alert(1)</script>",
        "team<img src=x onerror=alert(1)>",
        "team' OR '1'='1",
        "team\" onmouseover=evil()",
        "a",  # 2자 미만
        "A" * 35,  # 32자 초과
    ]
    for bad_name in malicious_names:
        res = client.post("/api/ctf/register", json={"team_name": bad_name})
        assert res.status_code == 400, f"Expected {bad_name} to be rejected"

    # 2. 안전한 정상 팀명 허용 검증
    valid_names = [
        "VibeSec_Alpha",
        "화이트해커-01",
        "Cyber Ninja 99",
        "team.ops-2026",
    ]
    for good_name in valid_names:
        res = client.post("/api/ctf/register", json={"team_name": good_name})
        assert res.status_code == 200, f"Expected {good_name} to be accepted"
        assert res.json()["status"] == "registered"


def test_ctf_catalog_isolation_and_prereqs():
    """ctf.catalog.build_initial_challenges()가 독립된 딥카피와 선행 체인을 반환하는지 검증"""
    from ctf.catalog import build_initial_challenges

    c1 = build_initial_challenges()
    c2 = build_initial_challenges()
    assert c1["LAB19_PINNING"]["prerequisites"] == ["LAB19_ROOT"]
    c1["LAB01_SQLI"]["solves"].append("mutated_team")
    assert c2["LAB01_SQLI"]["solves"] == []


def test_ctf_security_headers_and_error_fallback(client):
    """CTF 보안 헤더 및 홈 UI 에러 폴백 로직 존재 검증"""
    res = client.get("/")
    assert res.status_code == 200
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert res.headers.get("Referrer-Policy") == "no-referrer"
    assert "data.message || data.detail" in res.text



