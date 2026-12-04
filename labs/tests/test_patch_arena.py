"""
labs/tests/test_patch_arena.py — 라이브 코드 패치 아레나(vhack patch) 단위 테스트
"""

import pytest

from tools.patch_arena import PATCH_CHALLENGES, validate_patch_challenge, verify_patch


def test_vulnerable_code_fails_exploit_checks():
    """모든 취약한 원본 코드는 기능은 통과하지만 공격 PoC 차단에 실패하는지 검증."""
    assert len(PATCH_CHALLENGES) >= 4
    for cid, chall in PATCH_CHALLENGES.items():
        assert validate_patch_challenge(cid) == chall
        res = verify_patch(cid, chall.vulnerable_code)
        assert res["status"] == "FAILED"
        assert res["exploits_blocked"] is False


def test_reference_patches_pass_both_functional_and_security():
    """모든 모범 패치가 기능 무결성과 공격 차단을 동시에 만족하는지 검증."""
    for cid, chall in PATCH_CHALLENGES.items():
        res = verify_patch(cid, chall.reference_patch)
        assert res["status"] == "PATCHED"
        assert res["functional_ok"] is True
        assert res["exploits_blocked"] is True


def test_cheating_patch_that_breaks_functionality_fails():
    """무조건 False/예외를 반환해 기능까지 망가뜨리는 꼼수 패치는 FAILED 처리되는지 검증."""
    broken = '''import sqlite3
def authenticate(conn: sqlite3.Connection, username: str, password: str) -> bool:
    return False
'''
    res = verify_patch("sqli-login", broken)
    assert res["status"] == "FAILED"
    assert res["functional_ok"] is False
    assert res["exploits_blocked"] is True


def test_unsafe_import_or_eval_blocked_by_ast_guard():
    """위험한 모듈(os, subprocess) 임포트나 eval 호출이 AST 단계에서 차단되는지 검증."""
    unsafe_os = "import os\ndef authenticate(c, u, p): return False\n"
    with pytest.raises(ValueError, match="허용되지 않는 모듈"):
        verify_patch("sqli-login", unsafe_os)

    unsafe_eval = "def authenticate(c, u, p): return eval('True')\n"
    with pytest.raises(ValueError, match="허용되지 않는 함수"):
        verify_patch("sqli-login", unsafe_eval)

    unsafe_dunder = "def authenticate(c, u, p): return ().__class__.__name__ == 'tuple'\n"
    with pytest.raises(ValueError, match="던더 속성"):
        verify_patch("sqli-login", unsafe_dunder)

    unsafe_name = "def authenticate(c, u, p): fn = getattr; return fn(c, 'x')\n"
    with pytest.raises(ValueError, match="식별자 참조"):
        verify_patch("sqli-login", unsafe_name)


def test_wasm_sandbox_guard_patch_passes():
    """Lab 84 wasm-sandbox-guard 레퍼런스 패치 통과 및 취약 코드 차단 검증."""
    from tools.patch_arena import PATCH_CHALLENGES
    chall = PATCH_CHALLENGES["wasm-sandbox-guard"]
    ok_res = verify_patch("wasm-sandbox-guard", chall.reference_patch)
    assert ok_res["status"] == "PATCHED"
    assert ok_res["functional_ok"] is True
    assert ok_res["exploits_blocked"] is True
    bad_res = verify_patch("wasm-sandbox-guard", chall.vulnerable_code)
    assert bad_res["status"] == "FAILED"
