import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_85_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_85_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
ROT_SHARED_SECRET = _mod.ROT_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ready"
    assert r1.json()["port"] == 8185

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ok"
    assert r2.json()["lab_id"] == 85
    assert r2.json()["stages"] == 4

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "85"
    assert r3.json()["total_stages"] == 4


def test_stage1_success_and_failure():
    ok = client.post("/api/stage1/eval", json={
        "boot_session_id": "rot_boot_2026_node_01",
        "dice_udi_verified": True,
        "mldsa87_boot_sig": "sig_fw_mldsa87_uefi_verified",
        "spi_flash_write_protected": True,
    })
    assert ok.status_code == 200
    assert "FLAG{v235_s1_dice_mldsa87_boot_verified}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "boot_session_id": "unsigned_boot",
        "dice_udi_verified": False,
        "mldsa87_boot_sig": "rsa2048_weak",
        "spi_flash_write_protected": False,
    })
    assert bad.status_code == 400


def test_stage2_success_and_invalid_hmac():
    quote_id = "tpm2_pcr_quote_2026_85"
    mac = hmac.new(ROT_SHARED_SECRET, f"pcr_quote:{quote_id}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "monotonic_counter": 12,
        "min_required_svn": 10,
        "pcr_quote_id": quote_id,
        "pcr_quote_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v235_s2_anti_rollback_pcr_sealed}" in ok.json()["flag"]

    bad_hmac = client.post("/api/stage2/eval", json={
        "monotonic_counter": 12,
        "min_required_svn": 10,
        "pcr_quote_id": quote_id,
        "pcr_quote_hmac": "deadbeef",
    })
    assert bad_hmac.status_code == 403

    rollback = client.post("/api/stage2/eval", json={
        "monotonic_counter": 5,
        "min_required_svn": 10,
        "pcr_quote_id": quote_id,
        "pcr_quote_hmac": mac,
    })
    assert rollback.status_code == 400


def test_stage3_success_and_failure():
    ok = client.post("/api/stage3/eval", json={
        "jtag_locked": True,
        "redfish_mtls_enforced": True,
        "spiffe_bmc_svid": "spiffe://prod.vhack.internal/bmc/node-01",
        "blocked_debug_ports": ["jtag", "uart_debug", "lpc"],
    })
    assert ok.status_code == 200
    assert "FLAG{v235_s3_bmc_jtag_spiffe_locked}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "jtag_locked": False,
        "redfish_mtls_enforced": False,
        "spiffe_bmc_svid": "http://insecure",
        "blocked_debug_ports": [],
    })
    assert bad.status_code == 400


def test_stage4_success_and_status_tracking():
    digest = hashlib.sha256(b"pqc_firmware_rot_quorum_2026_85").hexdigest()
    mac = hmac.new(ROT_SHARED_SECRET, f"rot_attest:{digest}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_rot_attestation": "sig_rot_mldsa87_quorum_attested",
        "quorum_nodes": 3,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v235_s4_pqc_rot_quorum_attested}" in ok.json()["flag"]

    bad = client.post("/api/stage4/eval", json={
        "pqc_suite": "RSA_2048",
        "fips204_mldsa87_rot_attestation": "invalid",
        "quorum_nodes": 1,
        "attestation_digest": digest,
        "attestation_hmac": mac,
    })
    assert bad.status_code == 400

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
