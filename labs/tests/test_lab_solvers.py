"""Test suite for automated lab solvers and walkthroughs."""

import pytest
from labs.solvers import SOLVERS, get_lab_solver, run_lab_solve_step

def test_all_labs_have_solvers():
    """Check that all 116 labs have defined solvers."""
    assert len(SOLVERS) == 116
    for i in range(1, 111):
        key = str(i).zfill(2)
        assert key in SOLVERS, f"Lab {key} is missing a solver definition"
        solver = SOLVERS[key]
        assert "title" in solver
        assert len(solver["steps"]) >= 1

def test_solver_step_structure():
    """Verify each step has target, explanation, payload, defense, and output."""
    for lab_id, solver in SOLVERS.items():
        for step in solver["steps"]:
            assert "step" in step
            assert "name" in step
            assert "target" in step
            assert "poc_explanation" in step
            assert "exploit_payload" in step
            assert "defense" in step
            assert "sample_output" in step

def test_run_lab_solve_step():
    """Test solver execution simulation."""
    res1 = run_lab_solve_step("01", 1)
    assert res1["success"] is True
    assert "SQL Injection" in res1["name"]
    assert "FLAG{" in res1["output"]

    res19 = run_lab_solve_step("19", 1)
    assert res19["success"] is True
    assert "Frida" in res19["name"]
    assert "FLAG{" in res19["output"]

    res20 = run_lab_solve_step("20", 2)
    assert res20["success"] is True
    assert "HEVD" in res20["name"]
    assert "FLAG{" in res20["output"]

    res21 = run_lab_solve_step("21", 1)
    assert res21["success"] is True
    assert "CAN" in res21["name"]
    assert "FLAG{" in res21["output"]

    res22 = run_lab_solve_step("22", 1)
    assert res22["success"] is True
    assert "BOLA" in res22["name"]
    assert "FLAG{" in res22["output"]

    res23 = run_lab_solve_step("23", 1)
    assert res23["success"] is True
    assert "Sysmon" in res23["name"]
    assert "FLAG{" in res23["output"]

    res24 = run_lab_solve_step("24", 1)
    assert res24["success"] is True
    assert "AFL++" in res24["name"]
    assert "FLAG{" in res24["output"]

    res25 = run_lab_solve_step("25", 1)
    assert res25["success"] is True
    assert "RAG" in res25["name"]
    assert "FLAG{" in res25["output"]

    res26 = run_lab_solve_step("26", 1)
    assert res26["success"] is True
    assert "PE" in res26["name"]
    assert "FLAG{" in res26["output"]

    res27 = run_lab_solve_step("27", 1)
    assert res27["success"] is True
    assert "PMKID" in res27["name"]
    assert "FLAG{" in res27["output"]

    res28 = run_lab_solve_step("28", 1)
    assert res28["success"] is True
    assert "SNMP" in res28["name"]
    assert "FLAG{" in res28["output"]

    res29 = run_lab_solve_step("29", 1)
    assert res29["success"] is True
    assert "ESC1" in res29["name"]
    assert "FLAG{" in res29["output"]

    res30 = run_lab_solve_step("30", 1)
    assert res30["success"] is True
    assert "Ghidra" in res30["name"]
    assert "FLAG{" in res30["output"]

    res31 = run_lab_solve_step("31", 1)
    assert res31["success"] is True
    assert "Redirect" in res31["name"]
    assert "FLAG{" in res31["output"]

    res32 = run_lab_solve_step("32", 1)
    assert res32["success"] is True
    assert "Exact Prefix" in res32["name"]
    assert "FLAG{" in res32["output"]

    res33 = run_lab_solve_step("33", 1)
    assert res33["success"] is True
    assert "KISA" in res33["name"]
    assert "FLAG{" in res33["output"]

    res34 = run_lab_solve_step("34", 1)
    assert res34["success"] is True
    assert "Shodan" in res34["name"]
    assert "FLAG{" in res34["output"]

    res35 = run_lab_solve_step("35", 1)
    assert res35["success"] is True
    assert "PassRole" in res35["name"]
    assert "FLAG{" in res35["output"]

    res36 = run_lab_solve_step("36", 1)
    assert res36["success"] is True
    assert "Second-Order SQLi" in res36["name"]
    assert "FLAG{" in res36["output"]

    res37 = run_lab_solve_step("37", 1)
    assert res37["success"] is True
    assert "BLE" in res37["name"]
    assert "FLAG{" in res37["output"]

    res38 = run_lab_solve_step("38", 1)
    assert res38["success"] is True
    assert "AMSI" in res38["name"]
    assert "FLAG{" in res38["output"]

    res39 = run_lab_solve_step("39", 1)
    assert res39["success"] is True
    assert "CBC" in res39["name"]
    assert "FLAG{" in res39["output"]

    res40 = run_lab_solve_step("40", 1)
    assert res40["success"] is True
    assert "Sysmon" in res40["name"]
    assert "FLAG{" in res40["output"]

    res41 = run_lab_solve_step("41", 1)
    assert res41["success"] is True
    assert "Dependency Confusion" in res41["name"]
    assert "FLAG{" in res41["output"]

    res42 = run_lab_solve_step("42", 1)
    assert res42["success"] is True
    assert "이벤트" in res42["name"]
    assert "FLAG{" in res42["output"]

    res43 = run_lab_solve_step("43", 1)
    assert res43["success"] is True
    assert "CloudTrail" in res43["name"]
    assert "FLAG{" in res43["output"]

    res44 = run_lab_solve_step("44", 1)
    assert res44["success"] is True
    assert "Manifest V3" in res44["name"]
    assert "FLAG{" in res44["output"]

    res45 = run_lab_solve_step("45", 1)
    assert res45["success"] is True
    assert "HNDL" in res45["name"]
    assert "FLAG{" in res45["output"]

    res46 = run_lab_solve_step("46", 1)
    assert res46["success"] is True
    assert "Seccomp" in res46["name"]
    assert "FLAG{" in res46["output"]

    res47 = run_lab_solve_step("47", 1)
    assert res47["success"] is True
    assert "FLAG{" in res47["output"]

    res48 = run_lab_solve_step("48", 1)
    assert res48["success"] is True
    assert "FLAG{" in res48["output"]

    res49 = run_lab_solve_step("49", 1)
    assert res49["success"] is True
    assert "FLAG{" in res49["output"]

    res50 = run_lab_solve_step("50", 1)
    assert res50["success"] is True
    assert "PECmd" in res50["name"]
    assert "FLAG{" in res50["output"]

    res51 = run_lab_solve_step("51", 1)
    assert res51["success"] is True
    assert "kprobe" in res51["name"]
    assert "FLAG{" in res51["output"]

    res52 = run_lab_solve_step("52", 1)
    assert res52["success"] is True
    assert "DNS" in res52["name"]
    assert "FLAG{" in res52["output"]

    res53 = run_lab_solve_step("53", 1)
    assert res53["success"] is True
    assert "SharpHound" in res53["name"]
    assert "FLAG{" in res53["output"]

    res54 = run_lab_solve_step("54", 1)
    assert res54["success"] is True
    assert "MCP" in res54["name"]
    assert "FLAG{" in res54["output"]

    res55 = run_lab_solve_step("55", 1)
    assert res55["success"] is True
    assert "쇼어" in res55["name"]
    assert "FLAG{" in res55["output"]

    res56 = run_lab_solve_step("56", 1)
    assert res56["success"] is True
    assert "eBPF" in res56["name"]
    assert "FLAG{" in res56["output"]

    res57 = run_lab_solve_step("57", 1)
    assert res57["success"] is True
    assert "안티디버깅" in res57["name"]
    assert "FLAG{" in res57["output"]

    res58 = run_lab_solve_step("58", 1)
    assert res58["success"] is True
    assert "EPT" in res58["name"]
    assert "FLAG{" in res58["output"]

    res59 = run_lab_solve_step("59", 1)
    assert res59["success"] is True
    assert "DMA" in res59["name"] or "AES" in res59["name"]
    assert "FLAG{" in res59["output"]

    res60 = run_lab_solve_step("60", 1)
    assert res60["success"] is True
    assert "쇼어" in res60["name"] or "KEM" in res60["name"]
    assert "FLAG{" in res60["output"]

    res61 = run_lab_solve_step("61", 1)
    assert res61["success"] is True
    assert "Envoy" in res61["name"] or "mTLS" in res61["name"]
    assert "FLAG{" in res61["output"]

    res64 = run_lab_solve_step("64", 1)
    assert res64["success"] is True
    assert "FLAG{" in res64["output"]

    res65 = run_lab_solve_step("65", 1)
    assert res65["success"] is True
    assert "FLAG{" in res65["output"]

    res66 = run_lab_solve_step("66", 1)
    assert res66["success"] is True
    assert "FLAG{" in res66["output"]

    res67 = run_lab_solve_step("67", 1)
    assert res67["success"] is True
    assert "FLAG{" in res67["output"]

    res68 = run_lab_solve_step("68", 1)
    assert res68["success"] is True
    assert "FLAG{" in res68["output"]

    res69 = run_lab_solve_step("69", 1)
    assert res69["success"] is True
    assert "FLAG{" in res69["output"]

    res76 = run_lab_solve_step("76", 1)
    assert res76["success"] is True
    assert "AER" in res76["name"] or "스파이크" in res76["name"]
    assert "FLAG{" in res76["output"]

    res77 = run_lab_solve_step("77", 1)
    assert res77["success"] is True
    assert "도플러" in res77["name"] or "ISL" in res77["name"]
    assert "FLAG{" in res77["output"]

    res78 = run_lab_solve_step("78", 1)
    assert res78["success"] is True
    assert "비잔틴" in res78["name"] or "클리핑" in res78["name"]
    assert "FLAG{" in res78["output"]

    res94 = run_lab_solve_step("94", 1)
    assert res94["success"] is True
    assert "비잔틴" in res94["name"] or "BFT" in res94["name"]
    assert "FLAG{" in res94["output"]

    res95 = run_lab_solve_step("95", 1)
    assert res95["success"] is True
    assert "영지식" in res95["name"] or "커밋먼트" in res95["name"]
    assert "FLAG{" in res95["output"]

    res96 = run_lab_solve_step("96", 1)
    assert res96["success"] is True
    assert "A2A" in res96["name"] or "SPIFFE" in res96["name"]
    assert "FLAG{" in res96["output"]

    res97 = run_lab_solve_step("97", 1)
    assert res97["success"] is True
    assert "카나리" in res97["name"] or "드리프트" in res97["name"]
    assert "FLAG{" in res97["output"]

    res98 = run_lab_solve_step("98", 1)
    assert res98["success"] is True
    assert "TEE" in res98["name"] or "Quote" in res98["name"]
    assert "FLAG{" in res98["output"]

    res99 = run_lab_solve_step("99", 1)
    assert res99["success"] is True
    assert "OPA" in res99["name"] or "Rego" in res99["name"]
    assert "FLAG{" in res99["output"]

    res100 = run_lab_solve_step("100", 1)
    assert res100["success"] is True
    assert "SPIFFE" in res100["name"] or "TEE" in res100["name"]
    assert "FLAG{" in res100["output"]

    res101 = run_lab_solve_step("101", 1)
    assert res101["success"] is True
    assert "멀티모달" in res101["name"] or "MIME" in res101["name"]
    assert "FLAG{" in res101["output"]

    res102 = run_lab_solve_step("102", 1)
    assert res102["success"] is True
    assert "JSON-RPC" in res102["name"] or "MCP" in res102["name"]
    assert "FLAG{" in res102["output"]

    res103 = run_lab_solve_step("103", 1)
    assert res103["success"] is True
    assert "HMAC" in res103["name"] or "RAG" in res103["name"]
    assert "FLAG{" in res103["output"]

    res104 = run_lab_solve_step("104", 1)
    assert res104["success"] is True
    assert "OIDC-A" in res104["name"]
    assert "FLAG{" in res104["output"]

    res105 = run_lab_solve_step("105", 1)
    assert res105["success"] is True
    assert "IPI" in res105["name"] or "화이트리스트" in res105["name"]
    assert "FLAG{" in res105["output"]

    res106 = run_lab_solve_step("106", 1)
    assert res106["success"] is True
    assert "KV-Cache" in res106["name"] or "솔트" in res106["name"]
    assert "FLAG{" in res106["output"]

    res107 = run_lab_solve_step("107", 1)
    assert res107["success"] is True
    assert "SafeTensors" in res107["name"] or "LoRA" in res107["name"]
    assert "FLAG{" in res107["output"]

    res108 = run_lab_solve_step("108", 1)
    assert res108["success"] is True
    assert "초음파" in res108["name"] or "오디오" in res108["name"]
    assert "FLAG{" in res108["output"]

    res109 = run_lab_solve_step("109", 1)
    assert res109["success"] is True
    assert "MCP" in res109["name"]
    assert "FLAG{" in res109["output"]

    res110 = run_lab_solve_step("110", 1)
    assert res110["success"] is True
    assert "AST" in res110["name"] or "MRO" in res110["name"]
    assert "FLAG{" in res110["output"]

    res111 = run_lab_solve_step("111", 1)
    assert res111["success"] is True
    assert "DOM" in res111["name"] or "ARIA" in res111["name"]
    assert "FLAG{" in res111["output"]

    res112 = run_lab_solve_step("112", 1)
    assert res112["success"] is True
    assert "앵커" in res112["name"] or "컨텍스트" in res112["name"]
    assert "FLAG{" in res112["output"]

    res113 = run_lab_solve_step("113", 1)
    assert res113["success"] is True
    assert "Planner" in res113["name"] or "스코프" in res113["name"]
    assert "FLAG{" in res113["output"]

    res114 = run_lab_solve_step("114", 1)
    assert res114["success"] is True
    assert "PR" in res114["name"] or "diff" in res114["name"]
    assert "FLAG{" in res114["output"]

    res115 = run_lab_solve_step("115", 1)
    assert res115["success"] is True
    assert "크론" in res115["name"] or "화이트리스트" in res115["name"]
    assert "FLAG{" in res115["output"]

    res116 = run_lab_solve_step("116", 1)
    assert res116["success"] is True
    assert "에코챔버" in res116["name"] or "스웜" in res116["name"]
    assert "FLAG{" in res116["output"]

def test_invalid_lab_solver():
    """Test invalid lab handling."""
    res = run_lab_solve_step("999", 1)
    assert res["success"] is False
