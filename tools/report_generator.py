#!/usr/bin/env python3
"""
VibeHacking Security Diagnostic Report Generator (보안 진단 보고서 생성기)
68개 실습 랩 및 CTF 환경의 취약점 데이터 기반 자동 진단 보고서 생성
- CVSS 3.1 Base Score & Vector 계산기
- MITRE ATT&CK 프레임워크 전술(Tactics) 및 기법(Techniques) 매핑
- 다중 출력 포맷: Markdown (.md), HTML5 (.html, 모던 반응형 테마), JSON (.json)
"""

from __future__ import annotations

import csv
import html
import io
import json
import math
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


# ============================================================================
# 1. CVSS 3.1 Base Score Calculation Engine (NIST / FIRST Standard)
# ============================================================================

class CVSS31Calculator:
    """NIST Special Publication 800-30 / FIRST CVSS v3.1 공식 계산기"""

    AV_MAP = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    AC_MAP = {"L": 0.77, "H": 0.44}
    PR_MAP_U = {"N": 0.85, "L": 0.62, "H": 0.27}
    PR_MAP_C = {"N": 0.85, "L": 0.68, "H": 0.50}
    UI_MAP = {"N": 0.85, "R": 0.62}
    CIA_MAP = {"N": 0.0, "L": 0.22, "H": 0.56}

    @classmethod
    def roundup(cls, val: float) -> float:
        """CVSS 3.1 명세에 정의된 소수점 첫째 자리 올림 함수"""
        int_val = round(val * 100000)
        if int_val % 10000 == 0:
            return int_val / 100000.0
        return math.ceil(int_val / 10000.0) / 10.0

    @classmethod
    def parse_vector(cls, vector_str: str) -> Dict[str, str]:
        parts = vector_str.strip().split("/")
        metrics = {}
        for p in parts:
            if ":" in p:
                k, v = p.split(":", 1)
                metrics[k.upper()] = v.upper()
        return metrics

    @classmethod
    def calculate(cls, vector_str: str) -> Dict[str, Any]:
        """
        CVSS:3.1 벡터를 파싱하여 base_score와 severity 산출
        예: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        """
        metrics = cls.parse_vector(vector_str)
        av = cls.AV_MAP.get(metrics.get("AV", "N"), 0.85)
        ac = cls.AC_MAP.get(metrics.get("AC", "L"), 0.77)
        scope = metrics.get("S", "U")
        pr_map = cls.PR_MAP_C if scope == "C" else cls.PR_MAP_U
        pr = pr_map.get(metrics.get("PR", "N"), 0.85)
        ui = cls.UI_MAP.get(metrics.get("UI", "N"), 0.85)
        c = cls.CIA_MAP.get(metrics.get("C", "H"), 0.56)
        i = cls.CIA_MAP.get(metrics.get("I", "H"), 0.56)
        a = cls.CIA_MAP.get(metrics.get("A", "H"), 0.56)

        iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
        if iss <= 0:
            impact = 0.0
        elif scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av * ac * pr * ui

        if impact <= 0:
            base_score = 0.0
        else:
            if scope == "U":
                base_score = cls.roundup(min(impact + exploitability, 10.0))
            else:
                base_score = cls.roundup(min(1.08 * (impact + exploitability), 10.0))

        base_score = min(max(base_score, 0.0), 10.0)

        if base_score >= 9.0:
            severity = "Critical"
        elif base_score >= 7.0:
            severity = "High"
        elif base_score >= 4.0:
            severity = "Medium"
        elif base_score >= 0.1:
            severity = "Low"
        else:
            severity = "None"

        return {
            "vector": vector_str,
            "base_score": base_score,
            "severity": severity,
            "impact_subscore": round(impact, 2),
            "exploitability_subscore": round(exploitability, 2),
            "scope": "Changed" if scope == "C" else "Unchanged"
        }


# ============================================================================
# 2. Comprehensive 68-Lab Vulnerability, MITRE ATT&CK & Compliance Catalog
# ============================================================================

COMPLIANCE_MAP: Dict[str, Dict[str, str]] = {
    "01": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (입력데이터 검증 및 표현)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platform Security / PR.DS-01 Data Security",
        "owasp_id": "A03:2021",
        "owasp_name": "Injection",
    },
    "02": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (메모리 버퍼 및 포인터 관리)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platform Security / PR.PS-05 Software Integrity",
        "owasp_id": "A04:2021",
        "owasp_name": "Insecure Design",
    },
    "03": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근통제 (불필요 프로토콜 및 포트 차단)",
        "nist_csf_id": "PR.AC-05",
        "nist_csf_name": "Network Integrity & Segmentation",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "04": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (역공학 방지 기술)",
        "nist_csf_id": "PR.PS-05",
        "nist_csf_name": "Software Integrity & Behavioral Evasion Defense",
        "owasp_id": "A04:2021",
        "owasp_name": "Insecure Design",
    },
    "05": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (특권 권한 및 SUID 관리)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Least Privilege Access & System Hardening",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "06": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 예방 및 탐지 (악성코드 감염 예방)",
        "nist_csf_id": "DE.CM-01",
        "nist_csf_name": "Continuous Endpoint Monitoring & Payload Detection",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures",
    },
    "07": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 예방 및 탐지 (메모리 변조 및 은닉 탐지)",
        "nist_csf_id": "DE.CM-01",
        "nist_csf_name": "Continuous Host Monitoring / DE.AE-04 Correlation",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures",
    },
    "08": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (역직렬화 취약점 차단)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platform Security / PR.DS-01 Data Security",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures",
    },
    "09": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (힙 동적 할당 및 메모리 안전성)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platform Security / PR.PS-05 Software Integrity",
        "owasp_id": "A04:2021",
        "owasp_name": "Insecure Design",
    },
    "10": {
        "kisa_id": "2.6.2",
        "kisa_name": "사용자 인증 (인증수단 관리 및 사전 공격 차단)",
        "nist_csf_id": "PR.AC-01",
        "nist_csf_name": "Credential Management / PR.AC-02 Authentication",
        "owasp_id": "A07:2021",
        "owasp_name": "Identification and Authentication Failures",
    },
    "11": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (AI 모델 입력 검증 및 프롬프트 주입 차단)",
        "nist_csf_id": "GV.RM-01",
        "nist_csf_name": "AI Risk Management Strategy & Model Integrity",
        "owasp_id": "A03:2021",
        "owasp_name": "Injection (OWASP LLM01: Prompt Injection)",
    },
    "12": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (객체 참조 권한 검증 및 동시성 제어)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Least Privilege Access & Authorization Checks",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "13": {
        "kisa_id": "2.5.2",
        "kisa_name": "보안시스템 로그 관리 (감사 로그 생성 및 무결성 보장)",
        "nist_csf_id": "DE.CM-03",
        "nist_csf_name": "Event Logging & Audit Log Protection",
        "owasp_id": "A09:2021",
        "owasp_name": "Security Logging and Monitoring Failures",
    },
    "14": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (컨테이너 격리 및 권한 제한)",
        "nist_csf_id": "PR.AC-05",
        "nist_csf_name": "Network & Workload Segmentation / Container Hardening",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "15": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근통제 (무선 네트워크 암호화 정책)",
        "nist_csf_id": "PR.AC-05",
        "nist_csf_name": "Wireless Network Security / PR.DS-02 Over-the-Air Protection",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures",
    },
    "16": {
        "kisa_id": "2.7.1",
        "kisa_name": "암호정책 적용 (안전한 암호 알고리즘 및 키 길이)",
        "nist_csf_id": "PR.DS-02",
        "nist_csf_name": "In-Transit Cryptographic Protection & Key Exchange",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures",
    },
    "17": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 예방 및 탐지 (비인가 외부 통신 채널 차단)",
        "nist_csf_id": "DE.CM-01",
        "nist_csf_name": "Network Continuous Monitoring / DE.AE-03 C2 Anomaly Analysis",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "18": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (CI/CD 파이프라인 무결성)",
        "nist_csf_id": "PR.PS-05",
        "nist_csf_name": "Software Supply Chain Security & Pipeline Least Privilege",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures",
    },
    "19": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (제어 흐름 무결성 보호)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platform Security / PR.PS-05 Binary Hardening",
        "owasp_id": "A04:2021",
        "owasp_name": "Insecure Design",
    },
    "20": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (인자 및 환경변수 주입 검증)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platform Security / PR.PS-02 Input Validation",
        "owasp_id": "A03:2021",
        "owasp_name": "Injection",
    },
    "21": {
        "kisa_id": "2.6.2",
        "kisa_name": "사용자 인증 (디렉터리 서비스 취약점 패치)",
        "nist_csf_id": "PR.AC-01",
        "nist_csf_name": "Credential Protection / PR.AC-02 Identification & Authentication",
        "owasp_id": "A07:2021",
        "owasp_name": "Identification and Authentication Failures",
    },
    "22": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (인증 정보 메모리 보호 및 디렉터리 복제 통제)",
        "nist_csf_id": "PR.AC-01",
        "nist_csf_name": "Credential Defense / DE.CM-01 Endpoint Threat Hunting",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "23": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (데이터베이스 관리자 권한 분립)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Least Privilege / PR.PS-01 Database Hardening",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "24": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근통제 (L2 네트워크 스위칭 보안)",
        "nist_csf_id": "PR.AC-05",
        "nist_csf_name": "Network Integrity & Segmentation / PR.IR-01 Infrastructure Resilience",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "25": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 예방 및 탐지 (위협 인텔리전스 무결성 검증)",
        "nist_csf_id": "ID.RA-02",
        "nist_csf_name": "Threat Intelligence Integrity / DE.AE-01 Threat Correlation",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures",
    },
    "26": {
        "kisa_id": "2.10.2",
        "kisa_name": "취약점 점검 및 조치 (운영체제 보안 설정 기준 준수)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Operating System Configuration Management / ID.RA-01 Vulnerability Scanning",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "27": {
        "kisa_id": "2.6.2",
        "kisa_name": "사용자 인증 (기본 비밀번호 및 백도어 계정 제거)",
        "nist_csf_id": "PR.AC-02",
        "nist_csf_name": "Authentication Management / PR.PS-01 IoT Firmware Hardening",
        "owasp_id": "A07:2021",
        "owasp_name": "Identification and Authentication Failures",
    },
    "28": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (모바일 앱 컴포넌트 접근통제)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Mobile App Least Privilege / PR.PS-01 Sandbox Isolation",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "29": {
        "kisa_id": "2.7.2",
        "kisa_name": "암호키 관리 (인증서 템플릿 발행 및 등록 권한 통제)",
        "nist_csf_id": "PR.AC-01",
        "nist_csf_name": "Credential & Certificate Governance / PR.AC-02 Strong Authentication",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "30": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (지적재산 보호 및 코드 난독화)",
        "nist_csf_id": "PR.PS-05",
        "nist_csf_name": "Software Integrity & IP Protection",
        "owasp_id": "A04:2021",
        "owasp_name": "Insecure Design",
    },
    "31": {
        "kisa_id": "2.6.2",
        "kisa_name": "사용자 인증 (OAuth 토큰 검증 및 서명 유효성 체크)",
        "nist_csf_id": "PR.AC-01",
        "nist_csf_name": "Federated Identity Management / PR.AC-02 OAuth/OIDC Hardening",
        "owasp_id": "A07:2021",
        "owasp_name": "Identification and Authentication Failures",
    },
    "32": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근통제 (인터넷 라우팅 프로토콜 무결성 RPKI)",
        "nist_csf_id": "PR.IR-01",
        "nist_csf_name": "Infrastructure Resilience / PR.AC-05 Border Gateway Security",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "33": {
        "kisa_id": "2.10.2",
        "kisa_name": "취약점 점검 및 조치 (주요정보통신기반시설 기술적 취약점 기준)",
        "nist_csf_id": "ID.RA-01",
        "nist_csf_name": "Vulnerability Management / PR.PS-01 System Baseline Hardening",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "34": {
        "kisa_id": "2.7.2",
        "kisa_name": "암호키 관리 (소스코드 내 비밀번호/API키 하드코딩 금지)",
        "nist_csf_id": "PR.AC-01",
        "nist_csf_name": "Secret Management / PR.DS-01 Sensitive Data Protection",
        "owasp_id": "A07:2021",
        "owasp_name": "Identification and Authentication Failures",
    },
    "35": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (클라우드 IAM 최소 권한 원칙 부여)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Least Privilege Access / PR.AC-01 Cloud Entitlement Management",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "36": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (동적 라이브러리 및 저장 프로시저 실행 통제)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Database Platform Security / PR.AC-04 Database Execution Privileges",
        "owasp_id": "A03:2021",
        "owasp_name": "Injection",
    },
    "37": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근통제 (근거리 무선 통신 암호화 페어링)",
        "nist_csf_id": "PR.AC-02",
        "nist_csf_name": "IoT Device Authentication / PR.DS-02 Over-the-Air Encryption",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures",
    },
    "38": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 예방 및 탐지 (보안 솔루션 무력화 시도 탐지 및 방지)",
        "nist_csf_id": "DE.CM-01",
        "nist_csf_name": "Host Telemetry Monitoring / PR.PS-01 Endpoint Defense Tamper Resistance",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "39": {
        "kisa_id": "2.7.1",
        "kisa_name": "암호정책 적용 (암호화 알고리즘 안전 모드 및 패딩 검증)",
        "nist_csf_id": "PR.DS-05",
        "nist_csf_name": "Cryptographic Integrity / PR.DS-01 Data Confidentiality",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures",
    },
    "40": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 예방 및 탐지 (랜섬웨어 이상 행위 모니터링 및 즉시 격리)",
        "nist_csf_id": "RS.MA-01",
        "nist_csf_name": "Incident Response / DE.AE-02 Endpoint Behavioral Analysis",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures",
    },
    "41": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (오픈소스 소프트웨어 공급망 보안)",
        "nist_csf_id": "PR.PS-05",
        "nist_csf_name": "Software Supply Chain Security / PR.DS-05 Cryptographic Verification",
        "owasp_id": "A06:2021",
        "owasp_name": "Vulnerable and Outdated Components",
    },
    "42": {
        "kisa_id": "2.8.2",
        "kisa_name": "소프트웨어 개발 보안 (서버리스 함수 이벤트 페이로드 검증)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Serverless Runtime Hardening / PR.AC-04 Function Least Privilege",
        "owasp_id": "A03:2021",
        "owasp_name": "Injection",
    },
    "43": {
        "kisa_id": "2.5.2",
        "kisa_name": "보안시스템 로그 관리 (클라우드 감사 추적 로그 위변조 방지)",
        "nist_csf_id": "PR.PS-04",
        "nist_csf_name": "Audit Log Protection / DE.CM-03 Cloud Audit Monitoring",
        "owasp_id": "A09:2021",
        "owasp_name": "Security Logging and Monitoring Failures",
    },
    "44": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (엔드포인트 브라우저 확장 프로그램 권한 통제)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Browser Sandbox & Extension Governance / PR.AC-04 Least Privilege",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control",
    },
    "45": {
        "kisa_id": "2.7.1",
        "kisa_name": "암호정책 적용 (양자내성암호 PQC 전환 계획 및 하이브리드 키 교환)",
        "nist_csf_id": "PR.DS-02",
        "nist_csf_name": "Post-Quantum Cryptographic Migration / GV.RM-01 Cryptographic Risk",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures",
    },
    "46": {
        "kisa_id": "2.6.5",
        "kisa_name": "시스템 접근통제 (커널 샌드박싱 및 시스템콜 공격 표면 최소화)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Kernel & Platform Security / PR.AC-05 Workload Isolation",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration",
    },
    "47": {
        "kisa_id": "2.10.1",
        "kisa_name": "보안 시스템 및 서비스 개발 보안 (AI 에이전트 도구 검증 및 가드레일)",
        "nist_csf_id": "PR.AT-01",
        "nist_csf_name": "AI Risk Management / PR.AC-04 Access Control for Automated Agents",
        "owasp_id": "LLM01:2025",
        "owasp_name": "Prompt Injection & Insecure Tool Execution",
    },
    "48": {
        "kisa_id": "2.8.2",
        "kisa_name": "네트워크 및 IoT 기기 취약점 관리 (임베디드 펌웨어 보안)",
        "nist_csf_id": "PR.IP-01",
        "nist_csf_name": "Firmware Integrity & Hardware Root-of-Trust",
        "owasp_id": "A03:2021",
        "owasp_name": "Injection (Command Injection in Embedded CGI)",
    },
    "49": {
        "kisa_id": "2.7.1",
        "kisa_name": "암호 통제 (양자 내성 하이브리드 TLS 1.3 전환)",
        "nist_csf_id": "PR.DS-02",
        "nist_csf_name": "Post-Quantum Cryptographic Migration / FIPS 203 ML-KEM",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures (Harvest-Now-Decrypt-Later)",
    },
    "50": {
        "kisa_id": "2.12.1",
        "kisa_name": "사고 탐지 및 분석 (SANS DFIR 아티팩트 트리아지 & 침해사고 대응)",
        "nist_csf_id": "DE.AE-02",
        "nist_csf_name": "Adverse Events Analysis & Supertimeline Correlation",
        "owasp_id": "A09:2021",
        "owasp_name": "Security Logging and Monitoring Failures",
    },
    "51": {
        "kisa_id": "2.10.1",
        "kisa_name": "보안 시스템 운영 (클라우드 네이티브 커널 런타임 보안 & eBPF LSM 통제)",
        "nist_csf_id": "DE.CM-01",
        "nist_csf_name": "Network and Host Runtime Event Detection (eBPF Kernel Probing & Tetragon)",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration (Container Namespace Escape & Unchecked Privileges)",
    },
    "52": {
        "kisa_id": "2.10.2",
        "kisa_name": "네트워크 보안 관리 (C2 은닉 통신 및 비인가 터널링 유출 차단)",
        "nist_csf_id": "PR.AC-05",
        "nist_csf_name": "Network Integrity & Covert Channel Protections (DPI & DNS Entropy)",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control (Unauthorized Reverse Proxy & SOCKS5 Pivoting)",
    },
    "53": {
        "kisa_id": "2.5.1",
        "kisa_name": "사용자 식별 및 인증 (AD 권한 관리 & 비특권 계정 ACL 남용 방어)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Access Control & Permissions Management (BloodHound AD Attack Path Mitigation)",
        "owasp_id": "A01:2021",
        "owasp_name": "Broken Access Control (Active Directory DACL/ACE Privilege Escalation)",
    },
    "54": {
        "kisa_id": "2.10.2",
        "kisa_name": "보안 시스템 운영 (AI 에이전트 샌드박스 & 비인가 시스템콜 차단)",
        "nist_csf_id": "PR.AC-06",
        "nist_csf_name": "Identities & Autonomous Agents Least Privilege (Landlock LSM Sandboxing)",
        "owasp_id": "LLM01:2025",
        "owasp_name": "Prompt Injection & Tool Hijacking (AI Agent MCP Sandbox Escape)",
    },
    "55": {
        "kisa_id": "2.8.1",
        "kisa_name": "암호통제 (NIST FIPS 203 ML-KEM-768 격자 KEM & SNDL 방어)",
        "nist_csf_id": "PR.DS-02",
        "nist_csf_name": "Data in Transit Cryptographic Protection (Post-Quantum Hybrid TLS 1.3)",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures (Store-Now-Decrypt-Later & Quantum Vulnerable Primitives)",
    },
    "56": {
        "kisa_id": "2.10.1",
        "kisa_name": "시스템 보안 (eBPF 커널 시스콜 텔레메트리 & 루트킷 은닉 차단)",
        "nist_csf_id": "DE.CM-01",
        "nist_csf_name": "Networks & Kernel Computing Physical Environment Monitored (eBPF LSM Runtime Defense)",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration (Kernel Unprivileged eBPF & Process Masquerading)",
    },
    "57": {
        "kisa_id": "2.10.2",
        "kisa_name": "시스템 보안 (바이너리 역공학 방지 및 안티디버깅/난독화 보호 통제)",
        "nist_csf_id": "PR.IP-01",
        "nist_csf_name": "Baseline Configuration & Binary Protection Mechanisms (Anti-Reversing & VM Evasion Defense)",
        "owasp_id": "A08:2021",
        "owasp_name": "Software and Data Integrity Failures (Tamper-Resistance & Binary Protections)",
    },
    "58": {
        "kisa_id": "2.6.5",
        "kisa_name": "클라우드 및 가상화 보안 (하이퍼바이저 탈출 및 MicroVM 격리 통제)",
        "nist_csf_id": "PR.AC-05",
        "nist_csf_name": "Network & Virtualization Integrity Protected (MicroVM Isolation & MMIO Protection)",
        "owasp_id": "A05:2021",
        "owasp_name": "Security Misconfiguration (Hypervisor Emulation & Virtio Memory Isolation Flaws)",
    },
    "59": {
        "kisa_id": "2.6.5",
        "kisa_name": "클라우드 및 가상화 보안 (기밀 컴퓨팅 TEE 및 하드웨어 메모리 암호화 통제)",
        "nist_csf_id": "PR.DS-01",
        "nist_csf_name": "Data-at-Rest & In-Use Protected (Confidential Computing Memory Encryption & Attestation)",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures (Hardware Memory Encryption & Enclave Measurement Verification)",
    },
    "60": {
        "kisa_id": "2.7.1",
        "kisa_name": "암호정책 적용 (양자 컴퓨팅 위협 대응 및 포스트 양자 암호 전환)",
        "nist_csf_id": "PR.DS-01",
        "nist_csf_name": "Data-at-Rest & In-Transit Protected (Post-Quantum Cryptography & Hybrid KEM)",
        "owasp_id": "A02:2021",
        "owasp_name": "Cryptographic Failures (Quantum-Vulnerable Asymmetric Ciphers & Period Finding)",
    },
    "61": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근 통제 (제로 트러스트 API 게이트웨이 및 워크로드 상호 인증)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Access Control (Zero Trust Architecture, Workload Attestation & DPoP Token Binding)",
        "owasp_id": "API1:2023",
        "owasp_name": "Broken Object Level Authorization & Spoofed Identity Headers",
    },
    "62": {
        "kisa_id": "2.6.1",
        "kisa_name": "네트워크 접근 통제 (AI 에이전트 MCP 도구 샌드박스 및 권한 통제)",
        "nist_csf_id": "PR.DS-01",
        "nist_csf_name": "Data-at-Rest & In-Transit Protected (MCP Tool Parameter Integrity & HMAC Signing)",
        "owasp_id": "LLM07:2025",
        "owasp_name": "Insecure Plugin & Tool Design (Confused Deputy & Indirect Prompt Injection)",
    },
    "63": {
        "kisa_id": "2.10.1",
        "kisa_name": "침해사고 탐지 및 분석 (자율 방어 에이전트 텔레메트리 무결성 및 인시던트 오케스트레이션)",
        "nist_csf_id": "DE.AE-02",
        "nist_csf_name": "Anomalous Activity Analyzed & Incident Mitigated (Dual-Stack eBPF Quarantine & Signed SOAR Ledger)",
        "owasp_id": "LLM06:2025",
        "owasp_name": "Excessive Agency & Poisoned Remediation Playbook Execution",
    },
    "64": {
        "kisa_id": "2.10.5",
        "kisa_name": "단말 및 런타임 보안 (eBPF LSM 컨테이너 탈출 및 커널 인라인 방어)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "Platforms & Container Runtimes Hardened (eBPF LSM Runtime Shield & Sigkill Containment)",
        "owasp_id": "K04:2025",
        "owasp_name": "Inadequate Container Sandboxing & User Namespace Breakout",
    },
    "65": {
        "kisa_id": "2.7.1",
        "kisa_name": "암호 통제 (포스트 양자 하이브리드 TLS 1.3 및 SNDL 방어)",
        "nist_csf_id": "PR.DS-01",
        "nist_csf_name": "Data-at-Rest and In-Transit Protected via Post-Quantum Cryptography (FIPS 203/204)",
        "owasp_id": "A02:2025",
        "owasp_name": "Cryptographic Failures & Post-Quantum Downgrade Vulnerability",
    },
    "66": {
        "kisa_id": "2.10.1",
        "kisa_name": "보안 시스템 개발 및 공급망 보안 (AI 에이전트 샌드박스 격리 및 SLSA 증명)",
        "nist_csf_id": "PR.PS-01",
        "nist_csf_name": "AI Agent Runtime Sandbox, Supply Chain Provenance & Landlock/eBPF Shield",
        "owasp_id": "LLM07:2025",
        "owasp_name": "System Prompt & Agent Tool Poisoning / Inadequate Sandboxing",
    },
    "67": {
        "kisa_id": "2.10.3",
        "kisa_name": "암호 통제 및 하드웨어 보안 모듈 (AMD SEV-SNP/Intel TDX 기밀 컴퓨팅 및 원격 증명)",
        "nist_csf_id": "PR.DS-01",
        "nist_csf_name": "Hardware TEE Remote Attestation, In-Enclave AES-256-XTS & Side-Channel Mitigation",
        "owasp_id": "LLM06:2025",
        "owasp_name": "Sensitive Information Disclosure & Hardware TEE Weight Protection",
    },
    "68": {
        "kisa_id": "2.10.1",
        "kisa_name": "보안 시스템 접근 통제 및 분산 에이전트 상호 인증 (Autonomous Agent Swarm & PBFT 합의 방어)",
        "nist_csf_id": "PR.AC-04",
        "nist_csf_name": "Multi-Agent Swarm Identity Pinning, PBFT Byzantine Fault Tolerance & Landlock LSM Memory Isolation",
        "owasp_id": "LLM07:2025",
        "owasp_name": "System Prompt & Shared Context Window Hijacking in Autonomous Swarm Workflows",
    },
    "69": {
        "kisa_id": "2.10.4",
        "kisa_name": "소프트웨어 개발 보안 및 AI 모델 공급망 무결성 통제 (SafeTensors 및 신경망 가중치 스테가노그래피 방어)",
        "nist_csf_id": "PR.DS-06",
        "nist_csf_name": "Neural Weight Steganography Mitigation, SafeTensors Deserialization Hardening & Sigstore Cosign Attestation",
        "owasp_id": "LLM04:2025",
        "owasp_name": "Model Denial of Service & Neural Weight Manipulation / Supply Chain Poisoning",
    },
    "70": {
        "kisa_id": "2.10.5",
        "kisa_name": "시스템 및 서비스 운영 보안 및 커널 런타임 능동 보호 (eBPF LSM 동적 핫패칭 및 0-Day 방어)",
        "nist_csf_id": "PR.PS-02",
        "nist_csf_name": "In-Kernel eBPF LSM Security Policy Enactment, Zero-Day Syscall Quarantine & Merkle Patch Attestation",
        "owasp_id": "LLM05:2025",
        "owasp_name": "Autonomous Agent Kernel Privilege Escalation & Unverified Dynamic Binary Code Injection",
    },
    "71": {
        "kisa_id": "2.10.6",
        "kisa_name": "하드웨어 가속기 및 AI GPU 격리 보안 통제 (VRAM 메모리 제로화, MIG 파티셔닝 및 사이드채널 방어)",
        "nist_csf_id": "PR.DS-07",
        "nist_csf_name": "GPU Hardware VRAM Residual Zeroization, PCIe Telemetry Noise Injection & Cryptographic Firmware Attestation",
        "owasp_id": "LLM06:2025",
        "owasp_name": "Hardware Sidechannel Exploitation, Multi-Tenant GPU Context Residual Leak & Firmware Tampering",
    },
    "72": {
        "kisa_id": "2.10.7",
        "kisa_name": "AI 에이전트 인지 메모리 및 지식 그래프 무결성 통제 (에피소딕 컨텍스트 정제, HMAC 세션 출처 및 GraphRAG 위상 방어)",
        "nist_csf_id": "PR.DS-08",
        "nist_csf_name": "Autonomous Agent Long-Term Context Memory Sanitization, Cryptographic Provenance Attestation & GraphRAG Permission Invariants",
        "owasp_id": "LLM07:2025",
        "owasp_name": "Sleeper Prompt Injection, Vector Store Semantic Embedding Hijacking & Graph Relationship Tampering",
    },
    "73": {
        "kisa_id": "2.10.8",
        "kisa_name": "실리콘 포토닉스 광 버스 물리 계층 난수화 및 QKD 양자 키 메시 무결성 통제 (광 탭 도청 차단, 광 전력 사이드채널 방어, WDM 채널 간섭 격리)",
        "nist_csf_id": "PR.DS-09",
        "nist_csf_name": "Silicon Photonics Optical Interconnect Scrambling, Continuous QKD Mesh Rotation & Waveguide Dielectric Isolation",
        "owasp_id": "LLM08:2025",
        "owasp_name": "Silicon Photonics Optical Tap Eavesdropping, Optical Power Differential Sidechannel & WDM Inter-Waveguide Crosstalk",
    },
    "74": {
        "kisa_id": "2.10.9",
        "kisa_name": "양자 신경망 적대적 섭동 필터링 및 QPU 메모리 잔류 상태 무결성 통제 (양자 피셔 정보 발산 감시, Pauli Twirling 제로화, 하이브리드 PQC 엔클레이브 격리)",
        "nist_csf_id": "PR.DS-10",
        "nist_csf_name": "Quantum-assisted Adversarial Perturbation Filtering, QPU Memory Residual Zeroization & Hybrid Classical-Quantum PQC Enclave Shield",
        "owasp_id": "LLM09:2025",
        "owasp_name": "Quantum Adversarial Perturbations, Cross-Tenant QPU Coherence Bleed & Variational Quantum Circuit Inversion",
    },
    "75": {
        "kisa_id": "2.10.10",
        "kisa_name": "반도체 실리콘 포토닉스 물리적 복제 방지(PUF) 및 칩let 하드웨어 무결성 통제 (광학 스페클 위상 지문 추출, CRP 모델링 능동 스크램블링, 광학 소광 RoT 바인딩, ML-DSA-87 상호 원격 증명)",
        "nist_csf_id": "PR.DS-11",
        "nist_csf_name": "Silicon Photonic IC Physical Unclonable Function (PUF), Micro-Ring CRP Modeling Resistance & Inter-Chiplet Destructive Optical Erasure RoT",
        "owasp_id": "LLM10:2025",
        "owasp_name": "Optical PUF CRP Modeling Eavesdropping, Inter-Chiplet Waveguide Tapping & Photonic Hardware Trojan Injection",
    },
    "76": {
        "kisa_id": "2.10.11",
        "kisa_name": "뉴로모픽 하드웨어 프로세서 및 SNN 비동기 이벤트 통신 무결성 통제 (AER 프로토콜 암호화, 멤리스터 크로스바 전압 글리치 방어, STDP 가중치 변조 차단, ML-DSA-87 원격 증명)",
        "nist_csf_id": "PR.DS-12",
        "nist_csf_name": "Neuromorphic SNN Asynchronous Event Representation (AER) Integrity, Memristor Crossbar Glitch Hardening & Post-Quantum Hardware Attestation",
        "owasp_id": "LLM10:2025",
        "owasp_name": "Neuromorphic Hardware Glitch Fault Injection, Asynchronous AER Spike Hijacking & Synaptic Weight Drift Poisoning",
    },
    "77": {
        "kisa_id": "2.10.12",
        "kisa_name": "저궤도 군집 위성 광통신(ISL) 도플러 변이 보정 및 우주 양자키 분배(QKD) 무결성 통제 (위성 TLE 궤도 상태 EKF 감사, TT&C 업링크 FIPS 204 ML-DSA-87 명령 인가, 지상국-위성 간 CV-QKD 데코이 상태 보안)",
        "nist_csf_id": "PR.DS-13",
        "nist_csf_name": "Low Earth Orbit (LEO) Satellite Laser ISL Doppler Compensation, Ephemeris EKF Drift Guard & Continuous-Variable Space QKD Decoy Attestation",
        "owasp_id": "LLM10:2025",
        "owasp_name": "Satellite Laser Link Eavesdropping, Orbital Ephemeris Telemetry Spoofing & TT&C Uplink Injection",
    },
    "78": {
        "kisa_id": "2.10.13",
        "kisa_name": "연합 학습(Federated Learning) 비잔틴 모델 중독 공격 차단 및 차분 프라이버시(DP-SGD) 통제 (L2-Norm 그래디언트 클리핑, Multi-Krum/Trimmed-Mean 견고 집계, 가우시안 노이즈 주입 및 엡실론 예산 통제, NIST FIPS 204 ML-DSA-87 하드웨어 원격 증명)",
        "nist_csf_id": "PR.DS-14",
        "nist_csf_name": "Federated Learning Byzantine Model Poisoning Mitigation, Differential Privacy DP-SGD Epsilon Clamping & Secure Multi-Party Aggregation Hardware Attestation",
        "owasp_id": "LLM04:2025",
        "owasp_name": "Federated Learning Gradient Poisoning, Membership Inference Privacy Leakage & Byzantine Worker Sybil Manipulation",
    },
    "79": {
        "kisa_id": "2.10.14",
        "kisa_name": "6G NTN & O-RAN 통신망 인프라 제로 트러스트 보안 통제 (Near-RT RIC E2 SPIFFE mTLS 및 스키마 검증, Open Fronthaul eCPRI MACsec 및 NTS-PTP 동기화 방어, A1 서명 RBAC 및 UPF 슬라이스 TEID 격리, FIPS 203/204 사후양자 핸드오버 원격 증명)",
        "nist_csf_id": "PR.AC-08",
        "nist_csf_name": "6G NTN & O-RAN Disaggregated RIC Zero-Trust Attestation, Open Fronthaul MACsec/PTP Integrity & Post-Quantum Handover Protection",
        "owasp_id": "API10:2023",
        "owasp_name": "Rogue O-RAN xApp Injection, Open Fronthaul eCPRI/PTP Timing Spoofing & 6G NTN Slice Starvation",
    },
    "80": {
        "kisa_id": "2.10.15",
        "kisa_name": "CXL 3.1 & PCIe 6.0 분산 메모리 패브릭 제로 트러스트 통제 (Type-3 HDM 디코더 잠금, IDE AES-GCM-256 및 PASID DMA·Rowhammer 방어, CXL.cache 스누프 필터 격리 및 메모리 제로화, TDISP FIPS 204 ML-DSA-87 원격 증명)",
        "nist_csf_id": "PR.DS-15",
        "nist_csf_name": "CXL 3.1 Disaggregated Memory Fabric IDE Encryption, Snoop-Filter Side-Channel Isolation & TDISP Post-Quantum Attestation",
        "owasp_id": "A01:2025",
        "owasp_name": "CXL Type-3 HDM Remapping, Cross-Tenant CXL.cache Snoop Leakage & TDISP Hardware Attestation Bypass",
    },
    "81": {
        "kisa_id": "2.10.16",
        "kisa_name": "AI Computer-Use Agent(CUA) 브라우저 격리 통제 (오리진 화이트리스트·SPIFFE 바인딩, 시각적 IPI·숨겨진 DOM 차단, HITL 승인 게이트·레이트 리미트, FIPS 204 ML-DSA-87 실행 궤적 증명)",
        "nist_csf_id": "PR.AC-09",
        "nist_csf_name": "Autonomous Computer-Use Agent Browser Origin Isolation, Visual Prompt-Injection Defense & HITL Governance",
        "owasp_id": "LLM01:2025",
        "owasp_name": "Computer-Use Agent Visual Indirect Prompt Injection, DOM Clickjacking & Autonomous Action Hijacking",
    },
    "82": {
        "kisa_id": "2.10.17",
        "kisa_name": "AI 에이전틱 커머스 & 자율 결제 보안 통제 (위임 토큰 최소 권한·TTL/SPIFFE 바인딩, 자율 결제 한도·의도 HMAC 무결성, 웹훅 재전송·멱등성 방어, FIPS 204 ML-DSA-87 원장 쿼럼 증명)",
        "nist_csf_id": "PR.AC-10",
        "nist_csf_name": "Autonomous Agentic Payment Delegation Least-Privilege, Spend Cap & Anti-Replay Ledger Attestation",
        "owasp_id": "LLM06:2025",
        "owasp_name": "Excessive Agency in Agentic Commerce, Unbounded Payment Delegation & Webhook Replay Fraud",
    },
    "83": {
        "kisa_id": "2.10.18",
        "kisa_name": "멀티클라우드 AI 에이전트 SPIFFE/SPIRE 제로트러스트 메시 통제 (크로스-클라우드 Trust Bundle 서명·연합, 워크로드 어테스테이션·X.509-SVID 회전, Envoy/OPA mTLS·JWT-SVID 검증, FIPS 204 ML-DSA-87 원장 증명)",
        "nist_csf_id": "PR.AC-11",
        "nist_csf_name": "Multi-Cloud AI Agent SPIFFE/SPIRE Zero-Trust Mesh Federation, Short-Lived SVID & OPA Governance",
        "owasp_id": "A07:2025",
        "owasp_name": "Cross-Cloud SPIFFE Trust Bundle Spoofing, Workload Attestation Bypass & Mesh SVID Impersonation",
    },
    "84": {
        "kisa_id": "2.10.19",
        "kisa_name": "AI 에이전트 코드 실행 샌드박스 & eBPF/Wasm 격리 통제 (WASI Capability 최소화·Landlock LSM 격리, Seccomp-BPF 시스콜 차단·eBPF 정책 HMAC, Wasm Fuel·메모리 경계 보호, FIPS 204 ML-DSA-87 샌드박스 증명)",
        "nist_csf_id": "PR.PT-6",
        "nist_csf_name": "AI Agent Code Execution Sandbox Isolation via Wasmtime WASI, Landlock, Seccomp-BPF & eBPF LSM",
        "owasp_id": "LLM05:2025",
        "owasp_name": "Improper Output Handling & Unsandboxed AI Agent Code Execution / Container Escape",
    },
    "85": {
        "kisa_id": "2.10.20",
        "kisa_name": "포스트 양자 펌웨어 서명 & 하드웨어 Root-of-Trust 무결성 통제 (DICE UDI·FIPS 204 ML-DSA-87 부트 검증, 단조 카운터 안티 롤백·PCR HMAC 봉인, BMC JTAG/UART 디버그 봉쇄·Redfish SPIFFE mTLS, X25519_MLKEM768 + ML-DSA-87 RoT 쿼럼 증명)",
        "nist_csf_id": "PR.DS-12",
        "nist_csf_name": "Post-Quantum Firmware Root-of-Trust via DICE, Anti-Rollback Monotonic Counters & FIPS 204 ML-DSA-87",
        "owasp_id": "A08:2025",
        "owasp_name": "Hardware/Firmware Software Integrity Failure, Quantum-Vulnerable Boot Signing & Anti-Rollback Bypass",
    },
    "86": {
        "kisa_id": "2.10.21",
        "kisa_name": "기밀 GPU TEE & HBM3 메모리 암호화 통제 (CC 모드·TDISP/SPDM 잠금, HBM3 AES-GCM-256 바운스 버퍼·VRAM 제로화, MIG 멀티테넌트 격리, PQC 3노드 GPU TEE 증명)",
        "nist_csf_id": "PR.DS-13",
        "nist_csf_name": "Confidential GPU TEE & HBM3 Memory Encryption via TDISP/SPDM & MIG Isolation",
        "owasp_id": "LLM06:2025",
        "owasp_name": "Confidential AI Accelerator Memory Leakage, Unencrypted GPU DMA & Multi-Tenant MIG Side-Channel",
    },
    "87": {
        "kisa_id": "2.10.22",
        "kisa_name": "AI 에이전트 공급망 SLSA v1.0 & Sigstore Cosign 통제 (SHA-256 락파일·Typosquatting 차단, Cosign/Rekor 검증, CycloneDX 1.6 SBOM/VEX & MCP 스키마 핀닝, PQC 출처 쿼럼 증명)",
        "nist_csf_id": "ID.SC-6",
        "nist_csf_name": "Agentic Software Supply Chain Integrity via SLSA v1.0, Sigstore Cosign & CycloneDX SBOM",
        "owasp_id": "LLM03:2025",
        "owasp_name": "AI Agent Supply Chain Compromise, Dependency Confusion & Poisoned MCP Tool Schemas",
    },
    "88": {
        "kisa_id": "2.10.23",
        "kisa_name": "소버린 제로 트러스트 메시 통합 거버넌스 (DICE RoT+SPIFFE 신원, eBPF LSM/Wasm 0ms 봉쇄, Dual-LLM+DPoP 통제, X25519_MLKEM768+ML-DSA-87 최종 쿼럼 증명)",
        "nist_csf_id": "GV.OC-6",
        "nist_csf_name": "Sovereign Zero-Trust Mesh Capstone Governance Across Silicon, Kernel, Agent & PQC Layers",
        "owasp_id": "A01:2025",
        "owasp_name": "Cross-Layer Zero-Trust Mesh Breakdown & Sovereign Attestation Bypass",
    },
    "89": {
        "kisa_id": "2.10.24",
        "kisa_name": "에이전틱 OS 커널 격리 & eBPF LSM 정책 통제 (cap_drop=ALL·UserNS, eBPF LSM bprm/file_open 정책 HMAC, Landlock ABI v4·Seccomp ptrace/bpf 차단, X25519_MLKEM768+ML-DSA-87 커널 쿼럼 증명)",
        "nist_csf_id": "PR.PT-6",
        "nist_csf_name": "Agentic OS Kernel Containment via eBPF LSM, Landlock ABI v4 & Seccomp-BPF",
        "owasp_id": "A05:2025",
        "owasp_name": "Agentic OS Kernel Escape, Unsigned eBPF Policy Tampering & Syscall Containment Bypass",
    },
    "90": {
        "kisa_id": "2.10.25",
        "kisa_name": "AI 에이전트 메모리 방화벽 & RAG 컨텍스트 증명 (IPI 청크 살균, HMAC-SHA256 출처 서명, 크로스 세션 TTL·PII 마스킹, X25519_MLKEM768+ML-DSA-87 메모리 쿼럼 증명)",
        "nist_csf_id": "PR.DS-11",
        "nist_csf_name": "AI Agent Memory Firewall, Signed Provenance & Confidential RAG Attestation",
        "owasp_id": "LLM01:2025",
        "owasp_name": "RAG Indirect Prompt Injection, Persistent Memory Poisoning & Cross-Tenant Recall Leakage",
    },
    "91": {
        "kisa_id": "2.10.26",
        "kisa_name": "AI 에이전트 위임 체인 & OAuth RAR/DPoP 권한 경계 방어 (RFC 9396 RAR 와일드카드 차단, RFC 9449 DPoP JTI 리플레이 방어, 위임 깊이·스코프 감쇠, X25519_MLKEM768+ML-DSA-87 위임 쿼럼 증명)",
        "nist_csf_id": "PR.AA-06",
        "nist_csf_name": "Agentic Delegation Chain Attenuation, Sender-Constrained DPoP & RAR Governance",
        "owasp_id": "LLM06:2025",
        "owasp_name": "Excessive Agency, Confused Deputy Delegation Escalation & Bearer Token Replay",
    },
    "92": {
        "kisa_id": "2.10.27",
        "kisa_name": "AI 에이전트 런타임 동적 툴 서명 & SBOM 무결성 검증 (SLSA v1.0 Cosign 서명, CycloneDX 1.6 Typosquatting/CVSS 차단, SHA-256 핀닝, X25519_MLKEM768+ML-DSA-87 SBOM 쿼럼 증명)",
        "nist_csf_id": "GV.SC-09",
        "nist_csf_name": "Runtime Agentic Tool Signing, CycloneDX SBOM & PQC Quorum Attestation",
        "owasp_id": "LLM03:2025",
        "owasp_name": "Supply Chain Vulnerabilities, Unsigned MCP Tool Rug-Pull & Unpinned Dynamic Plugins",
    },
    "93": {
        "kisa_id": "2.5.3",
        "kisa_name": "AI 에이전트 불변 감사 원장 & 포렌식 트리아지 (SHA-256 머클 체인, CoT HMAC 단조 시계, WORM PII 볼트, X25519_MLKEM768+ML-DSA-87 감사 쿼럼 증명)",
        "nist_csf_id": "DE.AE-06",
        "nist_csf_name": "Immutable Agentic Merkle Audit Ledger, WORM Forensics & PQC Quorum Attestation",
        "owasp_id": "LLM09:2025",
        "owasp_name": "Audit Log Tampering, Backdated Reasoning Trace & Forensic Artifact Exposure",
    },
}

@dataclass
class VulnerabilityFinding:
    vuln_id: str
    lab_id: str
    lab_title: str
    name: str
    category: str
    cvss_vector: str
    mitre_id: str
    mitre_technique: str
    mitre_tactic: str
    impact: str
    description: str
    affected_component: str
    remediation: str
    calculated_score: float = 0.0
    severity: str = "Medium"
    live_active: bool = False
    kisa_id: str = ""
    kisa_name: str = ""
    nist_csf_id: str = ""
    nist_csf_name: str = ""
    owasp_id: str = ""
    owasp_name: str = ""

    def __post_init__(self):
        cvss_info = CVSS31Calculator.calculate(self.cvss_vector)
        self.calculated_score = cvss_info["base_score"]
        self.severity = cvss_info["severity"]
        cmap = COMPLIANCE_MAP.get(self.lab_id, {})
        if not self.kisa_id:
            self.kisa_id = cmap.get("kisa_id", "2.10.2")
            self.kisa_name = cmap.get("kisa_name", "취약점 점검 및 조치")
        if not self.nist_csf_id:
            self.nist_csf_id = cmap.get("nist_csf_id", "PR.PS-01")
            self.nist_csf_name = cmap.get("nist_csf_name", "Platform Security")
        if not self.owasp_id:
            self.owasp_id = cmap.get("owasp_id", "A05:2021")
            self.owasp_name = cmap.get("owasp_name", "Security Misconfiguration")


from tools.report_catalog import LAB_CATALOG


# ============================================================================
# 3. Security Report Generator Engine (Markdown, HTML, JSON)
# ============================================================================

class SecurityReportGenerator:
    """등록된 전체 실습 랩 취약점 데이터를 종합하여 표준화된 진단 보고서를 렌더링하는 엔진"""

    def __init__(
        self,
        selected_labs: Optional[List[str]] = None,
        severity_filter: Optional[List[str]] = None,
        live_status: bool = False
    ):
        if not selected_labs:
            self.selected_lab_ids = sorted(LAB_CATALOG.keys(), key=lambda x: int(x))
        else:
            self.selected_lab_ids = [str(x).zfill(2) for x in selected_labs if str(x).zfill(2) in LAB_CATALOG]

        self.severity_filter = [s.capitalize() for s in severity_filter] if severity_filter else None
        self.live_status = live_status
        self.active_lab_ids = self._detect_active_labs() if live_status else set()

        self.findings: List[VulnerabilityFinding] = []
        for lid in self.selected_lab_ids:
            lab = LAB_CATALOG[lid]
            for f in lab.get("findings", []):
                finding = VulnerabilityFinding(
                    vuln_id=f["vuln_id"],
                    lab_id=lid,
                    lab_title=lab["title"],
                    name=f["name"],
                    category=lab["category"],
                    cvss_vector=f["cvss_vector"],
                    mitre_id=f["mitre_id"],
                    mitre_technique=f["mitre_technique"],
                    mitre_tactic=f["mitre_tactic"],
                    impact=f.get("impact", ""),
                    description=f.get("description", f.get("impact", "")),
                    affected_component=f.get("affected_component", f.get("component", "Core Application Service")),
                    remediation=f.get("remediation", ""),
                    live_active=(lid in self.active_lab_ids)
                )
                if self.severity_filter and finding.severity not in self.severity_filter:
                    continue
                self.findings.append(finding)

    def _detect_active_labs(self) -> set[str]:
        active = set()
        try:
            res = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    m = re.search(r"lab(\d{1,3})", line, re.IGNORECASE)
                    if m:
                        active.add(m.group(1).zfill(2))
        except (OSError, subprocess.SubprocessError):
            pass
        return active

    def get_summary_stats(self) -> Dict[str, Any]:
        total_vulns = len(self.findings)
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
        tactic_counts: Dict[str, int] = {}
        category_counts: Dict[str, int] = {}
        kisa_counts: Dict[str, int] = {}
        nist_counts: Dict[str, int] = {}
        owasp_counts: Dict[str, int] = {}
        total_score = 0.0

        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            tactic_counts[f.mitre_tactic] = tactic_counts.get(f.mitre_tactic, 0) + 1
            category_counts[f.category] = category_counts.get(f.category, 0) + 1
            k_key = f"{f.kisa_id} {f.kisa_name}" if f.kisa_id else "Unmapped"
            kisa_counts[k_key] = kisa_counts.get(k_key, 0) + 1
            n_key = f"{f.nist_csf_id} {f.nist_csf_name}" if f.nist_csf_id else "Unmapped"
            nist_counts[n_key] = nist_counts.get(n_key, 0) + 1
            o_key = f"{f.owasp_id} {f.owasp_name}" if f.owasp_id else "Unmapped"
            owasp_counts[o_key] = owasp_counts.get(o_key, 0) + 1
            total_score += f.calculated_score

        avg_score = round(total_score / total_vulns, 1) if total_vulns else 0.0

        return {
            "total_labs": len(self.selected_lab_ids),
            "total_findings": total_vulns,
            "average_cvss": avg_score,
            "severity_counts": severity_counts,
            "tactic_counts": tactic_counts,
            "category_counts": category_counts,
            "kisa_counts": kisa_counts,
            "nist_csf_counts": nist_counts,
            "owasp_counts": owasp_counts,
            "live_active_labs": len(self.active_lab_ids),
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    def to_csv(self) -> str:
        """감사팀 및 엑셀 보고서용 UTF-8 BOM CSV 생성"""
        output = io.StringIO()
        output.write("\ufeff")
        writer = csv.writer(output)
        writer.writerow([
            "Finding_ID", "Lab_ID", "Lab_Title", "Category", "Vulnerability_Name",
            "Severity", "CVSS_Score", "CVSS_Vector", "MITRE_ID", "MITRE_Technique",
            "MITRE_Tactic", "KISA_ISMSP", "NIST_CSF_2_0", "OWASP_Top_10",
            "Affected_Component", "Live_Active", "Impact", "Remediation"
        ])
        for f in self.findings:
            writer.writerow([
                f.vuln_id, f.lab_id, f.lab_title, f.category, f.name,
                f.severity, f.calculated_score, f.cvss_vector, f.mitre_id, f.mitre_technique,
                f.mitre_tactic, f"{f.kisa_id} {f.kisa_name}", f"{f.nist_csf_id} {f.nist_csf_name}",
                f"{f.owasp_id} {f.owasp_name}",
                f.affected_component, "Active" if f.live_active else "Inactive",
                f.impact, f.remediation
            ])
        return output.getvalue()

    def to_json(self) -> str:
        stats = self.get_summary_stats()
        data = {
            "report_title": "VibeHacking Enterprise Security Diagnostic & Threat Assessment Report",
            "metadata": stats,
            "findings": [asdict(f) for f in self.findings]
        }
        return json.dumps(data, indent=2, ensure_ascii=False)

    def to_markdown(self) -> str:
        from tools.report_renderer import render_markdown_report
        return render_markdown_report(self.findings, self.get_summary_stats(), self.live_status, self.severity_filter)

    def to_html(self) -> str:
        from tools.report_renderer import render_html_report
        return render_html_report(self.findings, self.get_summary_stats())


# ============================================================================
# 4. Standalone CLI Entry Point
# ============================================================================

def main():
    import argparse
    parser = argparse.ArgumentParser(description="VibeHacking Security Diagnostic Report Generator")
    parser.add_argument("--lab-id", nargs="*", help="Filter by specific lab IDs (e.g. 01 42 45)")
    parser.add_argument("--severity", nargs="*", help="Filter by severity levels (Critical High Medium Low)")
    parser.add_argument("--live", action="store_true", help="Probe running lab containers and mark active attack surfaces")
    parser.add_argument("--format", choices=["md", "html", "json", "csv"], default="md", help="Output format (default: md)")
    parser.add_argument("--output", "-o", help="Output file path (default: stdout)")
    parser.add_argument("--summary", action="store_true", help="Print summary stats only")

    args = parser.parse_args()

    gen = SecurityReportGenerator(
        selected_labs=args.lab_id,
        severity_filter=args.severity,
        live_status=args.live
    )

    if args.summary:
        stats = gen.get_summary_stats()
        print(json.dumps(stats, indent=2, ensure_ascii=False))
        return

    if args.format == "json":
        output_str = gen.to_json()
    elif args.format == "html":
        output_str = gen.to_html()
    elif args.format == "csv":
        output_str = gen.to_csv()
    else:
        output_str = gen.to_markdown()

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_str, encoding="utf-8")
        print(f"✓ Security report generated successfully: {out_path} ({len(output_str)} bytes)")
    else:
        print(output_str)


if __name__ == "__main__":
    main()
