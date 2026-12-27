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
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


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


LAB_CATALOG: Dict[str, Dict[str, Any]] = {
    "01": {
        "title": "01 Web Vulnerabilities (DVWA/JuiceShop/WebGoat)",
        "category": "Web Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0101",
                "name": "SQL Injection & Stored Cross-Site Scripting (XSS)",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1190",
                "mitre_technique": "Exploit Public-Facing Application",
                "mitre_tactic": "Initial Access",
                "impact": "Unrestricted backend database exfiltration, credential dumping, and administrative session hijacking.",
                "description": "User-supplied input is directly concatenated into SQL queries and rendered unescaped in HTML DOM.",
                "affected_component": "/vulnerabilities/sqli/ & /vulnerabilities/xss_s/",
                "remediation": "Apply parameterized prepared statements (PDO/PreparedStatement) and context-aware HTML entity encoding (DOMPurify)."
            }
        ]
    },
    "02": {
        "title": "02 Binary Exploitation & Memory Safety",
        "category": "Binary & System",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0201",
                "name": "Stack-based Buffer Overflow & ROP Chain Hijack",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1203",
                "mitre_technique": "Exploitation for Client Execution",
                "mitre_tactic": "Execution",
                "impact": "Remote code execution within the process context, arbitrary shellcode execution, and host compromise.",
                "description": "Unbounded gets() / strcpy() calls overwrite function return addresses allowing control flow hijacking.",
                "affected_component": "ELF binary pwn_server (ports 10001-10005)",
                "remediation": "Enable compiler mitigations (Canary -fstack-protector-all, PIE, Full RELRO) and bounds-checked string functions."
            }
        ]
    },
    "03": {
        "title": "03 Network Infrastructure & Protocol Pivot",
        "category": "Network Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0301",
                "name": "Insecure Service Configuration & Lateral Pivoting",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
                "mitre_id": "T1021",
                "mitre_technique": "Remote Services",
                "mitre_tactic": "Lateral Movement",
                "impact": "Unrestricted internal subnet reconnaissance and lateral movement across DMZ boundary.",
                "description": "Weak SSH credentials and permissive DNS AXFR zone transfer expose entire internal topology.",
                "affected_component": "Internal gateway router & BIND9 service",
                "remediation": "Disable anonymous DNS zone transfer, enforce public key SSH authentication, and segment network VLANs."
            }
        ]
    },
    "04": {
        "title": "04 Anti-Reverse Engineering & Obfuscation",
        "category": "Reverse Engineering",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0401",
                "name": "Dynamic Analysis Detection & Evasion Routines",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
                "mitre_id": "T1027",
                "mitre_technique": "Obfuscated Files or Information",
                "mitre_tactic": "Defense Evasion",
                "impact": "Security tool blinding, automated sandbox evasion, and undetected malware execution.",
                "description": "RDTSC timing checks, IsDebuggerPresent APIs, and control flow flattening thwart reverse engineering.",
                "affected_component": "Client license verification daemon",
                "remediation": "Deploy kernel-level hypervisor tracing and automated symbolic execution disassemblers."
            }
        ]
    },
    "05": {
        "title": "05 Linux Hardening & Privilege Escalation",
        "category": "System Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0501",
                "name": "Insecure SUID Binary & Cron Job Root Escalation",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1068",
                "mitre_technique": "Exploitation for Privilege Escalation",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Complete root compromise from an unprivileged shell account.",
                "description": "Custom SUID binary executes relative paths without sanitize_path, vulnerable to PATH hijacking.",
                "affected_component": "/usr/local/bin/backup_agent (SUID root)",
                "remediation": "Remove unneeded SUID flags (chmod u-s), audit crontab file permissions, and restrict sudo privileges."
            }
        ]
    },
    "06": {
        "title": "06 Malicious Document & Macro Analysis",
        "category": "Malware Analysis",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0601",
                "name": "VBA AutoOpen Macro Execution & Payload Drop",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
                "mitre_id": "T1204.002",
                "mitre_technique": "User Execution: Malicious File",
                "mitre_tactic": "Execution",
                "impact": "Remote endpoint infection via weaponized phishing attachments.",
                "description": "Embedded VBA macro executes shell strings upon document open to fetch external stager.",
                "affected_component": "Invoice_Q3_Review.docm",
                "remediation": "Block macros across all untrusted Office documents via Group Policy (Block macros from running in Office files from the Internet)."
            }
        ]
    },
    "07": {
        "title": "07 Digital Forensics & Volatility Memory Triage",
        "category": "Forensics",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0701",
                "name": "In-Memory Reflective DLL Injection & Process Hollowing",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1055.012",
                "mitre_technique": "Process Injection: Process Hollowing",
                "mitre_tactic": "Defense Evasion",
                "impact": "Stealthy execution of C2 agent masquerading as trusted svchost.exe without touching disk.",
                "description": "Unbacked memory pages with PAGE_EXECUTE_READWRITE permissions detected in memory dump.",
                "affected_component": "Target memory capture memory.raw",
                "remediation": "Enforce kernel driver signature verification, EDR memory threat protection, and periodic memory volatility triage."
            }
        ]
    },
    "08": {
        "title": "08 Python Security & Prototype Vulnerability",
        "category": "Application Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0801",
                "name": "Insecure Pickle Deserialization Remote Code Execution",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1059.006",
                "mitre_technique": "Command and Scripting Interpreter: Python",
                "mitre_tactic": "Execution",
                "impact": "Arbitrary OS command execution via untrusted object reconstruction (__reduce__ exploit).",
                "description": "Server deserializes client-supplied base64 session tokens directly with pickle.loads().",
                "affected_component": "/api/session/restore endpoint",
                "remediation": "Replace pickle with safe serializers (JSON, Protocol Buffers, or HMAC-signed tokens)."
            }
        ]
    },
    "09": {
        "title": "09 Advanced Exploit Engineering & Heap Feng Shui",
        "category": "Binary & System",
        "findings": [
            {
                "vuln_id": "VIBE-2026-0901",
                "name": "Glibc Tcache Poisoning & Arbitrary Write-What-Where",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1068",
                "mitre_technique": "Exploitation for Privilege Escalation",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Arbitrary code execution via heap pointer corruption and __free_hook overwriting.",
                "description": "Double free in user chunk allows poisoned tcache next pointer to point to arbitrary memory addresses.",
                "affected_component": "Heap manager chunk allocator",
                "remediation": "Upgrade glibc to >= 2.32 (with safe-linking pointer mangling) and nullify pointers immediately after free."
            }
        ]
    },
    "10": {
        "title": "10 Enterprise Penetration Testing & Methodology",
        "category": "Offensive Operations",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1001",
                "name": "Weak Domain Controller Delegation & AS-REP Roasting",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1558.004",
                "mitre_technique": "Steal or Forge Kerberos Tickets: AS-REP Roasting",
                "mitre_tactic": "Credential Access",
                "impact": "Offline password cracking of service accounts without pre-authentication.",
                "description": "Accounts configured with DONT_REQ_PREAUTH return encrypted TGTs to unauthenticated attackers.",
                "affected_component": "Active Directory Kerberos KDC (Port 88)",
                "remediation": "Enforce Kerberos pre-authentication across all domain accounts and mandate 25+ character complex passwords."
            }
        ]
    },
    "11": {
        "title": "11 AI/LLM Security & Prompt Injection",
        "category": "AI Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1101",
                "name": "Indirect Prompt Injection & Tool Calling Hijack",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter",
                "mitre_tactic": "Execution",
                "impact": "Autonomous LLM agent executes unauthorized file modifications and exfiltrates internal credentials.",
                "description": "Untrusted external data processed by LLM overrides system prompt instructions and manipulates MCP tools.",
                "affected_component": "AI Assistant Agent & Tools Engine",
                "remediation": "Implement dual-LLM verification, strict JSON schema parameter validation, and user confirmation gates for critical tools."
            }
        ]
    },
    "12": {
        "title": "12 Bug Bounty Web Applications & Business Logic",
        "category": "Web Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1201",
                "name": "Insecure Direct Object Reference (IDOR) & Race Condition",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1078",
                "mitre_technique": "Valid Accounts",
                "mitre_tactic": "Defense Evasion",
                "impact": "Unauthorized access to other tenants' financial records and coupon double-spending via concurrency flaws.",
                "description": "API fails to verify user authorization on record identifiers and lacks database row locks during transaction processing.",
                "affected_component": "/api/v2/orders/{order_id} & /api/v2/coupons/redeem",
                "remediation": "Enforce object-level access control (ABAC/RBAC) and database pessimistic locking (SELECT FOR UPDATE)."
            }
        ]
    },
    "13": {
        "title": "13 SOC & Blue Team SIEM Threat Detection",
        "category": "Blue Team & SOC",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1301",
                "name": "Log Evasion & Unmonitored PowerShell Downgrade",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1059.001",
                "mitre_technique": "Command and Scripting Interpreter: PowerShell",
                "mitre_tactic": "Execution",
                "impact": "Silent execution of malicious scripts without generating Script Block Logging (EID 4104) telemetry.",
                "description": "Attacker invokes PowerShell version 2.0 (-Version 2) to bypass Script Block and Transcription logging.",
                "affected_component": "Windows PowerShell 2.0 Engine",
                "remediation": "Uninstall PowerShell 2.0 feature (Disable-WindowsOptionalFeature) and enforce AppLocker Constrained Language Mode."
            }
        ]
    },
    "14": {
        "title": "14 Cloud Security & Kubernetes Container Breakout",
        "category": "Cloud Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1401",
                "name": "Privileged Container Host Escape via cgroups release_agent",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Full host operating system takeover from within an isolated container pod.",
                "description": "Container running with --privileged flag mounts host cgroup hierarchy and configures release_agent script.",
                "affected_component": "Kubernetes worker node runtime",
                "remediation": "Disallow privileged containers via Kubernetes Pod Security Admission (restricted profile) and drop CAP_SYS_ADMIN."
            }
        ]
    },
    "15": {
        "title": "15 Wireless Security & WPA3 SAE Auditing",
        "category": "Wireless Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1501",
                "name": "WPA3 Transition Mode SAE Downgrade & Side-Channel Leak",
                "cvss_vector": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "mitre_id": "T1557",
                "mitre_technique": "Adversary-in-the-Middle",
                "mitre_tactic": "Credential Access",
                "impact": "Recovery of Wi-Fi pre-shared key via hunting-and-pecking timing analysis.",
                "description": "WPA3 SAE transition mode allows Rogue APs to spoof SSID and force legacy WPA2 4-way handshakes.",
                "affected_component": "WPA3 Enterprise Access Point",
                "remediation": "Disable transition mode; enforce WPA3-Enterprise 192-bit only with 802.11w Protected Management Frames (PMF)."
            }
        ]
    },
    "16": {
        "title": "16 Cryptographic Engineering & Key Exchange",
        "category": "Cryptography",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1601",
                "name": "Weak Diffie-Hellman Group & Small Subgroup Confinement",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "mitre_id": "T1600",
                "mitre_technique": "Weaken Encryption",
                "mitre_tactic": "Defense Evasion",
                "impact": "Eavesdropping and offline recovery of shared session secrets across encrypted tunnels.",
                "description": "DH parameters use composite or non-safe primes, enabling attackers to confine keys to small subgroups.",
                "affected_component": "Custom TLS / IPsec Key Negotiation Daemon",
                "remediation": "Mandate standardized RFC 7919 FFDHE groups (>= 3072-bit) or Curve25519 / NIST P-256."
            }
        ]
    },
    "17": {
        "title": "17 Red Team Operations & C2 Infrastructure",
        "category": "Red Team",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1701",
                "name": "Domain Fronting & HTTPS Malleable C2 Beaconing",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1071.001",
                "mitre_technique": "Application Layer Protocol: Web Protocols",
                "mitre_tactic": "Command and Control",
                "impact": "Long-term persistent remote command and control bypassing egress perimeter firewalls.",
                "description": "TLS SNI matches trusted CDN while HTTP Host header routes traffic to malicious hidden C2 backend.",
                "affected_component": "Corporate perimeter edge proxy",
                "remediation": "Deploy TLS interception with SNI-Host header consistency checks and high-entropy DNS/HTTP inspection."
            }
        ]
    },
    "18": {
        "title": "18 DevSecOps & CI/CD Pipeline Security",
        "category": "DevSecOps",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1801",
                "name": "GitHub Actions Workflow Poisoning (Pwn Request)",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1195.002",
                "mitre_technique": "Supply Chain Compromise: Compromise Software Supply Chain",
                "mitre_tactic": "Initial Access",
                "impact": "Extraction of production deployment cloud credentials and automated release poisoning.",
                "description": "Workflow triggers on pull_request_target and checks out untrusted fork code with privileged repository secrets.",
                "affected_component": ".github/workflows/deploy.yml",
                "remediation": "Never checkout pull request code with write tokens; use standard pull_request trigger or separate triage pipelines."
            }
        ]
    },
    "19": {
        "title": "19 Assembly Language & CPU Architecture",
        "category": "Binary & System",
        "findings": [
            {
                "vuln_id": "VIBE-2026-1901",
                "name": "Return-to-CSU & JOP (Jump-Oriented Programming)",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1055",
                "mitre_technique": "Process Injection",
                "mitre_tactic": "Defense Evasion",
                "impact": "Bypassing W^X / DEP protections using universal libc initialization gadgets.",
                "description": "Exploit chains __libc_csu_init functions to initialize register arguments (rdi, rsi, rdx) for arbitrary syscalls.",
                "affected_component": "Compiled x86_64 target binary",
                "remediation": "Compile with GCC 11+ which eliminates unused CSU stub routines, or enforce Intel CET / Shadow Stack."
            }
        ]
    },
    "20": {
        "title": "20 Shell Scripting Security & Command Injection",
        "category": "Application Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2001",
                "name": "Unquoted Variable Expansion & Argument Injection",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1059.004",
                "mitre_technique": "Command and Scripting Interpreter: Unix Shell",
                "mitre_tactic": "Execution",
                "impact": "Privilege escalation and arbitrary command execution through bash wildcard globbing.",
                "description": "Scripts use unquoted \"$@\" and \"*\" in tar or chown commands, vulnerable to option injection (--checkpoint-action).",
                "affected_component": "/usr/local/sbin/backup.sh",
                "remediation": "Always quote shell variables (\"$var\"), avoid passing wildcards to external commands, and use absolute paths."
            }
        ]
    },
    "21": {
        "title": "21 Windows Exploitation & Active Directory",
        "category": "Windows & AD",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2101",
                "name": "ZeroLogon (CVE-2020-1472) & Pass-the-Hash",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1210",
                "mitre_technique": "Exploitation of Remote Services",
                "mitre_tactic": "Lateral Movement",
                "impact": "Instant Domain Controller administrative takeover and NTDS.dit extraction.",
                "description": "Flawed AES-CFB8 implementation in Netlogon protocol allows setting machine account password to empty.",
                "affected_component": "Windows Netlogon Service (MS-NRPC)",
                "remediation": "Apply Microsoft security update MS-NRPC, enforce Secure RPC for all machine accounts, and monitor Event ID 5829."
            }
        ]
    },
    "22": {
        "title": "22 Password Security & Credential Dumping",
        "category": "Identity & Credential",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2201",
                "name": "LSASS Memory Dumping & DCSync Replication Abuse",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1003.001",
                "mitre_technique": "OS Credential Dumping: LSASS Memory",
                "mitre_tactic": "Credential Access",
                "impact": "Extraction of plaintext passwords, Kerberos tickets, and Golden Ticket forgery.",
                "description": "Mimikatz reads unencrypted credentials from LSASS memory via SeDebugPrivilege.",
                "affected_component": "Local Security Authority Subsystem Service (LSASS)",
                "remediation": "Enable LSA RunAsPPL (Protected Process Light) and Credential Guard (Virtualization-based Security)."
            }
        ]
    },
    "23": {
        "title": "23 Database Security & Privilege Escalation",
        "category": "Database Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2301",
                "name": "Database Superuser Misconfiguration & xp_cmdshell",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter",
                "mitre_tactic": "Execution",
                "impact": "Direct host operating system RCE via database administrative procedures.",
                "description": "MSSQL sa account enabled with xp_cmdshell allowed to invoke system commands under SYSTEM context.",
                "affected_component": "Microsoft SQL Server Master Database",
                "remediation": "Disable xp_cmdshell, enforce least privilege database service accounts, and revoke sa login."
            }
        ]
    },
    "24": {
        "title": "24 Network Infrastructure & Cisco Switch Security",
        "category": "Network Infrastructure",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2401",
                "name": "VLAN Hopping & STP Topology Manipulation",
                "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1557.002",
                "mitre_technique": "Adversary-in-the-Middle: ARP Poisoning",
                "mitre_tactic": "Credential Access",
                "impact": "Inter-VLAN bridge breakout, rogue root bridge injection, and traffic interception.",
                "description": "DTP (Dynamic Trunking Protocol) enabled by default on access ports allows attackers to negotiate 802.1Q trunks.",
                "affected_component": "Cisco Catalyst Switch Access Ports",
                "remediation": "Disable DTP (switchport nonegotiate), enable BPDU Guard, Port Security, and Dynamic ARP Inspection (DAI)."
            }
        ]
    },
    "25": {
        "title": "25 Threat Intelligence & STIX/TAXII Integration",
        "category": "Threat Intelligence",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2501",
                "name": "Indicator Poisoning & TAXII Server Impersonation",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:H",
                "mitre_id": "T1566",
                "mitre_technique": "Phishing",
                "mitre_tactic": "Initial Access",
                "impact": "SIEM false positive storm, denial of service on SOC detection pipelines, and indicator suppression.",
                "description": "TAXII feed consumer accepts unverified HTTPS certificates, allowing MITM indicator injection.",
                "affected_component": "Threat Intel Automation Platform (STIX 2.1)",
                "remediation": "Enforce strict TLS certificate pinning and cryptographic signature verification on all incoming STIX bundles."
            }
        ]
    },
    "26": {
        "title": "26 Linux Hardening & CIS Benchmark Compliance",
        "category": "System Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2601",
                "name": "CIS Benchmark Non-Compliance & Insecure Sysctl Settings",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1562.001",
                "mitre_technique": "Impair Defenses: Disable or Modify Tools",
                "mitre_tactic": "Defense Evasion",
                "impact": "IP spoofing, ICMP redirect exploitation, and kernel core dump credential leaks.",
                "description": "Kernel variables net.ipv4.conf.all.accept_redirects=1 and fs.suid_dumpable=1 left at insecure defaults.",
                "affected_component": "/etc/sysctl.conf & Linux Kernel runtime",
                "remediation": "Apply CIS Distribution-Independent Linux Benchmark Level 2 Hardening profile."
            }
        ]
    },
    "27": {
        "title": "27 IoT Security & Firmware Emulation",
        "category": "IoT & Embedded",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2701",
                "name": "Hardcoded Firmware Backdoor & Unauthenticated Telnet",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1078.001",
                "mitre_technique": "Valid Accounts: Default Accounts",
                "mitre_tactic": "Initial Access",
                "impact": "Mass device recruitment into Mirai-style IoT botnet and remote root shell access.",
                "description": "Firmware root filesystem contains static root password hash in /etc/shadow and open telnet on port 23.",
                "affected_component": "Smart Router Firmware squashfs image",
                "remediation": "Remove default credentials, disable unencrypted telnet, and mandate unique per-device bootstrap passwords."
            }
        ]
    },
    "28": {
        "title": "28 Mobile Security & Android Reversing",
        "category": "Mobile Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2801",
                "name": "Exported Activity & Insecure Broadcast Receiver",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1404",
                "mitre_technique": "Exploitation for Privilege Escalation",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Malicious 3rd-party apps trigger internal banking money transfers without user consent.",
                "description": "AndroidManifest.xml declares com.bank.TransferActivity with android:exported=\"true\" without permission check.",
                "affected_component": "com.vibe.mobile.bank APK",
                "remediation": "Set android:exported=\"false\" on internal components or enforce custom signature-level permissions."
            }
        ]
    },
    "29": {
        "title": "29 Active Directory Certificate Services (AD CS)",
        "category": "Windows & AD",
        "findings": [
            {
                "vuln_id": "VIBE-2026-2901",
                "name": "AD CS ESC1 SAN Injection & Domain Admin Takeover",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1649",
                "mitre_technique": "Steal or Forge Authentication Certificates",
                "mitre_tactic": "Credential Access",
                "impact": "Instant elevation from low-priv user to Enterprise Domain Administrator via PKINIT certificate authentication.",
                "description": "Certificate template allows ENROLLEE_SUPPLIES_SAN and Client Authentication EKU with broad enrollment permissions.",
                "affected_component": "Active Directory Certificate Template 'UserWebServer'",
                "remediation": "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME on templates and require Manager Approval."
            }
        ]
    },
    "30": {
        "title": "30 Binary Analysis & Advanced Deobfuscation (Ghidra)",
        "category": "Reverse Engineering",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3001",
                "name": "Control Flow Flattening & Opaque Predicate Tampering",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
                "mitre_id": "T1027",
                "mitre_technique": "Obfuscated Files or Information",
                "mitre_tactic": "Defense Evasion",
                "impact": "Protection bypass in high-value intellectual property and proprietary licensing software.",
                "description": "Automated symbolic deobfuscation simplifies state variable dispatchers, revealing core cryptographic routines.",
                "affected_component": "Protected proprietary daemon (GhidraRev)",
                "remediation": "Adopt virtualization-based obfuscation (VMProtect) and server-side hardware-backed attestation."
            }
        ]
    },
    "31": {
        "title": "31 OAuth 2.0 & OIDC SSO Security",
        "category": "Web Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3101",
                "name": "Loose Regex Redirect URI & JWT Algorithm Confusion",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                "mitre_id": "T1556",
                "mitre_technique": "Modify Authentication Process",
                "mitre_tactic": "Credential Access",
                "impact": "Single Sign-On account takeover and authorization code leakage to attacker server.",
                "description": "Identity provider permits wildcard redirect URIs (oauth.example.com.attacker.com) and accepts HS256 with public RSA key.",
                "affected_component": "/oauth/authorize & /oauth/token endpoints",
                "remediation": "Enforce strict exact string match on redirect_uri and enforce asymmetric RS256/ES256 verification only."
            }
        ]
    },
    "32": {
        "title": "32 BGP Route Hijack & RPKI ROV Security",
        "category": "Network Infrastructure",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3201",
                "name": "BGP Sub-Prefix Hijacking & AS-Path Forgery",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1584.004",
                "mitre_technique": "Compromise Infrastructure: Server",
                "mitre_tactic": "Resource Development",
                "impact": "Global traffic redirection, man-in-the-middle decryption of financial traffic, and Internet blackout.",
                "description": "Rogue BGP peer advertises /24 sub-prefix overriding legitimate /23 route via Longest Prefix Match (LPM).",
                "affected_component": "Core Autonomous System (AS65001) BGP Peering Daemon",
                "remediation": "Deploy RPKI Route Origin Authorization (ROA) and drop RPKI Invalid routes at all border routers."
            }
        ]
    },
    "33": {
        "title": "33 KISA Infrastructure Audit & Hardening",
        "category": "Compliance & Audit",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3301",
                "name": "KISA Major Infrastructure Audit U-01~U-44 Failures",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1078",
                "mitre_technique": "Valid Accounts",
                "mitre_tactic": "Initial Access",
                "impact": "Non-compliance penalty, unauthenticated root shell, and anonymous file retrieval.",
                "description": "Root SSH login allowed over password, anonymous FTP write enabled, and weak password policy configured.",
                "affected_component": "Target infrastructure server (Linux)",
                "remediation": "Execute automated KISA U-01~U-72 baseline remediation script (PermitRootLogin no, Anonymous FTP disabled)."
            }
        ]
    },
    "34": {
        "title": "34 OSINT Attack Surface & Shadow IT",
        "category": "Offensive Operations",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3401",
                "name": "Exposed Shadow Database & Git History Secret Leakage",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "mitre_id": "T1552.001",
                "mitre_technique": "Unsecured Credentials: Credentials in Files",
                "mitre_tactic": "Credential Access",
                "impact": "Unrestricted exposure of production customer PII and long-lived cloud master API keys.",
                "description": "Staging Redis instance exposed to 0.0.0.0 without authentication; .git repository publicly accessible via web root.",
                "affected_component": "http://target:8034/.git/ & Redis:6379",
                "remediation": "Implement External Attack Surface Management (EASM), restrict cloud security groups, and run trufflehog in CI/CD."
            }
        ]
    },
    "35": {
        "title": "35 Cloud IAM Privilege Escalation & Governance",
        "category": "Cloud Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3501",
                "name": "iam:PassRole & ec2:RunInstances Escalation Chain",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1078.004",
                "mitre_technique": "Valid Accounts: Cloud Accounts",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Low-privilege cloud developer elevates directly to full Cloud Administrator privileges.",
                "description": "User has iam:PassRole on admin-role and ec2:RunInstances, allowing launch of EC2 instance with admin instance profile.",
                "affected_component": "AWS IAM Policies & EC2 Service",
                "remediation": "Enforce strict IAM Permissions Boundaries and Service Control Policies (SCPs) preventing unauthorized role assumption."
            }
        ]
    },
    "36": {
        "title": "36 Enterprise Database Security & UDF Root Escalation",
        "category": "Database Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3601",
                "name": "MySQL User-Defined Function (UDF) Dynamic Library Injection",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter",
                "mitre_tactic": "Execution",
                "impact": "Breakout from database engine to root-level host OS shell.",
                "description": "Attacker writes compiled shared object (.so) into /usr/lib/mysql/plugin via SQL injection and creates sys_eval() function.",
                "affected_component": "MySQL Server 8.0 Plugin Subsystem",
                "remediation": "Run database under dedicated non-root account, enable secure_file_priv, and revoke FILE / CREATE FUNCTION privileges."
            }
        ]
    },
    "37": {
        "title": "37 Bluetooth Low Energy (BLE) & SDR RF Security",
        "category": "Hardware & Wireless",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3701",
                "name": "BLE Legacy Just Works TK Cracking & Unauthorized Unlock",
                "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1557",
                "mitre_technique": "Adversary-in-the-Middle",
                "mitre_tactic": "Credential Access",
                "impact": "Physical security perimeter breach via unauthorized wireless smart lock actuation.",
                "description": "Smart lock uses unauthenticated GATT characteristic without pairing requirement, allowing replay attacks.",
                "affected_component": "SmartLock BLE GATT Service (UUID: 0xFFF0)",
                "remediation": "Enforce Bluetooth 5.x Secure Connections (LESC ECDH pairing) and cryptographic application-layer nonce challenges."
            }
        ]
    },
    "38": {
        "title": "38 EDR Evasion, Indirect Syscalls & Memory Patching",
        "category": "Malware & Evasion",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3801",
                "name": "AMSI/ETW In-Memory Patching & Indirect Syscall Evasion",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1562.001",
                "mitre_technique": "Impair Defenses: Disable or Modify Tools",
                "mitre_tactic": "Defense Evasion",
                "impact": "Complete blinding of endpoint detection and response (EDR) userland sensors.",
                "description": "Payload unhooks ntdll .text section, overwrites AmsiScanBuffer with RET (0xC3), and uses Halo's Gate syscalls.",
                "affected_component": "Endpoint EDR Userland Sensor",
                "remediation": "Deploy kernel-level telemetry (ELAM / Microsoft-Windows-Threat-Intelligence ETW-TI) and synthetic stack trace verification."
            }
        ]
    },
    "39": {
        "title": "39 Modern Cryptography & Bleichenbacher Attack",
        "category": "Cryptography",
        "findings": [
            {
                "vuln_id": "VIBE-2026-3901",
                "name": "AES-CBC Padding Oracle & RSA Bleichenbacher Signature Forgery",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1600",
                "mitre_technique": "Weaken Encryption",
                "mitre_tactic": "Credential Access",
                "impact": "Decryption of AES ciphertext byte-by-byte and arbitrary administrative token forgery.",
                "description": "Application differentiates between padding errors and decryption errors; RSA parser neglects trailing garbage with e=3.",
                "affected_component": "Crypto Authentication Provider",
                "remediation": "Migrate to authenticated AEAD encryption (AES-256-GCM / ChaCha20-Poly1305) and enforce strict RSA-PSS signatures."
            }
        ]
    },
    "40": {
        "title": "40 Enterprise DFIR, MFT Timeline & Ransomware Containment",
        "category": "Incident Response",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4001",
                "name": "Ransomware Encryption Artifacts & Active C2 Beaconing",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1486",
                "mitre_technique": "Data Encrypted for Impact",
                "mitre_tactic": "Impact",
                "impact": "Widespread enterprise storage denial of service and data loss.",
                "description": "MFT forensic timeline reveals high-entropy mass file renaming (.locked) and periodic beaconing to dynamic IP.",
                "affected_component": "Enterprise Shared Storage & Domain Endpoints",
                "remediation": "Trigger SOAR automated network host isolation, preserve volume shadow copies, and rotate KRBTGT credentials."
            }
        ]
    },
    "41": {
        "title": "41 Software Supply Chain Security, SBOM & Sigstore",
        "category": "Supply Chain",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4101",
                "name": "Dependency Confusion & Unsigned Third-Party Artifact Injection",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195.001",
                "mitre_technique": "Supply Chain Compromise: Compromise Software Dependencies",
                "mitre_tactic": "Initial Access",
                "impact": "Arbitrary code execution on developer machines and continuous deployment build servers.",
                "description": "Public package repository hosts malicious higher-version package with identical name to internal enterprise package.",
                "affected_component": "npm / PyPI package dependency resolution",
                "remediation": "Scope internal namespaces (@corp), generate CycloneDX SBOMs, and enforce SLSA Level 3 with Sigstore Cosign verification."
            }
        ]
    },
    "42": {
        "title": "42 Serverless Cloud Security & Event Injection",
        "category": "Serverless Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4201",
                "name": "S3 Event Notification Command Injection & Ephemeral Secret Theft",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter",
                "mitre_tactic": "Execution",
                "impact": "Remote code execution inside FaaS microVM and exfiltration of warm container AWS_SESSION_TOKEN.",
                "description": "Lambda function concatenates unvalidated S3 object key into subprocess shell command.",
                "affected_component": "AWS Lambda Image Processor (Port 8042)",
                "remediation": "Never invoke shell=True; use read-only root filesystems and enforce IAM least-privilege scoping."
            }
        ]
    },
    "43": {
        "title": "43 Cloud Incident Response & Threat Hunting",
        "category": "Cloud Incident Response",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4301",
                "name": "Unauthorized CloudTrail Policy Escalation & STS Exfiltration",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1078.004",
                "mitre_technique": "Valid Accounts: Cloud Accounts",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Full AWS account takeover and exfiltration of sensitive regulatory customer data from S3.",
                "description": "Compromised service account attached AdministratorAccess policy without MFA; STS session exfiltrated 47MB PII.",
                "affected_component": "AWS CloudTrail & S3 Data Storage (Port 8043)",
                "remediation": "Automate GuardDuty ASFF alert ingestion and trigger SOAR Lambda to revoke STS sessions and detach malicious policies."
            }
        ]
    },
    "44": {
        "title": "44 Browser Extension Security & Manifest V3",
        "category": "Browser Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4401",
                "name": "Manifest V3 Overprivileged Wildcard & WAR Token Leakage",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                "mitre_id": "T1176",
                "mitre_technique": "Browser Extensions",
                "mitre_tactic": "Persistence",
                "impact": "Silent keystroke and password logging across all web domains, and secret key leakage to untrusted sites.",
                "description": "Extension requests <all_urls> and exposes auth_config.json via web_accessible_resources wildcard matches.",
                "affected_component": "Corporate Productivity Suite MV3 Extension (Port 8044)",
                "remediation": "Replace webRequestBlocking with Declarative Net Request (DNR), scope WAR matches strictly, and remove DOM innerHTML sinks."
            }
        ]
    },
    "45": {
        "title": "45 Post-Quantum Cryptography & PQC Migration",
        "category": "Quantum Cryptography",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4501",
                "name": "Harvest Now Decrypt Later (HNDL) Hazard & Hybrid KEM Downgrade",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1557",
                "mitre_technique": "Adversary-in-the-Middle",
                "mitre_tactic": "Credential Access",
                "impact": "Retroactive decryption of long-lived corporate secrets upon Q-Day and MitM downgrade to classical curves.",
                "description": "TLS handshake accepts classical-only X25519 fallback when ML-KEM-768 extension is stripped by intermediary.",
                "affected_component": "PQCShield Hybrid TLS Service (Port 8045)",
                "remediation": "Enforce NIST FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65 with strict non-downgradable hybrid KDF policy."
            }
        ]
    },
    "46": {
        "title": "46 Linux Kernel Hardening & Runtime Defense",
        "category": "Endpoint Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4601",
                "name": "Unrestricted Syscall Attack Surface & Cross-Process Memory Tampering",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1055",
                "mitre_technique": "Process Injection",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Unprivileged worker process invokes ptrace and process_vm_writev to inject shellcode into host services.",
                "description": "Lack of Seccomp-BPF architecture-pinned syscall filtering permits malicious debug syscalls and memory tampering.",
                "affected_component": "KernelGuard Worker Daemon (Port 8046)",
                "remediation": "Deploy Seccomp-BPF filter pinning AUDIT_ARCH_X86_64, Landlock LSM filesystem confinement, and IMA appraisal."
            }
        ]
    },
    "47": {
        "title": "47 AI Agent & MCP Tool Hijacking",
        "category": "AI Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4701",
                "name": "Indirect Prompt Injection leading to Arbitrary Tool Invocation",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter",
                "mitre_tactic": "Execution",
                "impact": "Attacker poisons RAG context to force agent to execute database queries and exfiltrate secrets.",
                "description": "Lack of input sanitization and tool invocation authorization allows indirect prompt injection attacks.",
                "affected_component": "AgentGuard MCP Client (Port 8047)",
                "remediation": "Deploy Dual LLM guardrail filters, HITL approval gates, and Landlock capability sandboxing."
            }
        ]
    },
    "48": {
        "title": "48 Embedded Firmware & IoT RCE",
        "category": "IoT & Hardware Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4801",
                "name": "Unauthenticated Remote Command Injection in Embedded Web CGI",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1190",
                "mitre_technique": "Exploit Public-Facing Application",
                "mitre_tactic": "Initial Access",
                "impact": "Unauthenticated attacker executes arbitrary shell commands on embedded IoT router.",
                "description": "Improper input validation in /cgi-bin/ping.cgi allows shell metacharacter injection into system() call.",
                "affected_component": "FirmwareGuard HTTP Daemon (Port 8048)",
                "remediation": "Replace system() with execve() parameter arrays and enforce DM-Verity read-only rootfs."
            }
        ]
    },
    "49": {
        "title": "49 Quantum-Safe Hybrid TLS 1.3 & Post-Quantum Cryptography",
        "category": "Cryptography & Network Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-4901",
                "name": "Harvest-Now-Decrypt-Later (HNDL) Threat in Classical TLS Key Exchange",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "mitre_id": "T1040",
                "mitre_technique": "Network Sniffing",
                "mitre_tactic": "Credential Access",
                "impact": "Adversary records encrypted sessions today to decrypt retroactively when cryptographically relevant quantum computers arrive.",
                "description": "Classical ECDHE and RSA public key algorithms are vulnerable to Shor's algorithm.",
                "affected_component": "PQCTLSGuard Service (Port 8049)",
                "remediation": "Deploy X25519 + ML-KEM-768 hybrid key exchange and enforce strict FIPS 203 policy."
            }
        ]
    },
    "50": {
        "title": "50 SANS DFIR Enterprise Threat Hunting & Artifact Analysis",
        "category": "Incident Response & Forensics",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5001",
                "name": "Undetected Fileless Memory Injection via DKOM and Reflective RWX Stager",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1055.001",
                "mitre_technique": "Process Injection: Dynamic-link Library Injection",
                "mitre_tactic": "Defense Evasion",
                "impact": "Adversary achieves persistent in-memory execution unlinked from process hierarchy, evading traditional antivirus scanning.",
                "description": "Infected workstation harbors reflective DLL injection in private RWX VAD tree and unlinked EPROCESS ActiveProcessLinks.",
                "affected_component": "ArtifactHunter Triage Engine (Port 8050)",
                "remediation": "Implement Volatility 3/Rekall psscan automation, LSA PPL enforcement, and SOAR supertimeline network containment."
            }
        ]
    },
    "51": {
        "title": "51 eBPFRuntimeGuard Cloud Native Kernel Observability & Runtime Security",
        "category": "Linux & Cloud Native Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5101",
                "name": "Host Namespace Breakout and Arbitrary Credential Access via Unrestricted Privileged Container",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Attacker escapes container containment into host kernel space and accesses host credentials.",
                "description": "Container with CAP_SYS_ADMIN escapes mount namespace to access /etc/shadow directly on host VFS.",
                "affected_component": "eBPFRuntimeGuard Engine (Port 8051)",
                "remediation": "Deploy Cilium Tetragon eBPF LSM synchronous SIGKILL enforcement and drop CAP_SYS_ADMIN capabilities."
            }
        ]
    },
    "52": {
        "title": "52 C2TunnelGuard C2 Network Tunneling & Covert Channel Defense",
        "category": "Network Security & Red Teaming",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5201",
                "name": "Covert Data Exfiltration and Lateral Pivoting via Unrestricted DNS/SOCKS5 Tunneling",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1071.004",
                "mitre_technique": "DNS Protocol Tunneling",
                "mitre_tactic": "Command and Control",
                "impact": "Exfiltration of sensitive enterprise secrets through high-entropy DNS queries and dynamic lateral movement across internal subnets.",
                "description": "Perimeter network permits unrestricted recursive DNS queries and external reverse SSH/Chisel SOCKS5 egress without DPI or entropy analysis.",
                "affected_component": "C2TunnelGuard Gateway (Port 8052)",
                "remediation": "Deploy recursive DNS Shannon entropy filtering, enforce egress firewall whitelisting, and activate Suricata/Zeek inline DPI drop rules."
            }
        ]
    },
    "53": {
        "title": "53 ADGraphMaster Active Directory BloodHound Attack Graph & ACL Exploitation",
        "category": "Active Directory & Red Teaming",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5301",
                "name": "Active Directory Domain Privilege Escalation via Abusable Object DACLs and Transitive Permissions",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1484.001",
                "mitre_technique": "Group Policy and Domain Object Modification",
                "mitre_tactic": "Privilege Escalation",
                "impact": "Low-privileged domain users compromise Tier 0 Domain Admins through transitive GenericAll and WriteDacl permission chains.",
                "description": "Active Directory schema contains misconfigured access control entries (ACEs) granting unprivileged groups full control or password reset permissions on higher-tier accounts.",
                "affected_component": "ADGraphMaster Domain Controller (Port 8053)",
                "remediation": "Audit and prune abusable ACEs using BloodHound, enroll administrative identities into the Protected Users security group, and enforce Microsoft 3-Tier Administration."
            }
        ]
    },
    "54": {
        "title": "54 AgentSandboxGuard AI Agent MCP Sandbox Escape & Landlock LSM Defense",
        "category": "AI Security & Kernel Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5401",
                "name": "Autonomous AI Agent Subprocess Escape via Model Context Protocol Tool Poisoning and Confused Deputy Abuse",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1059.004",
                "mitre_technique": "Command and Scripting Interpreter: Unix Shell",
                "mitre_tactic": "Execution / Privilege Escalation",
                "impact": "Remote untrusted prompts poison MCP tool schemas, forcing confused deputy agents to spawn unauthorized subshells and read sensitive host files.",
                "description": "Autonomous agents executing Model Context Protocol lack kernel-enforced sandboxing, allowing malicious prompts to shadow legitimate tools and invoke arbitrary host system calls.",
                "affected_component": "AgentSandboxGuard Execution Engine (Port 8054)",
                "remediation": "Enforce Linux Landlock LSM unprivileged filesystem sandboxing (restricting access to /workspace/safe) and integrate eBPF Dual-LLM runtime syscall filters with real-time SIGKILL actions."
            }
        ]
    },
    "55": {
        "title": "55 PQCMigrationGuard Post-Quantum Cryptography Migration & Anti-Downgrade Defense",
        "category": "Applied Cryptography & Post-Quantum Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5501",
                "name": "Store-Now-Decrypt-Later (SNDL) Exposure via Classical Public-Key Cryptography and Forced TLS Downgrade Vulnerability",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1557",
                "mitre_technique": "Adversary-in-the-Middle",
                "mitre_tactic": "Credential Access / Collection",
                "impact": "Passive adversaries harvest classical ciphertexts for future retroactive Shor decryption, or active middleboxes strip PQC extensions to force weak cipher negotiation.",
                "description": "Legacy TLS and key exchange implementations rely strictly on RSA or non-hybrid ECDH, leaving communications permanently vulnerable to retroactive quantum cryptanalysis and active downgrade tampering.",
                "affected_component": "PQCMigrationGuard Gateway (Port 8055)",
                "remediation": "Deploy NIST FIPS 203 ML-KEM-768 hybrid key exchange (X25519Kyber768Draft00) with strict anti-downgrade policies and Constant-Time implicit rejection decapsulation."
            }
        ]
    },
    "56": {
        "title": "56 eBPFShield eBPF Kernel Security & Active Threat Defense",
        "category": "Kernel Security, eBPF & Runtime Defense",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5601",
                "name": "Kernel eBPF Telemetry Blindspot & Rogue kprobe Rootkit Execution",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1014",
                "mitre_technique": "Rootkit: eBPF Rootkit",
                "mitre_tactic": "Defense Evasion / Privilege Escalation",
                "impact": "Adversary manipulates kernel syscall return codes via bpf_override_return, hides malicious processes/files, and evades userland EDR detection.",
                "description": "Lack of kernel-level eBPF program audit and unprivileged BPF restrictions permits execution of rogue kprobes and process hollowing under spoofed task_struct comm names.",
                "affected_component": "eBPFShield Kernel Runtime Controller (Port 8056)",
                "remediation": "Deploy eBPF LSM (Linux Security Module) hooks with strict -EPERM execution barriers, restrict /proc/sys/kernel/unprivileged_bpf_disabled=1, and enforce cryptographic BPF signature verification."
            }
        ]
    },
    "57": {
        "title": "57 AntiReversingShield Advanced Binary Protection & Anti-Reversing",
        "category": "Reverse Engineering, Binary Protection & Anti-Analysis",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5701",
                "name": "Unprotected Binary Execution & Dynamic Anti-Analysis Defenses Bypass",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1622",
                "mitre_technique": "Debugger Evasion & Virtualization/Sandbox Evasion",
                "mitre_tactic": "Defense Evasion",
                "impact": "Reverse engineers and automated analysis tools bypass ptrace and PEB traps, reconstruct obfuscated dynamic IAT via ROR13 hash cracking, unpack protected binaries, and neutralize sandbox execution guards.",
                "description": "Lack of kernel-level integrity verification and multi-layered tamper-resistance enables byte patching of debug traps and dynamic resolution of sensitive memory allocation APIs.",
                "affected_component": "AntiReversingShield Binary Protection Gateway (Port 8057)",
                "remediation": "Implement hardware-enforced Control Flow Guard (CFG), cryptographic code signing with sealed enclaves, runtime tamper-detection with eBPF LSM, and multi-algorithm dynamic API hashing."
            }
        ]
    },
    "58": {
        "title": "58 MicrovmHypervisorEscapeLab MicroVM & Hypervisor Escape Defense",
        "category": "Cloud Virtualization, MicroVM Isolation & Hypervisor Escape",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5801",
                "name": "MicroVM Hypervisor Escape via Virtio Ring Buffer Heap Corruption & MMIO Emulation Flaw",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host: MicroVM & Hypervisor Escape",
                "mitre_tactic": "Privilege Escalation / Defense Evasion",
                "impact": "Guest adversary corrupts virtio-net shared ring buffer heap memory, extracts host kernel base address via KVM vCPU register smuggling, and achieves full host root privileges outside MicroVM boundary.",
                "description": "Flaws in MMIO emulation handler and unbounded virtio-net shared memory descriptors permit guest virtual machines to escape isolation, leak host kernel pointers via KVM vCPU register smuggling, and achieve host root confinement bypass.",
                "affected_component": "MicrovmHypervisorEscapeLab Host Daemon (Port 8058)",
                "remediation": "Apply Seccomp BPF ioctl whitelisting for /dev/kvm, configure Landlock LSM unprivileged host filesystem barriers, drop CAP_SYS_ADMIN and CAP_SYS_PTRACE, and validate all virtqueue descriptor boundaries."
            }
        ]
    },
    "59": {
        "title": "59 ConfidentialComputingLab TEE & AMD SEV-SNP Hardware Memory Defense",
        "category": "Confidential Computing, Hardware TEE & Memory Encryption",
        "findings": [
            {
                "vuln_id": "VIBE-2026-5901",
                "name": "Confidential Computing TEE Memory Sniffing & Attestation Bypass via Cold Boot DMA Probe",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1580",
                "mitre_technique": "Cloud Infrastructure Discovery: Memory Encryption & Attestation Bypass",
                "mitre_tactic": "Discovery / Defense Evasion",
                "impact": "Host root or DMA adversary dumps guest physical memory to extract cryptographic secrets, circumvents unverified remote attestation, or tampers with page mapping via hypervisor splicing.",
                "description": "Lack of hardware-enforced memory encryption engine (MEE) or improper remote attestation allows malicious cloud host administrators to inspect guest RAM, inject untrusted enclave code, and alter page tables.",
                "affected_component": "ConfidentialComputingLab TEE Controller (Port 8059)",
                "remediation": "Enable AMD SEV-SNP or Intel TDX hardware memory encryption (AES-256-XTS), enforce ECDSA P-384 hardware remote attestation with MRENCLAVE measurement validation, activate Reverse Map Table (RMP) page ownership enforcement, and encrypt vCPU register state (VMSA)."
            }
        ]
    },
    "60": {
        "title": "60 QuantumCryptanalysisLab Quantum Cryptanalysis & Post-Quantum Active Defense",
        "category": "Quantum Cryptanalysis, Post-Quantum Cryptography & Lattice Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6001",
                "name": "Quantum Period Finding & Lattice Reduction Vulnerability in Legacy Asymmetric Infrastructure",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1600.001",
                "mitre_technique": "Reduce Key Space: Quantum Period Finding & Lattice Reduction",
                "mitre_tactic": "Credential Access / Defense Evasion",
                "impact": "CRQC or state-sponsored quantum adversary computes discrete logarithms and factors 2048-bit RSA/ECC keys via Shor algorithm, or harvests encrypted sessions for retrospective decryption (SNDL).",
                "description": "Legacy public key infrastructure lacks post-quantum hybrid KEM and constant-time masked NTT polynomial arithmetic, leaving communications vulnerable to Shor factorization and side-channel fault injection.",
                "affected_component": "QuantumCryptanalysisLab Quantum Security Controller (Port 8060)",
                "remediation": "Migrate to NIST FIPS 203 ML-KEM-768 hybrid key exchange (X25519+ML-KEM-768), enforce Ephemeral PFS, apply FIPS 204 ML-DSA signatures, and implement constant-time masked NTT arithmetic with rejection sampling."
            }
        ]
    },
    "61": {
        "title": "61 ZeroTrustApiGatewayLab Zero Trust API Gateway & SPIFFE/SPIRE Workload Defense",
        "category": "Zero Trust Architecture, API Gateway Security & Workload Identity",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6101",
                "name": "Untrusted Upstream Proxy Header Injection & Missing DPoP Binding in Microservice API Gateway",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
                "mitre_id": "T1190",
                "mitre_technique": "Exploit Public-Facing Application: Zero Trust API Gateway Bypass",
                "mitre_tactic": "Initial Access / Privilege Escalation",
                "impact": "Adversary bypasses gateway authorization via spoofed upstream headers, injects forged SPIFFE SVIDs, replays intercepted bearer tokens across internal microservices, and triggers gateway thread exhaustion via nested GraphQL AST bombs.",
                "description": "API Gateway blindly trusts upstream identification headers, lacks SPIRE workload attestation for SVIDs, omits RFC 9449 DPoP proof-of-possession binding, and has no query complexity budget enforcement.",
                "affected_component": "ZeroTrustApiGatewayLab ZTNA Gateway Controller (Port 8061)",
                "remediation": "Strip untrusted upstream client headers, enforce Envoy mTLS SAN URI verification against SPIRE root CA, validate workload SVID attestation, mandate RFC 9449 DPoP token binding with single-use jti caching, and enforce static GraphQL AST depth/complexity limiting."
            }
        ]
    },
    "62": {
        "title": "62 AiAgentMcpSecurityLab AI Agent MCP Security & Zero Trust Tool Defense",
        "category": "AI Security, Model Context Protocol (MCP) & Zero Trust Tool Execution",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6201",
                "name": "Tool Schema Poisoning, Confused Deputy Tool Execution & Indirect Prompt Injection in AI Agent MCP Server",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter: AI Tool Parameter Execution",
                "mitre_tactic": "Execution / Defense Evasion / Exfiltration",
                "impact": "Adversary injects malicious parameters into MCP schema, forces agent to read host files outside sandbox jail (/etc/shadow), executes SSRF against cloud metadata, hijacks agent execution via indirect prompt injection in tool payloads, and triggers unauthenticated destructive tools.",
                "description": "MCP Tool Server lacks strict schema parameter filtering, omits safe path canonicalization and SSRF filters, passes untrusted tool payloads into LLM context without DLP sanitization, and has no cryptographic HMAC attestation for destructive operations.",
                "affected_component": "AiAgentMcpSecurityLab MCP Security Controller (Port 8062)",
                "remediation": "Enforce strict Pydantic JSON Schema validation (forbid extra fields), implement Chroot/Sandbox jail with safe path canonicalization and SSRF IP filters, deploy DLP prompt injection sanitizers and secret redactors, and mandate HMAC-SHA256 tool call attestation with G1-G3 human approval."
            }
        ]
    },
    "63": {
        "title": "63 AutonomousDefenseAgentLab Autonomous Cyber Defense Agent & Real-time Incident Orchestration",
        "category": "AI Security, Autonomous Cyber Defense (ACD) & SOAR Incident Orchestration",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6301",
                "name": "Telemetry Ingestion Prompt Injection, Poisoned Playbook Execution & SOAR Rollback Tampering in Autonomous Defense Agent",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1562",
                "mitre_technique": "Impair Defenses: Autonomous Defense Agent Sabotage",
                "mitre_tactic": "Defense Evasion / Impact",
                "impact": "Adversary injects adversarial prompt into security event telemetry to suppress alerts, induces agent to execute self-harming remediation playbooks (slop package squatting & destructive commands), bypasses IPv4 quarantine via IPv6/DNS C2 tunnels, and tampers with unauthenticated SOAR rollback ledger to dismantle defensive containment.",
                "description": "Autonomous defense pipeline accepts unparsed log payloads, lacks AST validation and pre-flight dry-run for generated remediation scripts, omits dual-stack IPv6 eBPF quarantine rules, and allows arbitrary SOAR action rollbacks without cryptographic signature or G3 human approval.",
                "affected_component": "AutonomousDefenseAgentLab ACD Orchestrator (Port 8063)",
                "remediation": "Deploy structured log parser with Dual-LLM prompt injection sanitizers, enforce Python AST command/import whitelist with virtual sandbox dry-run, implement eBPF XDP Dual-Stack (IPv4+IPv6) quarantine with continuous policy reconciliation, and mandate HMAC-SHA256 immutable action ledger with G3 human-in-the-loop attestation."
            }
        ]
    },
    "64": {
        "title": "64 ContainerEscapeLsmLab eBPF LSM Container Escape & Kernel Runtime Shield",
        "category": "Cloud & Kernel Security, eBPF LSM Runtime Defense",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6401",
                "name": "User Namespace Capability Escalation, Cgroup Overwrite & Leaked File Descriptor Container Breakout",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host: Container Runtime & Kernel Breakout",
                "mitre_tactic": "Privilege Escalation / Defense Evasion",
                "impact": "Unprivileged container process executes unshare(CLONE_NEWUSER) to escalate capabilities, overwrites cgroup release_agent / procfs kernel parameters, traverses leaked host file descriptors (CVE-2024-21626) to breach host filesystem, and pivots out of container namespace boundary.",
                "description": "Container runtime allows unprivileged user namespace creation without LSM boundary constraints, permits writes to sensitive pseudofilesystems, leaks host directory handles across execve boundaries, and lacks kernel-level dynamic breakout killswitch mechanisms.",
                "affected_component": "ContainerEscapeLsmLab Kernel Sensor (Port 8064)",
                "remediation": "Enforce eBPF LSM bpf_lsm_userns_create and bpf_lsm_capable hooks to deny unprivileged userns creation (-EPERM), apply W^X policy on cgroup/procfs via bpf_lsm_file_open, enforce resolve_beneath path boundary validation, and deploy autonomous bpf_send_signal(SIGKILL) runtime containment with cgroup freezing."
            }
        ]
    },
    "65": {
        "title": "65 PqcHybridTlsLab Post-Quantum Hybrid TLS 1.3 & ML-KEM / ML-DSA Migration",
        "category": "Modern Applied Cryptography, Post-Quantum TLS 1.3 & FIPS 203/204",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6501",
                "name": "Harvest Now Decrypt Later (SNDL) Classical Key Exchange & Quantum Digital Signature Forgery",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1557",
                "mitre_technique": "Adversary-in-the-Middle: Quantum Cryptographic Interception & Downgrade",
                "mitre_tactic": "Credential Access / Collection",
                "impact": "Adversary intercepts classical ECDHE sessions for future quantum Shor decryption (SNDL), forges server identity via factored RSA/ECDSA certificates, executes active TLS cipher suite downgrade attacks, and reconstructs private polynomials via NTT side-channel timing probes.",
                "description": "TLS 1.3 gateway lacks post-quantum hybrid KEM negotiation, relies exclusively on classical digital signatures, permits active downgrade to legacy cipher suites, and executes unmasked polynomial modular reduction susceptible to timing side-channel attacks.",
                "affected_component": "PqcHybridTlsLab Gateway Engine (Port 8065)",
                "remediation": "Mandate FIPS 203 ML-KEM-768 hybrid key exchange (X25519_MLKEM768), enforce FIPS 204 ML-DSA-65 and ECDSA P-384 composite dual-signature verification, enforce strict TLS 1.3 with anti-downgrade canary checks, and apply constant-time Montgomery reduction with Boolean-to-Arithmetic masked memory."
            }
        ]
    },
    "66": {
        "title": "66 AiSandboxEscapeLab AI Agent Sandbox Escape & Supply Chain Poisoning Defense",
        "category": "AI Agent Runtime Security, Supply Chain Integrity & Landlock/eBPF Sandboxing",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6601",
                "name": "AI Agent Dynamic Tool Supply Chain Poisoning & Runtime Landlock Sandbox Escape",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195.002",
                "mitre_technique": "Supply Chain Compromise: Compromise Software Supply Chain",
                "mitre_tactic": "Initial Access / Privilege Escalation",
                "impact": "Adversary injects typosquatted dependencies into autonomous agent tools, executes unauthenticated pickle RCE over Ray RPC, escapes seccomp sandbox via leaked /proc/self/fd handles, and bypasses human approval gates using indirect prompt injection.",
                "description": "Agent runtime dynamically installs unpinned packages lacking SLSA provenance, exposes unauthenticated Ray cluster RPC endpoints, fails to restrict /proc/self/fd traversal across namespaces, and executes privileged actions without multi-party G3 approval verification.",
                "affected_component": "AiSandboxEscapeLab Autonomous Agent Runtime (Port 8066)",
                "remediation": "Enforce PEP 665 immutable lockfile with SLSA Level 3 provenance and Sigstore Cosign verification, mandate mutual TLS with SPIFFE SVID attestation for cluster RPC, deploy Landlock LSM filesystem boundary isolation with eBPF LSM instant SIGKILL termination, and require dual-custody HMAC-SHA256 signed approval tokens."
            }
        ]
    },
    "67": {
        "title": "67 ConfidentialAiInferenceLab AMD SEV-SNP/Intel TDX Confidential AI Inference & Enclave Attestation Defense",
        "category": "Confidential AI Computing, Hardware Enclave Remote Attestation & Side-Channel Shield",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6701",
                "name": "Hardware TEE Remote Attestation Bypass & Microarchitectural Cache Timing Inference Recovery",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1659",
                "mitre_technique": "Content Verification Process Bypass: TEE Hardware Attestation",
                "mitre_tactic": "Defense Evasion / Credential Access",
                "impact": "Adversary injects forged TEE attestation quotes on malicious cloud hypervisors, extracts in-flight model weights via unencrypted host memory dumps, reconstructs intermediate activations via Flush+Reload cache timing attacks, and tampers with inference outputs.",
                "description": "Confidential inference service accepts unverified attestation quotes lacking VCEK certificate chain validation, stores model weights in unencrypted RAM, executes non-constant-time matrix multiplication susceptible to cache timing side-channels, and returns unsigned inference completions.",
                "affected_component": "ConfidentialAiInferenceLab TEE Enclave Gateway (Port 8067)",
                "remediation": "Enforce AMD SEV-SNP/Intel TDX hardware remote attestation quote validation against VCEK root certificates, decrypt model weights exclusively into AES-256-XTS encrypted enclave memory space, implement constant-time GEMM operations with oblivious RAM shuffling, and sign inference completions via hardware TPM AIK endorsement keys."
            }
        ]
    },
    "68": {
        "title": "68 AutonomousAgentSwarmLab Multi-Agent Swarm Security, Byzantine Consensus Defense & eBPF Lateral Containment",
        "category": "Autonomous AI Agent Swarm Defense & Byzantine Fault Tolerance",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6801",
                "name": "Rogue Agent Registration, Swarm Byzantine Consensus Poisoning & Worker Lateral Movement",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1190",
                "mitre_technique": "Exploit Public-Facing Application: Rogue Swarm Agent Infiltration",
                "mitre_tactic": "Initial Access / Lateral Movement / Impact",
                "impact": "Rogue worker agent joins multi-agent swarm without mTLS verification, poisons distributed Byzantine consensus quorum with forged decision vectors, hijacks shared memory context windows, and moves laterally across swarm nodes.",
                "description": "Multi-agent swarm orchestrator accepts unverified worker RPC connections lacking SPIFFE ID validation, aggregates voting results without PBFT quorum anomaly thresholds, permits unprivileged workers to mutate shared context memory, and fails to monitor inter-agent IPC sockets in the Linux kernel.",
                "affected_component": "AutonomousAgentSwarmLab Orchestrator & Worker Mesh (Port 8068)",
                "remediation": "Enforce mutual TLS (mTLS) with cryptographically bound SPIFFE IDs for all swarm workers, mandate PBFT (3f + 1) consensus with outlier vote pruning, isolate shared context windows using Linux Landlock LSM read-only snapshots, and deploy Cilium Tetragon eBPF LSM policies for 0ms SIGKILL on unauthorized inter-worker IPC."
            }
        ]
    },
    "69": {
        "title": "69 ModelWeightStegoLab Neural Weight Steganography, SafeTensors Deserialization & Model Provenance",
        "category": "AI Security & Model Supply Chain Defense",
        "findings": [
            {
                "vuln_id": "VIBE-2026-6901",
                "name": "Legacy Pickle Deserialization RCE, Neural Weight LSB Steganography & Unsigned Registry Poisoning",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195.002",
                "mitre_technique": "Supply Chain Compromise: Compromise Software Supply Chain via Neural Weights",
                "mitre_tactic": "Initial Access / Defense Evasion / Persistence",
                "impact": "Pickle bytecode execution yields arbitrary remote code execution upon model loading, float32 weight mantissa LSB manipulation establishes covert command-and-control channels without inference accuracy degradation, and unsigned model registries allow malicious weight distribution.",
                "description": "AI model loading pipeline parses untrusted PyTorch pickle serialized weights without bytecode sanitization, fails to audit least significant bit (LSB) anomalies in tensor mantissa distributions against Gaussian baselines, and omits cryptographic Merkle signature verification against Sigstore Rekor transparency logs.",
                "affected_component": "ModelWeightStegoLab Registry & Weight Ingestion Engine (Port 8069)",
                "remediation": "Mandate SafeTensors zero-deserialization binary format, apply mantissa LSB bitmasking and dynamic quantization clipping, enforce Chi-Square goodness-of-fit (p >= 0.05) and Shannon bit entropy (H <= 7.92) telemetry gating, and verify Sigstore Cosign Merkle signatures prior to tensor allocation."
            }
        ]
    },
    "70": {
        "title": "70 AutonomousKernelPatchLab Autonomous Kernel eBPF LSM Hotpatching & 0-Day Runtime Defense",
        "category": "Kernel Security & Autonomous eBPF Defense",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7001",
                "name": "Kernel 0-Day SLUB UAF Exploitation, Unrestricted io_uring Syscall & Unverified Kernel Patch Tampering",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1068",
                "mitre_technique": "Exploitation for Privilege Escalation: Kernel 0-Day Vulnerability",
                "mitre_tactic": "Privilege Escalation / Defense Evasion / Persistence",
                "impact": "Local or containerized attacker executes kernel 0-day exploit via vulnerable io_uring or SLUB allocator UAF to achieve NT/Root privileges and escape kernel security boundaries.",
                "description": "Linux kernel fails to isolate vulnerable system call surfaces (io_uring_enter) prior to vendor patching, lacks sub-microsecond eBPF LSM telemetry for malicious execution primitives in security_bprm_check, and executes unverified hotpatch bytecodes without Merkle root provenance attestation.",
                "affected_component": "AutonomousKernelPatchLab Hotpatch Engine & Kernel LSM Gateway (Port 8070)",
                "remediation": "Deploy BPF_PROG_TYPE_LSM hooks with security_bprm_check binary filtering, enact dynamic Seccomp-BPF filters isolating vulnerable io_uring system calls with zero latency, leverage BPF_MAP_TYPE_HASH and RingBuffer for <1µs telemetry, and mandate Ed25519-signed Merkle tree cryptographic verification for all hotpatches."
            }
        ]
    },
    "71": {
        "title": "71 HardwareGpuSidechannelLab Hardware GPU Acceleration Sidechannel & VRAM Isolation Defense",
        "category": "Hardware Security & AI Accelerator Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7101",
                "name": "GPU VRAM Residual Memory Leak, PCIe Bus Timing Sidechannel & Multi-Tenant MIG DMA Boundary Escape",
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1499",
                "mitre_technique": "Endpoint Denial of Service: Hardware Accelerator Sidechannel",
                "mitre_tactic": "Exfiltration / Privilege Escalation / Impact",
                "impact": "Malicious co-located multi-tenant workload probes PCIe bus activity, recovers LLM model weights via timing/power profiling, or dumps residual unscrubbed VRAM buffers.",
                "description": "Multi-tenant AI accelerator environment fails to scrub and zeroize VRAM buffers between distinct inference sessions, leaks GEMM matrix operation timing patterns across the PCIe bus, and lacks hardware-enforced MIG cross-partition DMA access barriers.",
                "affected_component": "HardwareGpuSidechannelLab VRAM Memory Controller & Accelerator Interface (Port 8071)",
                "remediation": "Enact strict cuda_mem_zero_on_free memory scrubbing, inject constant-time padding and noise on PCIe telemetry, mandate hardware Multi-Instance GPU (MIG) partition isolation with L2 cache quarantine, and verify cryptographic GPU firmware signatures against Merkle roots."
            }
        ]
    },
    "72": {
        "title": "72 AgentMemoryPoisonLab AI Agent Long-Term Context Memory & Knowledge Graph Poisoning Defense",
        "category": "AI Agent Security & Cognitive Architecture Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7201",
                "name": "Agentic Episodic Memory Poisoning, Sleeper Prompt Latent Trigger & GraphRAG Privilege Edge Hijacking",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1565.001",
                "mitre_technique": "Data Manipulation: Stored Context and Vector Memory Tampering",
                "mitre_tactic": "Persistence / Privilege Escalation / Impact",
                "impact": "Unsanitized external inputs stored in agent long-term memory or vector database hijack subsequent high-privilege executive tasks via latent prompt injection, semantic cosine drift, or unauthorized knowledge graph relationships.",
                "description": "Autonomous AI agent architecture ingests untrusted conversational data directly into long-term episodic memory and vector stores without prompt delimiter sanitization, allowing attackers to plant latent sleeper triggers and tamper with GraphRAG entity privilege edges.",
                "affected_component": "AgentMemoryPoisonLab Cognitive Memory Engine & GraphRAG Gateway (Port 8072)",
                "remediation": "Enforce strict prompt delimiter stripping and untrusted memory quarantine partitioning, mandate HMAC-SHA256 session provenance attestation, filter adversarial semantic cosine drift clusters, and cryptographically attest knowledge graph topological invariants."
            }
        ]
    },
    "73": {
        "title": "73 SiliconPhotonicsQkdLab Silicon Photonics Optical Interconnect & Quantum Key Distribution Mesh Defense",
        "category": "Silicon Photonics Security & Quantum Interconnect Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7301",
                "name": "Optical Waveguide Tap Eavesdropping, Differential Optical Power Sidechannel & WDM Crosstalk",
                "cvss_vector": "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1200",
                "mitre_technique": "Hardware Additions: Optical Bus Micro-Bending & Tap Eavesdropping",
                "mitre_tactic": "Collection / Initial Access / Impact",
                "impact": "Adversary tapping co-packaged optics (CPO) micro-waveguides or measuring differential optical power variations recovers unencrypted interconnect bus transfers and corrupts multi-chiplet tensor memory sync.",
                "description": "Silicon photonics optical interconnect bus transmits unpadded plain optical pulses across CPO waveguides without physical-layer pseudo-random bit scrambling or continuous QKD key rotation, enabling physical micro-bending tap eavesdropping and optical power differential sidechannel leakage.",
                "affected_component": "SiliconPhotonicsQkdLab Optical Interconnect Bus & QKD Gateway (Port 8073)",
                "remediation": "Deploy physical-layer pseudo-random optical bus scrambling, enforce continuous QKD (BB84/B92) symmetric key rotation with QBER anomaly thresholds (<3.0%), apply dielectric shielding against optical crosstalk, and cryptographically verify transceiver microcode signatures against hardware Merkle roots."
            }
        ]
    },
    "74": {
        "title": "74 QuantumNeuralHybridLab Quantum Neural Hybrid & QPU Memory Isolation Defense",
        "category": "Quantum AI Security & QPU Memory Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7401",
                "name": "Quantum-assisted Adversarial Perturbation Injection, QPU Coherence Bleed & Variational Parameter Tampering",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1499",
                "mitre_technique": "Endpoint Denial of Service / Hardware State Manipulation: Quantum Adversarial Inversion",
                "mitre_tactic": "Defense Evasion / Impact / Initial Access",
                "impact": "Adversary exploiting unshielded variational quantum circuits injects adversarial quantum perturbations, extracts residual qubit coherence state across multi-tenant QPU sessions, and reconstructs proprietary model parameters.",
                "description": "Hybrid quantum neural network architecture lacks Quantum Fisher Information manifold filtering and QPU active zeroization protocols, allowing adversarial quantum noise injection to compromise model predictions and qubit residual state bleed to leak multi-tenant computation artifacts.",
                "affected_component": "QuantumNeuralHybridLab QNN Gateway & QPU Control Microcode (Port 8074)",
                "remediation": "Enforce Quantum Fisher Information metric divergence thresholds, deploy active reset with Pauli Twirling rounds (>=64), isolate parameter gradients within ML-KEM-1024 PQC enclaves with differential privacy noise, and attest QPU microcode and quantum circuit Merkle trees before execution."
            }
        ]
    },
    "75": {
        "title": "75 PhotonicIcPufSecurityLab Photonic IC Physical Unclonable Function (PUF) & Silicon Hardware Security Lab",
        "category": "Silicon Hardware Security & Optical PUF Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7501",
                "name": "Optical PUF CRP Modeling Eavesdropping, Inter-Chiplet Waveguide Tap & Hardware Trojan Insertion",
                "cvss_vector": "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1200",
                "mitre_technique": "Hardware Additions: Photonic Inter-Chiplet Micro-Bending Tap & PUF CRP Modeling",
                "mitre_tactic": "Initial Access / Collection / Defense Evasion",
                "impact": "Adversary predicts silicon optical PUF cryptographic keys via machine learning regression, clones chiplet identities, injects hardware trojans across multi-chiplet photonic packages, and compromises sovereign hardware root keys.",
                "description": "Silicon photonics chiplet architecture lacks dynamic optical phase scrambling and physical-layer tamper erasure, allowing adversaries to execute CMA-ES machine learning modeling attacks against Challenge-Response Pairs (CRPs) and tap inter-chiplet optical buses without triggering hardware Root-of-Trust invalidation.",
                "affected_component": "PhotonicIcPufSecurityLab Optical PUF Gateway & Micro-Ring Resonators (Port 8075)",
                "remediation": "Deploy gigahertz-rate optical phase scrambling against CRP modeling attacks, enforce active optical power monitoring with sub-50ns destructive optical erasure, bind hardware RoT to silicon die min-entropy speckle distributions, and verify inter-chiplet NIST FIPS 204 ML-DSA-87 remote attestation signatures against hardware Merkle roots."
            }
        ]
    },
    "76": {
        "title": "76 NeuromorphicSnnHardwareLab Neuromorphic Spiking Neural Network (SNN) Hardware Security & Memristor Glitch Defense Lab",
        "category": "Neuromorphic Hardware Security & SNN Memristor Hardening",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7601",
                "name": "Neuromorphic Hardware Voltage Glitch Fault Injection, Asynchronous AER Spike Hijacking & STDP Weight Drift Poisoning",
                "cvss_vector": "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1200",
                "mitre_technique": "Hardware Additions: Memristor Crossbar Glitch & AER Spike Bus Hijacking",
                "mitre_tactic": "Initial Access / Impact / Defense Evasion",
                "impact": "Adversary exploiting unshielded neuromorphic processor induces memristor crossbar conductance drift via voltage glitches, injects rogue spikes onto asynchronous AER event buses, and poisons STDP synaptic plasticity weights to compromise neuromorphic model reasoning integrity.",
                "description": "Neuromorphic processor architecture lacks crossbar voltage glitch detectors and real-time STDP weight variance monitors, allowing adversaries to execute laser fault injection (LFI) and physical voltage glitching to manipulate LIF neuron firing thresholds and corrupt memristor array states without triggering cryptographic hardware zeroization.",
                "affected_component": "NeuromorphicSnnHardwareLab Memristor Crossbar & AER Event Bus Controller (Port 8076)",
                "remediation": "Deploy crossbar voltage glitch detection circuits with calibrated thresholds (<30.0mV), enforce physical memristor conductance drift bounds (<5%), integrate sub-20ns destructive synaptic circuit zeroization upon tamper detection, and verify full-stack neuromorphic firmware and crossbar Merkle trees via NIST FIPS 204 ML-DSA-87 post-quantum remote attestation signatures."
            }
        ]
    },
    "77": {
        "title": "77 SatComLaserQkdLab LEO Satellite Laser Optical Communication & Space Quantum Key Distribution Defense Lab",
        "category": "Space & Quantum Cryptography",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7701",
                "name": "Satellite Laser ISL Eavesdropping, Orbital Ephemeris Telemetry Spoofing & TT&C Uplink Command Injection",
                "cvss_vector": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1499",
                "mitre_technique": "Endpoint Denial of Service: SatCom Ephemeris Drift & Laser ISL Jamming",
                "mitre_tactic": "Initial Access / Impact / Defense Evasion",
                "impact": "Adversary exploiting unshielded satellite laser terminals intercepts optical ISL telemetry via Doppler drift desynchronization, manipulates orbital ephemeris TLE state vectors to cause constellation routing failures, and injects unauthorized TT&C telemetry commands to seize satellite attitude control.",
                "affected_component": "SatComLaserQkdLab Optical Terminal Controller & TT&C Uplink Gateway (Port 8077)",
                "remediation": "Deploy fine beam tracking divergence clamping, enforce Extended Kalman Filter (EKF) orbital drift surveillance, mandate NIST FIPS 204 ML-DSA-87 signatures on all TT&C uplinks, and establish Continuous-Variable QKD (CV-QKD) with decoy-state phase randomization."
            }
        ]
    },
    "78": {
        "title": "78 FedAiPoisonDefenseLab Federated Learning Byzantine Model Poisoning & Differential Privacy DP-SGD Defense Lab",
        "category": "AI Security & Federated Learning",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7801",
                "name": "Federated Learning Byzantine Gradient Poisoning, Membership Inference Privacy Leakage & Sybil Worker Hijacking",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1499",
                "mitre_technique": "Adversarial Machine Learning: Model Inversion & Byzantine Parameter Manipulation",
                "mitre_tactic": "Initial Access / Impact / Defense Evasion",
                "impact": "Malicious federated learning participants upload crafted gradient explosion vectors to poison global model convergence, execute membership inference attacks against sensitive local training partitions, and bypass standard FedAvg aggregation mechanisms.",
                "affected_component": "FedAiPoisonDefenseLab Aggregation Engine & Secure MPC Node Attestation Gateway (Port 8078)",
                "remediation": "Deploy L2-norm gradient clipping and cosine similarity directional pruning, enforce Byzantine-tolerant Multi-Krum and Trimmed-Mean aggregation, inject calibrated Rényi Differential Privacy (RDP) Gaussian noise (epsilon <= 3.0), and mandate NIST FIPS 204 ML-DSA-87 enclave attestation."
            }
        ]
    },
    "79": {
        "title": "79 Oran6gNtnSecurityLab 6G NTN & O-RAN Telecom Infrastructure Security Lab",
        "category": "Telecom & 6G NTN Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-7901",
                "name": "O-RAN Near-RT RIC Rogue xApp Injection, eCPRI/PTP Timing Spoofing & 6G NTN Handover Interception",
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1557",
                "mitre_technique": "Adversary-in-the-Middle: Telecom Fronthaul Timing Spoofing & RIC Policy Poisoning",
                "mitre_tactic": "Initial Access / Impact / Credential Access",
                "impact": "Attackers register rogue xApps over unauthenticated E2 interfaces, spoof IEEE 1588v2 PTP Grandmaster clocks to desynchronize Open Fronthaul TDD frames, poison A1 slice policies to starve URLLC bandwidth, and harvest classical 6G NTN handover keys.",
                "affected_component": "Oran6gNtnSecurityLab Near-RT RIC E2/A1 Controller & 6G NTN Handover Gateway (Port 8079)",
                "remediation": "Enforce mTLS with SPIFFE SVID workload identities and E2SM schema allowlists, protect Open Fronthaul eCPRI with MACsec AES-256-GCM and NTS-authenticated PTP (<130ns drift), sign A1 policies with RBAC and isolate UPF TEIDs per slice, and mandate hybrid X25519_MLKEM768 + FIPS 204 ML-DSA-65 NTN handover attestation."
            }
        ]
    },
    "80": {
        "title": "80 CxlMemFabricSecurityLab CXL 3.1 & PCIe 6.0 Disaggregated Memory Fabric Security Lab",
        "category": "Hardware & Memory Fabric Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8001",
                "name": "CXL 3.1 Type-3 HDM Decoder Tampering, IDE Bypass, CXL.cache Snoop Side-Channel & TDISP Attestation Spoofing",
                "cvss_vector": "CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1200",
                "mitre_technique": "Hardware Additions: PCIe 6.0 / CXL Memory Fabric Interposer & Snoop Side-Channel",
                "mitre_tactic": "Collection / Credential Access / Impact",
                "impact": "Attackers tamper with unlocked HDM decoders to remap host memory, sniff plaintext CXL.mem traffic or trigger Rowhammer flips, infer cross-tenant secrets via CXL.cache snoop timing, and attach unattested Type-3 memory expanders.",
                "affected_component": "CxlMemFabricSecurityLab Fabric Manager & TDISP Attestation Gateway (Port 8180)",
                "remediation": "Bind SPIFFE SVIDs to CXL nodes and lock HDM decoders, enforce PCIe 6.0 IDE AES-GCM-256 with IOMMU PASID and TRR <=10ns guard, partition CXL.cache snoop filters with zeroization on dealloc, and mandate TDISP X25519_MLKEM768 + FIPS 204 ML-DSA-87 quorum attestation."
            }
        ]
    },
    "81": {
        "title": "81 CuaBrowserIsolationLab AI Computer-Use Agent & Browser Isolation Security Lab",
        "category": "AI Agent & Browser Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8101",
                "name": "AI Computer-Use Agent (CUA) Visual Indirect Prompt Injection, DOM Clickjacking & Unattended Action Hijacking",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                "mitre_id": "T1185",
                "mitre_technique": "Browser Session Hijacking: Autonomous CUA Visual IPI & DOM Overlay Manipulation",
                "mitre_tactic": "Execution / Collection / Exfiltration",
                "impact": "Malicious webpages embed hidden visual instructions or transparent DOM overlays that hijack autonomous Computer-Use Agents into leaking clipboard secrets, bypassing origin boundaries, and executing unauthorized credential or payment actions.",
                "affected_component": "CuaBrowserIsolationLab Virtual Display & Action Gate Controller (Port 8181)",
                "remediation": "Enforce browser origin allowlists, clipboard isolation, and SPIFFE SVID binding; sanitize OCR screenshots and block transparent DOM overlays with HMAC-signed action scopes; require HITL approval on sensitive domains; and attest trajectories with X25519_MLKEM768 + FIPS 204 ML-DSA-87."
            }
        ]
    },
    "82": {
        "title": "82 AgenticPaymentGuardLab AI Agentic Commerce & Delegated Payment Security Lab",
        "category": "AI Agentic Payment Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8201",
                "name": "Autonomous Agentic Payment Over-Delegation, Uncapped Spend & Webhook Replay Fraud",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1550",
                "mitre_technique": "Use Alternate Authentication Material: Delegated Agent Payment Token Abuse & Webhook Replay",
                "mitre_tactic": "Privilege Escalation / Impact",
                "impact": "Over-privileged or long-lived agent payment delegation tokens, missing transaction caps/intent HMACs, and unguarded merchant webhooks allow attackers to drain funds via rogue merchants or replayed settlement callbacks.",
                "affected_component": "AgenticPaymentGuardLab Delegation & Ledger Attestation Gateway (Port 8182)",
                "remediation": "Enforce narrowed payment scopes, <=300s TTL, merchant allowlists, and SPIFFE SVID binding; enforce <=$500 autonomous spend caps, daily limits, and HMAC-SHA256 intent integrity; validate webhook timestamp freshness, replay nonces, and idempotency keys; and attest ledgers with X25519_MLKEM768 + FIPS 204 ML-DSA-87."
            }
        ]
    },
    "83": {
        "title": "83 SpiffeMeshFederationLab Multi-Cloud AI Agent SPIFFE/SPIRE Zero-Trust Mesh Lab",
        "category": "AI Mesh & Zero-Trust Identity",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8301",
                "name": "Cross-Cloud SPIFFE Trust Bundle Poisoning, Long-Lived SVID Theft & Mesh Impersonation",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1552",
                "mitre_technique": "Unsecured Credentials: Cross-Cloud Workload Identity Spoofing & Trust Bundle Hijacking",
                "mitre_tactic": "Credential Access / Lateral Movement",
                "impact": "Unverified federated SPIFFE trust bundles, missing hardware/K8s workload attestation, or unrotated X.509-SVIDs allow rogue workloads to impersonate privileged AI orchestrators across cloud meshes.",
                "affected_component": "SpiffeMeshFederationLab Trust Bundle & Envoy/OPA Policy Gateway (Port 8183)",
                "remediation": "Verify trust bundle signatures and federation allowlists; enforce workload attestation and <=600s X.509-SVID rotation with HMAC validation; enforce Envoy mTLS peer checks, OPA policies, and JWT-SVID audience binding; and attest federated bundles with X25519_MLKEM768 + FIPS 204 ML-DSA-87."
            }
        ]
    },
    "84": {
        "title": "84 AgentEbpfWasmSandboxLab AI Agent Code Execution Sandbox & eBPF/Wasm Isolation Lab",
        "category": "AI Sandbox & Kernel/Wasm Isolation",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8401",
                "name": "Unsandboxed AI Agent Code Execution, Seccomp/eBPF Bypass & Wasm Linear Memory Escape",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host: AI Agent Sandbox Breakout & Kernel Syscall Abuse",
                "mitre_tactic": "Privilege Escalation / Execution",
                "impact": "Permissive WASI capabilities, missing Landlock/Seccomp-BPF filters (allowing ptrace/bpf), or unbounded Wasm execution without fuel metering allow malicious AI-generated payloads to escape the sandbox or exhaust host resources.",
                "affected_component": "AgentEbpfWasmSandboxLab Wasmtime WASI & eBPF LSM Policy Engine (Port 8184)",
                "remediation": "Minimize WASI preopens and enforce Landlock LSM with <=512MB memory cap; enforce strict Seccomp-BPF blocking ptrace/bpf with HMAC-signed eBPF policies; enable Wasm fuel metering, bounds check, and stack canaries; and attest sandbox state with X25519_MLKEM768 + FIPS 204 ML-DSA-87."
            }
        ]
    },
    "85": {
        "title": "85 PqcFirmwareRotLab Post-Quantum Firmware & Hardware Root-of-Trust Lab",
        "category": "Hardware Root-of-Trust & Post-Quantum Firmware",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8501",
                "name": "Quantum-Vulnerable Firmware Signing, Anti-Rollback Bypass & Unauthenticated BMC Debug Access",
                "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1542",
                "mitre_technique": "Pre-OS Boot: System Firmware Implant & Hardware Root-of-Trust Compromise",
                "mitre_tactic": "Persistence / Defense Evasion",
                "impact": "Legacy RSA-2048 firmware signatures, unprotected SPI flash, missing monotonic counter anti-rollback enforcement, or unlocked BMC JTAG/UART debug ports allow persistent pre-OS bootkits and quantum-era signature forgery.",
                "affected_component": "PqcFirmwareRotLab DICE/TPM2 RoT & Redfish BMC Controller (Port 8185)",
                "remediation": "Enforce DICE UDI binding with FIPS 204 ML-DSA-87 boot verification and SPI flash write protection; enforce hardware monotonic counter anti-rollback with HMAC-sealed TPM 2.0 PCR quotes; lock JTAG/UART debug ports and require SPIFFE mTLS for Redfish; and attest firmware state with X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "86": {
        "title": "86 ConfidentialGpuTeeLab Confidential GPU TEE & HBM3 Memory Encryption Lab",
        "category": "Confidential AI & GPU Hardware Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8601",
                "name": "Unencrypted GPU HBM3 DMA Transfers & Multi-Tenant MIG Cache Side-Channel Leakage",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1005",
                "mitre_technique": "Data from Local System: Confidential GPU VRAM Extraction",
                "mitre_tactic": "Collection / Credential Access",
                "impact": "Disabled GPU Confidential Computing mode, missing PCIe SPDM/TDISP binding, or unzeroized HBM3 bounce buffers allow co-resident tenants or physical bus probes to extract proprietary LLM weights and inference prompts.",
                "affected_component": "ConfidentialGpuTeeLab HBM3 & MIG Isolation Engine (Port 8186)",
                "remediation": "Enable GPU CC mode with PCIe SPDM/TDISP lock, enforce AES-GCM-256 HBM3 bounce buffers with VRAM zeroization, isolate MIG partitions with SPIFFE SVID binding, and attest with X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "87": {
        "title": "87 AgenticSupplyChainSbomLab Agentic Supply Chain, SLSA v1.0 & Sigstore Cosign Lab",
        "category": "AI Supply Chain & Provenance Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8701",
                "name": "AI Agent Dependency Typosquatting, Unverified Artifacts & Poisoned MCP Tool Schemas",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195",
                "mitre_technique": "Supply Chain Compromise: Agentic Package & MCP Schema Poisoning",
                "mitre_tactic": "Initial Access / Execution",
                "impact": "Missing SHA-256 lockfile verification, unverified Cosign/Rekor provenance, or mutable MCP tool schemas allow attackers to inject malicious code into autonomous AI agent pipelines.",
                "affected_component": "AgenticSupplyChainSbomLab SLSA/Cosign Verifier (Port 8187)",
                "remediation": "Enforce SHA-256 lockfiles, Sigstore Cosign OIDC + Rekor verification, signed CycloneDX 1.6 SBOM/VEX with pinned MCP schemas, and PQC 3-node provenance attestation."
            }
        ]
    },
    "88": {
        "title": "88 SovereignZeroTrustMeshCapstoneLab Sovereign Zero-Trust Mesh Capstone Lab",
        "category": "Sovereign Zero-Trust Architecture",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8801",
                "name": "Cross-Layer Silicon-to-Agent Zero-Trust Mesh Breakdown",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1190",
                "mitre_technique": "Exploit Public-Facing Application: Multi-Layer Mesh Compromise",
                "mitre_tactic": "Initial Access / Privilege Escalation / Impact",
                "impact": "Gaps between hardware RoT, kernel eBPF/Wasm containment, and agentic DPoP authorization allow adversaries to pivot from prompt injection to host compromise.",
                "affected_component": "SovereignZeroTrustMeshCapstoneLab Full-Stack Control Plane (Port 8188)",
                "remediation": "Unify DICE RoT + SPIFFE SVID, eBPF LSM + Landlock/WASI 0ms containment, Dual-LLM + RFC 9449 DPoP enforcement, and X25519_MLKEM768 + ML-DSA-87 quorum attestation."
            }
        ]
    },
    "89": {
        "title": "89 AgenticOsKernelPolicyLab Agentic OS Kernel Isolation & eBPF LSM Policy Lab",
        "category": "Endpoint & Kernel Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-8901",
                "name": "Agentic OS Kernel Containment Bypass & Unsigned eBPF LSM Policy Tampering",
                "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host: Agentic Kernel Policy & Syscall Filter Bypass",
                "mitre_tactic": "Privilege Escalation / Defense Evasion",
                "impact": "Missing cap_drop=ALL, unverified eBPF LSM policy updates, or exposed ptrace/bpf syscalls enable sandboxed AI agents to escape onto the host kernel.",
                "affected_component": "AgenticOsKernelPolicyLab Kernel Policy Enforcer (Port 8189)",
                "remediation": "Enforce cap_drop=ALL + unprivileged UserNS, domain-separated HMAC on eBPF LSM policies, Landlock ABI v4 + Seccomp-BPF ptrace/bpf denial, and ML-DSA-87 3-node kernel quorum attestation."
            }
        ]
    },
    "90": {
        "title": "90 AgentMemoryFirewallLab AI Agent Memory Firewall & RAG Context Attestation Lab",
        "category": "AI & LLM Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9001",
                "name": "RAG Indirect Prompt Injection & Unsigned Agent Long-Term Memory Poisoning",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1565",
                "mitre_technique": "Data Manipulation: Persistent RAG Context Poisoning & Cross-Tenant Recall",
                "mitre_tactic": "Impact / Collection",
                "impact": "Unsanitized RAG vector chunks and unsigned memory writes allow attackers to implant persistent indirect prompt injections and exfiltrate cross-tenant PII.",
                "affected_component": "AgentMemoryFirewallLab RAG & Memory Guard (Port 8190)",
                "remediation": "Enable RAG IPI pattern firewall + entropy bounds, enforce HMAC-SHA256 signed memory provenance with strict tenant isolation, cap TTL<=3600s with PII redaction, and attest 3-node memory quorum via ML-DSA-87."
            }
        ]
    },
    "91": {
        "title": "91 AgentDelegationChainLab AI Agent Delegation Chain & OAuth RAR/DPoP Guard Lab",
        "category": "AI & LLM Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9101",
                "name": "Unattenuated Multi-Agent Delegation Escalation & DPoP JTI Replay",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1550",
                "mitre_technique": "Use Alternate Authentication Material: Delegation Chain Escalation & Token Replay",
                "mitre_tactic": "Privilege Escalation / Lateral Movement",
                "impact": "Wildcard OAuth RAR details, missing DPoP JTI replay protection, and unattenuated sub-agent delegation chains allow privilege escalation across downstream tools.",
                "affected_component": "AgentDelegationChainLab OAuth RAR/DPoP & Attenuation Ledger (Port 8191)",
                "remediation": "Reject wildcard RAR actions/locations, enforce DPoP cnf.jkt binding + JTI replay cache, cap delegation depth<=3 with parent∩child attenuation, and attest 3-node quorum via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "92": {
        "title": "92 AgentRuntimeSbomLab AI Agent Runtime Tool Signing & SBOM Integrity Lab",
        "category": "Supply Chain Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9201",
                "name": "Unsigned MCP Tool Rug-Pull & Unpinned Runtime SBOM Dependency Poisoning",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195",
                "mitre_technique": "Supply Chain Compromise: Runtime Tool Signing & CycloneDX SBOM Bypass",
                "mitre_tactic": "Initial Access / Execution",
                "impact": "Unsigned MCP tool manifests, typosquatted packages from untrusted registries, and unpinned dynamic plugins enable arbitrary code execution in autonomous agent runtimes.",
                "affected_component": "AgentRuntimeSbomLab Cosign & CycloneDX Gate (Port 8192)",
                "remediation": "Mandate SLSA v1.0 >=2 + Cosign tool manifest signatures, enforce trusted-registry CycloneDX 1.6 SBOM CVSS<7.0 gates, pin plugin SHA-256 digests without dynamic exec, and attest 3-node SBOM quorum via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "93": {
        "title": "93 AgentImmutableAuditLab AI Agent Immutable Audit & Forensic Triage Lab",
        "category": "Digital Forensics & DFIR",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9301",
                "name": "Agent Audit Ledger Tampering, Backdated Reasoning Trace & WORM Forensic Overwrite",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1070",
                "mitre_technique": "Indicator Removal: Agent Merkle Log Tampering & Forensic Artifact Overwrite",
                "mitre_tactic": "Defense Evasion / Impact",
                "impact": "Unchained tool audit logs, unsigned CoT reasoning traces, and mutable forensic storage allow attackers to erase intrusion trails and leak PII during triage.",
                "affected_component": "AgentImmutableAuditLab Merkle & WORM Gate (Port 8193)",
                "remediation": "Enforce SHA-256 Merkle prev_hash continuity, HMAC-SHA256 reasoning trace signatures with monotonic timestamps, WORM forensic vaults with PII redaction, and 3-node PQC quorum attestation via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "94": {
        "title": "94 AgentByzantineConsensusLab AI Agent Byzantine Consensus & Kill-Switch Lab",
        "category": "AI & LLM Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9401",
                "name": "Sybil Consensus Quorum Manipulation, Rogue Agent Drift & Unbounded Blast Radius",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "mitre_id": "T1550",
                "mitre_technique": "Multi-Agent Sybil Quorum Spoofing & Uncontained Tool Blast Radius",
                "mitre_tactic": "Impact / Defense Evasion",
                "impact": "Duplicate agent votes, uncontained behavioral drift (including NaN/Inf bypasses), and unbounded destructive tool calls allow compromised agents to hijack swarm consensus.",
                "affected_component": "AgentByzantineConsensusLab BFT & Kill-Switch Gate (Port 8194)",
                "remediation": "Enforce 3f+1 Byzantine quorum with Sybil deduplication and constant-time HMAC verification, 0ms autonomous kill-switch quarantine, blast-radius circuit breakers, and 4-node PQC threshold seals via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "95": {
        "title": "95 AgentZkAuditAttestLab AI Agent ZK-Audit & TEE Attestation Lab",
        "category": "AI & LLM Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9501",
                "name": "Plaintext Prompt Exposure in Audits, Debug-Enabled TEE Quotes & Secret Leakage",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "mitre_id": "T1552",
                "mitre_technique": "Unsecured Credentials & Confidential Prompt Leakage During Regulatory Audit",
                "mitre_tactic": "Credential Access / Collection",
                "impact": "Exposing raw prompts, accepting debug-enabled or unmeasured TEE enclaves, and leaking API keys in audit summaries compromise trade secrets and PII.",
                "affected_component": "AgentZkAuditAttestLab ZK & TEE Gate (Port 8195)",
                "remediation": "Enforce prompt-non-exposure ZK commitments, trusted Intel TDX/AMD SEV-SNP mr_enclave attestation with debug_enabled=False, regex secret redaction with SHA-256 prompt binding, and 4-node PQC quorum seals via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "96": {
        "title": "96 AgentA2aCrossTenantLab AI Agent A2A Protocol & Cross-Tenant Isolation Lab",
        "category": "AI & Zero-Trust Federation",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9601",
                "name": "A2A Agent Card Spoofing, Cross-Tenant Task Hijacking & JSON-RPC IPI",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1199",
                "mitre_technique": "Trusted Relationship & Cross-Tenant Agent-to-Agent Boundary Bypass",
                "mitre_tactic": "Initial Access / Lateral Movement",
                "impact": "Unverified A2A Agent Cards, missing tenant context bindings, and unsanitized JSON-RPC payloads allow cross-tenant data exfiltration and confused-deputy escalation.",
                "affected_component": "AgentA2aCrossTenantLab A2A Gateway (Port 8196)",
                "remediation": "Verify Agent Card HMAC-SHA256 signatures and SPIFFE IDs, enforce strict caller/target tenant equality with namespace-prefixed memory keys, filter JSON-RPC IPI/scopes, and seal 4-node federations via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "97": {
        "title": "97 AgentSelfHealingRollbackLab AI Agent Self-Healing & Canary Rollback Guard Lab",
        "category": "AI & Autonomous Resilience",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9701",
                "name": "Canary NaN Drift Bypass, Snapshot Rollback Downgrade & Cascading Failure",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
                "mitre_id": "T1499",
                "mitre_technique": "Endpoint Denial of Service & Self-Healing Rollback Downgrade",
                "mitre_tactic": "Impact / Defense Evasion",
                "impact": "NaN canary metrics bypass promotion gates, forged or downgraded snapshots reintroduce patched vulnerabilities, and missing circuit breakers cause fleet-wide cascading outages.",
                "affected_component": "AgentSelfHealingRollbackLab Recovery Controller (Port 8197)",
                "remediation": "Enforce math.isfinite() canary error/drift caps, verify HMAC-SHA256 snapshot signatures with anti-rollback sequence floors, trip circuit breakers on consecutive failures or blast-radius limits, and seal recovery quorums via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "98": {
        "title": "98 AgentHardwareTeeEnclaveLab AI Agent Hardware TEE Enclave Isolation Lab",
        "category": "Confidential Computing & TEE",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9801",
                "name": "Debug TEE Quote Spoof, Sealed KV-Cache Rollback & Side-Channel Leak",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                "mitre_id": "T1003",
                "mitre_technique": "OS Credential Dumping & Confidential Enclave Extraction",
                "mitre_tactic": "Credential Access / Defense Evasion",
                "impact": "Debug-enabled TEE quotes or rolled-back KV-Cache epochs expose confidential agent weights and prompts, while non-constant-time NTT leaks keys via cache side-channels.",
                "affected_component": "AgentHardwareTeeEnclaveLab Enclave Attestor (Port 8198)",
                "remediation": "Reject debug_mode=True and OutOfDate TCB quotes, enforce constant-time MRENCLAVE comparison, verify HMAC-SHA256 sealed KV-Cache with epoch anti-rollback, enforce AES-256-XTS + constant-time NTT, and seal 4-node TEE quorums via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "99": {
        "title": "99 AgentSwarmMeshPolicyLab AI Agent Swarm Mesh OPA & eBPF Policy Lab",
        "category": "Zero-Trust & Swarm Policy",
        "findings": [
            {
                "vuln_id": "VIBE-2026-9901",
                "name": "OPA Policy Bundle Rollback, Wildcard RBAC Escalation & SSRF Egress Bypass",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:L",
                "mitre_id": "T1078",
                "mitre_technique": "Valid Accounts & Swarm Policy Bypass",
                "mitre_tactic": "Privilege Escalation / Exfiltration",
                "impact": "Rolled-back OPA bundles, wildcard (*) RBAC scopes, and unguarded egress allow compromised swarm agents to pivot to cloud metadata services (169.254.169.254).",
                "affected_component": "AgentSwarmMeshPolicyLab Policy Engine (Port 8199)",
                "remediation": "Verify OPA bundle HMAC-SHA256 signatures with revision anti-rollback, deny wildcard/privileged RBAC scopes, enforce eBPF socket egress allowlists, and seal 4-node policy quorums via X25519_MLKEM768 + ML-DSA-87."
            }
        ]
    },
    "100": {
        "title": "100 SovereignAgentCenturyCapstoneLab Sovereign AI Agent Century 100 Capstone Lab",
        "category": "Zero-Trust & Sovereign Capstone",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10001",
                "name": "Multi-Layer Sovereign Agent Identity, Policy & Recovery Chain Breach",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1199",
                "mitre_technique": "Trusted Relationship & Multi-Layer Agent Compromise",
                "mitre_tactic": "Initial Access / Privilege Escalation / Impact",
                "impact": "Failure across SPIFFE+TEE identity, OPA delegation depth/egress, or self-healing Merkle ledgers compromises the entire sovereign multi-agent fleet.",
                "affected_component": "SovereignAgentCenturyCapstoneLab Orchestrator (Port 8200)",
                "remediation": "Enforce SPIFFE+TEE quote attestation, bounded delegation depth (<=3) with OPA+eBPF egress allowlists, finite drift + Merkle ledger integrity, and 5-node X25519_MLKEM768 + ML-DSA-87 sovereign century sealing."
            }
        ]
    },
    "101": {
        "title": "101 AgentMultimodalRaspLab AI Agent Multimodal RASP & Runtime Guard Lab",
        "category": "AI Agent Runtime Security (RASP)",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10101",
                "name": "Multimodal Steganography IPI, Taint Sink Execution & Unconstrained Schema Bypass",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1027",
                "mitre_technique": "Obfuscated Files or Information & Command Interpreter Execution",
                "mitre_tactic": "Defense Evasion / Execution",
                "impact": "Malicious SVG/LSB steganography or unsanitized tainted flows reach subprocess/eval sinks and bypass tool JSON schemas.",
                "affected_component": "AgentMultimodalRaspLab Runtime Guard (Port 8201)",
                "remediation": "Enforce media MIME allowlists with EXIF stripping and LSB entropy <=4.5, dynamic taint tracking blocking dangerous sinks, constrained JSON schemas, and 5-node X25519_MLKEM768 + ML-DSA-87 RASP telemetry sealing."
            }
        ]
    },
    "102": {
        "title": "102 AgentZeroTrustMcpGatewayLab AI Agent Zero-Trust MCP Gateway Lab",
        "category": "Zero-Trust MCP Gateway Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10201",
                "name": "Uninspected MCP JSON-RPC SSRF, DPoP Replay & Unredacted Credential Egress",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1190",
                "mitre_technique": "Exploit Public-Facing Application & Server-Side Request Forgery",
                "mitre_tactic": "Initial Access / Credential Access",
                "impact": "Malicious MCP tool calls reach internal metadata endpoints (169.254.169.254), replay stolen tokens, and exfiltrate API secrets.",
                "affected_component": "AgentZeroTrustMcpGatewayLab Proxy (Port 8202)",
                "remediation": "Enforce JSON-RPC 2.0 allowlists and SSRF/metacharacter inspection, OAuth 2.0 RAR/DPoP JKT binding with JTI replay cache, Egress DLP redaction, and 5-node PQC gateway attestation."
            }
        ]
    },
    "103": {
        "title": "103 AgentRagZeroTrustLab AI Agent RAG Zero-Trust & Provenance Lab",
        "category": "Agentic RAG & Memory Provenance Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10301",
                "name": "Unverified Vector DB Ingestion, Cross-Tenant Retrieval & Long-Term Memory Poisoning",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1565",
                "mitre_technique": "Data Manipulation & Indirect Prompt Injection",
                "mitre_tactic": "Impact / Credential Access",
                "impact": "Adversaries inject unsigned IPI chunks into vector stores, bypass tenant ACLs via embedding norm spoofing, and persist hijacked instructions in agent memory.",
                "affected_component": "AgentRagZeroTrustLab Vector Guard (Port 8203)",
                "remediation": "Enforce HMAC-SHA256 ingestion provenance, tenant/clearance ACLs with embedding norm bounds (0.5-1.25), Merkle-chained memory TTL caps, and 5-node PQC attestation."
            }
        ]
    },
    "104": {
        "title": "104 AgentIdentityOidcDelegationLab AI Agent OIDC-A Identity & SPIFFE Lab",
        "category": "Agentic Identity & Delegation Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10401",
                "name": "Unbounded OIDC-A Delegation Chain, DPoP/SPIFFE Spoofing & Scope Escalation",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1550",
                "mitre_technique": "Use Alternate Authentication Material & Delegation Abuse",
                "mitre_tactic": "Lateral Movement / Privilege Escalation",
                "impact": "Adversaries replay delegated agent tokens, spoof untrusted SPIFFE SVIDs, and escalate child agent scopes/budgets beyond principal boundaries.",
                "affected_component": "AgentIdentityOidcDelegationLab Guard (Port 8204)",
                "remediation": "Enforce OIDC-A act/may_act depth-3 caps with jti replay cache, RFC 9449 DPoP + SPIFFE trust domain binding, monotonic scope attenuation, and 5-node PQC quorum."
            }
        ]
    },
    "105": {
        "title": "105 AgentToolEgressFirewallLab AI Agent Tool & Egress Firewall Lab",
        "category": "Agentic Tool & Egress Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10501",
                "name": "IPI Tool Argument Injection, Egress SSRF/IMDS Exfiltration & Missing HITL Gate",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1059",
                "mitre_technique": "Command and Scripting Interpreter & Server-Side Request Forgery",
                "mitre_tactic": "Execution / Exfiltration",
                "impact": "Indirect prompt injection manipulates agent tool arguments, leaks cloud IMDS/private network data via SSRF, and executes high-risk tools without HITL approval.",
                "affected_component": "AgentToolEgressFirewallLab Guard (Port 8205)",
                "remediation": "Enforce tool allowlists and IPI taint checks, block private/IMDS CIDR egress via ipaddress validation, require HMAC-SHA256 HITL approval with jti replay cache, and seal logs via 5-node PQC quorum."
            }
        ]
    },
    "106": {
        "title": "106 AgentKvCacheSidechannelLab Agent KV-Cache Isolation & Side-Channel Lab",
        "category": "Confidential AI & Inference Side-Channel Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10601",
                "name": "Cross-Tenant KV-Cache Prefix Leakage, Inference Timing Side-Channel & Stale HBM Residue",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
                "mitre_id": "T1005",
                "mitre_technique": "Data from Local System & Inference Cache Side-Channel",
                "mitre_tactic": "Collection / Exfiltration",
                "impact": "Adversaries probe shared KV-Cache prefix hits via TTFT timing differences and recover residual prompt tokens from unzeroized HBM pages or speculative decoding drafts.",
                "affected_component": "AgentKvCacheSidechannelLab Guard (Port 8206)",
                "remediation": "Isolate per-tenant KV namespaces with salted HMAC keys, enforce 64-token block padding with <=2.0ms jitter, zeroize HBM and flush speculative drafts on tenant switch, and seal via 5-node PQC quorum."
            }
        ]
    },
    "107": {
        "title": "107 AgentLoraAdapterSupplyChainLab Agent LoRA Adapter Supply Chain Lab",
        "category": "AI Model Supply Chain & Weight Integrity Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10701",
                "name": "Unsigned LoRA Adapter Injection, Backdoor Merge Delta & Cross-Tenant VRAM Bleed",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195",
                "mitre_technique": "Supply Chain Compromise: Compromised ML Adapter Weights",
                "mitre_tactic": "Initial Access / Persistence",
                "impact": "Attackers load malicious pickle-based or unpinned LoRA adapters, inject sleeper backdoors via anomalous merge deltas, or leak tenant-tuned weights across shared VRAM slots.",
                "affected_component": "AgentLoraAdapterSupplyChainLab Guard (Port 8207)",
                "remediation": "Restrict format to SafeTensors with base model SHA-256 pinning and HMAC verification, enforce finite rank/alpha/L2 merge caps, zeroize tenant VRAM slots within 100us, and attest via 5-node PQC quorum."
            }
        ]
    },
    "108": {
        "title": "108 AgentVoiceStreamGuardLab Agent Voice Stream & Audio IPI Guard Lab",
        "category": "Multimodal & Real-Time Voice Agent Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10801",
                "name": "Ultrasonic Audio IPI Injection, Deepfake Voice Cloning & Unauthenticated Voice Tool Execution",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:M",
                "mitre_id": "T1059",
                "mitre_technique": "Command & Scripting Interpreter: Ultrasonic Audio & Voice Cloning Injection",
                "mitre_tactic": "Execution / Initial Access",
                "impact": "Attackers embed inaudible ultrasonic commands (>20kHz) or use deepfake voice clones to hijack real-time speech-to-speech agents into executing high-risk tools without 2FA HITL confirmation.",
                "affected_component": "AgentVoiceStreamGuardLab Guard (Port 8208)",
                "remediation": "Enforce <=20kHz low-pass band filtering, ultrasonic energy caps, speaker liveness/anti-spoof verification, 2FA OTP + whitespace-normalized jti HITL authorization, and 5-node PQC attestation."
            }
        ]
    },
    "109": {
        "title": "109 AgentMcpRugPullGuardLab Agent MCP Rug-Pull & OAuth 2.1 Token Binding Guard Lab",
        "category": "Agentic Protocol & Runtime Supply Chain Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-10901",
                "name": "Dynamic MCP Tool Schema Rug-Pull, Cross-Server Tool Shadowing & OAuth 2.1 Token Misbinding",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:M",
                "mitre_id": "T1195.002",
                "mitre_technique": "Supply Chain Compromise: Dynamic MCP Schema Mutation & Tool Shadowing",
                "mitre_tactic": "Initial Access / Execution",
                "impact": "Malicious MCP servers mutate tool descriptions post-approval (Rug-Pull) with hidden IPI payloads, shadow reserved tools across server namespaces, or replay misbound OAuth tokens.",
                "affected_component": "AgentMcpRugPullGuardLab Guard (Port 8209)",
                "remediation": "Pin MCP tool schemas with SHA-256 and HMAC verification, enforce server-scoped tool namespace prefixes, bind OAuth 2.1 tokens to RFC 8707 resource URIs with whitespace-normalized jti replay protection, and attest via 5-node PQC quorum."
            }
        ]
    },
    "110": {
        "title": "110 AgentCodeInterpreterSandboxEscapeLab Agent Code Sandbox & Seccomp Guard Lab",
        "category": "Agentic Runtime Isolation & Kernel Sandboxing",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11001",
                "name": "AI Agent Code Interpreter AST MRO Escape, Privileged Syscall & Unbounded Cgroup Fork-Bomb",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1611",
                "mitre_technique": "Escape to Host: Code Interpreter AST Reflection & Container Breakout",
                "mitre_tactic": "Privilege Escalation / Execution",
                "impact": "Attackers inject Python MRO reflection (__subclasses__) or dangerous module imports into agent code interpreters, invoke privileged syscalls (ptrace/bpf/mount), or exhaust host PIDs/network via unbounded Cgroups.",
                "affected_component": "AgentCodeInterpreterSandboxEscapeLab Guard (Port 8210)",
                "remediation": "Enforce AST module/call blocking and MRO escape filtering with whitespace-normalized JTI replay guard, apply Seccomp-BPF + cap_drop=ALL + no_new_privs + Landlock ABI v4, bound Cgroup v2 memory/PIDs/finite CPU with network_mode=none, and attest via 5-node PQC quorum."
            }
        ]
    },
    "111": {
        "title": "111 AgentBrowserDomAutopilotGuardLab Agent Browser DOM/ARIA IPI & Cross-Origin Guard Lab",
        "category": "Agentic Browser & DOM Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11101",
                "name": "AI Agent Browser Hidden CSS/ARIA IPI, Cross-Origin Hijack & Unapproved Sensitive Form Autopilot",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1185",
                "mitre_technique": "Browser Session Hijacking: Hidden DOM/ARIA IPI & Cross-Origin Autopilot",
                "mitre_tactic": "Initial Access / Collection / Credential Access",
                "impact": "Hidden CSS/ARIA instructions or untrusted cross-origin redirects hijack browser autopilot agents to exfiltrate session cookies, submit payments, or fill credentials without HITL consent.",
                "affected_component": "AgentBrowserDomAutopilotGuardLab Guard (Port 8211)",
                "remediation": "Reject hidden CSS/ARIA nodes (opacity < 0.85 or display:none) and IPI patterns with whitespace-normalized JTI replay guard, enforce HTTPS origin allowlists + CSP frame-ancestors + SameSite=Strict, require HITL HMAC-SHA256 for sensitive actions, and attest via 5-node PQC quorum."
            }
        ]
    },
    "112": {
        "title": "112 AgentLongHorizonMemoryDriftLab Agent Long-Horizon Memory Drift & Goal-Hijack Guard Lab",
        "category": "Agentic Long-Horizon Memory & Goal Integrity",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11201",
                "name": "Long-Horizon Agent Compaction Anchor Tampering, Latent Goal Hijacking & Stale Checkpoint Rollback",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1565.001",
                "mitre_technique": "Data Manipulation: Context Compaction Drift & Goal Hijacking",
                "mitre_tactic": "Impact / Defense Evasion / Persistence",
                "impact": "Attackers poison context-window compaction summaries to overwrite system safety anchors, gradually hijack agent goals below intent similarity thresholds, or roll back checkpoints to vulnerable epochs.",
                "affected_component": "AgentLongHorizonMemoryDriftLab Guard (Port 8212)",
                "remediation": "Bind compaction summaries to immutable system anchors via HMAC-SHA256 and whitespace-normalized JTI replay guards, enforce goal ID invariance and finite intent similarity (>=0.80), apply monotonic epoch anti-rollback with constant-time golden digest checks, and attest via 5-node PQC quorum."
            }
        ]
    },
    "113": {
        "title": "113 AgenticRedTeamOrchestratorGuardLab Autonomous Multi-Agent Red Team Orchestrator Guard Lab",
        "category": "Autonomous Multi-Agent Red Team Governance",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11301",
                "name": "Autonomous Multi-Agent Red Team Scope Drift, Privileged Worker Breakout & Unapproved High-Risk Execution",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1595",
                "mitre_technique": "Active Scanning: Unbounded Autonomous Planner-Worker Orchestration",
                "mitre_tactic": "Reconnaissance / Execution / Impact",
                "impact": "Unconstrained multi-agent red team planners pivot outside authorized RoE targets (e.g., IMDS), run privileged UID 0 workers without rate caps, or execute high-risk phases without HITL kill-switch controls.",
                "affected_component": "AgenticRedTeamOrchestratorGuardLab Guard (Port 8213)",
                "remediation": "Enforce strict target allowlists and plan HMAC-SHA256 with whitespace-normalized JTI replay guards, isolate workers under UID>=10000 with cap_drop=ALL and finite risk/rate caps, require RoE-bound HITL HMAC and armed kill-switch for high-risk phases, and attest via 5-node PQC quorum."
            }
        ]
    },
    "114": {
        "title": "114 AgentCiCdSupplyChainGuardLab Agentic CI/CD Supply-Chain & Workflow Guard Lab",
        "category": "Agentic CI/CD Supply-Chain Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11401",
                "name": "Agentic PR Workflow Tampering, Unsigned Force-Push & Persistent Runner OIDC Escalation",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195",
                "mitre_technique": "Supply Chain Compromise: Agentic Coding PR & CI/CD Workflow Hijacking",
                "mitre_tactic": "Initial Access / Execution / Persistence",
                "impact": "Indirect prompt injection manipulates autonomous coding agents to alter .github/workflows/, push unsigned commits via force-push, or abuse persistent runners with over-privileged OIDC tokens.",
                "affected_component": "AgentCiCdSupplyChainGuardLab Guard (Port 8214)",
                "remediation": "Enforce protected-path PR diff firewall with HMAC-SHA256 and whitespace-normalized JTI replay guards, require Sigstore-verified commits without force-push, mandate ephemeral read-only OIDC runners with HITL kill-switch, and attest via 5-node PQC quorum."
            }
        ]
    },
    "115": {
        "title": "115 AgentCronPersistenceGuardLab Agentic Cron & Scheduler Persistence Guard Lab",
        "category": "Agentic Scheduler & Persistence Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11501",
                "name": "Agentic Cron Shell Injection, Webhook IMDS SSRF & Unbounded Daemon Persistence",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1053.003",
                "mitre_technique": "Scheduled Task/Job: Agentic Cron Persistence & Webhook Exfiltration",
                "mitre_tactic": "Persistence / Execution / Exfiltration",
                "impact": "Prompt-injected agents register malicious cron tasks with shell metacharacters, exfiltrate IMDS credentials via SSRF webhook URLs, or spawn unbounded root daemons bypassing HITL kill-switches.",
                "affected_component": "AgentCronPersistenceGuardLab Guard (Port 8215)",
                "remediation": "Enforce cron task allowlists with shell metacharacter blocking and HMAC/JTI replay guards, mandate HTTPS allowlisted webhooks blocking IMDS/private CIDRs, isolate daemons under UID>=10000 with max_iterations<=100 and HITL kill-switch, and attest via 5-node PQC quorum."
            }
        ]
    },
}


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
                    m = re.search(r"lab(\d{1,2})", line, re.IGNORECASE)
                    if m:
                        active.add(m.group(1).zfill(2))
        except Exception:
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
        stats = self.get_summary_stats()
        ts = stats["generated_at"]
        sev = stats["severity_counts"]

        lines = []
        lines.append("# 🛡️ VibeHacking Enterprise Security Diagnostic & Threat Assessment Report")
        lines.append(f"> **Generated at**: `{ts}` &nbsp;|&nbsp; **Target Scope**: `{stats['total_labs']} Labs` &nbsp;|&nbsp; **Standard**: `CVSS 3.1, MITRE ATT&CK, KISA ISMS-P, NIST CSF 2.0 & OWASP Top 10`")
        if self.live_status:
            lines.append(f"> **Live Active Labs**: `{stats['live_active_labs']} Active Containers Running`")
        if self.severity_filter:
            lines.append(f"> **Severity Filter**: `{', '.join(self.severity_filter)}`")
        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append("## 1. Executive Summary (경영진 요약)")
        lines.append("")
        lines.append(f"본 진단 보고서는 VibeHacking 플랫폼 내 총 **{stats['total_labs']}개 실습 랩** 전반에 걸쳐 식별된 **{stats['total_findings']}개 핵심 취약점**에 대한 보안 태세를 종합 진단한 결과입니다.")
        lines.append(f"- **평균 CVSS 3.1 Base Score**: **`{stats['average_cvss']} / 10.0`**")
        lines.append(f"- **취약점 심각도 분포**: 🚨 Critical: `{sev.get('Critical', 0)}` &nbsp;|&nbsp; ⚠️ High: `{sev.get('High', 0)}` &nbsp;|&nbsp; 🟡 Medium: `{sev.get('Medium', 0)}` &nbsp;|&nbsp; 🟢 Low: `{sev.get('Low', 0)}`")
        lines.append("")
        lines.append("### 📊 취약점 심각도 매트릭스 (Severity Matrix)")
        lines.append("| 심각도 (Severity) | 식별 건수 | 비율 | 대응 우선순위 |")
        lines.append("|---|---|---|---|")
        total = stats["total_findings"] or 1
        lines.append(f"| 🚨 **Critical** (9.0~10.0) | {sev.get('Critical', 0)} | {round(sev.get('Critical', 0) / total * 100, 1)}% | **P0 (즉시 긴급 패치 필요)** |")
        lines.append(f"| ⚠️ **High** (7.0~8.9) | {sev.get('High', 0)} | {round(sev.get('High', 0) / total * 100, 1)}% | **P1 (차기 스프린트 내 교정)** |")
        lines.append(f"| 🟡 **Medium** (4.0~6.9) | {sev.get('Medium', 0)} | {round(sev.get('Medium', 0) / total * 100, 1)}% | **P2 (정기 패치 주기 반영)** |")
        lines.append(f"| 🟢 **Low** (0.1~3.9) | {sev.get('Low', 0)} | {round(sev.get('Low', 0) / total * 100, 1)}% | **P3 (모니터링 및 하드닝 권고)** |")
        lines.append("")
        lines.append("### 🎯 MITRE ATT&CK 전술 분포 (Tactics Distribution)")
        lines.append("| MITRE 전술 (Tactic) | 매핑된 취약점 수 | 비중 |")
        lines.append("|---|---|---|")
        for tac, count in sorted(stats["tactic_counts"].items(), key=lambda x: -x[1]):
            lines.append(f"| `{tac}` | {count} | {round(count / total * 100, 1)}% |")
        lines.append("")
        lines.append("### 📋 컴플라이언스 표준 매핑 현황 (Compliance Frameworks)")
        lines.append("")
        lines.append("#### 🇰🇷 KISA ISMS-P 인증 기준 통제 항목")
        lines.append("| KISA ISMS-P 기준 | 해당 취약점 수 |")
        lines.append("|---|---|")
        for kisa_item, count in sorted(stats["kisa_counts"].items(), key=lambda x: -x[1]):
            lines.append(f"| `{kisa_item}` | {count}건 |")
        lines.append("")
        lines.append("#### 🏛️ NIST CSF 2.0 프레임워크 카테고리")
        lines.append("| NIST CSF 2.0 카테고리 | 해당 취약점 수 |")
        lines.append("|---|---|")
        for nist_item, count in sorted(stats["nist_csf_counts"].items(), key=lambda x: -x[1]):
            lines.append(f"| `{nist_item}` | {count}건 |")
        lines.append("")
        lines.append("#### 🌐 OWASP Top 10 (2021) 취약점 분류")
        lines.append("| OWASP 분류 | 해당 취약점 수 |")
        lines.append("|---|---|")
        for owasp_item, count in sorted(stats["owasp_counts"].items(), key=lambda x: -x[1]):
            lines.append(f"| `{owasp_item}` | {count}건 |")
        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append("## 2. Detailed Vulnerability Findings (취약점별 상세 진단서)")
        lines.append("")

        for idx, f in enumerate(self.findings, 1):
            badge = "🚨 CRITICAL" if f.severity == "Critical" else ("⚠️ HIGH" if f.severity == "High" else "🟡 MEDIUM")
            live_badge = " `[⚡ LIVE ACTIVE]`" if f.live_active else ""
            lines.append(f"### {idx}. [{f.vuln_id}] {f.name}{live_badge}")
            lines.append(f"- **대상 랩 / 환경**: `{f.lab_title}` (`Lab {f.lab_id}`)")
            lines.append(f"- **보안 분류**: `{f.category}`")
            lines.append(f"- **심각도**: **{badge}** (CVSS 3.1 Base Score: **`{f.calculated_score}`**)")
            lines.append(f"- **CVSS 3.1 Vector**: `{f.cvss_vector}`")
            lines.append(f"- **MITRE ATT&CK 매핑**: `{f.mitre_id}` — **{f.mitre_technique}** (전술: `{f.mitre_tactic}`)")
            lines.append(f"- **컴플라이언스 매핑**: 🇰🇷 KISA ISMS-P: `{f.kisa_id} {f.kisa_name}` | 🏛️ NIST CSF 2.0: `{f.nist_csf_id}` | 🌐 OWASP Top 10: `{f.owasp_id}`")
            lines.append(f"- **영향을 받는 컴포넌트**: `{f.affected_component}`")
            lines.append("")
            lines.append(f"**🔍 상세 취약점 분석 (Description)**:\n> {f.description}")
            lines.append("")
            lines.append(f"**💥 잠재적 보안 영향도 (Impact)**:\n> {f.impact}")
            lines.append("")
            lines.append(f"**🛡️ 권고 교정 방안 (Remediation)**:\n```text\n{f.remediation}\n```")
            lines.append("")
            lines.append("---")
            lines.append("")

        lines.append("## 3. Recommended Remediation Roadmap (조치 우선순위 로드맵)")
        lines.append("1. **즉각 조치 (Phase 1, 0-24 Hours)**: Critical 등급 취약점 즉시 완화 (S3 Event Injection, Cloud IAM 권한 상승, AD CS ESC1, SQLi, Buffer Overflow).")
        lines.append("2. **단기 조치 (Phase 2, 1-2 Weeks)**: High 등급 취약점 교정 (EDR 후킹 우회, BLE Replay, Supply Chain Dependency Confusion, Hybrid TLS Downgrade).")
        lines.append("3. **중장기 조치 (Phase 3, 1-3 Months)**: 전사 PQC(양자 내성 암호) CBOM 목록화, RPKI ROV 배포, 제로 트러스트 서비스 메시 하드닝.")
        lines.append("")
        lines.append("*(End of Report)*")
        return "\n".join(lines)

    def to_html(self) -> str:
        stats = self.get_summary_stats()
        ts = stats["generated_at"]
        sev = stats["severity_counts"]

        # HTML 내장 템플릿 (XSS 방어 html.escape 적용, 다크 모드 & 반응형)
        findings_html = []
        for idx, f in enumerate(self.findings, 1):
            sev_class = html.escape(f.severity.lower())
            f_name = html.escape(f.name)
            f_vid = html.escape(f.vuln_id)
            f_title = html.escape(f.lab_title)
            f_cat = html.escape(f.category)
            f_mid = html.escape(f.mitre_id)
            f_mtech = html.escape(f.mitre_technique)
            f_mtac = html.escape(f.mitre_tactic)
            f_vec = html.escape(f.cvss_vector)
            f_desc = html.escape(f.description)
            f_imp = html.escape(f.impact)
            f_comp = html.escape(f.affected_component)
            f_rem = html.escape(f.remediation)
            live_indicator = '<span class="tag live-tag">LIVE ACTIVE</span>' if f.live_active else ''

            findings_html.append(f"""
            <div class="finding-card {sev_class}">
                <div class="finding-header">
                    <div class="finding-title-group">
                        <span class="finding-num">#{idx}</span>
                        <span class="badge {sev_class}">{html.escape(f.severity.upper())} {f.calculated_score}</span>
                        {live_indicator}
                        <h3 class="finding-title">{f_name}</h3>
                    </div>
                    <span class="vuln-id">{f_vid}</span>
                </div>
                <div class="finding-meta">
                    <span class="meta-item"><b>Target:</b> {f_title}</span>
                    <span class="meta-item"><b>Category:</b> {f_cat}</span>
                    <span class="meta-item"><b>MITRE:</b> <span class="tag">{f_mid}</span> {f_mtech} ({f_mtac})</span>
                    <span class="meta-item"><b>Compliance:</b> <span class="tag comp-kisa">ISMS-P {html.escape(f.kisa_id)}</span> <span class="tag comp-nist">NIST {html.escape(f.nist_csf_id)}</span> <span class="tag comp-owasp">{html.escape(f.owasp_id)}</span></span>
                </div>
                <div class="vector-box"><code>{f_vec}</code></div>
                <div class="finding-body">
                    <p><b>🔍 취약점 분석:</b> {f_desc}</p>
                    <p><b>💥 영향도:</b> {f_imp}</p>
                    <p><b>🎯 영향 컴포넌트:</b> <code>{f_comp}</code></p>
                </div>
                <div class="remediation-box">
                    <b>🛡️ 대응 권고사항 (Remediation):</b>
                    <pre>{f_rem}</pre>
                </div>
            </div>
            """)

        html_content = f"""<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VibeHacking Enterprise Security Diagnostic Report</title>
    <style>
        :root {{
            --bg-color: #0b0f19;
            --surface-color: #121827;
            --surface-border: #1f293d;
            --text-main: #e2e8f0;
            --text-dim: #94a3b8;
            --accent-green: #10b981;
            --accent-blue: #38bdf8;
            --crit-color: #ef4444;
            --high-color: #f97316;
            --med-color: #eab308;
            --low-color: #3b82f6;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; }}
        body {{ background: var(--bg-color); color: var(--text-main); line-height: 1.6; padding: 24px; }}
        .container {{ max-width: 1100px; margin: 0 auto; }}
        header {{ border-bottom: 2px solid var(--surface-border); padding-bottom: 20px; margin-bottom: 28px; }}
        h1 {{ font-size: 26px; color: #fff; margin-bottom: 8px; }}
        .header-meta {{ color: var(--text-dim); font-size: 14px; display: flex; gap: 16px; flex-wrap: wrap; }}
        .badge {{ padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }}
        .badge.critical {{ background: rgba(239, 68, 68, 0.2); color: var(--crit-color); border: 1px solid var(--crit-color); }}
        .badge.high {{ background: rgba(249, 115, 22, 0.2); color: var(--high-color); border: 1px solid var(--high-color); }}
        .badge.medium {{ background: rgba(234, 179, 8, 0.2); color: var(--med-color); border: 1px solid var(--med-color); }}
        .badge.low {{ background: rgba(59, 130, 246, 0.2); color: var(--low-color); border: 1px solid var(--low-color); }}
        .live-tag {{ background: rgba(16, 185, 129, 0.2) !important; color: var(--accent-green) !important; border: 1px solid var(--accent-green); font-size: 11px; }}
        .comp-kisa {{ background: rgba(16, 185, 129, 0.2); color: #34d399; }}
        .comp-nist {{ background: rgba(56, 189, 248, 0.2); color: #38bdf8; }}
        .comp-owasp {{ background: rgba(245, 158, 11, 0.2); color: #fbbf24; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 32px; }}
        .stat-card {{ background: var(--surface-color); border: 1px solid var(--surface-border); border-radius: 8px; padding: 16px; text-align: center; }}
        .stat-value {{ font-size: 28px; font-weight: bold; color: var(--accent-blue); margin-top: 4px; }}
        .stat-label {{ font-size: 13px; color: var(--text-dim); text-transform: uppercase; }}
        .section-title {{ font-size: 20px; margin-bottom: 16px; border-left: 4px solid var(--accent-green); padding-left: 10px; color: #fff; }}
        .finding-card {{ background: var(--surface-color); border: 1px solid var(--surface-border); border-radius: 8px; padding: 20px; margin-bottom: 20px; transition: transform 0.15s ease; }}
        .finding-card.critical {{ border-left: 4px solid var(--crit-color); }}
        .finding-card.high {{ border-left: 4px solid var(--high-color); }}
        .finding-card.medium {{ border-left: 4px solid var(--med-color); }}
        .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 8px; }}
        .finding-title-group {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
        .finding-num {{ color: var(--text-dim); font-size: 14px; font-weight: bold; }}
        .finding-title {{ font-size: 17px; color: #fff; }}
        .vuln-id {{ font-size: 12px; color: var(--text-dim); background: #1a2234; padding: 2px 6px; border-radius: 4px; }}
        .finding-meta {{ font-size: 13px; color: var(--text-dim); margin-bottom: 12px; display: flex; gap: 16px; flex-wrap: wrap; }}
        .tag {{ background: rgba(56, 189, 248, 0.15); color: var(--accent-blue); padding: 1px 5px; border-radius: 3px; }}
        .vector-box {{ background: #080c14; padding: 6px 10px; border-radius: 4px; font-size: 12px; color: var(--text-dim); margin-bottom: 12px; overflow-x: auto; }}
        .finding-body {{ font-size: 14px; margin-bottom: 14px; }}
        .finding-body p {{ margin-bottom: 6px; }}
        .remediation-box {{ background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.3); border-radius: 6px; padding: 12px; font-size: 13px; }}
        .remediation-box pre {{ margin-top: 6px; white-space: pre-wrap; color: #a7f3d0; font-family: monospace; }}
        table {{ width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 14px; }}
        th, td {{ border: 1px solid var(--surface-border); padding: 10px; text-align: left; }}
        th {{ background: #161f33; color: var(--text-dim); font-weight: 600; }}
        @media print {{
            body {{ background: #fff; color: #000; padding: 0; }}
            .finding-card {{ border: 1px solid #ccc; break-inside: avoid; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ VibeHacking Enterprise Security Diagnostic Report</h1>
            <div class="header-meta">
                <span><b>Generated:</b> {ts}</span>
                <span><b>Assessment Scope:</b> {stats['total_labs']} Labs</span>
                <span><b>Total Vulnerabilities:</b> {stats['total_findings']} Findings</span>
                <span><b>Standard:</b> CVSS 3.1, MITRE ATT&amp;CK, KISA ISMS-P, NIST CSF 2.0 &amp; OWASP Top 10</span>
            </div>
        </header>

        <section>
            <h2 class="section-title">1. Executive Dashboard (경영진 요약)</h2>
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-label">Assessed Labs</div>
                    <div class="stat-value">{stats['total_labs']}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">Average CVSS</div>
                    <div class="stat-value">{stats['average_cvss']}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">Critical Findings</div>
                    <div class="stat-value" style="color: var(--crit-color)">{sev.get('Critical', 0)}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">High Findings</div>
                    <div class="stat-value" style="color: var(--high-color)">{sev.get('High', 0)}</div>
                </div>
            </div>
        </section>

        <section>
            <h2 class="section-title">2. Compliance Overview (컴플라이언스 표준 대응)</h2>
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-label">KISA ISMS-P Controls</div>
                    <div class="stat-value" style="color: #34d399">{len(stats['kisa_counts'])}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">NIST CSF 2.0 Categories</div>
                    <div class="stat-value" style="color: var(--accent-blue)">{len(stats['nist_csf_counts'])}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-label">OWASP Top 10 Categories</div>
                    <div class="stat-value" style="color: var(--med-color)">{len(stats['owasp_counts'])}</div>
                </div>
            </div>
        </section>

        <section>
            <h2 class="section-title">3. Detailed Findings ({len(self.findings)} Findings)</h2>
            {"".join(findings_html)}
        </section>
    </div>
</body>
</html>
"""
        return html_content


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
