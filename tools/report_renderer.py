"""tools/report_renderer.py — Markdown & HTML 보안 진단 보고서 렌더러."""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional


def render_markdown_report(
    findings: List[Any],
    stats: Dict[str, Any],
    live_status: bool = False,
    severity_filter: Optional[List[str]] = None,
) -> str:
    ts = stats["generated_at"]
    sev = stats["severity_counts"]

    lines = []
    lines.append("# 🛡️ VibeHacking Enterprise Security Diagnostic & Threat Assessment Report")
    lines.append(f"> **Generated at**: `{ts}` &nbsp;|&nbsp; **Target Scope**: `{stats['total_labs']} Labs` &nbsp;|&nbsp; **Standard**: `CVSS 3.1, MITRE ATT&CK, KISA ISMS-P, NIST CSF 2.0 & OWASP Top 10`")
    if live_status:
        lines.append(f"> **Live Active Labs**: `{stats['live_active_labs']} Active Containers Running`")
    if severity_filter:
        lines.append(f"> **Severity Filter**: `{', '.join(severity_filter)}`")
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

    for idx, f in enumerate(findings, 1):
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



def render_html_report(findings: List[Any], stats: Dict[str, Any]) -> str:
    ts = stats["generated_at"]
    sev = stats["severity_counts"]

    # HTML 내장 템플릿 (XSS 방어 html.escape 적용, 다크 모드 & 반응형)
    findings_html = []
    for idx, f in enumerate(findings, 1):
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
        <h2 class="section-title">3. Detailed Findings ({len(findings)} Findings)</h2>
        {"".join(findings_html)}
    </section>
    </div>
    </body>
    </html>
    """
    return html_content


