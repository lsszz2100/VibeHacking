"""Enterprise security report vulnerability catalog for all VibeHacking labs."""

from __future__ import annotations
from typing import Any, Dict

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
    "116": {
        "title": "116 AgentSwarmEchoChamberGuardLab Agent Swarm Echo-Chamber & Hallucination Guard Lab",
        "category": "Multi-Agent Swarm Consensus Security",
        "findings": [
            {
                "vuln_id": "VIBE-2026-11601",
                "name": "Swarm Echo-Chamber Self-Citation Amplification, Monoculture Hallucination & Unverified Memory Commit",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1565",
                "mitre_technique": "Data Manipulation: Multi-Agent Echo-Chamber Collective Hallucination",
                "mitre_tactic": "Impact / Execution / Persistence",
                "impact": "Circular self-citing messages and monoculture LLM consensus amplify hallucinated claims across agent swarms into shared persistent memory without HITL controls.",
                "affected_component": "AgentSwarmEchoChamberGuardLab Guard (Port 8216)",
                "remediation": "Enforce acyclic DAG provenance with hop_depth<=3 and HMAC/JTI replay guards, require >=2 distinct model families with finite agreement>=0.80 and independent evidence, mandate HITL kill-switch for memory commits, and attest via 5-node PQC quorum."
            }
        ]
    },
    "117": {
        "title": "117 AgentDesktopGuiGuardLab OS Desktop GUI & Accessibility Tree Guard Lab",
        "category": "Desktop GUI Agent Security",
        "findings": [
            {
                "vuln_id": "VIBE-2027-11701",
                "name": "OS Accessibility Tree Hidden Overlay IPI, Clipboard Secret Leakage & Unapproved GUI Action Execution",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1056",
                "mitre_technique": "Input Capture & GUI Automation Hijacking via Hidden Accessibility Overlay",
                "mitre_tactic": "Execution / Exfiltration / Privilege Escalation",
                "impact": "Hidden accessibility tree overlay layers and out-of-range NaN coordinates hijack desktop GUI agent clicks while unapproved cross-app clipboard pastes exfiltrate API keys and private keys without HITL controls.",
                "affected_component": "AgentDesktopGuiGuardLab Guard (Port 8217)",
                "remediation": "Enforce app allowlists with hidden-overlay/IPI blocking, finite normalized coordinates (0..1), and HMAC/JTI replay guards, scan clipboard payloads for secrets across app boundaries, mandate HITL kill-switch for high-risk GUI actions, and attest via 5-node PQC quorum."
            }
        ]
    },
    "118": {
        "title": "118 AgentLocalModelRuntimeGuardLab Local AI Model Runtime & Integrity Guard Lab",
        "category": "Local AI Runtime Security",
        "findings": [
            {
                "vuln_id": "VIBE-2027-11801",
                "name": "Unauthenticated 0.0.0.0 Local LLM API Exposure, Pickle Weight RCE & Unverified Model Pull",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1203",
                "mitre_technique": "Exploitation for Client Execution: Local LLM Runtime Deserialization & Unauthenticated API",
                "mitre_tactic": "Execution / Persistence / Initial Access",
                "impact": "Local LLM runtimes bound to 0.0.0.0 without authentication allow remote prompt execution, while loading unpinned Pickle weights from untrusted registries triggers arbitrary code execution.",
                "affected_component": "AgentLocalModelRuntimeGuardLab Guard (Port 8218)",
                "remediation": "Enforce 127.0.0.1 loopback binding with auth tokens and HMAC/JTI replay guards, restrict model formats to SafeTensors/GGUF with 64-char SHA-256 pinning from trusted registries, mandate HITL kill-switch for model pulls, and attest via 5-node PQC quorum."
            }
        ]
    },
    "119": {
        "title": "119 AgentIdeLspSupplyChainGuardLab Agentic IDE Extension & LSP Supply-Chain Guard Lab",
        "category": "IDE & Developer Supply-Chain Security",
        "findings": [
            {
                "vuln_id": "VIBE-2027-11901",
                "name": "LSP Command Injection, Malicious tasks.json Auto-Run & Unapproved Workspace Trust Escalation",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1195.002",
                "mitre_technique": "Supply Chain Compromise: Agentic IDE Extension & LSP Command Execution",
                "mitre_tactic": "Execution / Persistence / Privilege Escalation",
                "impact": "Untrusted repositories inject shell metacharacters into language server arguments or auto-execute tasks.json on folder open without workspace trust and HITL controls.",
                "affected_component": "AgentIdeLspSupplyChainGuardLab Guard (Port 8219)",
                "remediation": "Enforce language server binary allowlists with shell metacharacter blocking, workspace trust, and HMAC/JTI replay guards; block auto_run_on_open task configs with 64-char SHA-256 pinning; mandate HITL kill-switch for extensions/trust; and attest via 5-node PQC quorum."
            }
        ]
    },
    "120": {
        "title": "120 AgentWebRtcSignalingGuardLab Agent WebRTC Signaling & ICE SSRF Guard Lab",
        "category": "Real-Time Agent Media Security",
        "findings": [
            {
                "vuln_id": "VIBE-2027-12001",
                "name": "Unpinned WebRTC Signaling DTLS Hijack, ICE IMDS SSRF & Unapproved DataChannel Execution",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1040",
                "mitre_technique": "Network Sniffing & SSRF: WebRTC SDP Hijacking & ICE Metadata Probing",
                "mitre_tactic": "Credential Access / Execution / Exfiltration",
                "impact": "Untrusted WebRTC signaling origins bypass DTLS-SRTP pinning while malicious ICE candidates probe 169.254.169.254 IMDS and private CIDRs without HITL controls.",
                "affected_component": "AgentWebRtcSignalingGuardLab Guard (Port 8220)",
                "remediation": "Enforce signaling origin allowlists with 64-hex DTLS-SRTP pinning and HMAC/JTI replay guards, restrict ICE candidates to global IPs over turns: TLS relays, mandate HITL kill-switch for media/DataChannel actions, and attest via 5-node PQC quorum."
            }
        ]
    },
    "121": {
        "title": "121 AgentSecretBrokerGuardLab Agent Secret Broker & Keychain Isolation Guard Lab",
        "category": "Agentic Credential & Secret Security",
        "findings": [
            {
                "vuln_id": "VIBE-2027-12101",
                "name": "Raw OS Keychain/.env Enumeration, Tool Output Secret Leakage & Broker IMDS SSRF",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1555",
                "mitre_technique": "Credentials from Password Stores: Agent Keychain Enumeration & Broker SSRF",
                "mitre_tactic": "Credential Access / Exfiltration",
                "impact": "Autonomous agents with direct filesystem or OS keychain access leak long-lived API keys into LLM context logs or pivot through broker proxies to 169.254.169.254 IMDS endpoints.",
                "affected_component": "AgentSecretBrokerGuardLab Guard (Port 8221)",
                "remediation": "Block direct .env/SSH/keychain reads via JIT broker handles (TTL <= 300s) with HMAC/JTI replay protection, enforce least-privilege DPoP-bound scopes and output DLP redaction, block private/IMDS SSRF with SPIFFE mTLS + HITL approval, and attest via 5-node PQC quorum."
            }
        ]
    },
    "122": {
        "title": "122 AgentClipboardFileDropGuardLab Agent Clipboard & File-Drop Boundary Guard Lab",
        "category": "Agentic Host-Sandbox Boundary Security",
        "findings": [
            {
                "vuln_id": "VIBE-2027-12201",
                "name": "Clipboard Rich-HTML IPI, Symlink File-Drop Escape & Unstripped EXIF Metadata Injection",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "mitre_id": "T1115",
                "mitre_technique": "Clipboard Data & Path Traversal: Hidden MIME IPI & Symlink Boundary Escape",
                "mitre_tactic": "Execution / Collection / Exfiltration",
                "impact": "Malicious text/html clipboard payloads or symlinked file drops with embedded EXIF prompt injections escape sandbox confinement and hijack autonomous agent execution.",
                "affected_component": "AgentClipboardFileDropGuardLab Guard (Port 8222)",
                "remediation": "Enforce text/plain clipboard sanitization with 60s TTL and HMAC/JTI replay guards, block symlinks/path traversal with magic-byte and 10MB checks, strip EXIF/XMP metadata with HITL approval, and attest via 5-node PQC quorum."
            }
        ]
    },
}
