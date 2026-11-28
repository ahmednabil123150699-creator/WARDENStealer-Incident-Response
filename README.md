# Incident Response & Malware Analysis Report: WARDENStealer

[![Framework](https://img.shields.io/badge/Framework-NIST%20SP%20800--61%20Rev.%202-blue.svg)](#)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red.svg)](#)
[![Detection](https://img.shields.io/badge/Detection-YARA%20Rule-orange.svg)](#)
[![Severity](https://img.shields.io/badge/Severity-High-critical.svg)](#)
[![Status](https://img.shields.io/badge/Status-Resolved%20%2F%20Eradicated-brightgreen.svg)](#)
[![License](https://img.shields.io/badge/License-MIT-lightgrey.svg)](#)

**Framework:** NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide)  
**Incident ID:** IR-2026-1127-WARDEN  
**Classification:** Public / DFIR Case Study  
**Date of Analysis:** November 27–28, 2026  

---

## 1. Executive Summary

An end-to-end malware analysis and incident response investigation was conducted on a suspicious 64-bit Windows executable (`SHA-256: dbf0e7250b18b436349d5f58931d56bd466a327e3513f7fffc752b31a6f8ad5f`) identified as **WARDENStealer**, masquerading as a legitimate audio utility named **"Iquudio Helper"** (`Sliscefet Systems LLC`).

* **Threat Category:** Information Stealer (InfoStealer) / Trojan
* **Severity Level:** **High** (Executes with High Integrity / Administrative privileges; engineered to enumerate files, monitor clipboard activity, and harvest sensitive user credentials)
* **Containment & Impact:** The sample was detonated strictly within an air-gapped, hardened virtualized sandbox (`Host-only` networking, disabled shared folders). Zero external data exfiltration occurred.
* **Final Status:** **Resolved.** The threat was eradicated using **Malwarebytes**, registry/startup integrity was validated via **Autoruns64**, and the analysis host was fully restored via a clean VMware snapshot.

---

## 2. Phase 1: Preparation

Before acquiring or detonating the suspicious sample, a dedicated Windows 10 forensic environment was configured and hardened to prevent host escape and bypass anti-analysis checks:

* **Sandbox Architecture:** VMware Workstation running `Windows 10 Pro x64 (Build 19043.928)` (`DESKTOP-N88VUAS`).
* **Network & Host Isolation:**
  * Configured virtual network adapters to `Host-only` mode to block external Command & Control (C2) communications.
  * Disabled VMware Shared Folders (`sharedFolder0.enabled = "FALSE"`) to prevent host filesystem contamination.
* **Virtual Machine Hardening (Anti-Evasion Countermeasures):**
  * Modified the `.vmx` configuration file to mask hypervisor artifacts (`hypervisor.cpuid.v0 = "FALSE"`, `smbios.reflectHost = "TRUE"`).
  * Replaced default VMware OUI MAC addresses (`00:0C:29:...`) with a custom locally administered MAC address (`D2:BB:C1:4A:12:90`).
* **Tooling & Baseline:** Installed **PEstudio**, **Sysinternals Suite** (`Process Monitor`, `Process Explorer`, `Autoruns64`), and **Malwarebytes**. Captured a pre-infection system snapshot (`Clean_Before_Detonation`) and exported a baseline registry/startup state (`Clean_State.arn`).

---

## 3. Phase 2: Detection & Analysis

### 3.1 Static Analysis (`PEstudio`)

#### A. File Metadata, Hashing & Masquerading (`MITRE T1036.005`)
Static inspection of the PE header and version resources revealed falsified publisher metadata designed to deceive users and analysts into trusting the binary:

| Attribute | Observed Value | Security Significance |
| :--- | :--- | :--- |
| **SHA-256 Hash** | `DBF0E7250B18B436349D5F58931D56BD466A327E3513F7FFFC752B31A6F8AD5F` | Unique cryptographic file identifier |
| **File Size & Entropy** | `785,920 bytes` \| Entropy: `6.690` | Elevated entropy suggesting packed or encrypted payloads |
| **Architecture & Compiler** | `64-bit PE GUI Executable` \| `Microsoft Linker 14.0 (Visual C++ / Rust)` | Compiled `Thu Oct 29 17:32:58 2026 UTC` |
| **Digital Signature** | `Unsigned` | Lacks valid Authenticode cryptographic signing |
| **Masqueraded Metadata** | Description: `Iquudio Helper` \| Company: `Sliscefet Systems LLC` \| Version: `3.6.2.21426` | Spoofed legitimate software identity (`MITRE T1036.005`) |
| **Internal Artifacts** | `iquudio.pdb` / `iquudio-app.exe` | Embedded debug symbol path and original binary name |
| **Execution Flow** | `TLS Callback` detected prior to Entry Point (`0x00014E40`) | Executes pre-main anti-debugging/anti-VM routines |

![PEstudio File Overview & Metadata](screenshots/01_pestudio_overview.png)

#### B. PE Sections & Entropy Distribution
Section-level inspection revealed 7 PE sections (`count > 7`), notably an executable `.text` section (`Entry Point: 0x00014E40`, entropy `6.574`), a writable `.tls` section (`Thread Local Storage` at `0x0000ABC0`) used for early code execution, and a high-entropy `.rsrc` section (`7.201`) storing embedded resources:

![PEstudio PE Sections Analysis](screenshots/02_pestudio_sections.png)

#### C. Imported Libraries & Suspicious Windows APIs (`20+ Flagged Imports`)
The binary imports 110 functions across 5 core Windows libraries (`kernel32.dll`, `ole32.dll`, `user32.dll`, `api-ms-win-core...`, and `ntdll.dll`), including several high-risk APIs indicative of InfoStealer capabilities:
* **File & Environment Discovery (`MITRE T1083`):** `FindFirstFileExW`, `FindNextFileW`, `GetEnvironmentStringsW`, `GetFileInformationByHandleEx` (used to locate browser profile directories and crypto wallets).
* **System & Hardware Fingerprinting (`MITRE T1082`):** `GetNativeSystemInfo`, `GetPhysicallyInstalledSystemMemory`, `GetSystemMetrics` (used to detect sandbox hardware limits).
* **Memory Manipulation & Data Theft (`MITRE T1115` / `T1055`):** `VirtualProtect` (memory permission modification), `WriteFile` (staging stolen data), `GetClipboardSequenceNumber` (monitoring clipboard contents), and `GetShellWindow`.

![PEstudio Imported Libraries](screenshots/03_pestudio_libraries.png)

![PEstudio Flagged APIs - Part 1](screenshots/04_pestudio_flagged_apis_1.png)

![PEstudio Flagged APIs - Part 2](screenshots/05_pestudio_flagged_apis_2.png)

---

### 3.2 Dynamic Analysis (`Process Monitor` & `Process Explorer`)

#### A. Initial Detonation — Anti-VM Evasion (`MITRE T1497.001`)
When executed prior to VM hardening, the malware detected VMware virtualization artifacts via its `TLS Callback` check, aborted its primary stealer routine, and displayed a custom decoy dialog box titled **`TempleOS Notification`**:

> *"CONGRATULATIONS. YOU ARE IN A VIRTUAL MACHINE. THEY ARE WATCHING. THEY ALWAYS WERE... ESET. Listen to me. You little rat. Why do you keep matching on the Rust stdlib like it is a disease?... REVERSE THIS. I DARE YOU. Feed the glowies to the CIA. TempleOS is still in the walls."*

![Anti-VM TempleOS Notification](screenshots/06_anti_vm_templeos_dialog.png)

#### B. Post-Hardening Detonation & Static-to-Dynamic Correlation
After applying `.vmx` hardening and MAC address spoofing (`D2:BB:C1:4A:12:90`), the sample bypassed the initial hypervisor check and executed in memory:
* **Process Tree Lineage:** Spawned directly under `Explorer.EXE (PID: 4348)` displaying the masqueraded description **`Iquudio Helper`** and publisher **`Sliscefet Systems LLC`**.
* **Runtime Telemetry (`PID: 3288`):** Executed at `11/27/2026 4:15:51 PM` with **`Integrity: High`** privileges (`64-bit`, `Virtualized: False`, `Base Address: 0x7ff7b52b0000`), loading `ntdll.dll`, `kernel32.dll`, `KernelBase.dll`, and `apphelp.dll`.
* **Registry Reconnaissance (`MITRE T1012`):** Performed rapid sequential registry queries (`RegOpenKey`, `RegQueryValue`) across `HKLM\System\CurrentControlSet\Control` and `HKLM\Software\Policies\Microsoft\Windows` to inspect OS policies before self-terminating within the same second (`4:15:51 PM`).
* **Persistence Assessment:** `Registry Summary` confirmed zero registry write operations (`Writes: 0`), indicating the sample operates as a rapid-execution InfoStealer without establishing persistent services.

![Process Tree Lineage](screenshots/07_procexp_process_tree.png)

![Procmon Registry & File Events](screenshots/08_procmon_events.png)

![Event Properties Static-to-Dynamic Correlation](screenshots/09_procmon_event_properties.png)

---

### 3.3 MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Observed Evidence |
| :--- | :--- | :--- | :--- |
| **Defense Evasion** | `T1036.005` | Masquerading: Match Legitimate Name or Location | Spoofed `Iquudio Helper` description and `Sliscefet Systems LLC` publisher |
| **Defense Evasion** | `T1497.001` | Virtualization/Sandbox Evasion: System Checks | Triggered `TempleOS Notification` popup upon detecting VMware artifacts |
| **Execution** | `T1106` | Native API | Early execution via `TLS Callback` and direct `kernel32.dll` / `ntdll.dll` calls |
| **Discovery** | `T1012` | Query Registry | Enumerated `HKLM\System\CurrentControlSet\Control` and `Policies` keys |
| **Discovery** | `T1083` | File and Directory Discovery | Imported `FindFirstFileExW` / `FindNextFileW` for credential path discovery |
| **Collection** | `T1115` | Clipboard Data | Imported `GetClipboardSequenceNumber` to monitor clipboard updates |

---

## 4. Phase 3: Containment, Eradication & Recovery

* **Containment:** Verified complete termination of `PID: 3288` with zero spawned child processes and maintained `Host-only` network isolation.
* **Eradication:** Deployed **Malwarebytes** inside the isolated sandbox to run a full deep scan across system memory, startup entries, registry hives, and drive `C:\`, quarantining the malicious executable and purging residual artifacts. Verified zero unauthorized persistence entries via **Autoruns64** comparison against `Clean_State.arn`.
* **Recovery:** Exported all forensic artifacts out of the sandbox and reverted the virtual machine via **VMware Snapshot Manager** to the pre-infection baseline (`Clean_Before_Detonation`), restoring all OS files and registry hives (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`) to a clean state.

![Malwarebytes Eradication Setup](screenshots/10_malwarebytes_eradication.png)

---

## 5. Indicators of Compromise (IOCs) & YARA Rule

| Indicator Type | Value | Context |
| :--- | :--- | :--- |
| **SHA-256** | `dbf0e7250b18b436349d5f58931d56bd466a327e3513f7fffc752b31a6f8ad5f` | Primary malicious payload |
| **Original Filename** | `iquudio-app.exe` | Internal PE header filename |
| **PDB Artifact** | `iquudio.pdb` | Embedded debug symbol string |
| **File Description** | `Iquudio Helper` | Masqueraded metadata field |
| **Company Name** | `Sliscefet Systems LLC` | Falsified publisher metadata |
| **Anti-VM String** | `TempleOS Notification` | Decoy alert window title |

### Custom YARA Detection Rule (`rules/warden_stealer.yar`)

```yara
rule MAL_Win64_WARDENStealer_Iquudio_Masquerade {
    meta:
        description = "Detects WARDENStealer InfoStealer masquerading as Iquudio Helper with TempleOS anti-VM checks"
        author = "SOC / Incident Response Analyst"
        date = "2026-11-27"
        version = "1.0"
        sha256 = "dbf0e7250b18b436349d5f58931d56bd466a327e3513f7fffc752b31a6f8ad5f"
        mitre_attack = "T1036.005, T1497.001, T1083, T1115"
        severity = "High"

    strings:
        $meta_desc  = "Iquudio Helper" wide ascii
        $meta_comp  = "Sliscefet Systems LLC" wide ascii
        $meta_orig  = "iquudio-app.exe" wide ascii
        $pdb_str    = "iquudio.pdb" ascii
        $antivm_1   = "TempleOS Notification" wide ascii
        $antivm_2   = "CONGRATULATIONS. YOU ARE IN A VIRTUAL MACHINE" wide ascii
        $antivm_3   = "TempleOS is still in the walls" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 2MB and
        (
            2 of ($meta_*,$pdb_str) or
            1 of ($antivm_*)
        )
}

---

## 6. Repository Architecture

`	ext
WARDENStealer-Incident-Response/
├── .gitignore
├── LICENSE
├── README.md
├── rules/
│   └── warden_stealer.yar
└── screenshots/
    ├── 01_pestudio_overview.png
    ├── 02_pestudio_sections.png
    ├── 03_pestudio_libraries.png
    ├── 04_pestudio_flagged_apis_1.png
    ├── 05_pestudio_flagged_apis_2.png
    ├── 06_anti_vm_templeos_dialog.png
    ├── 07_procexp_process_tree.png
    ├── 08_procmon_events.png
    ├── 09_procmon_event_properties.png
    └── 10_malwarebytes_eradication.png
`

---

## 7. Disclaimer & Safe Handling Notice

> [!NOTE]
> This repository contains documentation, telemetry, IOCs, and YARA detection signatures for security research and incident response educational purposes only. No live malicious executables or operational exploits are hosted within this repository. Detonation was strictly conducted inside an isolated, air-gapped lab environment following standard NIST SP 800-61 Rev. 2 protocols.
