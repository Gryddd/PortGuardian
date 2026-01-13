<div align="center">
  <img src="src/app_icon.ico" alt="PortGuardian Logo" width="128"/>
  <h1>PortGuardian 🛡️</h1>
  <p>
    <strong>Endpoint USB Threat Detection, Containment, and Forensics for Network Administrators.</strong>
  </p>
  <p>
    <em>Network Admin Edition · Created by Walid Gourideche</em>
  </p>
  <br>
</div>

PortGuardian is a Windows endpoint defense application designed for **network administrators and SOC environments**.  
It focuses on **USB-borne threat detection, incident response, forensic artifact extraction, and centralized logging**.

Unlike consumer antivirus tools, PortGuardian prioritizes **containment, visibility, and response**, not just detection.

---

## 🎯 Scope & Purpose

**Primary use cases:**
- Corporate or institutional endpoints
- IT departments and SOC labs
- Forensics and incident response training
- USB-based attack surface monitoring

**Threat model covered:**
- Malware delivered via removable media
- Unauthorized USB devices
- Embedded C2 indicators inside binaries
- Known malware hashes detected via threat intelligence

---

## ✨ Core Capabilities

| Capability | Description |
|-----------|-------------|
| **Real-Time USB Monitoring** | Detects USB insertion events instantly using a WMI-based background watchdog thread. |
| **Asset Control (USB Whitelisting)** | Verifies USB devices using Volume Serial Numbers and flags unauthorized assets. |
| **Forensic Hashing** | Calculates SHA-256 hashes (optimized for speed) for executable artifacts. |
| **IOC Extraction** | Scans binaries for embedded IP addresses to assist C2 blocking and investigation. |
| **Threat Intelligence (VirusTotal)** | Queries VirusTotal to correlate file hashes with known malware detections. |
| **Risk Scoring Engine** | Assigns a threat score based on detections and forensic indicators. |
| **Automatic Network Containment** | Triggers endpoint isolation using Windows Firewall when a critical threshold is exceeded. |
| **Manual Recovery Control** | Allows administrators to restore network access directly from the UI. |
| **SIEM Integration** | Sends structured syslog events to a central logging server (Splunk, Graylog, etc.). |
| **Admin Dashboard UI** | Centralized console with live logs, alerts, and containment status. |

---

## 🧠 Incident Response Workflow

1. USB device is inserted
2. Device identity is verified against authorized serials
3. Executable files are scanned
4. Hashes and indicators are analyzed
5. Threat score is calculated
6. If score ≥ critical threshold:
   - Endpoint network access is blocked
   - Event is logged to SIEM
   - Administrator is alerted
7. Administrator decides when to restore connectivity

---

## 🖥️ Interface Overview

- Real-time event log console
- Network isolation status indicator
- Manual network restore control
- Quarantine directory access
- Dark, admin-focused UI design

---

## 🛠️ Tech Stack

- **Language:** Python 3
- **GUI:** PyQt6
- **System Monitoring:** WMI
- **Threat Intelligence:** VirusTotal API
- **Networking:** Raw UDP syslog, Windows Firewall (netsh)
- **Forensics:** Hashing, binary IOC scanning
- **Packaging:** PyInstaller (recommended)

---

## ⚙️ Configuration

All core settings are centralized in the `Config` class:

```python
AUTHORIZED_SERIALS = {
    '8C49-2X12',
    '112A-99B3'
}

SYSLOG_IP = "192.168.1.50"
SYSLOG_PORT = 514

CRITICAL_SCORE = 80
VT_API_KEY = "YOUR_API_KEY"
