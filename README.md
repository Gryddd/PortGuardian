<div align="center">
  <img src="src/app_icon.ico" alt="PortGuardian Logo" width="128"/>
  <h1>PortGuardian 🛡️</h1>
  <p>
    <strong>A modern, real-time USB security scanner for Windows, built with Python & PyQt6.</strong>
  </p>
  <p>
    <em>Created by Walid Gourideche</em>
  </p>
  <br>
</div>

PortGuardian is a lightweight yet powerful desktop utility that provides a robust first line of defense against USB-based malware threats. It automatically intercepts and scans any inserted USB drive using a multi-layered intelligent engine, neutralizing threats *before* the user can access potentially malicious files.

---

## ✨ Key Features

| Feature | Description |
| :--- | :--- |
| **Real-Time Monitoring** | Automatically detects new USB drives the moment they are connected using a non-blocking, multithreaded WMI watcher. |
| **Intelligent `autorun.inf` Analysis** | Instantly inspects `autorun.inf` files, neutralizing malicious execution commands while allowing benign cosmetic settings. |
| **Live Threat Intelligence** | Queries the **MalwareBazaar API** to identify known, active malware hashes in real-time for up-to-the-second protection. |
| **Crowdsourced Intelligence** | For unknown files, it queries the **VirusTotal API** to get a verdict from over 50+ industry-leading antivirus engines. |
| **Digital Signature Verification** | Automatically trusts legitimate, signed software from reputable publishers, significantly reducing false positives. |
| **Advanced Heuristic Analysis** | Detects threats based on their characteristics, including: <br> • Parsing malicious **`.lnk` shortcut files**. <br> • Detecting macro streams in **Office documents** with `oletools`. <br> • Analyzing file **entropy** to find packed/encrypted executables. <br> • Scanning scripts for suspicious commands and obfuscation. |
| **Professional UI/UX** | A sleek, modern "matte black" user interface built with PyQt6 and styled with QSS, featuring a system tray icon for unobtrusive background operation. |
| **User-Controlled Quarantine** | Presents a clear, interactive threat report, giving the user the final say on quarantining or ignoring potential risks. |

---

## 🚀 Application Showcase

![PortGuardian Screenshot](screenshot.png)

---

## 🛠️ Tech Stack

- **Core Language:** Python 3
- **GUI:** PyQt6 with a custom animated toggle widget and QSS for styling
- **System Interaction:** WMI (`wmi` library)
- **Threat Analysis:** `pefile`, `oletools`, `pylnk3`
- **APIs & Networking:** `requests` (for MalwareBazaar and VirusTotal)
- **Packaging:** `PyInstaller` (for the `.exe` bundle)
- **Installer:** `Inno Setup` (for the professional `setup.exe`)

---

## 📦 Installation

1.  Navigate to the [**Releases**](https://github.com/Gryddd/PortGuardian/releases) page.
2.  Download the latest `PortGuardian_Setup.exe` file from the "Assets" section.
3.  Run the installer. Administrator privileges are required to configure the "Run on Startup" feature correctly.

---

## 👨‍💻 How to Run from Source

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/Gryddd/PortGuardian.git
    cd PortGuardian
    ```
2.  **Create and activate a virtual environment:**
    ```bash
    python -m venv venv
    venv\Scripts\activate
    ```
3.  **Install the required dependencies:**
    ```bash
    pip install -r src/requirements.txt
    ```
4.  **Create your configuration file:**
    - Create a file named `config.ini` inside the `src` folder.
    - Add your VirusTotal API key to it:
      ```ini
      [API]
      VirusTotal = YOUR_API_KEY_HERE
      ```
5.  **Run the application:**
    ```bash
    python src/portguardian_gui.py
    ```
