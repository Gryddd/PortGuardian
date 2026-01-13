"""
PortGuardian: Network Admin Edition
Focus: Endpoint Security, Forensics, and Incident Response.
"""

import sys
import os
import socket
import json
import subprocess
import re
import time
from pathlib import Path
from datetime import datetime
from typing import List, Optional, Tuple, Dict
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import math

# Admin / System Imports
import wmi
import requests

# GUI Imports
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QTextEdit, QPushButton, QFrame, QDialog, QDialogButtonBox,
    QCheckBox, QSystemTrayIcon, QMessageBox, QLineEdit
)
from PyQt6.QtGui import QIcon, QFont, QColor
from PyQt6.QtCore import Qt, QThread, pyqtSignal

# ============================================================================
# ADMIN CONFIGURATION
# ============================================================================

class Config:
    APP_NAME = "PortGuardian Admin"
    BASE_DIR = Path(__file__).parent
    QUARANTINE_DIR = Path("C:/PortGuardian_Quarantine")
    
    # --- NETWORK ADMIN SETTINGS ---
    # SIEM Server (e.g., Splunk/Graylog)
    SYSLOG_IP = "192.168.1.50" 
    SYSLOG_PORT = 514
    
    # Asset Management: Whitelisted USB Serial Numbers
    # Format: Volume Serial Number (Run 'vol' in cmd to see yours)
    AUTHORIZED_SERIALS = {
        '8C49-2X12', # IT Dept Master Drive
        '112A-99B3'  # Daily Backup Drive
    }
    
    # API Keys
    VT_API_KEY = ""  # Put your VirusTotal Key here

    # Thresholds
    CRITICAL_SCORE = 80  # Score that triggers Network Isolation

# ============================================================================
# NETWORK OPERATIONS CENTER (NOC) MODULES
# ============================================================================

class NetworkOps:
    """Handles Firewall Rules (Containment) and Logging (SIEM)"""
    
    @staticmethod
    def send_syslog(level: str, message: str, source: str = "PortGuardian"):
        """Send UDP packet to central logging server (SIEM)"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            data = {
                "timestamp": datetime.now().isoformat(),
                "host": socket.gethostname(),
                "app": source,
                "severity": level,
                "msg": message
            }
            payload = json.dumps(data).encode('utf-8')
            sock.sendto(payload, (Config.SYSLOG_IP, Config.SYSLOG_PORT))
        except Exception:
            pass # Fail silently in production, or log to local file

    @staticmethod
    def isolate_endpoint():
        """
        INCIDENT RESPONSE: Cut internet access using Windows Firewall.
        Prevents C2 (Command & Control) communication.
        """
        try:
            # Block all outbound traffic
            cmd = "netsh advfirewall firewall add rule name=\"PG_Isolation\" dir=out action=block enable=yes"
            subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL)
            return True
        except Exception as e:
            print(f"Isolation Failed: {e}")
            return False

    @staticmethod
    def restore_network():
        """Restore network access"""
        try:
            cmd = "netsh advfirewall firewall delete rule name=\"PG_Isolation\""
            subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL)
            return True
        except Exception:
            return False

# ============================================================================
# FORENSICS & ANALYSIS
# ============================================================================

@dataclass
class ThreatReport:
    file_path: Path
    score: int
    iocs: List[str]  # IP addresses/URLs found in the binary
    reasons: List[str]
    file_hash: str

class ForensicsEngine:
    
    @staticmethod
    def calculate_hash(file_path: Path) -> str:
        sha256 = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                # Read first 10MB only for speed
                chunk = f.read(10 * 1024 * 1024) 
                sha256.update(chunk)
            return sha256.hexdigest()
        except: return ""

    @staticmethod
    def extract_iocs(file_path: Path) -> List[str]:
        """
        Network Forensics: Scans binary for IP addresses.
        Helps admins block C2 servers on the edge firewall.
        """
        iocs = []
        ip_pattern = rb'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read(2 * 1024 * 1024) # Scan first 2MB
                
            matches = re.findall(ip_pattern, content)
            for ip in set(matches):
                ip_str = ip.decode('utf-8')
                if not ip_str.startswith('0.') and not ip_str.startswith('127.'):
                    iocs.append(ip_str)
        except Exception:
            pass
        return list(set(iocs))[:5] # Return top 5 unique IPs

    @staticmethod
    def check_virustotal(file_hash: str) -> int:
        """Returns detection count"""
        if not Config.VT_API_KEY: return 0
        
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": Config.VT_API_KEY}
        try:
            r = requests.get(url, headers=headers, timeout=5)
            if r.status_code == 200:
                stats = r.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                return stats.get('malicious', 0)
        except: pass
        return 0

# ============================================================================
# BACKGROUND WORKER (The "Watchdog")
# ============================================================================

class USBMonitor(QThread):
    log_signal = pyqtSignal(str)
    scan_complete_signal = pyqtSignal(list, bool) # Threats, IsCritical
    
    def run(self):
        self.log_signal.emit("Initializing WMI Monitor...")
        c = wmi.WMI()
        watcher = c.Win32_VolumeChangeEvent.watch_for(EventType=2) # Device Arrival
        
        while True:
            try:
                event = watcher()
                if event:
                    drive = event.DriveName
                    self.process_drive(drive)
            except Exception as e:
                time.sleep(1)

    def process_drive(self, drive_letter):
        self.log_signal.emit(f"🔌 <b>Drive Detected: {drive_letter}</b>")
        
        # 1. ASSET MANAGEMENT CHECK (WMI)
        try:
            c = wmi.WMI()
            authorized = False
            serial = "UNKNOWN"
            
            for disk in c.Win32_LogicalDisk(DeviceID=drive_letter.rstrip('\\')):
                serial = disk.VolumeSerialNumber
                label = disk.VolumeName or "No Label"
                fs = disk.FileSystem
                
                info = (f"Volume: {label} | FS: {fs} | S/N: {serial}")
                self.log_signal.emit(f"<span style='color:#aaa'>{info}</span>")
                
                if serial in Config.AUTHORIZED_SERIALS:
                    authorized = True
                    self.log_signal.emit("✅ <span style='color:#00ff80'>ASSET VERIFIED: Authorized Device</span>")
                else:
                    self.log_signal.emit("⚠️ <span style='color:orange'>UNAUTHORIZED ASSET: Logging Event</span>")
                    NetworkOps.send_syslog("WARNING", f"Unauthorized USB inserted: {serial}")
        except Exception as e:
            self.log_signal.emit(f"Asset Check Error: {e}")

        # 2. SCANNING
        self.scan_files(Path(drive_letter))

    def scan_files(self, root_path: Path):
        self.log_signal.emit("🔍 Starting Deep Scan...")
        threats = []
        critical_found = False
        
        # Admin exclusions
        extensions = {'.exe', '.dll', '.scr', '.bat', '.ps1', '.vbs'}
        
        for file_path in root_path.rglob('*'):
            if file_path.is_file() and file_path.suffix.lower() in extensions:
                
                # Analyze
                f_hash = ForensicsEngine.calculate_hash(file_path)
                iocs = ForensicsEngine.extract_iocs(file_path)
                vt_score = ForensicsEngine.check_virustotal(f_hash)
                
                score = 0
                reasons = []
                
                if vt_score > 0:
                    score += (vt_score * 10)
                    reasons.append(f"VirusTotal: {vt_score} engines")
                
                if iocs:
                    score += 20
                    reasons.append(f"IOCs: {len(iocs)} embedded IPs")
                
                if score > 0:
                    t = ThreatReport(file_path, score, iocs, reasons, f_hash)
                    threats.append(t)
                    self.log_signal.emit(f"🚨 Threat: {file_path.name} (Score: {score})")
                    
                    if score >= Config.CRITICAL_SCORE:
                        critical_found = True

        self.scan_complete_signal.emit(threats, critical_found)

# ============================================================================
# DASHBOARD (GUI)
# ============================================================================

class AdminDashboard(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{Config.APP_NAME} - Endpoint Defense")
        self.setMinimumSize(800, 600)
        self.setup_ui()
        
        # Start Background Service
        self.monitor = USBMonitor()
        self.monitor.log_signal.connect(self.log)
        self.monitor.scan_complete_signal.connect(self.handle_results)
        self.monitor.start()

    def setup_ui(self):
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)
        
        # --- HEADER ---
        header = QLabel("🛡️ PORTGUARDIAN | Network Admin Console")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #fff; background: #222; padding: 15px;")
        layout.addWidget(header)
        
        # --- NETWORK STATUS ---
        self.status_frame = QFrame()
        self.status_frame.setStyleSheet("background-color: #004400; border-radius: 5px;")
        status_layout = QHBoxLayout(self.status_frame)
        
        self.status_lbl = QLabel("NETWORK STATUS: ONLINE")
        self.status_lbl.setStyleSheet("color: white; font-weight: bold; font-size: 14px;")
        status_layout.addWidget(self.status_lbl)
        
        self.restore_btn = QPushButton("FORCE RESTORE NETWORK")
        self.restore_btn.clicked.connect(self.restore_network_ui)
        self.restore_btn.setStyleSheet("background-color: #444; color: white;")
        self.restore_btn.hide() # Hidden until needed
        status_layout.addWidget(self.restore_btn)
        
        layout.addWidget(self.status_frame)

        # --- LOG CONSOLE ---
        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setStyleSheet("background-color: #1e1e1e; color: #00ff00; font-family: Consolas;")
        layout.addWidget(self.console)
        
        # --- CONTROLS ---
        controls = QHBoxLayout()
        btn_quarantine = QPushButton("Open Quarantine")
        btn_quarantine.clicked.connect(lambda: subprocess.Popen(f'explorer "{Config.QUARANTINE_DIR}"'))
        controls.addWidget(btn_quarantine)
        layout.addLayout(controls)

        self.apply_theme()

    def log(self, message):
        ts = datetime.now().strftime("%H:%M:%S")
        self.console.append(f"[{ts}] {message}")

    def handle_results(self, threats, is_critical):
        if not threats:
            self.log("✅ Scan Complete. Device Clean.")
            return

        # 1. INCIDENT RESPONSE (Auto-Isolation)
        if is_critical:
            self.log("🔥 <b>CRITICAL THREAT DETECTED - INITIATING CONTAINMENT</b>")
            success = NetworkOps.isolate_endpoint()
            if success:
                self.status_lbl.setText("⛔ NETWORK STATUS: ISOLATED (Kill Switch Active)")
                self.status_frame.setStyleSheet("background-color: #cc0000;")
                self.restore_btn.show()
                NetworkOps.send_syslog("CRITICAL", "Host Isolated due to malware detection")
        
        # 2. REPORTING
        msg = f"Scan finished. {len(threats)} artifacts found.\n"
        for t in threats:
            msg += f"\nFile: {t.file_path.name}"
            msg += f"\nIOCs Found: {', '.join(t.iocs) if t.iocs else 'None'}"
            msg += f"\nHash: {t.file_hash[:10]}..."
        
        QMessageBox.warning(self, "Security Alert", msg)

    def restore_network_ui(self):
        NetworkOps.restore_network()
        self.status_lbl.setText("NETWORK STATUS: ONLINE")
        self.status_frame.setStyleSheet("background-color: #004400;")
        self.restore_btn.hide()
        self.log("Network connectivity restored by Administrator.")

    def apply_theme(self):
        self.setStyleSheet("""
            QMainWindow { background-color: #2b2b2b; }
            QPushButton { padding: 8px; border-radius: 4px; border: 1px solid #555; color: #eee; }
            QPushButton:hover { background-color: #444; }
        """)

# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    # Check Admin Privileges (Required for Firewall control)
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("Admin privileges required for Network Operations.")
        # Re-run as admin
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
        sys.exit()

    app = QApplication(sys.argv)
    window = AdminDashboard()
    window.show()
    sys.exit(app.exec())
