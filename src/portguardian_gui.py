import sys
if sys.stdout is None:
    class DummyStream:
        def __init__(self): pass
        def write(self, x): pass
        def flush(self): pass
    sys.stdout = DummyStream()
    sys.stderr = DummyStream()
import os
import time
import wmi
import re
import shutil
import stat
import hashlib
import math
import requests
import pefile
import zipfile
import configparser
from oletools.olevba import VBA_Parser
import pylnk3
from datetime import datetime

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
    QLabel, QTextEdit, QPushButton, QFrame, QSizePolicy,
    QDialog, QDialogButtonBox, QCheckBox, QScrollArea, QSystemTrayIcon, QMenu
)
from PyQt6.QtGui import QIcon, QPixmap, QPainter, QColor, QBrush, QFont, QAction
from PyQt6.QtCore import Qt, QSize, QThread, pyqtSignal, QPropertyAnimation, QPoint, QEasingCurve, QRect, pyqtProperty, pyqtSlot

# --- ============================== ---
# --- PortGuardian Configuration ---
# --- ============================== ---
QUARANTINE_FOLDER = "C:\\PortGuardianQuarantine"
DEBUG_MODE = True

def load_api_key():
    config = configparser.ConfigParser()
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    config_path = os.path.join(base_path, 'config.ini')
    if os.path.exists(config_path):
        config.read(config_path)
        return config.get("API", "VirusTotal", fallback=None)
    return None
VT_API_KEY = load_api_key()

def load_blacklists():
    hashes = set()
    filenames = set()
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    hash_file_path = os.path.join(base_path, 'blacklist_hashes.txt')
    if os.path.exists(hash_file_path):
        with open(hash_file_path, 'r') as f:
            for line in f:
                if not line.startswith('#') and len(line.strip()) == 64:
                    hashes.add(line.strip().lower())
    filename_file_path = os.path.join(base_path, 'blacklist_filenames.txt')
    if os.path.exists(filename_file_path):
        with open(filename_file_path, 'r') as f:
            for line in f:
                if not line.startswith('#') and line.strip():
                    filenames.add(line.strip().lower())
    return hashes, filenames
BLACKLISTED_HASHES, BLACKLISTED_FILENAMES = load_blacklists()

# --- ============================== ---
# --- Threat Intelligence Patterns ---
# --- ============================== ---
SYSTEM_ITEM_EXCLUSIONS = { 'system volume information', 'desktop.ini', 'thumbs.db', '$recycle.bin' }
DANGEROUS_AUTORUN_COMMANDS = re.compile(r'^\s*(open|shell|shellexecute)\s*=', re.IGNORECASE)
EXECUTABLE_EXTENSIONS = {'.exe', '.dll', '.sys', '.scr', '.com', '.pif', '.cpl'}
OFFICE_MACRO_EXTENSIONS = {'.docm', '.xlsm', '.pptm'}
SCRIPT_EXTENSIONS = {'.ps1', '.vbs', '.js', '.bat'}
ARCHIVE_EXTENSIONS = {'.zip'}
SUSPICIOUS_LNK_TARGETS = re.compile(r'(cmd\.exe|powershell\.exe|wscript\.exe|cscript\.exe|mshta\.exe)', re.IGNORECASE)
SUSPICIOUS_SCRIPT_KEYWORDS = re.compile(r'(Invoke-Expression|IEX|DownloadString|Set-ExecutionPolicy\s+Bypass|Get-Content.*\|.*IEX)', re.IGNORECASE)
SUSPICIOUS_IMPORTS = {
    b'CreateRemoteThread', b'SetWindowsHookExA', b'SetWindowsHookExW', 
    b'URLDownloadToFileA', b'URLDownloadToFileW', b'IsDebuggerPresent'
}

# --- ============================== ---
# --- Core Engine Helper Functions ---
# --- ============================== ---
def parse_autorun(file_path):
    try:
        with open(file_path, 'r') as f:
            for line in f:
                if DANGEROUS_AUTORUN_COMMANDS.search(line): return True
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] parse_autorun error: {e}")
        return True
    return False

def verify_signature(file_path):
    try:
        wmi_service = wmi.WMI()
        escaped_path = os.path.normpath(file_path).replace('\\', '\\\\')
        result = wmi_service.query(f"SELECT * FROM Win32_SignedFile WHERE Name='{escaped_path}'")
        return len(result) > 0 and result[0].Signed
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] verify_signature error for '{os.path.basename(file_path)}': {e}")
        return False

def calculate_entropy(data):
    if not data: return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x])))/len(data)
        if p_x > 0: entropy += - p_x * math.log2(p_x)
    return entropy

def check_pe_imports(file_path):
    try:
        pe = pefile.PE(file_path)
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name in SUSPICIOUS_IMPORTS:
                    return True, imp.name.decode()
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] check_pe_imports error for '{os.path.basename(file_path)}': {e}")
        pass
    return False, None

def check_virustotal(file_hash):
    if not VT_API_KEY:
        return None, "API Key Not Set"
    url, headers = f"https://www.virustotal.com/api/v3/files/{file_hash}", {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=15)
        if response.status_code == 200:
            positives = response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {}).get('malicious', 0)
            return positives, None
        elif response.status_code == 404:
            return 0, None
    except requests.RequestException as e:
        if DEBUG_MODE: print(f"[DEBUG] check_virustotal network error: {e}")
        return None, "Network Error"
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] check_virustotal other error: {e}")
        return None, "API Error"
    return None, "Unknown API Error"

def scan_lnk_file(file_path):
    try:
        lnk = pylnk3.Lnk(file_path)
        command = lnk.path
        if SUSPICIOUS_LNK_TARGETS.search(command):
            return True, command
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] scan_lnk_file error: {e}")
        pass
    return False, None

def scan_office_doc(file_path):
    try:
        vba_parser = VBA_Parser(file_path)
        return vba_parser.detect_macros()
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] scan_office_doc error: {e}")
        return False

def scan_script_content(file_path):
    content = safe_file_read(file_path)
    if content is None: return False
    try:
        decoded_content = content.decode('utf-8', errors='ignore')
        if SUSPICIOUS_SCRIPT_KEYWORDS.search(decoded_content): return True
        if len(re.findall(r'[A-Za-z0-9/+=]{50,}', decoded_content)) > 2: return True
    except Exception as e:
        if DEBUG_MODE: print(f"[DEBUG] scan_script_content error: {e}")
        return False
    return False

def scan_zip_file(file_path):
    threats_inside = []
    try:
        with zipfile.ZipFile(file_path, 'r') as zf:
            for member in zf.infolist():
                if not member.is_dir() and os.path.splitext(member.filename)[1].lower() in EXECUTABLE_EXTENSIONS:
                    threats_inside.append(member.filename)
    except zipfile.BadZipFile as e:
        if DEBUG_MODE: print(f"[DEBUG] scan_zip_file error: {e}")
        return ["Invalid/Corrupt ZIP file"]
    return threats_inside

def safe_file_read(file_path, size=1024*1024):
    try:
        norm_path = os.path.normpath(file_path)
        if not os.path.exists(norm_path) or not os.path.isfile(norm_path):
            return None
        with open(norm_path, 'rb') as f:
            return f.read(size)
    except Exception as e:
        if DEBUG_MODE:
            print(f"[DEBUG] Could not read file '{os.path.basename(file_path)}': {e}")
        return None

# --- ============================== ---
# ---   Animated Toggle Switch       ---
# --- ============================== ---
class AnimatedToggleSwitch(QCheckBox):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(60, 30)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._on_color = QColor("#00ff80")
        self._off_color = QColor("#555555")
        self._knob_color = QColor("#1e1e1e")
        self._knob_position_value = 3
        self.animation = QPropertyAnimation(self, b"knob_position", self)
        self.animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.animation.setDuration(200)
        self.stateChanged.connect(self.on_state_changed)
        self.on_state_changed(self.checkState())

    def _get_knob_position(self):
        return self._knob_position_value

    def _set_knob_position(self, pos):
        self._knob_position_value = pos
        self.update()

    knob_position = pyqtProperty(int, fget=_get_knob_position, fset=_set_knob_position)

    def on_state_changed(self, state):
        self.animation.stop()
        self.animation.setStartValue(self.knob_position)
        if state == Qt.CheckState.Checked.value:
            self.animation.setEndValue(self.width() - self.height() + 3)
        else:
            self.animation.setEndValue(3)
        self.animation.start()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        bg_color = self._on_color if self.isChecked() else self._off_color
        track_rect = self.rect()
        painter.setBrush(QBrush(bg_color))
        painter.drawRoundedRect(track_rect, 15, 15)
        knob_size = self.height() - 6
        knob_rect = QRect(self._knob_position, 3, knob_size, knob_size)
        painter.setBrush(QBrush(self._knob_color))
        painter.drawEllipse(knob_rect)

    def sizeHint(self):
        return self.minimumSize()
        
    def mousePressEvent(self, event):
        self.toggle()

# --- ============================== ---
# ---     The Background Worker      ---
# --- ============================== ---
class ScannerWorker(QThread):
    logMessage = pyqtSignal(str)
    scanComplete = pyqtSignal(list)
    deviceDetected = pyqtSignal(str)
    
    def __init__(self):
        super().__init__()
        self._is_paused = False

    def run(self):
        self.logMessage.emit("Scanner worker thread started.")
        try:
            c = wmi.WMI()
            watcher = c.Win32_VolumeChangeEvent.watch_for(EventType=2)
            self.logMessage.emit("Post-mount watcher is active. Waiting for device insertion...")
        except Exception as e:
            self.logMessage.emit(f"[ERROR] Could not start WMI watcher: {e}")
            return

        while True:
            if not self._is_paused:
                try:
                    new_drive = watcher(timeout_ms=100)
                    drive_letter = new_drive.DriveName
                    drive_path = os.path.normpath(os.path.join(drive_letter, os.sep))
                    
                    if not self._is_paused:
                        self.deviceDetected.emit(drive_path)
                        
                        autorun_path = os.path.join(drive_path, "autorun.inf")
                        if os.path.exists(autorun_path):
                            if parse_autorun(autorun_path):
                                self.neutralize_autorun(drive_path, autorun_path)
                            else:
                                self.logMessage.emit(f"  [*] Benign autorun.inf found on {drive_path}. Allowing.")
                        
                        self.scan_drive(drive_path)
                except wmi.x_wmi_timed_out:
                    continue
                except Exception as e:
                    self.logMessage.emit(f"[ERROR] An error occurred in the watcher loop: {e}")
                    time.sleep(5)
            else:
                time.sleep(0.5)

    def neutralize_autorun(self, drive_path, autorun_path):
        try:
            quarantined_name = os.path.join(drive_path, f"autorun.inf_quarantined_{int(time.time())}")
            os.rename(autorun_path, quarantined_name)
            self.logMessage.emit(f"  [*] Instantly neutralized DANGEROUS autorun.inf on {drive_path}")
        except Exception as e:
            self.logMessage.emit(f"  [!] Failed to neutralize autorun.inf on {drive_path}: {e}")

    def pause(self):
        self._is_paused = True

    def resume(self):
        self._is_paused = False

    def scan_drive(self, drive_path):
        self.logMessage.emit(f"[*] Starting comprehensive scan on drive {drive_path}...")
        potential_threats = []
        for root, dirs, files in os.walk(drive_path):
            if self._is_paused:
                self.logMessage.emit("[*] Scan aborted as protection was disabled.")
                self.scanComplete.emit([]) 
                return
            dirs[:] = [d for d in dirs if d.lower() not in SYSTEM_ITEM_EXCLUSIONS]
            for item_name in files:
                file_path = os.path.join(root, item_name)
                
                if "autorun.inf_quarantined" in item_name.lower():
                    threat = {'path': file_path, 'reason': "Malicious autorun file was found and neutralized", 'severity': 'CRITICAL'}
                    potential_threats.append(threat)
                    continue
                if item_name.lower() == 'autorun.inf':
                    continue

                threat = self.analyze_file(file_path, item_name)
                if threat:
                    potential_threats.append(threat)
        if not self._is_paused:
            self.scanComplete.emit(potential_threats)
            
    def check_malware_bazaar(self, file_hash):
        try:
            self.logMessage.emit(f"      L-> Checking hash on MalwareBazaar...")
            data = {'query': 'get_info', 'hash': file_hash}
            response = requests.post('https://mb-api.abuse.ch/api/v1/', data=data, timeout=10)
            
            if response.status_code == 200:
                json_response = response.json()
                if json_response.get('query_status') == 'ok':
                    signature = json_response['data'][0].get('signature', 'Unknown Malware')
                    return True, signature
        except requests.RequestException:
            self.logMessage.emit(f"      L-> [WARN] Could not connect to MalwareBazaar.")
        except Exception as e:
            if DEBUG_MODE: self.logMessage.emit(f"[DEBUG] MalwareBazaar check failed: {e}")
        return False, None

    def analyze_file(self, file_path, item_name):
        threat = None
        file_ext = os.path.splitext(item_name)[1].lower()
        
        if item_name.lower() in SYSTEM_ITEM_EXCLUSIONS:
            return None
        
        if item_name.lower() in BLACKLISTED_FILENAMES:
            return {'path': file_path, 'reason': "Filename is on the local blacklist", 'severity': 'CRITICAL'}

        data = safe_file_read(file_path)
        if data is None:
            return None

        if file_ext in EXECUTABLE_EXTENSIONS:
            self.logMessage.emit(f"  [i] Analyzing executable: {item_name}...")
            
            file_hash = hashlib.sha256(data).hexdigest()
            
            is_known_malware, malware_name = self.check_malware_bazaar(file_hash)
            if is_known_malware:
                return {'path': file_path, 'reason': f"MalwareBazaar DB: {malware_name}", 'severity': 'CRITICAL'}

            if file_hash in BLACKLISTED_HASHES:
                return {'path': file_path, 'reason': "File hash is on the local blacklist", 'severity': 'CRITICAL'}

            if verify_signature(file_path):
                self.logMessage.emit(f"      L-> Has valid signature. Trusting.")
                return None
            
            vt_positives, err = check_virustotal(file_hash)
            if err: self.logMessage.emit(f"      L-> [WARN] VirusTotal: {err}")
            if vt_positives and vt_positives > 2:
                threat = {'reason': f"VirusTotal reports {vt_positives} detections!", 'severity': 'CRITICAL'}
            else:
                imports_suspicious, imp_name = check_pe_imports(file_path)
                if imports_suspicious:
                    threat = {'reason': f"Imports suspicious function: {imp_name}", 'severity': 'HIGH'}
                entropy = calculate_entropy(data)
                if entropy > 7.5:
                    threat = {'reason': f"High entropy ({entropy:.2f}) suggests packed file", 'severity': 'MEDIUM'}
        elif file_ext == '.lnk':
            is_suspicious, target = scan_lnk_file(file_path)
            if is_suspicious:
                threat = {'reason': f"Shortcut points to suspicious target: {os.path.basename(target)}", 'severity': 'HIGH'}
        elif file_ext in OFFICE_MACRO_EXTENSIONS:
            if scan_office_doc(file_path):
                threat = {'reason': "Contains embedded VBA macros", 'severity': 'HIGH'}
        elif file_ext in SCRIPT_EXTENSIONS:
            if scan_script_content(file_path):
                threat = {'reason': "Script contains suspicious commands or obfuscation", 'severity': 'MEDIUM'}
        elif file_ext in ARCHIVE_EXTENSIONS:
            threats_inside = scan_zip_file(file_path)
            if threats_inside:
                threat = {'reason': f"Archive contains suspicious files: {', '.join(threats_inside)}", 'severity': 'MEDIUM'}
        
        file_parts = item_name.lower().split('.')
        if not threat and len(file_parts) > 2 and file_parts[-2] in ['pdf', 'doc', 'docx', 'jpg', 'png', 'txt']:
            threat = {'reason': "Suspicious double extension", 'severity': 'LOW'}
        
        if threat:
            threat['path'] = file_path
            return threat
        return None

    @pyqtSlot(list)
    def perform_quarantine(self, quarantine_list):
        self.logMessage.emit("[*] Quarantining selected files...")
        if not os.path.exists(QUARANTINE_FOLDER):
            os.makedirs(QUARANTINE_FOLDER)
        success_count = 0
        for threat in quarantine_list:
            base_name = os.path.basename(threat['path'])
            max_retries = 5
            retry_delay = 0.2
            moved_successfully = False

            for attempt in range(max_retries):
                try:
                    quarantine_path = os.path.join(QUARANTINE_FOLDER, f"{int(time.time())}_{base_name}")
                    shutil.move(threat['path'], quarantine_path)
                    self.logMessage.emit(f"  -> Moved <span style='color: #eeeeee;'>{base_name}</span> to quarantine.")
                    success_count += 1
                    moved_successfully = True
                    break
                except PermissionError:
                    self.logMessage.emit(f"  -> File lock detected on {base_name}. Retrying in {retry_delay}s... (Attempt {attempt + 1}/{max_retries})")
                    time.sleep(retry_delay)
                except Exception as e:
                    self.logMessage.emit(f"  -> <span style='color: #ff3333;'>[ERROR]</span> An unexpected error occurred while moving {base_name}: {e}")
                    break

            if not moved_successfully:
                self.logMessage.emit(f"  -> <span style='color: #ff3333;'>[ERROR]</span> Failed to move {base_name} after {max_retries} attempts. The file may be in use.")
        
        self.logMessage.emit(f"[*] Quarantine complete. {success_count}/{len(quarantine_list)} items moved.")

# --- ============================== ---
# ---  The Threat Report Dialog      ---
# --- ============================== ---
class ThreatReportDialog(QDialog):
    def __init__(self, threats, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Threat Report")
        self.setMinimumWidth(700)
        self.setMinimumHeight(500)
        self.threats = sorted(threats, key=lambda x: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].index(x['severity']))
        self.choices = {}
        layout = QVBoxLayout()
        summary_label = QLabel(f"PortGuardian has identified {len(threats)} potential risk(s).")
        summary_label.setObjectName("dialogTitle")
        layout.addWidget(summary_label)
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        threat_list_widget = QWidget()
        self.threat_layout = QVBoxLayout()
        threat_list_widget.setLayout(self.threat_layout)
        for i, threat in enumerate(self.threats):
            self.threat_layout.addWidget(self._create_threat_widget(threat, i))
        scroll_area.setWidget(threat_list_widget)
        layout.addWidget(scroll_area)
        self.button_box = QDialogButtonBox()
        self.quarantine_button = self.button_box.addButton("Quarantine Selected", QDialogButtonBox.ButtonRole.AcceptRole)
        self.ignore_button = self.button_box.addButton("Ignore All", QDialogButtonBox.ButtonRole.RejectRole)
        self.button_box.accepted.connect(self.accept)
        self.button_box.rejected.connect(self.reject)
        layout.addWidget(self.button_box)
        self.setLayout(layout)

    def _create_threat_widget(self, threat, index):
        widget = QFrame()
        widget.setObjectName("threatItem")
        layout = QHBoxLayout()
        checkbox = QCheckBox()
        checkbox.setChecked(True)
        checkbox.stateChanged.connect(lambda state, idx=index: self.update_choice(idx, state))
        self.choices[index] = True
        severity_label = QLabel(threat['severity'])
        severity_label.setObjectName(f"severity{threat['severity']}")
        severity_label.setFixedWidth(80)
        info_layout = QVBoxLayout()
        file_label = QLabel(os.path.basename(threat['path']))
        file_label.setObjectName("threatFile")
        reason_label = QLabel(threat['reason'])
        reason_label.setObjectName("threatReason")
        info_layout.addWidget(file_label)
        info_layout.addWidget(reason_label)
        layout.addWidget(checkbox)
        layout.addWidget(severity_label)
        layout.addLayout(info_layout, 1)
        widget.setLayout(layout)
        return widget
    
    def update_choice(self, index, state):
        self.choices[index] = (state == Qt.CheckState.Checked)

    def get_quarantine_list(self):
        return [self.threats[i] for i, choice in self.choices.items() if choice]

# --- ============================== ---
# ---   Main Application Window      ---
# --- ============================== ---
class PortGuardianApp(QMainWindow):
    quarantineRequested = pyqtSignal(list)

    def __init__(self):
        super().__init__()
        
        def resource_path(relative_path):
            try:
                base_path = sys._MEIPASS
            except Exception:
                base_path = os.path.abspath(".")
            return os.path.join(base_path, relative_path)

        self.icon_path = resource_path("app_icon.ico")
        self.setWindowIcon(QIcon(self.icon_path))
        self.setWindowTitle("PortGuardian")
        self.setMinimumSize(900, 700)
        
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        self.main_layout = QVBoxLayout()
        self.main_layout.setContentsMargins(0, 0, 0, 0)
        self.main_layout.setSpacing(0)
        central_widget.setLayout(self.main_layout)

        self.init_ui()
        self.init_tray_icon()
        self.start_scanner_thread()

    def init_ui(self):
        title_frame = QFrame()
        title_frame.setObjectName("titleFrame")
        title_layout = QHBoxLayout()
        title_frame.setLayout(title_layout)
        icon_label = QLabel()
        
        pixmap = QPixmap(self.icon_path)
        icon_label.setPixmap(pixmap.scaled(QSize(32, 32), Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        
        title_label = QLabel("PORTGUARDIAN")
        title_label.setObjectName("titleLabel")
        title_layout.addWidget(icon_label)
        title_layout.addWidget(title_label)
        title_layout.addStretch()

        status_frame = QFrame()
        status_frame.setObjectName("statusFrame")
        status_layout = QVBoxLayout()
        status_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        status_frame.setLayout(status_layout)
        
        self.protection_button = QPushButton("ENABLE PROTECTION")
        self.protection_button.setObjectName("protectionButtonEnable")
        self.protection_button.setCheckable(True)
        self.protection_button.setChecked(False)
        self.protection_button.toggled.connect(self.on_toggle_protection)

        self.status_label = QLabel("Real-time protection is currently disabled.")
        self.status_label.setObjectName("statusLabelDisabled")
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        status_layout.addWidget(self.protection_button)
        status_layout.addWidget(self.status_label)

        log_frame = QFrame()
        log_frame.setObjectName("logFrame")
        log_layout = QVBoxLayout()
        log_frame.setLayout(log_layout)
        log_label = QLabel("ACTIVITY LOG")
        log_label.setObjectName("logLabel")
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setObjectName("logOutput")
        log_layout.addWidget(log_label)
        log_layout.addWidget(self.log_output)
        
        button_layout = QHBoxLayout()
        button_layout.setObjectName("buttonLayout")
        credit_label = QLabel("Made by Walid Gourideche")
        credit_label.setObjectName("creditLabel")
        self.settings_button = QPushButton("VIEW QUARANTINE")
        self.settings_button.clicked.connect(self.open_quarantine_folder)
        button_layout.addWidget(credit_label)
        button_layout.addStretch()
        button_layout.addWidget(self.settings_button)

        self.main_layout.addWidget(title_frame)
        self.main_layout.addWidget(status_frame)
        self.main_layout.addWidget(log_frame, 1)
        self.main_layout.addLayout(button_layout)
        
    def open_quarantine_folder(self):
        if not os.path.exists(QUARANTINE_FOLDER):
            os.makedirs(QUARANTINE_FOLDER)
        os.startfile(QUARANTINE_FOLDER)
        self.update_log("Opened quarantine folder.")

    def init_tray_icon(self):
        self.tray_icon = QSystemTrayIcon(QIcon(self.icon_path), self)
        self.tray_icon.setToolTip("PortGuardian USB Security")
        tray_menu = QMenu()
        show_action = QAction("Show PortGuardian", self)
        quit_action = QAction("Exit", self)
        show_action.triggered.connect(self.show_window)
        quit_action.triggered.connect(QApplication.instance().quit)
        tray_menu.addAction(show_action)
        tray_menu.addAction(quit_action)
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.show()
        self.tray_icon.activated.connect(self.on_tray_icon_activated)

    def on_tray_icon_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self.show_window()

    def show_window(self):
        self.show()
        self.activateWindow()
        self.raise_()

    def closeEvent(self, event):
        event.ignore()
        self.hide()
        self.tray_icon.showMessage("PortGuardian", "Application is still running in the background.", QSystemTrayIcon.MessageIcon.Information, 2000)

    def start_scanner_thread(self):
        self.worker = ScannerWorker()
        self.worker.logMessage.connect(self.update_log)
        self.worker.deviceDetected.connect(self.on_device_detected)
        self.worker.scanComplete.connect(self.on_scan_complete)
        self.quarantineRequested.connect(self.worker.perform_quarantine)
        self.worker.start()
        
        self.worker.pause()
        self.update_log("Engine initialized. Protection is currently disabled.")

    def update_log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_output.append(f"<span style='color: #888;'>[{timestamp}]</span> {message}")

    def on_toggle_protection(self, enabled):
        if enabled:
            self.worker.resume()
            self.update_log("Real-time protection has been <span style='color: #00ff80; font-weight: bold;'>ENABLED</span> by the user.")
            self.protection_button.setText("DISABLE PROTECTION")
            self.protection_button.setObjectName("protectionButtonDisable")
            self.status_label.setText("System is now PROTECTED.")
            self.status_label.setObjectName("statusLabelSecure")
        else:
            self.worker.pause()
            self.update_log("⚠️ Real-time protection has been <span style='color: #ff3333; font-weight: bold;'>DISABLED</span> by the user.")
            self.protection_button.setText("ENABLE PROTECTION")
            self.protection_button.setObjectName("protectionButtonEnable")
            self.status_label.setText("Real-time protection is currently disabled.")
            self.status_label.setObjectName("statusLabelDisabled")
        self.reapply_stylesheet(self.protection_button)
        self.reapply_stylesheet(self.status_label)

    def on_device_detected(self, drive_path):
        self.update_log(f"<br>[+] New device detected: <span style='font-weight: bold; color: #eeeeee;'>{drive_path}</span>")
        self.status_label.setText(f"Scanning {os.path.basename(drive_path.strip(os.sep))}...")
        self.status_label.setObjectName("statusLabelScanning")
        self.reapply_stylesheet(self.status_label)

    def on_scan_complete(self, threats):
        if self.worker._is_paused:
            self.status_label.setText("Real-time protection is currently disabled.")
            self.status_label.setObjectName("statusLabelDisabled")
            self.reapply_stylesheet(self.status_label)
            return
        
        if not threats:
            self.update_log("[*] ✅ Scan complete. No active threats found.")
            self.status_label.setText("System is now PROTECTED.")
            self.status_label.setObjectName("statusLabelSecure")
        else:
            self.update_log(f"<b>[!] ⚠️  Scan complete. Found <span style='color: #ff3333;'>{len(threats)}</span> potential risk(s)!</b>")
            self.status_label.setText("ACTION REQUIRED - Review Threat Report")
            self.status_label.setObjectName("statusLabelAlert")

            if self.isHidden() or not self.isActiveWindow():
                self.tray_icon.showMessage(
                    "PortGuardian Alert!",
                    f"Found {len(threats)} potential risks on a USB device.",
                    QSystemTrayIcon.MessageIcon.Warning,
                    5000
                )
                QApplication.alert(self)

            dialog = ThreatReportDialog(threats, self)
            if dialog.exec():
                quarantine_list = dialog.get_quarantine_list()
                if quarantine_list: self.quarantineRequested.emit(quarantine_list)
                else: self.update_log("[*] User chose to quarantine no items.")
            else:
                self.update_log("[*] User chose to ignore all items.")
            self.status_label.setText("System is now PROTECTED.")
            self.status_label.setObjectName("statusLabelSecure")
        self.reapply_stylesheet(self.status_label)
    
    @pyqtSlot(list)
    def perform_quarantine_slot(self, quarantine_list):
        self.worker.perform_quarantine(quarantine_list)

    def reapply_stylesheet(self, widget):
        widget.style().unpolish(widget)
        widget.style().polish(widget)

# --- ============================== ---
# ---    Main Execution Block        ---
# --- ============================== ---
if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setFont(QFont("Segoe UI", 10))

    final_stylesheet = """
        QMainWindow { background-color: #1e1e1e; }
        QFrame { border: none; }
        #titleFrame { padding: 10px 25px; background-color: #2a2a2a; border-bottom: 1px solid #3a3a3a;}
        #titleLabel { font-size: 20px; font-weight: 900; color: #eeeeee; padding-left: 10px; }

        #statusFrame { background-color: #242424; padding: 40px 25px; }
        #protectionButtonEnable {
            font-size: 20px; font-weight: bold; color: #1e1e1e; background-color: #00ff80;
            border: none; padding: 15px; border-radius: 5px; max-width: 300px;
        }
        #protectionButtonEnable:hover { background-color: #33ff99; }
        #protectionButtonDisable {
            font-size: 20px; font-weight: bold; color: #eeeeee; background-color: #ff3333;
            border: none; padding: 15px; border-radius: 5px; max-width: 300px;
        }
        #protectionButtonDisable:hover { background-color: #ff6666; }
        
        #statusLabelSecure { color: #00ff80; font-size: 14px; font-weight: bold; padding-top: 10px; }
        #statusLabelScanning { color: #ffff00; font-size: 14px; font-weight: bold; padding-top: 10px; }
        #statusLabelAlert { color: #ff3333; font-size: 14px; font-weight: bold; padding-top: 10px; }
        #statusLabelDisabled { color: #888888; font-size: 14px; font-weight: bold; padding-top: 10px; }

        #logFrame { padding: 0 25px 0 25px; }
        #logLabel { color: #888888; font-size: 12px; font-weight: bold; text-transform: uppercase; padding-top: 20px; padding-bottom: 5px; }
        #logOutput { background-color: #1e1e1e; color: #cccccc; border: none; font-family: "Consolas", "Monaco", monospace; font-size: 14px; }
        
        #buttonLayout { padding: 10px 25px 20px 25px; background-color: #2a2a2a; border-top: 1px solid #3a3a3a;}
        #creditLabel { color: #666666; font-size: 12px; }
        QPushButton { background-color: transparent; color: #cccccc; border: 1px solid #555555; padding: 8px 18px; font-size: 12px; font-weight: bold; text-transform: uppercase; margin-left: 10px; }
        QPushButton:hover { background-color: #444444; border-color: #666666; }
        QPushButton:pressed { background-color: #555555; }
        
        QDialog { background-color: #2a2a2a; border: 1px solid #444444; font-family: "Segoe UI", sans-serif; }
        #dialogTitle { color: #eeeeee; font-size: 18px; font-weight: bold; padding: 10px; }
        #threatItem { border: 1px solid #444444; border-radius: 4px; margin: 0 10px 5px 10px; padding: 10px; }
        #threatFile { font-weight: bold; color: #eeeeee; font-size: 14px; }
        #threatReason { color: #bbbbbb; font-size: 13px; }
        #severityCRITICAL { font-weight: bold; color: #ff3333; }
        #severityHIGH { font-weight: bold; color: #ff9933; }
        #severityMEDIUM { font-weight: bold; color: #ffff00; }
        #severityLOW { font-weight: bold; color: #00aaff; }
        
        QCheckBox::indicator { width: 20px; height: 20px; }
        QDialogButtonBox { padding: 10px; }
        QDialogButtonBox QPushButton { margin: 0; }
        QScrollBar:vertical { border: none; background: #222222; width: 10px; margin: 0px 0px 0px 0px; }
        QScrollBar::handle:vertical { background: #555555; min-height: 20px; border-radius: 5px; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
    """
    app.setStyleSheet(final_stylesheet)

    window = PortGuardianApp()
    window.show()
    sys.exit(app.exec())