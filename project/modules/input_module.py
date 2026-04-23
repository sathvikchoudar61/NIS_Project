import re
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
                             QLineEdit, QPushButton, QComboBox, QMessageBox, QCheckBox, QGroupBox)
from PyQt6.QtCore import pyqtSignal

class InputModule(QWidget):
    scan_requested = pyqtSignal(str, str, bool, bool, bool) # target, scan_type, os, service, vuln

    def __init__(self):
        super().__init__()
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()
        
        # Target Input
        target_layout = QHBoxLayout()
        self.target_label = QLabel("Target IP / Domain:")
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("e.g. 192.168.1.1 or scanme.nmap.org")
        target_layout.addWidget(self.target_label)
        target_layout.addWidget(self.target_input)
        layout.addLayout(target_layout)

        # Scan Options Group
        options_group = QGroupBox("Scan Options")
        options_layout = QVBoxLayout()

        # Scan Type Selection
        type_layout = QHBoxLayout()
        self.type_label = QLabel("Scan Type:")
        self.type_combo = QComboBox()
        self.type_combo.addItems(["TCP Port Scan", "Quick Scan", "Full Scan"])
        type_layout.addWidget(self.type_label)
        type_layout.addWidget(self.type_combo)
        options_layout.addLayout(type_layout)

        # Additional detections
        self.os_checkbox = QCheckBox("Enable OS Detection (-O)")
        self.service_checkbox = QCheckBox("Enable Service Detection (-sV)")
        self.vuln_checkbox = QCheckBox("Enable Vulnerability Scan (--script vuln)")
        
        options_layout.addWidget(self.os_checkbox)
        options_layout.addWidget(self.service_checkbox)
        options_layout.addWidget(self.vuln_checkbox)
        
        options_group.setLayout(options_layout)
        layout.addWidget(options_group)

        # Buttons Layout
        btn_layout = QHBoxLayout()
        self.start_btn = QPushButton("Start Scan")
        self.start_btn.setObjectName("startBtn")
        self.start_btn.clicked.connect(self.validate_and_start)
        
        self.load_btn = QPushButton("Load Last Scan (Demo)")
        self.load_btn.setObjectName("loadBtn")
        self.load_btn.clicked.connect(self.load_last_scan)
        
        btn_layout.addWidget(self.start_btn)
        btn_layout.addWidget(self.load_btn)
        layout.addLayout(btn_layout)

        self.setLayout(layout)

    def load_last_scan(self):
        # We'll emit a special signal that main.py will catch
        self.scan_requested.emit("LOAD_LAST", "demo", False, False, False)

    def validate_and_start(self):
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Input Error", "Please enter a target IP or domain.")
            return

        # Basic IP / Domain validation
        ip_pattern = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
        domain_pattern = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
        
        if not (ip_pattern.match(target) or domain_pattern.match(target) or target == "localhost"):
            QMessageBox.warning(self, "Input Error", "Invalid IP address or domain format.")
            return
            
        scan_type_map = {
            "TCP Port Scan": "tcp",
            "Quick Scan": "quick",
            "Full Scan": "full"
        }
        scan_type = scan_type_map[self.type_combo.currentText()]
        
        os_detect = self.os_checkbox.isChecked()
        service_detect = self.service_checkbox.isChecked()
        vuln_detect = self.vuln_checkbox.isChecked()

        # Emit signal to start scan
        self.scan_requested.emit(target, scan_type, os_detect, service_detect, vuln_detect)
