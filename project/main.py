import sys
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QTabWidget, QLabel, QMessageBox, QHBoxLayout, QPushButton,
                             QScrollArea, QTextEdit)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

from modules.input_module import InputModule
from modules.scanner import ScannerThread
from modules.service_detection import ServiceDetectionModule
from modules.os_detection import OSDetectionModule
from modules.vulnerability import VulnerabilityModule
from modules.visualization import VisualizationModule
from modules.report import ReportGenerator

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Port Scanning and Vulnerability Analysis")
        self.resize(1000, 700)
        self.init_ui()
        self.apply_theme()
        
        self.scanner_thread = None
        self.current_target = None
        self.scan_results = None

    def init_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # Header
        header_label = QLabel("NMAP SECURITY SCANNER")
        header_label.setFont(QFont("Consolas", 24, QFont.Weight.Bold))
        header_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header_label.setObjectName("headerLabel")
        main_layout.addWidget(header_label)

        # Tabs
        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)
        
        # Modules
        self.input_module = InputModule()
        self.input_module.scan_requested.connect(self.start_scan)
        
        self.service_module = ServiceDetectionModule()
        self.os_module = OSDetectionModule()
        self.vuln_module = VulnerabilityModule()
        self.visual_module = VisualizationModule()
        self.report_gen = ReportGenerator()
        
        # Add Tabs
        self.tabs.addTab(self.input_module, "1. Input & Scan")
        self.tabs.addTab(self.service_module, "2. Service Detection")
        self.tabs.addTab(self.os_module, "3. OS Detection")
        self.tabs.addTab(self.vuln_module, "4. Vulnerability Analysis")
        self.tabs.addTab(self.visual_module, "5. Analytics")
        
        # Progress Bar
        from PyQt6.QtWidgets import QProgressBar
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(10)
        self.progress_bar.setStyleSheet("""
            QProgressBar { border: 1px solid #333; background-color: #1E1E1E; border-radius: 4px; }
            QProgressBar::chunk { background-color: #00FF00; border-radius: 4px; }
        """)
        main_layout.addWidget(self.progress_bar)
        
        # Output Console
        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setFixedHeight(150)
        main_layout.addWidget(QLabel("Scan Logs:"))
        main_layout.addWidget(self.console)
        
        # Generate Report Button
        self.report_btn = QPushButton("Generate Reports (PDF/TXT/JSON)")
        self.report_btn.setObjectName("reportBtn")
        self.report_btn.clicked.connect(self.generate_reports)
        self.report_btn.setEnabled(False)
        main_layout.addWidget(self.report_btn)

    def apply_theme(self):
        dark_theme = """
        QMainWindow { background-color: #121212; }
        QWidget { color: #FFFFFF; font-family: 'Segoe UI', Arial; font-size: 10pt; }
        QTabWidget::pane { border: 1px solid #333333; background: #1E1E1E; border-radius: 5px;}
        QTabBar::tab { background: #2D2D2D; color: #CCCCCC; padding: 10px 20px; border-top-left-radius: 4px; border-top-right-radius: 4px; margin-right: 2px; }
        QTabBar::tab:selected { background: #1E1E1E; color: #00FF00; border-bottom: 2px solid #00FF00; }
        QTabBar::tab:hover { background: #3D3D3D; }
        QLineEdit { background-color: #2D2D2D; border: 1px solid #444444; padding: 8px; border-radius: 4px; }
        QLineEdit:focus { border: 1px solid #00FF00; }
        QPushButton { background-color: #333333; border: 1px solid #555555; padding: 8px 16px; border-radius: 4px; }
        QPushButton:hover { background-color: #444444; }
        QPushButton#startBtn { background-color: #006600; color: white; font-weight: bold; border: 1px solid #00FF00;}
        QPushButton#startBtn:hover { background-color: #008800; }
        QPushButton#reportBtn { background-color: #005588; color: white; font-weight: bold; }
        QPushButton#reportBtn:hover { background-color: #0077AA; }
        QPushButton:disabled { background-color: #222222; color: #555555; border: 1px solid #333333; }
        QGroupBox { border: 1px solid #444444; border-radius: 5px; margin-top: 10px; padding-top: 15px; }
        QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px 0 3px; color: #AAAAAA; }
        QComboBox { background-color: #2D2D2D; border: 1px solid #444444; padding: 5px; border-radius: 4px; }
        QTableWidget { background-color: #1E1E1E; gridline-color: #333333; }
        QHeaderView::section { background-color: #2D2D2D; color: #FFFFFF; padding: 4px; border: 1px solid #333333; }
        QTextEdit { background-color: #000000; color: #00FF00; font-family: 'Consolas'; border: 1px solid #333333; }
        QLabel#headerLabel { color: #00FF00; margin: 10px; }
        """
        self.setStyleSheet(dark_theme)

    def log(self, message):
        self.console.append(f"[+] {message}")
        self.console.verticalScrollBar().setValue(self.console.verticalScrollBar().maximum())

    def start_scan(self, target, scan_type, os_detect, service_detect, vuln_detect):
        if target == "LOAD_LAST":
            self.load_demo_data()
            return

        self.current_target = target
        self.log(f"Initializing {scan_type} scan for {target}...")
        
        # Set progress bar to indeterminate mode
        self.progress_bar.setRange(0, 0)
        
        self.scanner_thread = ScannerThread(target, scan_type, service_detect, os_detect, vuln_detect)
        self.scanner_thread.scan_started.connect(self.log)
        self.scanner_thread.scan_progress.connect(self.log)
        self.scanner_thread.scan_finished.connect(self.on_scan_finished)
        self.scanner_thread.scan_error.connect(self.on_scan_error)
        
        self.input_module.start_btn.setEnabled(False)
        self.input_module.load_btn.setEnabled(False)
        self.report_btn.setEnabled(False)
        self.scanner_thread.start()

    def load_demo_data(self):
        import json, os
        data_dir = os.path.join(os.path.dirname(__file__), 'data')
        json_path = os.path.join(data_dir, 'scans.json')
        
        if not os.path.exists(json_path):
            QMessageBox.warning(self, "No Data", "No previous scans found in data/scans.json. Run a real scan first!")
            return
            
        with open(json_path, 'r') as f:
            try:
                scans = json.load(f)
                if not scans:
                    raise ValueError()
                last_scan = scans[-1]
                self.current_target = last_scan["target"]
                self.log(f"Loaded demo data for target: {self.current_target}")
                self.on_scan_finished(last_scan["results"])
            except:
                QMessageBox.warning(self, "Data Error", "Could not load data from scans.json.")

    def on_scan_finished(self, results):
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        self.log("Scan completed successfully. Processing results...")
        self.scan_results = results
        
        # Update UI modules
        self.service_module.update_results(results, self.current_target)
        self.os_module.update_results(results, self.current_target)
        self.vuln_module.update_results(results, self.current_target)
        self.visual_module.update_results(results, self.current_target)
        
        self.input_module.start_btn.setEnabled(True)
        self.input_module.load_btn.setEnabled(True)
        self.report_btn.setEnabled(True)
        
        QMessageBox.information(self, "Scan Complete", f"Scan for {self.current_target} completed successfully!")

    def on_scan_error(self, error_msg):
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.log(f"ERROR: {error_msg}")
        QMessageBox.critical(self, "Scan Error", f"An error occurred during scanning:\n{error_msg}")
        self.input_module.start_btn.setEnabled(True)
        self.input_module.load_btn.setEnabled(True)

    def generate_reports(self):
        if not self.scan_results or not self.current_target:
            return
            
        try:
            out_dir = self.report_gen.generate_all(self.current_target, self.scan_results)
            self.log(f"Reports generated successfully in: {out_dir}")
            QMessageBox.information(self, "Reports Generated", f"PDF, TXT, and JSON reports saved to:\n{out_dir}")
        except Exception as e:
            self.log(f"Failed to generate reports: {str(e)}")
            QMessageBox.critical(self, "Report Error", f"Failed to generate reports:\n{str(e)}")


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
