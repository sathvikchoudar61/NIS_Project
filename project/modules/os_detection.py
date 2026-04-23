from PyQt6.QtWidgets import QWidget, QVBoxLayout, QLabel, QFrame
from PyQt6.QtGui import QFont

class OSDetectionModule(QWidget):
    def __init__(self):
        super().__init__()
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()
        
        self.os_label = QLabel("Operating System Detection Results")
        self.os_label.setFont(QFont("Arial", 14, QFont.Weight.Bold))
        layout.addWidget(self.os_label)
        
        self.result_frame = QFrame()
        self.result_frame.setFrameShape(QFrame.Shape.StyledPanel)
        self.result_layout = QVBoxLayout()
        self.result_frame.setLayout(self.result_layout)
        
        self.info_label = QLabel("Run a scan with OS detection (-O) enabled to view results.")
        self.info_label.setWordWrap(True)
        self.result_layout.addWidget(self.info_label)
        
        layout.addWidget(self.result_frame)
        layout.addStretch()
        
        self.setLayout(layout)

    def update_results(self, scan_results, target):
        # Clear previous results
        for i in reversed(range(self.result_layout.count())): 
            self.result_layout.itemAt(i).widget().setParent(None)
            
        if not scan_results or target not in scan_results:
            lbl = QLabel("No OS details available.")
            self.result_layout.addWidget(lbl)
            return
            
        target_data = scan_results[target]
        os_matches = target_data.get("osmatch", [])
        
        if not os_matches:
            lbl = QLabel("OS Detection was not performed or failed to identify the OS.")
            self.result_layout.addWidget(lbl)
            return
            
        for match in os_matches:
            name = match.get("name", "Unknown OS")
            accuracy = match.get("accuracy", "0")
            
            lbl = QLabel(f"• <b>{name}</b> (Confidence: {accuracy}%)")
            lbl.setFont(QFont("Arial", 11))
            self.result_layout.addWidget(lbl)
            
            os_classes = match.get("osclass", [])
            for osclass in os_classes:
                type_ = osclass.get("type", "N/A")
                vendor = osclass.get("vendor", "N/A")
                osfamily = osclass.get("osfamily", "N/A")
                osgen = osclass.get("osgen", "N/A")
                
                details = QLabel(f"    - Type: {type_} | Vendor: {vendor} | Family: {osfamily} {osgen}")
                details.setFont(QFont("Arial", 10))
                self.result_layout.addWidget(details)
