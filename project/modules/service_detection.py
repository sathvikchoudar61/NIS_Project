from PyQt6.QtWidgets import QWidget, QVBoxLayout, QTableWidget, QTableWidgetItem, QHeaderView

class ServiceDetectionModule(QWidget):
    def __init__(self):
        super().__init__()
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()
        
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Port", "Protocol", "Service", "Version"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table)
        
        self.setLayout(layout)

    def update_results(self, scan_results, target):
        self.table.setRowCount(0)
        
        if not scan_results or target not in scan_results:
            return
            
        target_data = scan_results[target]
        ports = target_data.get("ports", [])
        
        for port in ports:
            row_idx = self.table.rowCount()
            self.table.insertRow(row_idx)
            
            portid = port.get("portid", "N/A")
            protocol = port.get("protocol", "N/A")
            
            service_info = port.get("service", {})
            service_name = service_info.get("name", "Unknown")
            
            version = service_info.get("version", "")
            product = service_info.get("product", "")
            extrainfo = service_info.get("extrainfo", "")
            
            full_version = f"{product} {version} {extrainfo}".strip()
            if not full_version:
                full_version = "Unknown"
                
            self.table.setItem(row_idx, 0, QTableWidgetItem(str(portid)))
            self.table.setItem(row_idx, 1, QTableWidgetItem(protocol))
            self.table.setItem(row_idx, 2, QTableWidgetItem(service_name))
            self.table.setItem(row_idx, 3, QTableWidgetItem(full_version))
