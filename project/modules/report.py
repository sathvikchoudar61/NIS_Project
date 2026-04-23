import os
import json
from fpdf import FPDF
from datetime import datetime
from PyQt6.QtWidgets import QMessageBox

class ReportGenerator:
    def __init__(self):
        self.output_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'reports')
        os.makedirs(self.output_dir, exist_ok=True)

    def generate_all(self, target, scan_results):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_filename = os.path.join(self.output_dir, f"{target}_{timestamp}")
        
        self.generate_json(base_filename, target, scan_results)
        self.generate_txt(base_filename, target, scan_results)
        self.generate_pdf(base_filename, target, scan_results)
        
        return self.output_dir

    def generate_json(self, base_filename, target, scan_results):
        with open(f"{base_filename}.json", "w") as f:
            json.dump(scan_results, f, indent=4)

    def generate_txt(self, base_filename, target, scan_results):
        with open(f"{base_filename}.txt", "w") as f:
            f.write(f"--- Nmap Scan Report for {target} ---\n\n")
            
            if target not in scan_results:
                f.write("No data available.\n")
                return
                
            data = scan_results[target]
            
            f.write("[*] OPEN PORTS & SERVICES\n")
            ports = data.get("ports", [])
            for p in ports:
                portid = p.get("portid", "N/A")
                proto = p.get("protocol", "N/A")
                service = p.get("service", {}).get("name", "Unknown")
                f.write(f"  - Port {portid}/{proto}: {service}\n")
                
            f.write("\n[*] OPERATING SYSTEM\n")
            os_matches = data.get("osmatch", [])
            for match in os_matches:
                f.write(f"  - {match.get('name', 'Unknown')} (Confidence: {match.get('accuracy', '0')}%)\n")

    def generate_pdf(self, base_filename, target, scan_results):
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Arial", 'B', 16)
        pdf.cell(200, 10, txt=f"Port Scanning and Vulnerability Analysis Report", ln=True, align='C')
        
        pdf.set_font("Arial", 'B', 12)
        pdf.cell(200, 10, txt=f"Target: {target}", ln=True, align='L')
        pdf.cell(200, 10, txt=f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align='L')
        
        if target not in scan_results:
            pdf.cell(200, 10, txt="No data available.", ln=True, align='L')
            pdf.output(f"{base_filename}.pdf")
            return
            
        data = scan_results[target]
        
        pdf.ln(10)
        pdf.set_font("Arial", 'B', 14)
        pdf.cell(200, 10, txt="Open Ports & Services", ln=True, align='L')
        pdf.set_font("Arial", '', 12)
        
        ports = data.get("ports", [])
        for p in ports:
            portid = p.get("portid", "N/A")
            proto = p.get("protocol", "N/A")
            service = p.get("service", {}).get("name", "Unknown")
            pdf.cell(200, 10, txt=f"  - Port {portid}/{proto}: {service}", ln=True, align='L')
            
        pdf.ln(5)
        pdf.set_font("Arial", 'B', 14)
        pdf.cell(200, 10, txt="Operating System Detection", ln=True, align='L')
        pdf.set_font("Arial", '', 12)
        os_matches = data.get("osmatch", [])
        for match in os_matches:
            pdf.cell(200, 10, txt=f"  - {match.get('name', 'Unknown')} ({match.get('accuracy', '0')}% confidence)", ln=True, align='L')
            
        pdf.output(f"{base_filename}.pdf")
