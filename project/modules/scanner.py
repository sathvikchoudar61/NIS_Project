import nmap
import json
import os
from PyQt6.QtCore import QThread, pyqtSignal

class ScannerThread(QThread):
    scan_started = pyqtSignal(str)
    scan_progress = pyqtSignal(str)
    scan_finished = pyqtSignal(dict)
    scan_error = pyqtSignal(str)

    def __init__(self, target, scan_type, enable_service=False, enable_os=False, enable_vuln=False):
        super().__init__()
        self.target = target
        self.scan_type = scan_type # 'quick', 'full', 'tcp'
        self.enable_service = enable_service
        self.enable_os = enable_os
        self.enable_vuln = enable_vuln
        self.nm = nmap.PortScanner()

    def run(self):
        try:
            self.scan_started.emit(f"Starting {self.scan_type} scan on {self.target}...")
            
            args = ""
            if self.scan_type == "quick":
                args += "-F "
            elif self.scan_type == "full":
                args += "-p- "
            else:
                pass # default tcp scan

            if self.enable_service:
                args += "-sV "
            if self.enable_os:
                args += "-O "
            if self.enable_vuln:
                args += "--script vuln "
                
            self.scan_progress.emit(f"Running nmap with arguments: {args}")
            
            self.nm.scan(hosts=self.target, arguments=args)
            
            # python-nmap stores result in an internal dictionary we can extract
            # We will format it slightly to match our expected structure
            results = self.format_results(self.nm.all_hosts())
            
            self.save_to_json(results)
            self.scan_finished.emit(results)
            
        except Exception as e:
            self.scan_error.emit(str(e))

    def format_results(self, hosts):
        formatted = {}
        for host in hosts:
            host_data = {
                "ports": [],
                "osmatch": self.nm[host].get('osmatch', [])
            }
            
            for proto in self.nm[host].all_protocols():
                ports = self.nm[host][proto].keys()
                for port in sorted(ports):
                    port_info = self.nm[host][proto][port]
                    
                    # Parse scripts
                    scripts_list = []
                    if 'script' in port_info:
                        for script_name, script_out in port_info['script'].items():
                            scripts_list.append({"name": script_name, "data": script_out})
                            
                    host_data["ports"].append({
                        "portid": port,
                        "protocol": proto,
                        "state": port_info.get("state", "unknown"),
                        "service": {
                            "name": port_info.get("name", "unknown"),
                            "product": port_info.get("product", ""),
                            "version": port_info.get("version", ""),
                            "extrainfo": port_info.get("extrainfo", "")
                        },
                        "scripts": scripts_list
                    })
            formatted[self.target] = host_data
        
        # If target didn't return anything, put an empty structure
        if self.target not in formatted:
            formatted[self.target] = {"ports": [], "osmatch": []}
            
        return formatted

    def save_to_json(self, results):
        data_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        os.makedirs(data_dir, exist_ok=True)
        json_path = os.path.join(data_dir, 'scans.json')
        
        scans = []
        if os.path.exists(json_path):
            with open(json_path, 'r') as f:
                try:
                    scans = json.load(f)
                except json.JSONDecodeError:
                    scans = []
                    
        scans.append({
            "target": self.target,
            "scan_type": self.scan_type,
            "results": results
        })
        
        with open(json_path, 'w') as f:
            json.dump(scans, f, indent=4)
