from PyQt6.QtWidgets import QWidget, QVBoxLayout
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
import matplotlib.pyplot as plt

class VisualizationModule(QWidget):
    def __init__(self):
        super().__init__()
        self.init_ui()

    def init_ui(self):
        self.layout = QVBoxLayout()
        
        self.figure, (self.ax1, self.ax2) = plt.subplots(1, 2, figsize=(10, 4))
        # Dark theme styling for matplotlib
        self.figure.patch.set_facecolor('#1E1E1E')
        for ax in [self.ax1, self.ax2]:
            ax.set_facecolor('#1E1E1E')
            ax.tick_params(colors='white')
            ax.xaxis.label.set_color('white')
            ax.yaxis.label.set_color('white')
            ax.title.set_color('white')
            for spine in ax.spines.values():
                spine.set_edgecolor('white')
                
        self.canvas = FigureCanvas(self.figure)
        self.layout.addWidget(self.canvas)
        
        self.setLayout(self.layout)

    def update_results(self, scan_results, target):
        self.ax1.clear()
        self.ax2.clear()
        
        if not scan_results or target not in scan_results:
            self.canvas.draw()
            return
            
        data = scan_results[target]
        ports = data.get("ports", [])
        
        # Open ports vs state (most likely open, but could be filtered/closed if requested)
        port_states = {"open": 0, "closed": 0, "filtered": 0}
        services = {}
        
        for p in ports:
            state = p.get("state", "open")
            port_states[state] = port_states.get(state, 0) + 1
            
            service_name = p.get("service", {}).get("name", "unknown")
            services[service_name] = services.get(service_name, 0) + 1
            
        # Bar Chart for Port States
        states = list(port_states.keys())
        counts = list(port_states.values())
        self.ax1.bar(states, counts, color=['#00FF00', '#FF0000', '#FFFF00'])
        self.ax1.set_title("Port States")
        self.ax1.set_ylabel("Count")
        
        # Pie Chart for Services
        srv_labels = list(services.keys())
        srv_sizes = list(services.values())
        if srv_sizes:
            self.ax2.pie(srv_sizes, labels=srv_labels, autopct='%1.1f%%', startangle=90, textprops={'color':"w"})
            self.ax2.set_title("Service Distribution")
        else:
            self.ax2.text(0.5, 0.5, 'No services detected', color='white', ha='center', va='center')
            
        self.figure.tight_layout()
        self.canvas.draw()
