import customtkinter as ctk
import tkinter as tk
import json
import threading
import queue
from PIL import Image
import os
import time
from datetime import datetime

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class LoginFrame(ctk.CTkFrame):
    def __init__(self, master, agent_core, on_success):
        super().__init__(master, fg_color="transparent")
        self.agent_core = agent_core
        self.on_success = on_success
        
        # Sleek, fixed-size centered login box over the gorgeous background
        container = ctk.CTkFrame(self, fg_color="#0b0f19", width=420, height=380, corner_radius=20, border_width=2, border_color="#0ea5e9")
        container.place(relx=0.5, rely=0.5, anchor="center")
        container.pack_propagate(False)
        
        title = ctk.CTkLabel(container, text="NetPulse Agent", font=ctk.CTkFont(family="Inter", size=24, weight="bold"), text_color="#f8fafc")
        title.pack(pady=(40, 5))
        
        sub = ctk.CTkLabel(container, text="Authenticate to establish secure tunnel", font=ctk.CTkFont(family="Inter", size=13), text_color="#94a3b8")
        sub.pack(pady=(0, 30))
        
        # Input Label
        lbl_wrapper = ctk.CTkFrame(container, fg_color="transparent")
        lbl_wrapper.pack(fill="x", padx=40)
        key_lbl = ctk.CTkLabel(lbl_wrapper, text="SECURITY KEY", font=ctk.CTkFont(family="Inter", size=11, weight="bold"), text_color="#0ea5e9")
        key_lbl.pack(side="left")
        
        self.key_entry = ctk.CTkEntry(
            container, 
            width=340, 
            height=45,
            corner_radius=8,
            border_width=1,
            border_color="#334155",
            fg_color="#1e293b",
            text_color="#f8fafc",
            font=ctk.CTkFont(size=14),
            placeholder_text="sk_live_...", 
            show="•"
        )
        self.key_entry.pack(pady=(5, 10))
        
        # Load existing key if present
        if self.agent_core.api.api_key and self.agent_core.api.api_key != "YOUR_API_KEY_HERE":
            self.key_entry.insert(0, self.agent_core.api.api_key)
            
        self.error_label = ctk.CTkLabel(container, text="", text_color="#ef4444", font=ctk.CTkFont(size=12))
        self.error_label.pack(pady=(0, 10))
        
        self.connect_btn = ctk.CTkButton(
            container, 
            text="ESTABLISH CONNECTION", 
            width=340,
            height=45,
            corner_radius=8,
            font=ctk.CTkFont(family="Inter", size=14, weight="bold"),
            fg_color="#0ea5e9", 
            hover_color="#0284c7", 
            command=self.do_login
        )
        self.connect_btn.pack(pady=(0, 20))

    def do_login(self):
        api_key = self.key_entry.get().strip()
        if not api_key:
            self.error_label.configure(text="API Key cannot be empty")
            return
            
        self.connect_btn.configure(state="disabled", text="AUTHENTICATING...")
        self.error_label.configure(text="")
        
        def auth_thread():
            self.agent_core.api.api_key = api_key
            success = self.agent_core.api.authenticate()
            self.after(0, self._handle_auth_result, success, api_key)
            
        threading.Thread(target=auth_thread, daemon=True).start()
        
    def _handle_auth_result(self, success, api_key):
        if success:
            try:
                with open(self.agent_core.api.config_path, "r") as f:
                    config = json.load(f)
                config["api_key"] = api_key
                with open(self.agent_core.api.config_path, "w") as f:
                    json.dump(config, f, indent=4)
            except:
                pass
            self.on_success()
        else:
            self.error_label.configure(text="Connection rejected. Invalid Key.")
            self.connect_btn.configure(state="normal", text="ESTABLISH CONNECTION")

class MainDashboardFrame(ctk.CTkFrame):
    def __init__(self, master, agent_core):
        super().__init__(master, fg_color="transparent") # Transparent to show background
        self.agent_core = agent_core
        self.monitor_started_at = None
        self.last_scan_at = None
        self.ui_update_job = None
        self.log_poll_job = None
        self.log_queue = queue.Queue()
        
        self.grid_rowconfigure(2, weight=1)
        self.grid_columnconfigure(0, weight=1)
        
        # Encapsulate all elements in a glass UI card over background
        self.glass_frame = ctk.CTkFrame(self, fg_color="#0b0f19", border_width=1, border_color="#334155", corner_radius=15)
        self.glass_frame.grid(row=0, column=0, rowspan=4, sticky="nsew", padx=30, pady=30)
        self.glass_frame.grid_rowconfigure(2, weight=1)
        self.glass_frame.grid_columnconfigure(0, weight=1)
        
        self.init_ui()
        self.schedule_ui_updates()
        self.poll_log_queue()
        
    def init_ui(self):
        # Header
        header_frame = ctk.CTkFrame(self.glass_frame, fg_color="transparent")
        header_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        title = ctk.CTkLabel(header_frame, text="NetPulse Dashboard", font=ctk.CTkFont(size=24, weight="bold"), text_color="#0ea5e9")
        title.pack(side="left")
        
        self.status_label = ctk.CTkLabel(header_frame, text="Status: INACTIVE", font=ctk.CTkFont(size=14, weight="bold"), text_color="#ef4444")
        self.status_label.pack(side="right")

        # Live metrics
        metrics_frame = ctk.CTkFrame(self.glass_frame, fg_color="#111827", corner_radius=10)
        metrics_frame.grid(row=1, column=0, padx=20, pady=(0, 10), sticky="ew")
        metrics_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.uptime_label = ctk.CTkLabel(metrics_frame, text="Uptime: 00:00:00", text_color="#cbd5e1")
        self.uptime_label.grid(row=0, column=0, padx=10, pady=8, sticky="w")

        self.queue_label = ctk.CTkLabel(metrics_frame, text="Queued Packets: 0", text_color="#cbd5e1")
        self.queue_label.grid(row=0, column=1, padx=10, pady=8, sticky="w")

        self.flows_label = ctk.CTkLabel(metrics_frame, text="Active Flows: 0", text_color="#cbd5e1")
        self.flows_label.grid(row=0, column=2, padx=10, pady=8, sticky="w")

        self.clock_label = ctk.CTkLabel(metrics_frame, text="", text_color="#93c5fd")
        self.clock_label.grid(row=0, column=3, padx=10, pady=8, sticky="e")
        
        # Controls
        controls_frame = ctk.CTkFrame(self.glass_frame, fg_color="transparent")
        controls_frame.grid(row=2, column=0, padx=20, pady=10, sticky="ew")
        
        self.btn_start = ctk.CTkButton(controls_frame, text="Start Monitoring", font=ctk.CTkFont(weight="bold"), command=self.cmd_start, fg_color="#10b981", hover_color="#059669")
        self.btn_start.pack(side="left", padx=(0,10))
        
        self.btn_stop = ctk.CTkButton(controls_frame, text="Stop", font=ctk.CTkFont(weight="bold"),width=80, command=self.cmd_stop, fg_color="#ef4444", hover_color="#dc2626", state="disabled")
        self.btn_stop.pack(side="left", padx=(0,10))
        
        self.btn_scan = ctk.CTkButton(controls_frame, text="Discover Network", font=ctk.CTkFont(weight="bold"), fg_color="#3b82f6", hover_color="#2563eb", command=self.cmd_scan)
        self.btn_scan.pack(side="left", padx=(0,10))
        
        self.btn_reconnect = ctk.CTkButton(controls_frame, text="Reconnect", font=ctk.CTkFont(weight="bold"), width=100, fg_color="#64748b", hover_color="#475569", command=self.cmd_reconnect)
        self.btn_reconnect.pack(side="right")
        
        self.last_scan_label = ctk.CTkLabel(controls_frame, text="Last Scan: Not yet", text_color="#94a3b8")
        self.last_scan_label.pack(side="right", padx=(0, 12))
        
        # Logs
        log_label = ctk.CTkLabel(self.glass_frame, text="System Logs", font=ctk.CTkFont(size=14, weight="bold"), text_color="#94a3b8")
        log_label.grid(row=3, column=0, padx=20, pady=(10, 0), sticky="nw")
        
        self.log_view = ctk.CTkTextbox(self.glass_frame, fg_color="#020617", text_color="#10b981", border_width=1, border_color="#1e293b", font=("Consolas", 12))
        self.log_view.grid(row=4, column=0, padx=20, pady=(5, 20), sticky="nsew")
        self.log_view.configure(state="disabled")

    def append_log(self, msg):
        # Logging originates from packet capture, discovery, and HTTP worker
        # threads.  Queue it here; only the Tk main loop may touch widgets.
        self.log_queue.put(msg)

    def poll_log_queue(self):
        messages = []
        while len(messages) < 100:
            try:
                messages.append(self.log_queue.get_nowait())
            except queue.Empty:
                break

        if messages:
            self._append_log_thread_safe("\n".join(messages))
        self.log_poll_job = self.after(100, self.poll_log_queue)
        
    def _append_log_thread_safe(self, msg):
        self.log_view.configure(state="normal")
        self.log_view.insert("end", msg + "\n")
        self.log_view.see("end")
        self.log_view.configure(state="disabled")

    def cmd_start(self):
        self.agent_core.start_all(skip_auth=True) 
        if self.agent_core.running and self.monitor_started_at is None:
            self.monitor_started_at = time.time()

    def cmd_stop(self):
        self.agent_core.stop_all()
        self.monitor_started_at = None
        
    def cmd_scan(self):
        self.agent_core.trigger_scan()
        self.last_scan_at = datetime.now()
        self.last_scan_label.configure(text=f"Last Scan: {self.last_scan_at.strftime('%H:%M:%S')}")
        
    def cmd_reconnect(self):
        self.agent_core.reconnect()

    def schedule_ui_updates(self):
        self.update_dynamic_state()
        self.ui_update_job = self.after(1000, self.schedule_ui_updates)

    def update_dynamic_state(self):
        running = bool(self.agent_core.running)
        status_text = "Status: ACTIVE" if running else "Status: INACTIVE"
        status_color = "#10b981" if running else "#ef4444"
        self.status_label.configure(text=status_text, text_color=status_color)

        self.btn_start.configure(state="disabled" if running else "normal")
        self.btn_stop.configure(state="normal" if running else "disabled")

        queue_size = len(self.agent_core.raw_queue)
        active_flows = len(self.agent_core.aggregator.active_flows)
        self.queue_label.configure(text=f"Queued Packets: {queue_size}")
        self.flows_label.configure(text=f"Active Flows: {active_flows}")

        if running and self.monitor_started_at is None:
            self.monitor_started_at = time.time()

        if running and self.monitor_started_at is not None:
            elapsed = int(time.time() - self.monitor_started_at)
            hrs = elapsed // 3600
            mins = (elapsed % 3600) // 60
            secs = elapsed % 60
            self.uptime_label.configure(text=f"Uptime: {hrs:02d}:{mins:02d}:{secs:02d}")
        else:
            self.uptime_label.configure(text="Uptime: 00:00:00")

        self.clock_label.configure(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def destroy(self):
        if self.ui_update_job is not None:
            self.after_cancel(self.ui_update_job)
            self.ui_update_job = None
        if self.log_poll_job is not None:
            self.after_cancel(self.log_poll_job)
            self.log_poll_job = None
        super().destroy()

class AgentDashboard(ctk.CTk):
    def __init__(self, agent_core):
        super().__init__()
        self.agent_core = agent_core
        
        self.title("NetPulse Security Agent")
        self.geometry("850x600")
        self.minsize(850, 600)
        self.resizable(True, True)
        
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        # Global Background Image
        bg_path = os.path.join(os.path.dirname(__file__), "..", "assets", "bg.png")
        if os.path.exists(bg_path):
            self.bg_source_image = Image.open(bg_path)
            self.bg_image = ctk.CTkImage(self.bg_source_image, size=(850, 600))
            self.bg_label = ctk.CTkLabel(self, text="", image=self.bg_image)
            self.bg_label.place(x=0, y=0, relwidth=1, relheight=1)
            self.bind("<Configure>", self._on_resize)
        else:
            self.configure(fg_color="#020617") # Fallback color
            
        self.current_frame = None
        self.show_login()
        
    def switch_frame(self, frame_class, **kwargs):
        if self.current_frame is not None:
            self.current_frame.destroy()
        self.current_frame = frame_class(self, **kwargs)
        self.current_frame.grid(row=0, column=0, sticky="nsew")
        
    def show_login(self):
        self.switch_frame(LoginFrame, agent_core=self.agent_core, on_success=self.show_dashboard)
        
    def show_dashboard(self):
        self.switch_frame(MainDashboardFrame, agent_core=self.agent_core)
        self.append_log("Secure connection established. Dashboard loaded.")
        # Start monitoring only after the dashboard has rendered.
        self.after(500, self._start_after_dashboard_load)

    def _on_resize(self, event):
        if not hasattr(self, "bg_image"):
            return
        width = max(int(event.width), 1)
        height = max(int(event.height), 1)
        self.bg_image.configure(size=(width, height))

    def _start_after_dashboard_load(self):
        if isinstance(self.current_frame, MainDashboardFrame) and not self.agent_core.running:
            self.append_log("Starting monitoring and auto scan...")
            self.current_frame.cmd_start()

    def append_log(self, msg):
        if isinstance(self.current_frame, MainDashboardFrame):
            self.current_frame.append_log(msg)
