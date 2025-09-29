# Standard libs
import sys
import os
import time
import datetime
import threading
import socket
import re
import json
import base64
import urllib.parse
import csv
from collections import Counter, deque, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

# Third-party
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, DNS, Ether, wrpcap, get_if_list
except Exception as e:
    print("scapy required: pip install scapy")
    raise

try:
    import psutil
except Exception:
    print("psutil required: pip install psutil")
    raise

try:
    from PyQt5 import QtWidgets, QtCore, QtGui
    from PyQt5.QtCore import Qt, pyqtSignal
except Exception:
    print("PyQt5 required: pip install pyqt5")
    raise

try:
    import matplotlib
    matplotlib.use("Agg")   # safe backend for creating canvases embedded in Qt
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
except Exception:
    print("matplotlib required: pip install matplotlib")
    raise

# ---------------- Configuration / thresholds ----------------
SYN_FLOOD_THRESHOLD = 200
UDP_FLOOD_THRESHOLD = 800
ICMP_FLOOD_THRESHOLD = 400
CRED_HIT_THRESHOLD = 5
THRESHOLD_TIME_WINDOW = 60   # seconds sliding window

UPLOAD_KEYWORDS = [
    "Content-Disposition: form-data;", "filename=", "multipart/form-data", "application/x-www-form-urlencoded"
]

COMMON_USER_KEYS = [
    "username", "user", "login", "email", "usr", "uid", "user_name", "loginid",
    "userid", "user_id", "account", "auth_user"
]
COMMON_PASS_KEYS = [
    "password", "pass", "pwd", "passwd", "passcode", "secret", "token", "auth"
]

# DNS cache expiry (seconds)
DNS_CACHE_TTL = 300

# Thread pool size for dns resolution
DNS_WORKER_THREADS = 8

# NEW: Thread pool size for general packet processing to prevent UI freezing
PKT_WORKER_THREADS = os.cpu_count() or 4

# ---------------- Utility functions ----------------
def is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except Exception:
        return False

def try_elevate_windows_and_exit():
    """Attempt to relaunch elevated (UAC). Returns True if relaunch requested."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        params = " ".join(f'"{arg}"' for arg in sys.argv)
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        return int(ret) > 32
    except Exception:
        return False

def get_readable_interfaces():
    readable = []
    try:
        raw_ifaces = get_if_list()
        addrs = psutil.net_if_addrs()
        for raw in raw_ifaces:
            ip = "No IP"
            if raw in addrs:
                for snic in addrs[raw]:
                    if getattr(snic, "family", None) == socket.AF_INET:
                        ip = snic.address
                        break
            readable.append((f"{raw} ({ip})", raw, ip))
    except Exception:
        readable = [("lo", "lo", "127.0.0.1")]
    return readable

def safe_decode_bytes(b):
    if b is None:
        return ""
    if isinstance(b, str):
        return b
    for enc in ("utf-8", "latin1", "iso-8859-1"):
        try:
            return b.decode(enc, errors="ignore")
        except Exception:
            pass
    try:
        return str(b)
    except:
        return ""

def mask_password(pwd):
    if not pwd:
        return ""
    if len(pwd) <= 4:
        return "*" * len(pwd)
    return pwd[:2] + "*" * (len(pwd) - 4) + pwd[-2:]

# Credential detection (robust)
def parse_key_values_from_body(payload):
    """
    Return (username, password, best_url)
    best_url is best-effort HTTP Host+path or found URL in payload (empty if none)
    """
    if payload is None:
        return "", "", ""
    text = safe_decode_bytes(payload)
    found_user = ""
    found_pass = ""
    best_url = ""

    # Separate headers/body if HTTP-like
    header_part = ""
    body_part = text
    if "\r\n\r\n" in text:
        header_part, body_part = text.split("\r\n\r\n", 1)

    # Attempt: Request line -> path -> query string
    try:
        first_line = header_part.splitlines()[0] if header_part else ""
        if first_line and " " in first_line:
            parts = first_line.split()
            if len(parts) >= 2:
                target = parts[1]
                if "?" in target:
                    qs = urllib.parse.parse_qs(target.split("?", 1)[1])
                    for k, vals in qs.items():
                        kl = k.lower()
                        if any(u in kl for u in COMMON_USER_KEYS) and vals and not found_user:
                            found_user = vals[0]
                        if any(p in kl for p in COMMON_PASS_KEYS) and vals and not found_pass:
                            found_pass = vals[0]
                # build partial URL from Host header later
    except Exception:
        pass

    # Authorization header (Basic)
    try:
        m = re.search(r'Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)', header_part, re.IGNORECASE)
        if m:
            try:
                decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
                if ":" in decoded:
                    u, p = decoded.split(":", 1)
                    if not found_user:
                        found_user = u
                    if not found_pass:
                        found_pass = p
            except Exception:
                pass
    except Exception:
        pass

    # URL-encoded body
    try:
        parsed = urllib.parse.parse_qs(body_part)
        if parsed:
            for k, vals in parsed.items():
                kl = k.lower()
                if any(u in kl for u in COMMON_USER_KEYS) and vals and not found_user:
                    found_user = vals[0]
                if any(p in kl for p in COMMON_PASS_KEYS) and vals and not found_pass:
                    found_pass = vals[0]
    except Exception:
        pass

    # JSON body shallow
    try:
        if body_part and body_part.strip().startswith(("{", "[")):
            obj = json.loads(body_part)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = k.lower()
                    if not found_user and any(u in kl for u in COMMON_USER_KEYS):
                        found_user = str(v)
                    if not found_pass and any(p in kl for p in COMMON_PASS_KEYS):
                        found_pass = str(v)
            elif isinstance(obj, list):
                # check list items for dicts
                for item in obj:
                    if isinstance(item, dict):
                        for k, v in item.items():
                            kl = k.lower()
                            if not found_user and any(u in kl for u in COMMON_USER_KEYS):
                                found_user = str(v)
                            if not found_pass and any(p in kl for p in COMMON_PASS_KEYS):
                                found_pass = str(v)
                        if found_user and found_pass:
                            break
    except Exception:
        pass

    # Multipart form-data scanning and generic regex fallback
    try:
        # multipart naive split
        parts = re.split(r'(--[-\w]+)', text)
        for part in parts:
            if "Content-Disposition" not in part:
                continue
            mname = re.search(r'name="?([^"\r\n;]+)"?', part, re.IGNORECASE)
            if mname:
                name = mname.group(1).strip().lower()
                value = ""
                try:
                    _, pbody = part.split("\r\n\r\n", 1)
                    value = pbody.strip().splitlines()[0].strip()
                except Exception:
                    value = ""
                if value:
                    if any(u in name for u in COMMON_USER_KEYS) and not found_user:
                        found_user = value
                    if any(p in name for p in COMMON_PASS_KEYS) and not found_pass:
                        found_pass = value
                    if found_user and found_pass:
                        break
        # regex fallback
        if not (found_user and found_pass):
            u_pat = r'(?:' + '|'.join(map(re.escape, COMMON_USER_KEYS)) + r')[\s"\']*[:=][\s"\']*([^"&\'}\s]+)'
            p_pat = r'(?:' + '|'.join(map(re.escape, COMMON_PASS_KEYS)) + r')[\s"\']*[:=][\s"\']*([^"&\'}\s]+)'
            mu = re.search(u_pat, text, re.IGNORECASE)
            mp = re.search(p_pat, text, re.IGNORECASE)
            if mu and not found_user:
                found_user = urllib.parse.unquote_plus(mu.group(1))
            if mp and not found_pass:
                found_pass = urllib.parse.unquote_plus(mp.group(1))
    except Exception:
        pass

    # Best-effort URL extraction: Host header + request line path OR any http(s)://
    try:
        host_m = re.search(r'Host:\s*([^\r\n]+)', header_part, re.IGNORECASE)
        req_m = re.search(r'^(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP\/', header_part, re.IGNORECASE | re.MULTILINE)
        if req_m:
            path = req_m.group(2)
            host = host_m.group(1).strip() if host_m else ""
            if host:
                if path.startswith("http://") or path.startswith("https://"):
                    best_url = path
                else:
                    if not path.startswith("/"):
                        path = "/" + path
                    best_url = f"http://{host}{path}"
            elif path:
                best_url = path
        else:
            if host_m:
                best_url = host_m.group(1).strip()
            else:
                any_u = re.search(r'(https?://[^\s\'"\)\(]+)', text, re.IGNORECASE)
                if any_u:
                    best_url = any_u.group(1)
    except Exception:
        pass

    return found_user, found_pass, best_url

def detect_file_upload(text):
    if not text:
        return False
    tl = text.lower()
    return any(kw.lower() in tl for kw in UPLOAD_KEYWORDS)

# ---------------- Qt Signals ----------------
class CaptureSignals(QtCore.QObject):
    packet_summary = pyqtSignal(dict)   # summary dict for the UI row
    host_resolved = pyqtSignal(str, str)  # ip, hostname
    alert = pyqtSignal(str)
    update_stats = pyqtSignal() # Kept for the QTimer but not emitted per packet

# ---------------- Host Resolver ----------------
class HostResolver:
    """
    Background DNS resolver with caching and TTL. Uses a ThreadPoolExecutor.
    Emits results through a Qt signal object provided at init.
    """
    def __init__(self, signal_emitter, max_workers=DNS_WORKER_THREADS, ttl=DNS_CACHE_TTL):
        self.signal_emitter = signal_emitter  # object with host_resolved(ip, hostname)
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.ip_cache = {}  # ip -> (hostname, ts)
        self.ttl = ttl
        self.lock = threading.Lock()
        self.pending = set()  # ips currently being resolved

    def get_cached(self, ip):
        with self.lock:
            entry = self.ip_cache.get(ip)
            if entry:
                hostname, ts = entry
                if time.time() - ts <= self.ttl:
                    return hostname
                else:
                    del self.ip_cache[ip]
        return None

    def submit_resolve(self, ip):
        if not ip:
            return
        with self.lock:
            if ip in self.pending or ip in self.ip_cache:
                return
            self.pending.add(ip)
        # submit
        fut = self.executor.submit(self._resolve, ip)
        fut.add_done_callback(lambda f, ip=ip: self._on_resolved(f, ip))

    def _resolve(self, ip):
        try:
            # prefer reverse lookup
            host = ""
            try:
                host = socket.gethostbyaddr(ip)[0]
            except Exception:
                # fallback: attempt to find PTR via inet_aton? skip
                host = ""
            return host or ""
        except Exception:
            return ""

    def _on_resolved(self, future, ip):
        try:
            hostname = future.result(timeout=2)
        except Exception:
            hostname = ""
        if hostname:
            with self.lock:
                self.ip_cache[ip] = (hostname, time.time())
        with self.lock:
            if ip in self.pending:
                self.pending.remove(ip)
        # emit signal in Qt thread
        try:
            # signal_emitter is CaptureSignals instance
            self.signal_emitter.host_resolved.emit(ip, hostname)
        except Exception:
            pass

# ---------------- Main Application (Qt) ----------------
class ProWiresharkLite(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Packet analyzer tool")
        self.resize(1400, 880)

        # capture & analysis state
        self.ifaces = get_readable_interfaces()
        self.packets = []           # raw packets (kept for pcap export)
        self.packets_meta = []      # list of metadata dicts (table)
        self.packet_lock = threading.Lock()
        self.src_packet_count = Counter()
        self.protocol_count = Counter()
        self.syn_events = deque()
        self.udp_events = deque()
        self.icmp_events = deque()
        self.cred_hits = defaultdict(list)   # src -> list of (ts, user, masked_pass, dst, url)
        self.upload_alerts = []
        self.keyword_hits = []  # list of (ts, src, dst, user, pass_masked, url)
        self.capture_thread = None
        self.capture_stop = threading.Event()
        self.signals = CaptureSignals()

        # host resolver
        self.host_resolver = HostResolver(self.signals)
        
        # FIX: Dedicated thread pool for heavy packet processing
        self.packet_processor_pool = ThreadPoolExecutor(max_workers=PKT_WORKER_THREADS)

        # connect signals
        self.signals.packet_summary.connect(self.on_packet_summary)
        self.signals.host_resolved.connect(self.on_host_resolved)
        self.signals.alert.connect(self.on_alert)
        # self.signals.update_stats.connect(self.on_update_stats) # REMOVED: This logic is now purely QTimer based

        # build UI
        self._build_ui()

        # periodic stats update
        # FIX: This QTimer is now the ONLY way the heavy stats/charts update.
        self.ui_timer = QtCore.QTimer()
        self.ui_timer.timeout.connect(self.update_charts_and_stats)
        self.ui_timer.start(1000) # Update charts/stats once per second (1000ms)

    def closeEvent(self, event):
        """Ensure all threads are stopped when the application closes."""
        self.stop_capture()
        self.packet_processor_pool.shutdown(wait=False)
        self.host_resolver.executor.shutdown(wait=False)
        super().closeEvent(event)

    # ---------------- UI build ----------------
    def _build_ui(self):
        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        v = QtWidgets.QVBoxLayout(central)

        # Top controls
        top_h = QtWidgets.QHBoxLayout()
        v.addLayout(top_h)

        top_h.addWidget(QtWidgets.QLabel("Interface:"))
        self.iface_combo = QtWidgets.QComboBox()
        for label, raw, ip in self.ifaces:
            self.iface_combo.addItem(label, raw)
        top_h.addWidget(self.iface_combo)

        self.btn_refresh = QtWidgets.QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.refresh_interfaces)
        top_h.addWidget(self.btn_refresh)

        self.btn_start = QtWidgets.QPushButton("Start Capture")
        self.btn_start.clicked.connect(self.start_capture)
        top_h.addWidget(self.btn_start)

        self.btn_stop = QtWidgets.QPushButton("Stop Capture")
        self.btn_stop.clicked.connect(self.stop_capture)
        self.btn_stop.setEnabled(False)
        top_h.addWidget(self.btn_stop)

        top_h.addStretch()
        self.admin_label = QtWidgets.QLabel()
        self._refresh_admin_label()
        top_h.addWidget(self.admin_label)

        # Filters row
        filt_h = QtWidgets.QHBoxLayout()
        v.addLayout(filt_h)

        self.chk_tcp = QtWidgets.QCheckBox("TCP"); self.chk_tcp.setChecked(True)
        self.chk_udp = QtWidgets.QCheckBox("UDP"); self.chk_udp.setChecked(True)
        self.chk_icmp = QtWidgets.QCheckBox("ICMP"); self.chk_icmp.setChecked(True)
        self.chk_dns = QtWidgets.QCheckBox("DNS"); self.chk_dns.setChecked(True)
        self.chk_other = QtWidgets.QCheckBox("OTHER"); self.chk_other.setChecked(True)
        for w in (self.chk_tcp, self.chk_udp, self.chk_icmp, self.chk_dns, self.chk_other):
            w.stateChanged.connect(self.apply_filters)
            filt_h.addWidget(w)

        filt_h.addWidget(QtWidgets.QLabel("IP filter (comma sep):"))
        self.edit_ip_filter = QtWidgets.QLineEdit()
        self.edit_ip_filter.setPlaceholderText("e.g. 192.168.1.10,10.0.0.5")
        self.edit_ip_filter.returnPressed.connect(self.apply_filters)
        filt_h.addWidget(self.edit_ip_filter)

        filt_h.addWidget(QtWidgets.QLabel("Search:"))
        self.edit_search = QtWidgets.QLineEdit()
        self.edit_search.setPlaceholderText("info/src/dst or regex")
        self.edit_search.returnPressed.connect(self.apply_filters)
        filt_h.addWidget(self.edit_search)

        # Splitter: left packets, right dashboard
        main_split = QtWidgets.QSplitter(Qt.Horizontal)
        v.addWidget(main_split, stretch=1)

        # Left side: packet table + log
        left_w = QtWidgets.QWidget()
        left_layout = QtWidgets.QVBoxLayout(left_w)
        main_split.addWidget(left_w)

        # Packet table with dest-host column
        self.table = QtWidgets.QTableWidget(0, 11)
        headers = ["No", "Time", "Src IP", "Src Port", "Dst IP", "Dst Port", "Proto", "Len", "Info", "Tags", "Dest Host/Website"]
        self.table.setHorizontalHeaderLabels(headers)
        self.table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Interactive)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(False)
        self.table.doubleClicked.connect(self.on_table_double_clicked)
        left_layout.addWidget(self.table, stretch=7)

        # Log area with scroll controls
        log_controls = QtWidgets.QHBoxLayout()
        left_layout.addLayout(log_controls)
        self.btn_log_up = QtWidgets.QPushButton("↑ Scroll Up")
        self.btn_log_up.clicked.connect(lambda: self.scroll_log(-8))
        self.btn_log_down = QtWidgets.QPushButton("↓ Scroll Down")
        self.btn_log_down.clicked.connect(lambda: self.scroll_log(8))
        log_controls.addWidget(QtWidgets.QLabel("Live Log/Alerts:"))
        log_controls.addWidget(self.btn_log_up)
        log_controls.addWidget(self.btn_log_down)
        log_controls.addStretch()

        self.log_console = QtWidgets.QTextEdit()
        self.log_console.setReadOnly(True)
        self.log_console.setLineWrapMode(QtWidgets.QTextEdit.NoWrap)
        left_layout.addWidget(self.log_console, stretch=2)

        # Right side: dashboard
        right_w = QtWidgets.QWidget()
        right_layout = QtWidgets.QVBoxLayout(right_w)
        main_split.addWidget(right_w)

        # Credential hits table
        right_layout.addWidget(QtWidgets.QLabel("Credential / Upload Hits (recent):"))
        self.cred_table = QtWidgets.QTableWidget(0, 6)
        self.cred_table.setHorizontalHeaderLabels(["Time", "Source", "Destination", "User", "Pass(masked)", "URL/Host"])
        self.cred_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.cred_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        right_layout.addWidget(self.cred_table, stretch=2)

        # Top talkers and charts
        right_layout.addWidget(QtWidgets.QLabel("Top Talkers:"))
        self.top_table = QtWidgets.QTableWidget(0, 2)
        self.top_table.setHorizontalHeaderLabels(["IP", "Packets"])
        self.top_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.top_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        right_layout.addWidget(self.top_table, stretch=1)

        # Charts
        charts_h = QtWidgets.QHBoxLayout()
        right_layout.addLayout(charts_h, stretch=2)

        self.figure_pie = Figure(figsize=(4,2.2), dpi=80)
        self.canvas_pie = FigureCanvas(self.figure_pie)
        charts_h.addWidget(self.canvas_pie)

        self.figure_bar = Figure(figsize=(4,2.2), dpi=80)
        self.canvas_bar = FigureCanvas(self.figure_bar)
        charts_h.addWidget(self.canvas_bar)

        # Export buttons
        export_h = QtWidgets.QHBoxLayout()
        right_layout.addLayout(export_h)
        self.btn_save_pcap = QtWidgets.QPushButton("Save PCAP")
        self.btn_save_pcap.clicked.connect(self.save_pcap)
        self.btn_save_pcap.setEnabled(False)
        self.btn_export_csv = QtWidgets.QPushButton("Export CSV")
        self.btn_export_csv.clicked.connect(self.export_csv)
        self.btn_export_csv.setEnabled(False)
        self.btn_save_report = QtWidgets.QPushButton("Save Report")
        self.btn_save_report.clicked.connect(self.save_report)
        self.btn_save_report.setEnabled(False)
        export_h.addWidget(self.btn_save_pcap)
        export_h.addWidget(self.btn_export_csv)
        export_h.addWidget(self.btn_save_report)
        export_h.addStretch()

        # set initial sizes
        main_split.setStretchFactor(0, 3)
        main_split.setStretchFactor(1, 1)

        # status bar
        self.status = self.statusBar()
        self.status.showMessage("Idle")

    # ---------------- admin label ----------------
    def _refresh_admin_label(self):
        if is_admin():
            self.admin_label.setText("Running with elevated privileges ✓")
        else:
            self.admin_label.setText("Not running as admin/root — capture may be incomplete")

    def refresh_interfaces(self):
        self.ifaces = get_readable_interfaces()
        self.iface_combo.clear()
        for label, raw, ip in self.ifaces:
            self.iface_combo.addItem(label, raw)
        self.log("Interface list refreshed")

    # ---------------- log helpers ----------------
    def log(self, msg, level="info"):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {msg}"
        self.log_console.append(line)
        # auto-scroll only if at bottom
        sb = self.log_console.verticalScrollBar()
        if sb.value() == sb.maximum() - 1 or sb.value() == sb.maximum():
            sb.setValue(sb.maximum())

        # update status bar briefly
        self.status.showMessage(msg, 5000)

    def scroll_log(self, lines):
        sb = self.log_console.verticalScrollBar()
        sb.setValue(max(0, min(sb.maximum(), sb.value() + lines)))

    # ---------------- capture control ----------------
    def start_capture(self):
        if self.capture_thread and self.capture_thread.is_alive():
            self.log("Capture already running")
            return

        # If not admin on Windows, prompt to relaunch elevated
        if os.name == "nt" and not is_admin():
            resp = QtWidgets.QMessageBox.question(self, "Elevation required?",
                "Not running as Administrator. Attempt to relaunch elevated? (UAC prompt)\n\nIf you decline, capture may be incomplete.",
                QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
            if resp == QtWidgets.QMessageBox.Yes:
                if try_elevate_windows_and_exit():
                    self.log("Relaunching elevated; exiting current process.")
                    QtWidgets.QApplication.quit()
                    sys.exit(0)
                else:
                    QtWidgets.QMessageBox.warning(self, "Elevation failed", "Could not relaunch with elevated privileges.")
        idx = self.iface_combo.currentIndex()
        if idx < 0 or idx >= len(self.ifaces):
            QtWidgets.QMessageBox.critical(self, "No interface", "Please select a network interface.")
            return
        raw_iface = self.iface_combo.currentData()
        self.capture_stop.clear()
        t = threading.Thread(target=self._capture_worker, args=(raw_iface,), daemon=True)
        t.start()
        self.capture_thread = t
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.btn_save_pcap.setEnabled(True)
        self.btn_export_csv.setEnabled(True)
        self.btn_save_report.setEnabled(True)
        self.log(f"Started capture on {self.ifaces[idx][0]}")

    def stop_capture(self):
        if not (self.capture_thread and self.capture_thread.is_alive()):
            self.log("No active capture to stop")
            return
        self.capture_stop.set()
        time.sleep(0.3)
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.log("Capture stopped")

    # ---------------- background capture ----------------
    def _capture_worker(self, iface):
        """
        Run scapy sniff in background thread. Use callback to process packets.
        """
        def pkt_callback(pkt):
            if self.capture_stop.is_set():
                return False
            
            # FIX 1: Offload packet processing to a pool for responsiveness
            self.packet_processor_pool.submit(self._process_packet, pkt)
            
            # FIX 2: Do not explicitly return True. Scapy's 'prn' function will continue
            # sniffing unless False is returned. Explicitly returning True sometimes 
            # causes "True" spam in the terminal environment.
            # Implicitly returning None (i.e., just ending the function) is safer.
            
        try:
            sniff(iface=iface, prn=pkt_callback, store=False, stop_filter=lambda p: self.capture_stop.is_set())
        except Exception as e:
            self.signals.alert.emit(f"Sniff error on {iface}: {e}")

    # ---------------- packet processing ----------------
    # This function is now run in the self.packet_processor_pool, 
    # ensuring the capture thread is free to capture the next packet.
    def _process_packet(self, pkt):
        ts = time.time()
        try:
            ip_layer = pkt[IP] if IP in pkt else None
            ethernet = pkt[Ether] if Ether in pkt else None
            src_ip = ""
            dst_ip = ""
            proto = "OTHER"
            src_port = ""
            dst_port = ""
            length = len(pkt)
            info = ""
            tags = []
            host_field = ""
            raw_text = ""

            if ip_layer:
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst

            # Determine protocol & extract payload
            if TCP in pkt:
                proto = "TCP"
                tcp = pkt[TCP]
                src_port = getattr(tcp, "sport", "")
                dst_port = getattr(tcp, "dport", "")
                # raw payload possibly in tcp payload
                if Raw in tcp:
                    raw_bytes = bytes(tcp[Raw].load)
                    raw_text = safe_decode_bytes(raw_bytes)
                    # HTTP Host extraction for host_field
                    m = re.search(r'Host:\s*([^\r\n]+)', raw_text, re.IGNORECASE)
                    if m:
                        host_field = m.group(1).strip()
                    # credential detection
                    user, pwd, best_url = parse_key_values_from_body(raw_bytes)
                    if user or pwd:
                        masked = mask_password(pwd)
                        tags.append("CRED_LEAK")
                        self.cred_hits[src_ip].append((ts, user, masked, dst_ip, best_url))
                        self.keyword_hits.append((ts, src_ip, dst_ip, user, masked, best_url))
                        # alert on bursts
                        recent = [h for h in self.cred_hits[src_ip] if ts - h[0] <= THRESHOLD_TIME_WINDOW]
                        if len(recent) >= CRED_HIT_THRESHOLD:
                            self.signals.alert.emit(f"Multiple credential leaks from {src_ip} — {len(recent)} in last {THRESHOLD_TIME_WINDOW}s")
                    # file upload detection
                    if detect_file_upload(raw_text):
                        tags.append("UPLOAD")
                        self.upload_alerts.append((ts, src_ip, dst_ip))
                        self.signals.alert.emit(f"File upload detected from {src_ip} -> {dst_ip}")
                    info = raw_text.strip().splitlines()[0][:200] if raw_text.strip() else pkt.summary()
                else:
                    info = pkt.summary()
                # SYN detection
                try:
                    flags = tcp.flags
                    syn_bit = False
                    if isinstance(flags, int):
                        syn_bit = bool(flags & 0x02)
                    else:
                        syn_bit = 'S' in str(flags)
                    if syn_bit:
                        self.syn_events.append((ts, src_ip))
                except Exception:
                    pass

            elif UDP in pkt:
                proto = "UDP"
                udp = pkt[UDP]
                src_port = getattr(udp, "sport", "")
                dst_port = getattr(udp, "dport", "")
                if Raw in udp:
                    raw_text = safe_decode_bytes(bytes(udp[Raw].load))
                    info = raw_text.strip().splitlines()[0][:200] if raw_text.strip() else pkt.summary()
                else:
                    info = pkt.summary()
                self.udp_events.append((ts, src_ip))

            elif ICMP in pkt:
                proto = "ICMP"
                info = pkt.summary()
                self.icmp_events.append((ts, src_ip))

            elif DNS in pkt:
                proto = "DNS"
                # try to store DNS answers as mapping for host resolver
                try:
                    dns = pkt[DNS]
                    # if response with answers, map each A record rdata -> rrname
                    if hasattr(dns, "an") and dns.an:
                        # scapy may return multiple > handle list or single
                        answers = dns.an
                        # answers may be DNSRR or DNSRR list — iterate generically
                        if isinstance(answers, list) or getattr(answers, "count", None):
                            rrlist = answers
                        else:
                            rrlist = [answers]
                        for rr in rrlist:
                            try:
                                rdata = getattr(rr, "rdata", None)
                                rrname = getattr(rr, "rrname", None)
                                if rrname and rdata:
                                    # normalize bytes
                                    if isinstance(rrname, bytes):
                                        rrname = rrname.decode(errors="ignore")
                                    rrname = rrname.rstrip(".")
                                    if isinstance(rdata, bytes):
                                        # sometimes rdata is bytes for IP
                                        ipaddr = safe_decode_bytes(rdata)
                                    else:
                                        ipaddr = str(rdata)
                                    if ipaddr and ipaddr.count(".") == 3:
                                        # cache mapping via resolver's cache
                                        self.host_resolver.ip_cache[ipaddr] = (rrname, time.time())
                            except Exception:
                                continue
                except Exception:
                    pass
                info = pkt.summary()

            else:
                info = pkt.summary() if hasattr(pkt, "summary") else str(pkt)[:120]

            # Update counters & packet lists
            with self.packet_lock:
                idx = len(self.packets)
                self.packets.append(pkt)
                meta = {
                    "no": idx + 1,
                    "time": datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S"),
                    "src": src_ip, "sport": str(src_port), "dst": dst_ip, "dport": str(dst_port),
                    "proto": proto, "len": length, "info": info, "tags": ",".join(tags), "host": host_field
                }
                self.packets_meta.append(meta)
                if src_ip:
                    self.src_packet_count[src_ip] += 1
                if proto:
                    self.protocol_count[proto] += 1

            # If we don't yet have a host_field, attempt async resolve (DNS cache first)
            if not host_field and dst_ip:
                cached = self.host_resolver.get_cached(dst_ip)
                if cached:
                    meta["host"] = cached
                else:
                    # submit background resolution (non-blocking)
                    self.host_resolver.submit_resolve(dst_ip)

            # emit summary to UI thread: this is for the *packet table*, must be done for every packet
            self.signals.packet_summary.emit(meta)
            
            # FIX 3: REMOVED self.signals.update_stats.emit() to prevent UI overload.
            # Stats updates (charts, top talkers, cred table) now rely only on the 1-second QTimer.

            # prune sliding windows for flood detection
            now = ts
            cutoff = now - THRESHOLD_TIME_WINDOW
            while self.syn_events and self.syn_events[0][0] < cutoff:
                self.syn_events.popleft()
            while self.udp_events and self.udp_events[0][0] < cutoff:
                self.udp_events.popleft()
            while self.icmp_events and self.icmp_events[0][0] < cutoff:
                self.icmp_events.popleft()

            # per-source flood detection (syn_count per source)
            syn_counter = Counter(s for t, s in self.syn_events)
            for s, cnt in syn_counter.items():
                if cnt >= SYN_FLOOD_THRESHOLD:
                    self.signals.alert.emit(f"SYN flood suspected from {s} — {cnt} SYNs in last {THRESHOLD_TIME_WINDOW}s")

            udp_counter = Counter(s for t, s in self.udp_events)
            for s, cnt in udp_counter.items():
                if cnt >= UDP_FLOOD_THRESHOLD:
                    self.signals.alert.emit(f"UDP flood suspected from {s} — {cnt} UDPs in last {THRESHOLD_TIME_WINDOW}s")

            icmp_counter = Counter(s for t, s in self.icmp_events)
            for s, cnt in icmp_counter.items():
                if cnt >= ICMP_FLOOD_THRESHOLD:
                    self.signals.alert.emit(f"ICMP flood suspected from {s} — {cnt} ICMPs in last {THRESHOLD_TIME_WINDOW}s")

        except Exception as e:
            # don't crash on parsing errors
            self.signals.alert.emit(f"Packet processing error: {e}")

    # ---------------- UI callbacks ----------------
    def on_packet_summary(self, meta):
        # insert row at bottom
        r = self.table.rowCount()
        self.table.insertRow(r)
        # fill columns as in header
        cols = [
            str(meta.get("no", "")),
            meta.get("time", ""),
            meta.get("src", ""),
            meta.get("sport", ""),
            meta.get("dst", ""),
            meta.get("dport", ""),
            meta.get("proto", ""),
            str(meta.get("len", "")),
            meta.get("info", "")[:300],
            meta.get("tags", ""),
            meta.get("host", "")
        ]
        for c, val in enumerate(cols):
            item = QtWidgets.QTableWidgetItem(val)
            # small aesthetics: color tags rows
            if "CRED_LEAK" in (meta.get("tags","").upper()):
                item.setBackground(QtGui.QColor("#fff2cc"))
            if "UPLOAD" in (meta.get("tags","").upper()):
                item.setBackground(QtGui.QColor("#d6f5ff"))
            self.table.setItem(r, c, item)
        # auto-scroll
        self.table.scrollToBottom()

    def on_update_stats(self):
        # This function is now ONLY called by the QTimer (if it were connected), 
        # but the connection was removed in __init__. The QTimer now calls update_charts_and_stats() directly.
        pass 

    def on_host_resolved(self, ip, hostname):
        # update all table rows where dst ip==ip and host empty
        if not ip:
            return
        # cache already stored by resolver; just update UI
        # scan visible meta list and update both packets_meta and table
        with self.packet_lock:
            changed_rows = []
            for idx, m in enumerate(self.packets_meta):
                if m.get("dst") == ip and (not m.get("host")):
                    m["host"] = hostname or ""
                    changed_rows.append(idx)
        # update table cells for changed rows
        if changed_rows:
            for r in range(self.table.rowCount()):
                dst_item = self.table.item(r, 4)
                if dst_item:
                    dst_ip = dst_item.text()
                    if dst_ip == ip:
                        self.table.setItem(r, 10, QtWidgets.QTableWidgetItem(hostname))
        # log
        if hostname:
            self.log(f"Resolved {ip} -> {hostname}")

    def on_alert(self, text):
        self.log(text)
        # popup only for critical alerts (floods / multiple creds)
        if text.startswith("SYN flood") or text.startswith("UDP flood") or text.startswith("ICMP flood") or "Multiple credential" in text:
            QtWidgets.QMessageBox.warning(self, "Alert", text)

    # ---------------- charts & stats ----------------
    def update_charts_and_stats(self):
        """
        Heavy update logic. Called by QTimer (once per second).
        """
        # pie chart
        self.figure_pie.clear()
        ax = self.figure_pie.add_subplot(111)
        labels = []
        sizes = []
        with self.packet_lock:
            for proto, cnt in self.protocol_count.items():
                labels.append(proto)
                sizes.append(cnt)
        if sizes:
            ax.pie(sizes, labels=labels, autopct="%1.1f%%")
        ax.set_title("Protocol Distribution")
        self.canvas_pie.draw()

        # top talkers
        self.figure_bar.clear()
        ax2 = self.figure_bar.add_subplot(111)
        top = self.src_packet_count.most_common(8)
        ips = [t[0] for t in top]
        counts = [t[1] for t in top]
        self.top_table.setRowCount(0)
        for ip, cnt in top:
            r = self.top_table.rowCount()
            self.top_table.insertRow(r)
            self.top_table.setItem(r, 0, QtWidgets.QTableWidgetItem(ip))
            self.top_table.setItem(r, 1, QtWidgets.QTableWidgetItem(str(cnt)))
        if counts:
            ax2.barh(range(len(counts)), counts, align="center")
            ax2.set_yticks(range(len(counts)))
            ax2.set_yticklabels(ips)
            ax2.invert_yaxis()
        ax2.set_title("Top Talkers (source IP)")
        self.canvas_bar.draw()

        # credential hits table (recent)
        self.cred_table.setRowCount(0)
        recent = sorted(self.keyword_hits, key=lambda x: x[0])[-200:]
        for ts, src, dst, user, masked, url in recent:
            r = self.cred_table.rowCount()
            self.cred_table.insertRow(r)
            self.cred_table.setItem(r, 0, QtWidgets.QTableWidgetItem(datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")))
            self.cred_table.setItem(r, 1, QtWidgets.QTableWidgetItem(src))
            self.cred_table.setItem(r, 2, QtWidgets.QTableWidgetItem(dst))
            self.cred_table.setItem(r, 3, QtWidgets.QTableWidgetItem(user))
            self.cred_table.setItem(r, 4, QtWidgets.QTableWidgetItem(masked))
            self.cred_table.setItem(r, 5, QtWidgets.QTableWidgetItem(url or ""))

        # status summary
        with self.packet_lock:
            pkt_count = len(self.packets)
        proto_summary = ", ".join([f"{k}:{v}" for k, v in list(self.protocol_count.items())[:3]])
        self.status.showMessage(f"Packets: {pkt_count} | {proto_summary}")

    # ---------------- filters ----------------
    def get_filter_settings(self):
        proto_allowed = set()
        if self.chk_tcp.isChecked(): proto_allowed.add("TCP")
        if self.chk_udp.isChecked(): proto_allowed.add("UDP")
        if self.chk_icmp.isChecked(): proto_allowed.add("ICMP")
        if self.chk_dns.isChecked(): proto_allowed.add("DNS")
        if self.chk_other.isChecked(): proto_allowed.add("OTHER")
        ip_text = self.edit_ip_filter.text().strip()
        ip_set = {x.strip() for x in ip_text.split(",") if x.strip()} if ip_text else set()
        search_text = self.edit_search.text().strip().lower()
        return proto_allowed, ip_set, search_text

    def apply_filters(self):
        proto_allowed, ip_set, search_text = self.get_filter_settings()
        with self.packet_lock:
            self.table.setRowCount(0)
            for idx, meta in enumerate(self.packets_meta):
                proto = meta.get("proto", "OTHER")
                src = meta.get("src", "")
                dst = meta.get("dst", "")
                info = (meta.get("info","") or "").lower()
                if proto not in proto_allowed:
                    continue
                if ip_set and not (src in ip_set or dst in ip_set):
                    continue
                if search_text:
                    if (search_text not in info) and (search_text not in src.lower()) and (search_text not in dst.lower()):
                        # allow regex
                        try:
                            if not re.search(search_text, info, re.IGNORECASE) and not re.search(search_text, src, re.IGNORECASE) and not re.search(search_text, dst, re.IGNORECASE):
                                continue
                        except re.error:
                            continue
                # insert
                r = self.table.rowCount()
                self.table.insertRow(r)
                values = [
                    str(meta.get("no","")),
                    meta.get("time",""),
                    meta.get("src",""),
                    meta.get("sport",""),
                    meta.get("dst",""),
                    meta.get("dport",""),
                    meta.get("proto",""),
                    str(meta.get("len","")),
                    meta.get("info","")[:300],
                    meta.get("tags",""),
                    meta.get("host","")
                ]
                for c, val in enumerate(values):
                    self.table.setItem(r, c, QtWidgets.QTableWidgetItem(val))

    # ---------------- table inspector ----------------
    def on_table_double_clicked(self, idx):
        row = idx.row()
        with self.packet_lock:
            # Need to get the actual packet index from the table's "No" column item
            try:
                # Assuming the "No" column is the first one (index 0)
                original_no_item = self.table.item(row, 0)
                if not original_no_item:
                    return
                packet_idx = int(original_no_item.text()) - 1
            except Exception:
                # Fallback to current row index as packet index
                packet_idx = row 
                
            if packet_idx < 0 or packet_idx >= len(self.packets):
                return
            
            pkt = self.packets[packet_idx]
            meta = self.packets_meta[packet_idx]
            
        dlg = QtWidgets.QDialog(self)
        dlg.setWindowTitle(f"Packet Inspector — {meta.get('time')} {meta.get('src')} -> {meta.get('dst')}")
        dlg.resize(1000, 700)
        layout = QtWidgets.QVBoxLayout(dlg)
        text = QtWidgets.QPlainTextEdit()
        text.setReadOnly(True)
        try:
            detail = pkt.show(dump=True)
        except Exception:
            detail = repr(pkt)
        detail += "\n\n--- Raw payload (decoded best-effort) ---\n"
        detail += meta.get("host","") + "\n"
        detail += (meta.get("info","")[:2000] + "\n")
        
        # This part of the metadata wasn't stored, but we leave the logic in place
        raw = meta.get("raw_text","") 
        if raw:
            detail += "\n" + raw[:10000]
        text.setPlainText(detail)
        layout.addWidget(text)
        dlg.exec_()

    # ---------------- exports ----------------
    def save_pcap(self):
        if not self.packets:
            QtWidgets.QMessageBox.information(self, "No packets", "No captured packets to save.")
            return
        fname, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save PCAP", os.getcwd(), "PCAP Files (*.pcap);;All Files (*)")
        if not fname:
            return
        try:
            with self.packet_lock:
                wrpcap(fname, self.packets)
            self.log(f"Saved {len(self.packets)} packets to {fname}")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Save error", str(e))

    def export_csv(self):
        if not self.packets_meta:
            QtWidgets.QMessageBox.information(self, "No data", "No captured packet metadata to export.")
            return
        fname, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export CSV", os.getcwd(), "CSV Files (*.csv);;All Files (*)")
        if not fname:
            return
        try:
            with open(fname, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["No","Time","Source","SrcPort","Dest","DstPort","Proto","Len","Info","Tags","Host"])
                with self.packet_lock:
                    for m in self.packets_meta:
                        writer.writerow([m.get("no",""), m.get("time",""), m.get("src",""), m.get("sport",""),
                                         m.get("dst",""), m.get("dport",""), m.get("proto",""), m.get("len",""),
                                         m.get("info",""), m.get("tags",""), m.get("host","")])
            self.log(f"Exported metadata to {fname}")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Export failed", str(e))

    def save_report(self):
        fname, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save Report", os.getcwd(), "Text Files (*.txt);;All Files (*)")
        if not fname:
            return
        try:
            with open(fname, "w", encoding="utf-8") as f:
                f.write("Pro Wireshark-lite Report\n")
                f.write("="*80 + "\n")
                f.write(f"Generated: {datetime.datetime.now().isoformat()}\n\n")
                f.write("Top Talkers:\n")
                for ip, cnt in self.src_packet_count.most_common(100):
                    f.write(f"{ip}: {cnt}\n")
                f.write("\nProtocol Distribution:\n")
                for proto, cnt in self.protocol_count.items():
                    f.write(f"{proto}: {cnt}\n")
                f.write("\nCredential / Upload hits (recent):\n")
                for ts, src, dst, u, masked, url in sorted(self.keyword_hits, key=lambda x: x[0])[-200:]:
                    f.write(f"{datetime.datetime.fromtimestamp(ts).isoformat()} | {src} -> {dst} | user={u} pass={masked} url={url}\n")
            self.log(f"Saved report to {fname}")
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Save report error", str(e))

# ---------------- Main ----------------
def main():
    app = QtWidgets.QApplication(sys.argv)

    if not is_admin():
        # show a non-blocking info - user can still continue
        dlg = QtWidgets.QMessageBox()
        dlg.setWindowTitle("Privilege Notice")
        dlg.setText("This program is not running with elevated privileges (Administrator/root).\n"
                    "Live packet capture may be incomplete. For full capture, run as Administrator/root.")
        dlg.setIcon(QtWidgets.QMessageBox.Information)
        dlg.setStandardButtons(QtWidgets.QMessageBox.Ok)
        dlg.exec_()

    win = ProWiresharkLite()
    win.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
