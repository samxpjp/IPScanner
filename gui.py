# gui.py
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import messagebox
from scanner import Scanner
import ipaddress
import threading

class IPScannerGUI:
    def __init__(self):
        self.root = tb.Window(themename="flatly")
        self.root.title("Angry IP Scanner - Python MVP")
        self._build_ui()
        self.scanner = None

    def _build_ui(self):
        frm = tb.Frame(self.root, padding=8)
        frm.pack(fill=BOTH, expand=True)

        row = 0
        tb.Label(frm, text="開始 IP:").grid(column=0, row=row, sticky=E, padx=(0,4), pady=2)
        self.start_ip = tb.Entry(frm, width=18)
        self.start_ip.grid(column=1, row=row, sticky=W, pady=2)
        self.start_ip.insert(0, "192.168.50.0")

        tb.Label(frm, text="結束 IP:").grid(column=2, row=row, sticky=E, padx=(10,4), pady=2)
        self.end_ip = tb.Entry(frm, width=18)
        self.end_ip.grid(column=3, row=row, sticky=W, pady=2)
        self.end_ip.insert(0, "192.168.50.255")

        tb.Label(frm, text="並發數:").grid(column=4, row=row, sticky=E, padx=(10,4), pady=2)
        self.threads_spin = tb.Spinbox(frm, from_=10, to=1000, increment=10, width=6)
        self.threads_spin.set(200)
        self.threads_spin.grid(column=5, row=row, sticky=W, pady=2)

        row += 1
        # Port scan options
        self.portscan_var = tb.BooleanVar(value=False)
        self.portscan_chk = tb.Checkbutton(frm, text="埠掃描", variable=self.portscan_var, bootstyle="round-toggle")
        self.portscan_chk.grid(column=0, row=row, sticky=E, padx=(0,4), pady=2)
        tb.Label(frm, text="埠 (逗號分隔):").grid(column=1, row=row, sticky=E, padx=(0,4), pady=2)
        self.ports_entry = tb.Entry(frm, width=18)
        self.ports_entry.grid(column=2, row=row, sticky=W, pady=2)
        self.ports_entry.insert(0, "80,443")

        self.start_btn = tb.Button(frm, text="開始", command=self.start_scan, bootstyle="success")
        self.start_btn.grid(column=4, row=row, sticky=EW, padx=(10,2), pady=2)
        self.stop_btn = tb.Button(frm, text="停止", command=self.stop_scan, state="disabled", bootstyle="secondary")
        self.stop_btn.grid(column=5, row=row, sticky=EW, pady=2)

        columns = ("ip","ping","ttl","hostname","mac","ports")
        self.tree = tb.Treeview(frm, columns=columns, show="headings")
        for c in columns:
            self.tree.heading(c, text=c.upper())
            # 初始寬度設小一點，後續自動調整
            self.tree.column(c, width=80, anchor="center", stretch=True)
        # 讓 Treeview 單獨一列，橫跨全部欄位，確保欄位連續性
        self.tree.grid(column=0, row=2, columnspan=6, sticky=NSEW, pady=(8,0), padx=(0,0))

        # 自動調整欄寬填滿視窗
        def on_resize(event):
            total_width = self.tree.winfo_width()
            col_count = len(columns)
            base = int(total_width / col_count)
            for c in columns:
                if c == "ports":
                    self.tree.column(c, width=base+60)
                elif c in ("hostname", "mac"):
                    self.tree.column(c, width=base+20)
                else:
                    self.tree.column(c, width=base-20)
        self.tree.bind('<Configure>', on_resize)
        # 條紋背景與標題美化
        # 條紋
        self.tree.tag_configure('oddrow', background='#f0f4ff')
        self.tree.tag_configure('evenrow', background='#ffffff')

        # status
        self.status_var = tb.StringVar(value="Ready")
        tb.Label(frm, textvariable=self.status_var).grid(column=0, row=3, columnspan=6, sticky=W, pady=(4,0))
        # 讓 treeview 可隨視窗縮放
        frm.rowconfigure(2, weight=1)
        for i in range(6):
            frm.columnconfigure(i, weight=1)

    def run(self):
        self.root.geometry("760x420")
        self.root.mainloop()

    def start_scan(self):
        try:
            start = ipaddress.IPv4Address(self.start_ip.get().strip())
            end = ipaddress.IPv4Address(self.end_ip.get().strip())
            if int(end) < int(start):
                messagebox.showerror("Error", "結束 IP 必須 >= 開始 IP")
                return
        except Exception as e:
            messagebox.showerror("Error", f"IP 格式錯誤: {e}")
            return

        max_workers = int(self.threads_spin.get())
        self.tree.delete(*self.tree.get_children())

        do_port_scan = self.portscan_var.get()
        ports = [int(p.strip()) for p in self.ports_entry.get().split(",") if p.strip().isdigit()]
        self.scanner = Scanner(str(start), str(end), max_workers=max_workers, update_callback=self.update_row, finished_callback=self.scan_finished, do_port_scan=do_port_scan, ports=ports)
        self.start_btn.config(state=DISABLED)
        self.stop_btn.config(state=NORMAL)
        self.status_var.set("掃描中...")
        t = threading.Thread(target=self.scanner.run, daemon=True)
        t.start()

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()
            self.status_var.set("停止中...")

    def update_row(self, result):
        # result: dict with keys ip,ping,ttl,hostname,mac,ports
        ip = result.get("ip")
        ports = result.get("ports")
        ports_str = ""
        if ports:
            ports_str = ", ".join(f"{p}:{'開' if v else '關'}" for p, v in ports.items())
        # find existing
        for iid in self.tree.get_children():
            if self.tree.set(iid, "ip") == ip:
                self.tree.item(iid, values=(ip, result.get("ping"), result.get("ttl"), result.get("hostname"), result.get("mac"), ports_str))
                return
        # insert new，條紋背景
        count = len(self.tree.get_children())
        tag = 'evenrow' if count % 2 == 0 else 'oddrow'
        self.tree.insert("", END, values=(ip, result.get("ping"), result.get("ttl"), result.get("hostname"), result.get("mac"), ports_str), tags=(tag,))

    def scan_finished(self):
        self.start_btn.config(state=NORMAL)
        self.stop_btn.config(state=DISABLED)
        self.status_var.set("掃描完成或已停止")
