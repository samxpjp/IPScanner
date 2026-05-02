# gui_qt.py
from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QLineEdit, QPushButton, QSpinBox, QCheckBox, QTableWidget, QTableWidgetItem, QHeaderView, QFrame
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
import ipaddress
from scanner import Scanner
import sys

class ScanThread(QThread):
    update_signal = pyqtSignal(dict)
    finished_signal = pyqtSignal()

    def __init__(self, start_ip, end_ip, max_workers, do_port_scan, ports):
        super().__init__()
        self.start_ip = start_ip
        self.end_ip = end_ip
        self.max_workers = max_workers
        self.do_port_scan = do_port_scan
        self.ports = ports
        self._scanner = None

    def run(self):
        try:
            self._scanner = Scanner(
                self.start_ip, self.end_ip,
                max_workers=self.max_workers,
                update_callback=self.update_signal.emit,
                finished_callback=self.finished_signal.emit,
                do_port_scan=self.do_port_scan,
                ports=self.ports
            )
            self._scanner.run()
        except Exception as e:
            import traceback
            print("[ScanThread Exception]", e)
            traceback.print_exc()

    def stop(self):
        if self._scanner:
            self._scanner.stop()

class IPScannerGUIQt(QWidget):
    def __init__(self):
        super().__init__()
        from PyQt5.QtGui import QIcon
        self.setWindowTitle("Angry IP Scanner - PyQt5")
        self.setWindowIcon(QIcon("app_icon.ico"))
        self.resize(900, 500)
        self._build_ui()
        self._auto_fill_ip_range()
        self.scan_thread = None

    def _auto_fill_ip_range(self):
        # 自動抓取本機IP與子網，填入開始/結束IP
        import socket, struct
        import ipaddress
        def get_local_ip():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(('8.8.8.8', 80))
                ip = s.getsockname()[0]
                s.close()
                return ip
            except Exception:
                return None
        def get_netmask(ip):
            import platform
            import subprocess
            if platform.system().lower() == 'windows':
                try:
                    out = subprocess.check_output(['ipconfig'], universal_newlines=True)
                    for block in out.split('\n\r'):
                        if ip in block:
                            lines = block.split('\n')
                            for l in lines:
                                if '子網路遮罩' in l or 'Subnet Mask' in l:
                                    return l.split(':')[-1].strip()
                except Exception:
                    pass
            else:
                try:
                    out = subprocess.check_output(['ifconfig'], universal_newlines=True)
                    for line in out.split('\n'):
                        if ip in line:
                            for l in line.split():
                                if l.count('.') == 3 and l != ip:
                                    return l
                except Exception:
                    pass
            return None
        ip = get_local_ip()
        netmask = None
        if ip:
            try:
                # 先用標準庫
                import psutil
                for iface, addrs in psutil.net_if_addrs().items():
                    for a in addrs:
                        if a.family == socket.AF_INET and a.address == ip:
                            netmask = a.netmask
                            break
            except Exception:
                pass
            if not netmask:
                netmask = get_netmask(ip)
        if ip and netmask:
            try:
                net = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                self.start_ip.setText(str(net.network_address))
                self.end_ip.setText(str(net.broadcast_address))
            except Exception:
                self.start_ip.setText(ip)
                self.end_ip.setText(ip)
        elif ip:
            self.start_ip.setText(ip)
            self.end_ip.setText(ip)

    def _build_ui(self):
        layout = QVBoxLayout()
        # 第一行：每個QLineEdit有自己的外框，欄位間有間距
        row1 = QHBoxLayout()
        row1.setSpacing(8)
        row1.setContentsMargins(0, 0, 0, 0)
        lbl_start = QLabel("開始 IP:")
        row1.addWidget(lbl_start)
        self.start_ip = QLineEdit("192.168.50.0")
        self.start_ip.setMinimumWidth(120)
        self.start_ip.setMaximumWidth(140)
        self.start_ip.setStyleSheet("")
        self.start_ip.returnPressed.connect(self.start_scan)
        row1.addWidget(self.start_ip)
        lbl_end = QLabel("結束 IP:")
        row1.addWidget(lbl_end)
        self.end_ip = QLineEdit("192.168.50.255")
        self.end_ip.setMinimumWidth(120)
        self.end_ip.setMaximumWidth(140)
        self.end_ip.setStyleSheet("")
        self.end_ip.returnPressed.connect(self.start_scan)
        row1.addWidget(self.end_ip)
        lbl_threads = QLabel("同時掃描數:")
        row1.addWidget(lbl_threads)
        self.threads_spin = QSpinBox()
        self.threads_spin.setRange(10, 1000)
        self.threads_spin.setValue(200)
        self.threads_spin.setMaximumWidth(60)
        row1.addWidget(self.threads_spin)
        row1.addStretch(1)
        layout.addLayout(row1)

        # 第二行改用QHBoxLayout，所有元件高度一致且水平對齊
        row2 = QHBoxLayout()
        row2.setSpacing(8)
        row2.setContentsMargins(0, 0, 0, 0)
        fixed_h = 28
        self.portscan_chk = QCheckBox("埠掃描")
        self.portscan_chk.setFixedHeight(fixed_h)
        row2.addWidget(self.portscan_chk)
        # 移除埠欄位標籤，直接接欄位
        self.ports_entry = QLineEdit("80,443")
        self.ports_entry.setMaximumWidth(130)
        self.ports_entry.setFixedHeight(fixed_h)
        self.ports_entry.returnPressed.connect(self.start_scan)
        row2.addWidget(self.ports_entry)
        self.start_btn = QPushButton("開始")
        self.start_btn.setMaximumWidth(60)
        self.start_btn.setFixedHeight(fixed_h)
        self.start_btn.clicked.connect(self.start_scan)
        row2.addWidget(self.start_btn)
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setMaximumWidth(60)
        self.stop_btn.setFixedHeight(fixed_h)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        row2.addWidget(self.stop_btn)
        # 匯出按鈕
        self.export_btn = QPushButton("匯出")
        self.export_btn.setMaximumWidth(60)
        self.export_btn.setFixedHeight(fixed_h)
        self.export_btn.clicked.connect(self.export_table)
        row2.addWidget(self.export_btn)
        row2.addStretch(1)
        layout.addLayout(row2)

        # QTableWidget寬度自動隨視窗調整，左右邊距一致
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["IP", "PING", "TTL", "HOSTNAME", "MAC", "PORTS"])
        # 預先建立紅綠圓點icon
        from PyQt5.QtGui import QPixmap, QPainter, QColor, QIcon
        def make_dot(color):
            pix = QPixmap(16, 16)
            pix.fill(Qt.transparent)
            painter = QPainter(pix)
            painter.setRenderHint(QPainter.Antialiasing)
            painter.setBrush(QColor(color))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(2, 2, 12, 12)
            painter.end()
            return QIcon(pix)
        self.icon_red = make_dot('#d32f2f')
        self.icon_green = make_dot('#388e3c')
        header = self.table.horizontalHeader()
        # 欄寬自動依內容調整
        for i in range(self.table.columnCount()):
            header.setSectionResizeMode(i, QHeaderView.ResizeToContents)
        header.setSectionsMovable(True)
        header.setSectionsClickable(True)
        header.setStretchLastSection(True)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.table.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        from PyQt5.QtWidgets import QSizePolicy
        self.table.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        # 支援IP欄位排序
        self.table.setSortingEnabled(True)
        header.sectionClicked.connect(self._on_header_clicked)
        # 將table加入layout，確保顯示
        layout.addWidget(self.table)
        # 狀態列
        self.status = QLabel("Ready")
        layout.addWidget(self.status)
        self.setLayout(layout)

    def _on_header_clicked(self, idx):
        # 只針對IP欄位(第0欄)做特殊排序
        if idx == 0:
            if not hasattr(self, '_ip_sort_asc'):
                self._ip_sort_asc = True
            else:
                self._ip_sort_asc = not self._ip_sort_asc
            # 暫存所有 row 的 QTableWidgetItem（clone 並保留 UserRole、Icon 等屬性）
            def clone_item(item):
                if not item:
                    return QTableWidgetItem("")
                new_item = QTableWidgetItem(item.text())
                new_item.setFlags(item.flags())
                new_item.setBackground(item.background())
                new_item.setForeground(item.foreground())
                new_item.setFont(item.font())
                new_item.setTextAlignment(item.textAlignment())
                new_item.setToolTip(item.toolTip())
                new_item.setStatusTip(item.statusTip())
                new_item.setWhatsThis(item.whatsThis())
                new_item.setData(Qt.UserRole, item.data(Qt.UserRole))
                new_item.setIcon(item.icon())
                return new_item

            all_rows = []
            for row in range(self.table.rowCount()):
                row_data = [clone_item(self.table.item(row, col)) for col in range(self.table.columnCount())]
                all_rows.append(row_data)
            # 依 IP 排序
            def ip_key(row_data):
                ip_text = row_data[0].text() if row_data[0] else ""
                try:
                    return int(ipaddress.IPv4Address(ip_text))
                except Exception:
                    return 0
            all_rows.sort(key=ip_key, reverse=not self._ip_sort_asc)
            # 清空表格
            self.table.setSortingEnabled(False)
            self.table.setRowCount(0)
            # 依排序結果重建 row
            for row_data in all_rows:
                row = self.table.rowCount()
                self.table.insertRow(row)
                for col in range(self.table.columnCount()):
                    item = row_data[col] if col < len(row_data) and row_data[col] else QTableWidgetItem("")
                    self.table.setItem(row, col, item)
            # 排序後不要再開啟 setSortingEnabled，避免自動字串排序覆蓋自訂排序
            # self.table.setSortingEnabled(True)
        # 其他欄位不呼叫 self.table.sortItems(idx)，避免與自訂排序衝突
    def table_key_press_event(self, event):
        from PyQt5.QtWidgets import QApplication
        if event.matches(event.StandardKey.Copy):
            selected = self.table.selectedRanges()
            if selected:
                s = ''
                for r in selected:
                    for row in range(r.topRow(), r.bottomRow()+1):
                        row_data = []
                        for col in range(r.leftColumn(), r.rightColumn()+1):
                            item = self.table.item(row, col)
                            row_data.append(item.text() if item else '')
                        s += '\t'.join(row_data) + '\n'
                QApplication.clipboard().setText(s.strip())
        else:
            super(QTableWidget, self.table).keyPressEvent(event)

    def export_table(self):
        from PyQt5.QtWidgets import QFileDialog, QMessageBox
        import csv
        path, _ = QFileDialog.getSaveFileName(self, "匯出為 CSV", "scan_result.csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                # 標題
                headers = [self.table.horizontalHeaderItem(i).text() for i in range(self.table.columnCount())]
                writer.writerow(headers)
                for row in range(self.table.rowCount()):
                    rowdata = []
                    for col in range(self.table.columnCount()):
                        item = self.table.item(row, col)
                        rowdata.append(item.text() if item else '')
                    writer.writerow(rowdata)
            QMessageBox.information(self, "匯出完成", f"已匯出: {path}")
        except Exception as e:
            QMessageBox.warning(self, "匯出失敗", str(e))



    def start_scan(self):
        try:
            start = str(ipaddress.IPv4Address(self.start_ip.text().strip()))
            end = str(ipaddress.IPv4Address(self.end_ip.text().strip()))
            if int(ipaddress.IPv4Address(end)) < int(ipaddress.IPv4Address(start)):
                self.status.setText("結束 IP 必須 >= 開始 IP")
                return
        except Exception as e:
            self.status.setText(f"IP 格式錯誤: {e}")
            return
        max_workers = self.threads_spin.value()
        do_port_scan = self.portscan_chk.isChecked()
        ports = [int(p.strip()) for p in self.ports_entry.text().split(",") if p.strip().isdigit()]
        self.table.setRowCount(0)
        # 預先插入所有 IP（紅點，其他欄位為 -）
        ip_start = int(ipaddress.IPv4Address(start))
        ip_end = int(ipaddress.IPv4Address(end))
        for ip_int in range(ip_start, ip_end + 1):
            ip_str = str(ipaddress.IPv4Address(ip_int))
            row = self.table.rowCount()
            self.table.insertRow(row)
            ip_item = QTableWidgetItem(ip_str)
            ip_item.setData(Qt.UserRole, ip_str)
            ip_item.setIcon(self.icon_red)
            self.table.setItem(row, 0, ip_item)
            for col in range(1, 6):
                self.table.setItem(row, col, QTableWidgetItem("-"))
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status.setText("掃描中...")
        import time
        self._scan_start_time = time.time()
        self.scan_thread = ScanThread(start, end, max_workers, do_port_scan, ports)
        self.scan_thread.update_signal.connect(self.update_row)
        self.scan_thread.finished_signal.connect(self.scan_finished)
        self.scan_thread.start()

    def stop_scan(self):
        if self.scan_thread:
            self.scan_thread.stop()
            self.status.setText("停止中...")

    def update_row(self, result):
        try:
            ip = result.get("ip")
            alive = result.get("alive", False)
            ports = result.get("ports")
            ports_str = ""
            if ports:
                open_ports = [str(p) for p, v in ports.items() if v]
                ports_str = ", ".join(open_ports)
            ping_val = result.get("ping", "-")
            ttl_val = result.get("ttl", "-")
            hostname = result.get("hostname", "-")
            mac = result.get("mac", "-")

            for row in range(self.table.rowCount()):
                item = self.table.item(row, 0)
                if item and item.data(Qt.UserRole) == ip:
                    # 只更新現有 item，不新建
                    item.setText(ip)
                    item.setData(Qt.UserRole, ip)
                    item.setIcon(self.icon_green if alive else self.icon_red)
                    # 其餘欄位如為 None 則補 item
                    for col, val in zip(range(1, 6), [ping_val, ttl_val, hostname, mac, ports_str]):
                        cell = self.table.item(row, col)
                        if cell is None:
                            cell = QTableWidgetItem("")
                            self.table.setItem(row, col, cell)
                        cell.setText(str(val))
                    break
        except Exception as e:
            import traceback
            print("[update_row Exception]", e)
            traceback.print_exc()

    def scan_finished(self):
        import time
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status.setText("掃描完成或已停止")
        # 統計資料
        total = self.table.rowCount()
        active = 0
        open_ports = 0
        for row in range(total):
            icon = self.table.item(row, 0).icon()
            if icon.cacheKey() == self.icon_green.cacheKey():
                active += 1
            ports_item = self.table.item(row, 5)
            ports = ports_item.text() if ports_item else ""
            if ports:
                open_ports += len([p for p in ports.split(',') if p.strip()])
        elapsed = time.time() - getattr(self, '_scan_start_time', time.time())
        from PyQt5.QtWidgets import QMessageBox
        msg = QMessageBox(self)
        msg.setWindowTitle("掃描統計")
        msg.setIconPixmap(self.icon_green.pixmap(48, 48))
        msg.setText("<b>掃描完成</b>")
        msg.setInformativeText(f"總用時: {elapsed:.2f} 秒\n主機掃描數: {total}\n活動主機數: {active}\n開放埠數: {open_ports}")
        msg.setStandardButtons(QMessageBox.Ok)
        msg.exec_()

if __name__ == "__main__":
    app = QApplication(sys.argv)
    win = IPScannerGUIQt()
    win.show()
    sys.exit(app.exec_())
