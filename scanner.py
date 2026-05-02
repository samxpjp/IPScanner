# scanner.py
import concurrent.futures
import ipaddress
import time
from ping_utils import ping_once
from hostname_lookup import get_hostname
from mac_lookup import get_mac_from_arp
import threading
import platform
import subprocess


from port_scan import scan_ports

class Scanner:
    def __init__(self, start_ip, end_ip, max_workers=200, update_callback=None, finished_callback=None, do_port_scan=False, ports=None):
        self.start_ip = ipaddress.IPv4Address(start_ip)
        self.end_ip = ipaddress.IPv4Address(end_ip)
        self.max_workers = max_workers
        self.update_callback = update_callback
        self.finished_callback = finished_callback
        self._stop = threading.Event()
        self.do_port_scan = do_port_scan
        self.ports = ports or [80, 443]

    def stop(self):
        self._stop.set()


    def run(self):
        ips = [str(ipaddress.IPv4Address(int(self.start_ip) + i)) for i in range(int(self.end_ip) - int(self.start_ip) + 1)]
        # Step 1: parallel ping
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ping_executor, \
             concurrent.futures.ThreadPoolExecutor(max_workers=max(10, self.max_workers//4)) as info_executor:
            info_futures = []
            future_to_ip = {ping_executor.submit(self._probe_ip, ip): ip for ip in ips}
            for fut in concurrent.futures.as_completed(future_to_ip):
                if self._stop.is_set():
                    break
                try:
                    result = fut.result()
                    if result and result.get('alive'):
                        # hostname/mac/port 查詢丟進 info_executor
                        info_futures.append(info_executor.submit(self._probe_info, result))
                except Exception:
                    pass
            # 等待所有 info 查詢完成
            for fut in concurrent.futures.as_completed(info_futures):
                pass

        if self.finished_callback:
            self.finished_callback()


    def _probe_ip(self, ip):
        if self._stop.is_set():
            return
        p = ping_once(ip, timeout=1000)
        result = {"ip": ip, "ping": p.get("rtt", "-"), "ttl": p.get("ttl", "-"), "hostname": "-", "mac": "-", "alive": p.get("alive", False)}
        if self.update_callback:
            self.update_callback(result)
        return result

    def _probe_info(self, result):
        ip = result["ip"]
        # Hostname
        try:
            hostname = get_hostname(ip)
        except Exception:
            hostname = "-"
        result["hostname"] = hostname
        # MAC
        mac = get_mac_from_arp(ip)
        result["mac"] = mac or "-"
        # Port scan (optional)
        if self.do_port_scan and self.ports:
            port_status = scan_ports(ip, self.ports)
            # 將結果合併到 result
            result["ports"] = port_status
        if self.update_callback:
            self.update_callback(result)
        return result
