# port_scan.py
import socket

def scan_ports(ip, ports, timeout=1.0):
    """
    Scan a list of ports on the given IP. Returns a dict: {port: True/False}
    """
    results = {}
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                results[port] = True
        except Exception:
            results[port] = False
    return results
