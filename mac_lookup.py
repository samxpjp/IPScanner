# mac_lookup.py
import subprocess
import platform
import re

def _arp_table():
    system = platform.system().lower()
    import sys
    kwargs = dict(universal_newlines=True)
    if sys.platform == 'win32':
        kwargs['creationflags'] = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    try:
        if system == "windows":
            out = subprocess.check_output(["arp", "-a"], **kwargs)
        else:
            out = subprocess.check_output(["ip", "neigh"], **kwargs)
    except Exception:
        try:
            out = subprocess.check_output(["arp", "-a"], **kwargs)
        except Exception:
            return ""
    return out

def get_mac_from_arp(ip):
    out = _arp_table()
    if not out:
        return None
    # try common patterns
    # Windows arp -a:  192.168.50.1           00-11-22-33-44-55     dynamic
    m = re.search(rf"{re.escape(ip)}\s+([0-9a-fA-F:-]+)", out)
    if m:
        mac = m.group(1).replace("-", ":").lower()
        return mac
    # linux `ip neigh` format: 192.168.50.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
    m2 = re.search(rf"{re.escape(ip)}.*lladdr\s+([0-9a-fA-F:]+)", out)
    if m2:
        return m2.group(1).lower()
    return None
