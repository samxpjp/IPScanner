# hostname_lookup.py
import socket

def get_hostname(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
    except Exception:
        name = "-"
    return name
