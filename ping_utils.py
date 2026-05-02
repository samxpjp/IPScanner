# ping_utils.py
import subprocess
import platform
import re

def ping_once(ip, timeout=1000):
    """
    Returns dict: {'alive':bool, 'rtt': <ms or '-'>, 'ttl': <int or '-'>}
    timeout in ms
    """
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout), ip]
    else:
        # linux/mac: -c 1, -W timeout in seconds (some variants use -W in sec)
        # use timeout in seconds rounded up
        sec = max(1, int((timeout + 999) // 1000))
        cmd = ["ping", "-c", "1", "-W", str(sec), ip]

    kwargs = dict(stderr=subprocess.STDOUT, universal_newlines=True, timeout=(timeout/1000 + 2))
    import sys
    if sys.platform == 'win32':
        kwargs['creationflags'] = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    try:
        out = subprocess.check_output(cmd, **kwargs)
    except subprocess.CalledProcessError as e:
        out = e.output or ""
    except Exception:
        return {"alive": False, "rtt": "-", "ttl": "-"}

    alive = False
    rtt = "-"
    ttl = "-"

    # parse TTL (中英文/多格式)
    ttl_patterns = [
        r"[tT][tT][lL][=\s:]?(\d+)",           # TTL=64 or ttl=128
        r"TTL[=\s:]?(\d+)",                    # TTL=64
        r"生存時間[=\s:]?(\d+)",                # 中文TTL
    ]
    for pat in ttl_patterns:
        m = re.search(pat, out)
        if m:
            ttl = int(m.group(1))
            break

    # parse RTT (中英文/多格式)
    rtt_patterns = [
        r"time[=<\s]*([\d\.]+)\s*ms",        # time=1ms
        r"時間[=\s]*([\d\.]+)\s*ms",         # 中文: 時間=1ms
        r"平均[=\s]*([\d\.]+)\s*ms",         # 中文: 平均=1ms
        r"Average[=\s]*([\d\.]+)\s*ms",      # 英文: Average=1ms
    ]
    for pat in rtt_patterns:
        m2 = re.search(pat, out)
        if m2:
            try:
                rtt = float(m2.group(1))
            except:
                rtt = m2.group(1)
            break

    # 修正：只要 TTL 有值就視為 alive
    if ttl != "-":
        alive = True

    return {"alive": alive, "rtt": rtt, "ttl": ttl}
