import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

import socks

class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    RESET = '\033[0m'

DEFAULT_TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8000, 8888, 1433, 1521, 2049, 2375,
    2376, 3000, 5000, 5432, 6379, 8081, 8443, 9200, 9300, 11211, 27017,
    5985, 5986, 47001,
    49664, 49665, 49666, 49667, 49668, 49669, 49670, 49671, 49672,
]

# NOT: Pivot scanning'de concurrency overhead > kazanım (bkz. feedback).
# Default worker sayısı düşürüldü; asıl hız kontrolü artık AdaptiveRateLimiter'da.
DEFAULT_WORKERS = 1
DEFAULT_DELAY = 0.05
DEFAULT_RETRIES = 2
DEFAULT_RETRY_DELAY = 0.5
DEFAULT_HTTP_MODE = 'auto'
DEFAULT_MIN_DELAY = 0.05
DEFAULT_MAX_DELAY = 2.0

PROXY_TYPE_MAP = {
    'http': socks.HTTP,
    'socks4': socks.SOCKS4,
    'socks5': socks.SOCKS5,
}

class AdaptiveRateLimiter:
    """
    AIMD (Additive Increase / Multiplicative Decrease) mantığıyla throttle.
    - Her TIMEOUT/PROXY_ERROR -> delay *= 1.6 (proxy/network overhead sinyali)
    - Her OPEN/CLOSED/DENIED (proxy'den temiz cevap) -> delay -= 0.01 (yavaş toparlanma)
    Sabit bir delay yerine, proxy'nin o anki kapasitesine göre kendini ayarlar.
    """
    def __init__(self, base_delay, min_delay=DEFAULT_MIN_DELAY, max_delay=DEFAULT_MAX_DELAY):
        self.min_delay = max(0.0, float(min_delay))
        self.max_delay = max(self.min_delay, float(max_delay))
        self.delay = min(self.max_delay, max(self.min_delay, float(base_delay)))
        self.lock = threading.Lock()
        self.next_allowed = 0.0

    def wait(self, stop_event=None):
        with self.lock:
            d = self.delay
            now = time.monotonic()
            sleep_for = max(0.0, self.next_allowed - now)
            self.next_allowed = max(now, self.next_allowed) + d
        if sleep_for > 0:
            if stop_event is not None:
                stop_event.wait(sleep_for)
            else:
                time.sleep(sleep_for)

    def penalize(self):
        with self.lock:
            self.delay = min(self.max_delay, self.delay * 1.6)

    def reward(self):
        with self.lock:
            self.delay = max(self.min_delay, self.delay - 0.01)

    def raise_min(self, new_min):
        with self.lock:
            if new_min > self.min_delay:
                self.min_delay = new_min
                self.delay = max(self.delay, new_min)

def calibrate_proxy_latency(proxy_host, proxy_port, timeout, samples=3):
    """
    Hedefe hiç dokunmadan, sadece proxy'ye TCP connect yaparak baseline RTT ölçer.
    Bu rakam, sonraki delay/min_delay hesaplarının referans noktasıdır.
    """
    rtts = []
    for _ in range(samples):
        t0 = time.monotonic()
        try:
            s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
            s.close()
            rtts.append(time.monotonic() - t0)
        except Exception:
            continue
    if not rtts:
        return None
    return sum(rtts) / len(rtts)

def parse_ports(port_str):
    ports = []
    for part in port_str.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            start, end = map(int, part.split('-', 1))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return ports

def compress_ports(ports):
    ports = sorted(set(int(p) for p in ports))
    if not ports:
        return ""
    ranges = []
    start = prev = ports[0]
    for p in ports[1:]:
        if p == prev + 1:
            prev = p
        else:
            ranges.append(f"{start}-{prev}" if start != prev else f"{start}")
            start = prev = p
    ranges.append(f"{start}-{prev}" if start != prev else f"{start}")
    return ",".join(ranges)

def parse_proxy_address(proxy_str):
    s = proxy_str.strip()
    if '://' in s:
        s = s.split('://', 1)[1]
    s = s.split('/', 1)[0]
    if ':' not in s:
        raise ValueError("Proxy format must be 'IP:PORT' or 'http://IP:PORT'.")
    host, port_str = s.rsplit(':', 1)
    return host.strip('[]'), int(port_str)

def parse_nmap_output(file_path):
    proxies = []
    seen = set()
    try:
        with open(file_path, 'r') as f:
            current_ip = None
            for line in f:
                ip_match = re.search(r'Nmap scan report for (?:.*? \()?([\d\.]+)\)?', line)
                if ip_match:
                    current_ip = ip_match.group(1)
                port_match = re.search(r'(\d+)/tcp\s+open\s+([^\s]+)', line)
                if port_match and current_ip:
                    port = port_match.group(1)
                    service = port_match.group(2).lower()
                    if 'proxy' in service or 'socks' in service:
                        key = (current_ip, port)
                        if key not in seen:
                            seen.add(key)
                            proxies.append(key)
    except FileNotFoundError:
        print(f"{Colors.RED}[-] Error: Nmap file '{file_path}' not found.{Colors.RESET}")
        sys.exit(1)
    except Exception as e:
        print(f"{Colors.RED}[-] Error reading Nmap file: {e}{Colors.RESET}")
        sys.exit(1)
    return proxies

def parse_nmap_xml_open(xml_path):
    open_ports = []
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is not None and state.attrib.get("state") == "open":
                try:
                    open_ports.append(int(port.attrib.get("portid")))
                except (TypeError, ValueError):
                    pass
    except Exception:
        pass
    return open_ports

def _is_socks_exc(e, *names):
    for name in names:
        cls = getattr(socks, name, None)
        if cls is not None and isinstance(e, cls):
            return True
    return False

def classify_exception(e):
    msg = str(e)
    low = msg.lower()
    exc_name = type(e).__name__.lower()

    if isinstance(e, (socket.timeout, TimeoutError)) or 'timed out' in low or 'timeout' in low:
        return 'TIMEOUT', msg
    if _is_socks_exc(e, 'ProxyConnectionError'):
        return 'PROXY_ERROR', msg
    if _is_socks_exc(e, 'HTTPError') or 'httperror' in exc_name:
        if any(code in msg for code in ('400', '403', '405', '407')):
            return 'DENIED', msg
        if any(code in msg for code in ('502', '503', '504')):
            return 'TIMEOUT', msg
        return 'PROXY_ERROR', msg
    if _is_socks_exc(e, 'SOCKS5Error', 'Socks5Error', 'Socks5AuthError'):
        if ('connection refused' in low or 'not allowed' in low or 'unreachable' in low
                or 'ttl expired' in low or 'network unreachable' in low):
            return 'CLOSED', msg
        return 'PROXY_ERROR', msg
    if _is_socks_exc(e, 'SOCKS4Error', 'Socks4Error'):
        if 'rejected' in low or 'failed' in low or 'identd' in low:
            return 'CLOSED', msg
        return 'PROXY_ERROR', msg
    if _is_socks_exc(e, 'GeneralProxyError'):
        if '403' in msg or 'forbidden' in low or '407' in msg:
            return 'DENIED', msg
        if any(code in msg for code in ('502', '503', '504')):
            return 'TIMEOUT', msg
        return 'PROXY_ERROR', msg
    if isinstance(e, ConnectionRefusedError) or 'connection refused' in low:
        return 'CLOSED', msg
    if isinstance(e, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return 'CLOSED', msg
    if isinstance(e, socket.gaierror):
        return 'PROXY_ERROR', msg
    if isinstance(e, OSError):
        errno = getattr(e, 'errno', None)
        if errno == 110:
            return 'TIMEOUT', msg
        if errno == 111:
            return 'CLOSED', msg
        return 'PROXY_ERROR', msg
    return 'PROXY_ERROR', msg

def probe_via_pysocks(proxy_cfg, target_ip, target_port, timeout):
    socks_proxy_type, proxy_host, proxy_port = proxy_cfg
    s = socks.socksocket()
    try:
        s.set_proxy(socks_proxy_type, proxy_host, proxy_port)
        s.settimeout(timeout)
        s.connect((target_ip, target_port))
        return 'OPEN', 'connected'
    except Exception as e:
        return classify_exception(e)
    finally:
        try:
            s.close()
        except Exception:
            pass

def probe_http_get(proxy_host, proxy_port, target_ip, target_port, timeout):
    try:
        s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except (socket.timeout, TimeoutError):
        return 'PROXY_ERROR', 'proxy connection timed out'
    except Exception as e:
        return 'PROXY_ERROR', f'cannot reach proxy: {e}'

    s.settimeout(timeout)
    try:
        req = (
            f"GET http://{target_ip}:{target_port}/ HTTP/1.0\r\n"
            f"Host: {target_ip}:{target_port}\r\n"
            f"User-Agent: ppscan/1.0\r\n"
            f"Proxy-Connection: close\r\n"
            f"Connection: close\r\n\r\n"
        )
        s.sendall(req.encode('ascii'))
        data = b""
        while len(data) < 4096:
            chunk = s.recv(4096 - len(data))
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data:
                break

        text = data.decode('latin1', errors='ignore')
        first_line = text.split('\r\n', 1)[0]
        m = re.search(r'HTTP/\d\.\d\s+(\d{3})', first_line)
        if not m:
            return 'PROXY_ERROR', f"invalid HTTP proxy response: {first_line!r}"
        code = int(m.group(1))
        low = text.lower()

        if 'x-squid-error' in low:
            if 'err_connect_fail 111' in low or 'err_connect_fail 113' in low:
                return 'CLOSED', f"squid ERR_CONNECT_FAIL ({code})"
            if 'err_connect_fail' in low or 'err_read_timeout' in low or 'err_connect_timeout' in low:
                return 'TIMEOUT', f"squid connect/timeout error ({code})"
            if 'err_access_denied' in low or 'err_cache_access_denied' in low:
                return 'DENIED', f"squid access denied ({code})"
            if 'err_invalid_resp' in low:
                return 'OPEN', f"squid invalid HTTP response ({code})"
            return 'PROXY_ERROR', f"squid error ({code})"

        if code == 504:
            return 'TIMEOUT', f"proxy gateway timeout ({code})"
        if code in (502, 503):
            return 'CLOSED', f"proxy gateway error ({code})"
        if code in (400, 403, 405, 407):
            return 'DENIED', f"HTTP proxy policy error ({code})"
        if 100 <= code < 500:
            return 'OPEN', f"HTTP {code}"
        return 'PROXY_ERROR', f"unexpected HTTP status {code}"
    except Exception as e:
        return classify_exception(e)
    finally:
        try:
            s.close()
        except Exception:
            pass

def probe_port(proxy_cfg, target_ip, target_port, timeout, http_mode='auto'):
    socks_proxy_type, proxy_host, proxy_port = proxy_cfg
    if socks_proxy_type == socks.HTTP:
        if http_mode == 'get':
            return probe_http_get(proxy_host, proxy_port, target_ip, target_port, timeout)
        state, detail = probe_via_pysocks(proxy_cfg, target_ip, target_port, timeout)
        if state == 'DENIED' and http_mode == 'auto':
            return probe_http_get(proxy_host, proxy_port, target_ip, target_port, timeout)
        return state, detail
    return probe_via_pysocks(proxy_cfg, target_ip, target_port, timeout)

def scan_port(proxy_cfg, target_ip, target_port, timeout, retries, retry_delay,
              limiter, stop_event, http_mode):
    last_state, last_detail = 'TIMEOUT', 'no attempt'
    for attempt in range(retries + 1):
        if stop_event.is_set():
            return 'ABORTED', 'scan aborted'
        limiter.wait(stop_event)
        if stop_event.is_set():
            return 'ABORTED', 'scan aborted'
        state, detail = probe_port(proxy_cfg, target_ip, target_port, timeout, http_mode)
        last_state, last_detail = state, detail

        # Adaptive feedback: proxy/overhead sinyali varsa yavaşla, temiz cevap varsa toparlan.
        if state in ('TIMEOUT', 'PROXY_ERROR'):
            limiter.penalize()
        elif state in ('OPEN', 'CLOSED', 'DENIED'):
            limiter.reward()

        if state in ('OPEN', 'CLOSED', 'DENIED', 'ABORTED'):
            return state, detail
        if attempt < retries:
            if stop_event.wait(retry_delay * (attempt + 1)):
                return 'ABORTED', 'scan aborted'
    return last_state, last_detail

def _exec_nmap_once(target_ip, ports):
    """
    Tek bir nmap koşusu çalıştırır (doğrudan, proxy'siz) ve bulunan açık portların listesini döner.
    None dönerse: nmap hiç çalıştırılamadı (binary yok / port listesi boş).
    Boş liste []: nmap çalıştı ama hiç açık port bulamadı (gerçek olabilir).
    """
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        print(f"{Colors.YELLOW}[!] nmap not found in PATH. Install nmap to use follow-up scanning.{Colors.RESET}")
        return None
    if not ports:
        print(f"{Colors.YELLOW}[!] No ports to scan with nmap.{Colors.RESET}")
        return None
    if len(ports) > 2000:
        print(f"{Colors.YELLOW}[!] Nmap follow-up with {len(ports)} ports may be slow; consider narrowing -r.{Colors.RESET}")

    port_arg = compress_ports(ports)
    base_args = ["-Pn", "-sT", "-T3", "--max-rate", "50", "--max-retries", "2", "-p", port_arg]

    xml_fd, xml_path = tempfile.mkstemp(prefix="ppscan_nmap_", suffix=".xml")
    os.close(xml_fd)

    try:
        cmd = [nmap_bin] + base_args + ["-oX", xml_path, target_ip]
        print(f"{Colors.CYAN}[*] Running nmap follow-up (direct): {' '.join(cmd)}{Colors.RESET}")
        subprocess.run(cmd, check=False)
        return parse_nmap_xml_open(xml_path)
    finally:
        try:
            os.unlink(xml_path)
        except Exception:
            pass

def run_nmap_followup(target_ip, ports, verbose=False, ppscan_open=None):
    ppscan_set = set(int(p) for p in (ppscan_open or []))

    nmap_open = _exec_nmap_once(target_ip, ports)
    if nmap_open is None:
        return

    nmap_set = set(nmap_open)
    combined = sorted(ppscan_set | nmap_set)

    print("-" * 60)
    if combined:
        print(f"{Colors.GREEN}[+] Combined open ports (ppscan ∪ nmap): {', '.join(map(str, combined))}{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}[!] No open ports from either ppscan or nmap.{Colors.RESET}")

    only_pp = sorted(ppscan_set - nmap_set)
    only_nm = sorted(nmap_set - ppscan_set)
    if only_pp:
        print(f"{Colors.CYAN}[*] Only from ppscan (not confirmed by nmap): {', '.join(map(str, only_pp))}{Colors.RESET}")
    if only_nm:
        print(f"{Colors.CYAN}[*] Only from nmap: {', '.join(map(str, only_nm))}{Colors.RESET}")

def run_scan(proxy_str, target_ip, proxy_type, ports, timeout, workers, verbose,
             delay=DEFAULT_DELAY, retries=DEFAULT_RETRIES,
             retry_delay=DEFAULT_RETRY_DELAY, http_mode=DEFAULT_HTTP_MODE,
             show_denied=False, min_delay=DEFAULT_MIN_DELAY, max_delay=DEFAULT_MAX_DELAY,
             min_delay_user_set=False):
    try:
        proxy_host, proxy_port = parse_proxy_address(proxy_str)
    except ValueError as e:
        print(f"{Colors.RED}[-] Error: {e}{Colors.RESET}")
        return [], []

    socks_proxy_type = PROXY_TYPE_MAP[proxy_type]
    proxy_cfg = (socks_proxy_type, proxy_host, proxy_port)

    limiter = AdaptiveRateLimiter(delay, min_delay=min_delay, max_delay=max_delay)

    # Calibration: hedefe dokunmadan proxy'nin kendi baseline RTT'sini ölç.
    # Bu, min_delay'i "network/proxy gerçeğine" göre kalibre eder; sabit 0.05s varsayımına güvenmez.
    baseline_rtt = calibrate_proxy_latency(proxy_host, proxy_port, timeout)
    if baseline_rtt is not None:
        if min_delay_user_set:
            # Kullanıcı --min-delay'i elle verdi: calibration sadece bilgi amaçlı, tabanı EZMEZ.
            print(f"{Colors.CYAN}[*] Proxy baseline RTT: {baseline_rtt * 1000:.0f}ms "
                  f"(user-set min_delay={limiter.min_delay:.3f}s kept as-is; note timeouts may rise if this is too low){Colors.RESET}")
        else:
            suggested_min = baseline_rtt * 2
            limiter.raise_min(suggested_min)
            print(f"{Colors.CYAN}[*] Proxy baseline RTT: {baseline_rtt * 1000:.0f}ms -> min_delay={limiter.min_delay:.2f}s{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}[!] Could not calibrate proxy latency (proxy unreachable?). Using configured delay.{Colors.RESET}")

    stop_event = threading.Event()
    print_lock = threading.Lock()
    count_lock = threading.Lock()

    open_ports = []
    denied_ports = []
    state_counts = {'OPEN': 0, 'CLOSED': 0, 'TIMEOUT': 0, 'DENIED': 0, 'PROXY_ERROR': 0}

    def safe_print(*args, **kwargs):
        with print_lock:
            print(*args, **kwargs)

    def check_and_print(port):
        state, detail = scan_port(
            proxy_cfg, target_ip, port, timeout,
            retries, retry_delay, limiter, stop_event, http_mode
        )
        if state == 'ABORTED':
            return
        with count_lock:
            state_counts[state] = state_counts.get(state, 0) + 1
            if state == 'OPEN':
                open_ports.append(port)
            elif state == 'DENIED':
                denied_ports.append(port)

        if state == 'OPEN':
            safe_print(f"{Colors.GREEN}[+] {target_ip}:{port} open ({detail}){Colors.RESET}", flush=True)
        elif state == 'DENIED':
            if verbose or show_denied:
                safe_print(f"{Colors.YELLOW}[~] {target_ip}:{port} proxy-blocked ({detail}){Colors.RESET}", flush=True)
        elif verbose:
            color = Colors.CYAN if state == 'CLOSED' else Colors.YELLOW
            safe_print(f"  {color}[DEBUG] {target_ip}:{port} -> {state} ({detail}){Colors.RESET}", flush=True)

    try:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            try:
                list(executor.map(check_and_print, ports))
            except KeyboardInterrupt:
                stop_event.set()
                executor.shutdown(wait=False, cancel_futures=True)
                raise KeyboardInterrupt
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}[!] Scan aborted by user (Ctrl+C).{Colors.RESET}")
        print("Exiting...")
        sys.exit(130)

    if verbose:
        print(
            f"{Colors.CYAN}[*] States: {state_counts['OPEN']} open, {state_counts['DENIED']} denied, "
            f"{state_counts['CLOSED']} closed, {state_counts['TIMEOUT']} timeout/filtered, "
            f"{state_counts['PROXY_ERROR']} proxy errors. Final adaptive delay: {limiter.delay:.2f}s{Colors.RESET}"
        )
    elif state_counts['DENIED'] > 0:
        print(
            f"{Colors.YELLOW}[!] {state_counts['DENIED']} port(s) blocked by HTTP proxy policy "
            f"(Squid Safe_ports/ACL). Use -v/--show-denied to list or nmap follow-up to verify.{Colors.RESET}"
        )

    if state_counts['TIMEOUT'] > 0 or state_counts['PROXY_ERROR'] > 0:
        print(
            f"{Colors.YELLOW}[!] {state_counts['TIMEOUT']} timeout/filtered, "
            f"{state_counts['PROXY_ERROR']} proxy errors. Adaptive limiter settled at {limiter.delay:.2f}s delay; "
            f"if this stays high, the pivot itself is the bottleneck, not thread count.{Colors.RESET}"
        )

    return open_ports, denied_ports

def ask_nmap_followup(target_ip, ports, auto_mode, verbose=False, ppscan_open=None):
    if not ports:
        return
    if auto_mode == 'no':
        return
    if auto_mode == 'direct':
        run_nmap_followup(target_ip, ports, verbose, ppscan_open)
        return
    if not sys.stdin.isatty():
        return
    try:
        ans = input(
            f"{Colors.CYAN}[?] {len(ports)} port(s) total (incl. {len(ppscan_open or [])} ppscan-open). "
            f"Run nmap follow-up? [d] direct / [N] no: {Colors.RESET}"
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if ans == 'd':
        run_nmap_followup(target_ip, ports, verbose, ppscan_open)

def main():
    parser = argparse.ArgumentParser(
        description="Proxy Pivot Scanner - Port scanning through HTTP, SOCKS4 and SOCKS5 proxies.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument("--nmap", help="Parse Nmap output file and auto-scan proxies found")
    parser.add_argument("-p", "--proxy", help="Proxy address (e.g., http://192.168.1.10:3128)")
    parser.add_argument("-t", "--target", help="Target IP address")

    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument("-r", "--ports", help="Ports to scan (e.g., 80,443 or 1-1000)")
    port_group.add_argument("-ra", "--all-ports", action="store_true", help="Scan all 65535 ports")

    parser.add_argument("--proxy-type", choices=['http', 'socks4', 'socks5'], default='http', help="Proxy protocol")
    parser.add_argument("--http-mode", choices=['auto', 'connect', 'get'], default=DEFAULT_HTTP_MODE,
                        help="HTTP proxy probe mode (auto: CONNECT then GET fallback)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Connection timeout (seconds)")
    parser.add_argument("-w", "--workers", type=int, default=DEFAULT_WORKERS,
                        help="Number of concurrent threads (keep low for proxy pivots; see adaptive delay instead)")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY,
                        help="Initial throttle delay between probes in seconds (adapts automatically afterwards)")
    parser.add_argument("--min-delay", type=float, default=None,
                        help="Floor for the adaptive delay. If omitted, auto-calibrated from proxy latency; "
                             f"if set explicitly, your value is kept as-is (default when unset: {DEFAULT_MIN_DELAY}s)")
    parser.add_argument("--max-delay", type=float, default=DEFAULT_MAX_DELAY,
                        help="Ceiling for the adaptive delay")
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES,
                        help="Retries on timeout or proxy error")
    parser.add_argument("--retry-delay", type=float, default=DEFAULT_RETRY_DELAY,
                        help="Delay between retries in seconds")
    parser.add_argument("--show-denied", action="store_true",
                        help="Show individual proxy-blocked ports (noisy for Squid Safe_ports)")

    nmap_group = parser.add_mutually_exclusive_group()
    nmap_group.add_argument("--nmap-direct", action="store_true",
                            help="After scan, automatically run nmap follow-up directly (no proxy)")
    nmap_group.add_argument("--no-nmap-followup", action="store_true",
                            help="Never prompt/run nmap follow-up")

    parser.add_argument("-v", "--verbose", action="store_true", help="Show debug output")

    args = parser.parse_args()

    if args.all_ports:
        ports = list(range(1, 65536))
        port_msg = "[*] Argument: -ra (All ports 1-65535)"
    elif args.ports:
        ports = parse_ports(args.ports)
        port_msg = f"[*] Argument: -r (Specified ports: {args.ports})"
    else:
        ports = DEFAULT_TOP_PORTS
        port_msg = f"[*] No port arguments. Using default Top Ports list ({len(ports)} ports)."

    auto_mode = ('direct' if args.nmap_direct
                 else ('no' if args.no_nmap_followup else 'ask'))

    # --min-delay çözümü: kullanıcı elle verdiyse onu koru + calibration'ı bilgi moduna al;
    # vermediyse DEFAULT_MIN_DELAY tabanından başla ve calibration'ın yükseltmesine izin ver.
    min_delay_user_set = args.min_delay is not None
    effective_min_delay = args.min_delay if min_delay_user_set else DEFAULT_MIN_DELAY

    if not args.nmap and args.workers > 3:
        print(f"{Colors.YELLOW}[!] -w {args.workers}: high thread count over a single-hop pivot generates "
              f"false positives/negatives (proxy connection pool / overhead limits). "
              f"1-3 workers + adaptive delay is the safer default.{Colors.RESET}")

    if args.nmap:
        print(f"{Colors.CYAN}[*] Parsing Nmap output from: {args.nmap}{Colors.RESET}")
        proxies = parse_nmap_output(args.nmap)
        if not proxies:
            print(f"{Colors.RED}[-] No proxy services found in the Nmap output.{Colors.RESET}")
            sys.exit(1)
        print(f"{Colors.GREEN}[+] Found {len(proxies)} proxy(s) in Nmap output.{Colors.RESET}")
        print(port_msg)

        for ip, port in proxies:
            target_ip = args.target if args.target else ip
            print("-" * 60)
            print(f"{Colors.CYAN}[*] Using Proxy: {ip}:{port}  =>  Target: {target_ip}{Colors.RESET}")

            if ip == target_ip:
                print(f"{Colors.YELLOW}[!] Target IP equals proxy IP ({target_ip}). "
                      f"Scanning the proxy through itself is not a true remote pivot.{Colors.RESET}")

            open_ports, denied_ports = run_scan(
                f"{ip}:{port}", target_ip, args.proxy_type, ports,
                args.timeout, args.workers, args.verbose,
                args.delay, args.retries, args.retry_delay, args.http_mode, args.show_denied,
                min_delay=effective_min_delay, max_delay=args.max_delay,
                min_delay_user_set=min_delay_user_set
            )
            if open_ports:
                print(f"{Colors.GREEN}[+] Scan completed. Open ports: {', '.join(map(str, sorted(open_ports)))}{Colors.RESET}")
            else:
                print("[-] No open ports found or proxy cannot reach the target.")

            ask_nmap_followup(
                target_ip, ports, auto_mode, args.verbose, open_ports
            )
    else:
        if not args.proxy or not args.target:
            parser.error("the following arguments are required: -p/--proxy, -t/--target (unless --nmap is used)")

        try:
            proxy_host, proxy_port = parse_proxy_address(args.proxy)
        except ValueError:
            proxy_host, proxy_port = None, None

        print(f"[*] Proxy Type: {args.proxy_type.upper()}")
        print(f"[*] Proxy Address: {args.proxy}")
        print(f"[*] Target: {args.target}")
        print(port_msg)

        if proxy_host is not None and proxy_host == args.target:
            print(f"{Colors.YELLOW}[!] Target IP equals proxy IP ({args.target}). "
                  f"Scanning the proxy through itself is not a true remote pivot; "
                  f"Squid may treat it as a local/self connection and results can differ from a real pivot.{Colors.RESET}")

        print("-" * 60)

        open_ports, denied_ports = run_scan(
            args.proxy, args.target, args.proxy_type, ports,
            args.timeout, args.workers, args.verbose,
            args.delay, args.retries, args.retry_delay, args.http_mode, args.show_denied,
            min_delay=effective_min_delay, max_delay=args.max_delay,
            min_delay_user_set=min_delay_user_set
        )

        print("-" * 60)
        if open_ports:
            print(f"{Colors.GREEN}[+] Scan completed. Open ports: {', '.join(map(str, sorted(open_ports)))}{Colors.RESET}")
        else:
            print("[-] No open ports found or proxy cannot reach the target.")

        if proxy_host is not None:
            ask_nmap_followup(
                args.target, ports, auto_mode, args.verbose, open_ports
            )

if __name__ == "__main__":
    main()
