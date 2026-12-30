import argparse
import sys
import urllib.request
import urllib.error
import socks
import re
from concurrent.futures import ThreadPoolExecutor

# ANSI Renk Kodları
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    RESET = '\033[0m'

# Varsayılan taranacak "Top Ports" listesi
DEFAULT_TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 
    1723, 3306, 3389, 5900, 8080, 8000, 8888, 1433, 1521, 2049, 2375, 
    2376, 3000, 5000, 5432, 6379, 8081, 8443, 9200, 9300, 11211, 27017
]

def parse_ports(port_str):
    ports = []
    for part in port_str.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return ports

def parse_nmap_output(file_path):
    """Nmap çıktısındaki proxy servislerini bulur."""
    proxies = []
    try:
        with open(file_path, 'r') as f:
            current_ip = None
            for line in f:
                # Nmap scan report for 192.168.1.10
                ip_match = re.search(r'Nmap scan report for ([\d\.]+)', line)
                if ip_match:
                    current_ip = ip_match.group(1)
                
                # 3128/tcp open  http-proxy Squid http proxy
                port_match = re.search(r'(\d+)/tcp\s+open\s+([^\s]+)', line)
                if port_match and current_ip:
                    port = port_match.group(1)
                    service = port_match.group(2).lower()
                    if 'proxy' in service:
                        proxies.append((current_ip, port))
    except FileNotFoundError:
        print(f"{Colors.RED}[-] Error: Nmap file '{file_path}' not found.{Colors.RESET}")
        sys.exit(1)
    except Exception as e:
        print(f"{Colors.RED}[-] Error reading Nmap file: {e}{Colors.RESET}")
        sys.exit(1)
    return proxies

def scan_http_port(proxy_url, target_ip, target_port, timeout, verbose=False):
    proxy_handler = urllib.request.ProxyHandler({'http': proxy_url})
    opener = urllib.request.build_opener(proxy_handler)
    url = f"http://{target_ip}:{target_port}"
    
    try:
        with opener.open(url, timeout=timeout) as response:
            return True
    except urllib.error.HTTPError as e:
        if verbose:
            print(f"  [DEBUG] Port {target_port} -> HTTP Error: {e.code}")
        if e.code in [502, 503, 504]:
            return False
        return True
    except urllib.error.URLError as e:
        if verbose:
            print(f"  [DEBUG] Port {target_port} -> URL Error: {e.reason}")
        return False
    except Exception as e:
        err_msg = str(e).lower()
        if verbose:
            print(f"  [DEBUG] Port {target_port} -> Exception: {err_msg}")
            
        if 'bad status line' in err_msg or 'remote disconnected' in err_msg or 'connection reset' in err_msg:
            return True
        return False

def scan_socks_port(proxy_type, proxy_host, proxy_port, target_ip, target_port, timeout, verbose=False):
    try:
        s = socks.socksocket()
        s.set_proxy(proxy_type, proxy_host, proxy_port)
        s.settimeout(timeout)
        s.connect((target_ip, target_port))
        s.close()
        return True
    except Exception as e:
        if verbose:
            print(f"  [DEBUG] Port {target_port} -> SOCKS Error: {str(e)}")
        return False

def run_scan(proxy_str, target_ip, proxy_type, ports, timeout, workers, verbose):
    """Belirtilen parametrelerle taramayı gerçekleştirir."""
    open_ports = []

    if proxy_type == 'http':
        proxy_url = proxy_str
        if not proxy_url.startswith('http://') and not proxy_url.startswith('https://'):
            proxy_url = 'http://' + proxy_url

        def check_and_print(port):
            if scan_http_port(proxy_url, target_ip, port, timeout, verbose):
                print(f"{Colors.GREEN}[+] {target_ip}:{port} open{Colors.RESET}")
                open_ports.append(port)
    else:
        try:
            proxy_host, proxy_port_str = proxy_str.replace('http://', '').replace('https://', '').split(':')
            proxy_port = int(proxy_port_str)
        except ValueError:
            print(f"{Colors.RED}[-] Error: Proxy format must be 'IP:PORT'.{Colors.RESET}")
            return []

        proxy_types = {'socks4': socks.SOCKS4, 'socks5': socks.SOCKS5}
        p_type = proxy_types[proxy_type]

        def check_and_print(port):
            if scan_socks_port(p_type, proxy_host, proxy_port, target_ip, port, timeout, verbose):
                print(f"{Colors.GREEN}[+] {target_ip}:{port} open{Colors.RESET}")
                open_ports.append(port)

    try:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            try:
                list(executor.map(check_and_print, ports))
            except KeyboardInterrupt:
                executor.shutdown(wait=False, cancel_futures=True)
                raise KeyboardInterrupt
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}[!] Scan aborted by user (Ctrl+C).{Colors.RESET}")
        print("Exiting...")
        sys.exit(130)

    return open_ports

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
    parser.add_argument("--timeout", type=float, default=5.0, help="Connection timeout (seconds)")
    parser.add_argument("-w", "--workers", type=int, default=30, help="Number of concurrent threads")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show debug output")

    args = parser.parse_args()

    # Tarama yapılacak portları belirle
    if args.all_ports:
        ports = list(range(1, 65536))
        port_msg = "[*] Argument: -ra (All ports 1-65535)"
    elif args.ports:
        ports = parse_ports(args.ports)
        port_msg = f"[*] Argument: -r (Specified ports: {args.ports})"
    else:
        ports = DEFAULT_TOP_PORTS
        port_msg = f"[*] No port arguments. Using default Top Ports list ({len(ports)} ports)."

    # --- Nmap Modu ---
    if args.nmap:
        print(f"{Colors.CYAN}[*] Parsing Nmap output from: {args.nmap}{Colors.RESET}")
        proxies = parse_nmap_output(args.nmap)
        
        if not proxies:
            print(f"{Colors.RED}[-] No proxy services found in the Nmap output.{Colors.RESET}")
            sys.exit(1)
            
        print(f"{Colors.GREEN}[+] Found {len(proxies)} proxy(s) in Nmap output.{Colors.RESET}")
        print(port_msg)
        
        for ip, port in proxies:
            print("-" * 60)
            print(f"{Colors.CYAN}[*] Using Proxy: {ip}:{port}  =>  Target: {ip}{Colors.RESET}")
            
            open_ports = run_scan(f"{ip}:{port}", ip, 'http', ports, args.timeout, args.workers, args.verbose)
            
            if open_ports:
                print(f"{Colors.GREEN}[+] Scan completed. Open ports: {', '.join(map(str, sorted(open_ports)))}{Colors.RESET}")
            else:
                print("[-] No open ports found or proxy cannot reach the target.")
    
    # --- Normal Mod ---
    else:
        if not args.proxy or not args.target:
            parser.error(f"{Colors.RED}the following arguments are required: -p/--proxy, -t/--target (unless --nmap is used){Colors.RESET}")
        
        print(f"[*] Proxy Type: {args.proxy_type.upper()}")
        print(f"[*] Proxy Address: {args.proxy}")
        print(f"[*] Target: {args.target}")
        print(port_msg)
        print("-" * 60)

        open_ports = run_scan(args.proxy, args.target, args.proxy_type, ports, args.timeout, args.workers, args.verbose)

        print("-" * 60)
        if open_ports:
            print(f"{Colors.GREEN}[+] Scan completed. Open ports: {', '.join(map(str, sorted(open_ports)))}{Colors.RESET}")
        else:
            print("[-] No open ports found or proxy cannot reach the target.")

if __name__ == "__main__":
    main()
