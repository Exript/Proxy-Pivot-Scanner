# Proxy Pivot Scanner (`ppscan`)

A fast and practical Python port scanner designed to perform port scanning through **HTTP, SOCKS4, and SOCKS5** proxies. It also supports parsing Nmap output files to automatically discover and scan proxies, with adaptive throttling, retries, and an optional direct Nmap follow-up.
---

## 📦 Installation

The recommended way to install `ppscan` is using [`pipx`](https://pypa.github.io/pipx/), which installs the tool in an isolated environment and makes the `ppscan` command globally available.

```bash
pipx install git+https://github.com/Exript/Proxy-Pivot-Scanner.git
```

If you don't have `pipx` installed:

```bash
# Debian / Ubuntu / Kali Linux
apt update && apt install pipx -y
pipx ensurepath
```

After installation, verify that the command works:

```bash
ppscan -h
```

---

## 🚀 Usage & Help Output

<img width="979" height="832" alt="resim" src="https://github.com/user-attachments/assets/03533514-7182-45ef-91c4-15e69658eade" />


```text
usage: ppscan [-h] [--nmap NMAP] [-p PROXY] [-t TARGET] [-r PORTS | -ra] [--proxy-type {http,socks4,socks5}] [--http-mode {auto,connect,get}] [--timeout TIMEOUT] [-w WORKERS]
              [--delay DELAY] [--min-delay MIN_DELAY] [--max-delay MAX_DELAY] [--retries RETRIES] [--retry-delay RETRY_DELAY] [--show-denied] [--nmap-direct | --no-nmap-followup] [-v]

Proxy Pivot Scanner - Port scanning through HTTP, SOCKS4 and SOCKS5 proxies.

options:
  -h, --help            show this help message and exit
  --nmap NMAP           Parse Nmap output file and auto-scan proxies found (default: None)
  -p, --proxy PROXY     Proxy address (e.g., http://192.168.1.10:3128) (default: None)
  -t, --target TARGET   Target IP address (default: None)
  -r, --ports PORTS     Ports to scan (e.g., 80,443 or 1-1000) (default: None)
  -ra, --all-ports      Scan all 65535 ports (default: False)
  --proxy-type {http,socks4,socks5}
                        Proxy protocol (default: http)
  --http-mode {auto,connect,get}
                        HTTP proxy probe mode (auto: CONNECT then GET fallback) (default: auto)
  --timeout TIMEOUT     Connection timeout (seconds) (default: 5.0)
  -w, --workers WORKERS
                        Number of concurrent threads (keep low for proxy pivots; see adaptive delay instead) (default: 1)
  --delay DELAY         Initial throttle delay between probes in seconds (adapts automatically afterwards) (default: 0.05)
  --min-delay MIN_DELAY
                        Floor for the adaptive delay. If omitted, auto-calibrated from proxy latency; if set explicitly, your value is kept as-is (default when unset: 0.05s) (default:
                        None)
  --max-delay MAX_DELAY
                        Ceiling for the adaptive delay (default: 2.0)
  --retries RETRIES     Retries on timeout or proxy error (default: 2)
  --retry-delay RETRY_DELAY
                        Delay between retries in seconds (default: 0.5)
  --show-denied         Show individual proxy-blocked ports (noisy for Squid Safe_ports) (default: False)
  --nmap-direct         After scan, automatically run nmap follow-up directly (no proxy) (default: False)
  --no-nmap-followup    Never prompt/run nmap follow-up (default: False)
  -v, --verbose         Show debug output (default: False)
```

### Arguments

| Argument | Description | Default |
| :--- | :--- | :--- |
| `--nmap NMAP` | Parse Nmap output file and auto-scan proxies found | `None` |
| `-p`, `--proxy PROXY` | Proxy address (e.g., `http://192.168.1.10:3128`) | `None` |
| `-t`, `--target TARGET` | Target IP address | `None` |
| `-r`, `--ports PORTS` | Ports to scan (e.g., `80,443` or `1-1000`) | `None` |
| `-ra`, `--all-ports` | Scan all 65535 ports | `False` |
| `--proxy-type` | Proxy protocol: `http`, `socks4`, `socks5` | `http` |
| `--http-mode` | HTTP proxy probe mode: `auto` (CONNECT then GET fallback), `connect`, `get` | `auto` |
| `--timeout TIMEOUT` | Connection timeout in seconds | `5.0` |
| `-w`, `--workers WORKERS` | Number of concurrent threads (keep low for proxy pivots; see adaptive delay instead) | `1` |
| `--delay DELAY` | Initial throttle delay between probes in seconds (adapts automatically afterwards) | `0.05` |
| `--min-delay MIN_DELAY` | Floor for the adaptive delay. If omitted, auto-calibrated from proxy latency; if set explicitly, your value is kept as-is | `None` (auto: `0.05s`) |
| `--max-delay MAX_DELAY` | Ceiling for the adaptive delay | `2.0` |
| `--retries RETRIES` | Retries on timeout or proxy error | `2` |
| `--retry-delay RETRY_DELAY` | Delay between retries in seconds | `0.5` |
| `--show-denied` | Show individual proxy-blocked ports (noisy for Squid Safe_ports) | `False` |
| `--nmap-direct` | After scan, automatically run nmap follow-up directly (no proxy) | `False` |
| `--no-nmap-followup` | Never prompt/run nmap follow-up | `False` |
| `-v`, `--verbose` | Show debug output | `False` |

---

## 💡 Examples

<img width="1893" height="373" alt="resim" src="https://github.com/user-attachments/assets/43b92ecc-7118-48fd-ad75-9ee10034945a" />


### Scan specific ports through an HTTP proxy

```bash
ppscan -p http://192.168.1.10:3128 -t 10.0.0.5 -r 80,443,8080
```

### Scan a port range through a SOCKS5 proxy with custom threads & timeout

```bash
ppscan -p socks5://127.0.0.1:1080 -t 192.168.1.20 -r 1-1000 --proxy-type socks5 --timeout 3 -w 50
```

### Scan all 65535 ports through a SOCKS4 proxy

```bash
ppscan -p socks4://192.168.1.10:1080 -t 10.10.10.15 -ra --proxy-type socks4
```

### Automatically parse Nmap output and scan discovered proxies

```bash
ppscan --nmap nmap_scan.xml -t 172.16.0.10 -r 22,80,443,3389 -v
```

### Tune adaptive throttling, retries, and HTTP probe mode

```bash
ppscan -p http://192.168.1.10:3128 -t 10.0.0.5 -r 1-5000 \
  --http-mode get --delay 0.1 --min-delay 0.05 --max-delay 1.5 \
  --retries 3 --retry-delay 1.0 -w 2 --show-denied -v
```

### Skip the Nmap follow-up (or force it directly without proxy)

```bash
# Never prompt / run nmap follow-up
ppscan -p http://192.168.1.10:3128 -t 10.0.0.5 -r 80,443 --no-nmap-followup

# Automatically run nmap follow-up directly (no proxy) after the scan
ppscan --nmap nmap_scan.xml -t 172.16.0.10 -r 22,80,443,3389 --nmap-direct
```

---

