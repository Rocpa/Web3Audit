#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           WEB3 SECURITY AUDIT TOOL v1.0                      ║
║           Web3 Network Security Auditor             ║
╚══════════════════════════════════════════════════════════════╝

AVISO LEGAL: Esta herramienta es para uso en redes propias o con
autorización explícita. El uso no autorizado puede ser ilegal.
"""

import sys
import os
import socket
import struct
import time
import json
import re
import threading
import argparse
import ipaddress
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ── Optional dependencies ──────────────────────────────────
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from scapy.all import (ARP, Ether, srp, sniff, IP, TCP, UDP, DNS, DNSQR,
                            Raw, conf as scapy_conf)
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

try:
    from mitmproxy import proxy, options
    from mitmproxy.tools.dump import DumpMaster
    HAS_MITMPROXY = True
except ImportError:
    HAS_MITMPROXY = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.text import Text
    from rich import box
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    class Console:
        def print(self, *args, **kwargs): print(*args)
        def rule(self, *args, **kwargs): print("─" * 60)
    console = Console()

# ── Constants ───────────────────────────────────────────────

# Known Web3 / RPC ports
WEB3_PORTS = {
    8545:  "Ethereum JSON-RPC (HTTP)",
    8546:  "Ethereum JSON-RPC (WebSocket)",
    8547:  "Ethereum JSON-RPC (alt)",
    30303: "Ethereum P2P (devp2p)",
    30304: "Ethereum P2P (alt)",
    4001:  "IPFS API",
    5001:  "IPFS Gateway",
    8080:  "IPFS Gateway (alt)",
    7545:  "Ganache (Truffle)",
    9545:  "Hardhat / Anvil",
    9546:  "Hardhat (WebSocket)",
    3000:  "DApp Frontend",
    3001:  "DApp Frontend (alt)",
    443:   "HTTPS / WSS",
    80:    "HTTP",
    1248:  "Geth (legacy)",
    8008:  "HTTP alt",
    26656: "Cosmos P2P",
    26657: "Cosmos RPC",
    9090:  "Cosmos gRPC",
    1317:  "Cosmos REST",
    9944:  "Polkadot/Substrate RPC",
    9933:  "Polkadot/Substrate HTTP",
    8899:  "Solana JSON-RPC",
    8900:  "Solana WebSocket",
    4040:  "Tron HTTP",
}

# OUI → Hardware wallet and crypto device vendors
HARDWARE_WALLET_OUI = {
    "E4:47:90": "Ledger SAS",
    "D4:F2:19": "Ledger SAS",
    "00:1A:7D": "Ledger SAS",
    "C4:47:33": "Trezor / SatoshiLabs",
    "00:20:91": "SatoshiLabs",
    "00:50:56": "VMware (possible VM node)",
    "00:0C:29": "VMware (possible VM node)",
    "B8:27:EB": "Raspberry Pi (possible node)",
    "DC:A6:32": "Raspberry Pi 4",
    "E4:5F:01": "Raspberry Pi",
    "3C:22:FB": "Apple (possible Keystone)",
    "00:1A:2B": "Ellipal",
    "AC:67:B2": "Coldcard / Coinkite",
}

# Known JSON-RPC method signatures
JSONRPC_METHODS = [
    "eth_getBalance", "eth_sendRawTransaction", "eth_call",
    "eth_blockNumber", "eth_gasPrice", "eth_accounts",
    "eth_sign", "personal_sign", "eth_signTransaction",
    "wallet_requestPermissions", "eth_sendTransaction",
    "net_version", "web3_clientVersion", "eth_chainId",
    "eth_getTransactionByHash", "eth_getTransactionReceipt",
]

HIGH_RISK_METHODS = {
    "eth_sendRawTransaction": "CRITICAL - Raw transaction transmitted in plaintext",
    "eth_sign":               "HIGH - Arbitrary data signing",
    "personal_sign":          "HIGH - Personal sign exposed",
    "eth_accounts":           "MEDIUM - Account exposure",
    "eth_sendTransaction":    "CRITICAL - Transaction in plaintext",
    "wallet_requestPermissions": "MEDIUM - Permission request",
}

RISK_COLORS = {
    "CRITICAL": "bold red",
    "HIGH":    "bold yellow",
    "MEDIUM":   "yellow",
    "LOW":    "green",
    "INFO":    "cyan",
    "OK":      "bold green",
}

# ── Utilities ───────────────────────────────────────────────

def color(text, level="INFO"):
    """ANSI color fallback when rich is not available."""
    codes = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM":   "\033[33m", "LOW": "\033[32m",
        "INFO":    "\033[96m", "OK":   "\033[92m",
        "RESET":   "\033[0m",
    }
    if HAS_RICH:
        return f"[{RISK_COLORS.get(level, 'white')}]{text}[/]"
    return f"{codes.get(level, '')}{text}{codes['RESET']}"

def get_local_network():
    """Detects the active local network."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        # Asumir /24
        parts = local_ip.rsplit(".", 1)
        return f"{parts[0]}.0/24", local_ip
    except Exception:
        return "192.168.1.0/24", "192.168.1.1"

def oui_lookup(mac: str) -> str:
    """Looks up vendor by MAC OUI."""
    if not mac or mac == "N/A":
        return "Unknown"
    oui = mac.upper().replace("-", ":")[:8]
    return HARDWARE_WALLET_OUI.get(oui, "Unknown")

def get_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""

# ── Module 1: ARP Scanner / Device Discovery ─────────────────────

class NetworkScanner:
    def __init__(self, network: str):
        self.network = network
        self.devices = []

    def scan_arp(self) -> list:
        """ARP scan of the local network."""
        if not HAS_SCAPY:
            return self._scan_ping_fallback()
        
        console.print(f"[cyan]→ ARP scanning network: {self.network}[/]" if HAS_RICH
                      else f"→ Scanning network: {self.network}")
        try:
            arp = ARP(pdst=self.network)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether / arp
            result = srp(packet, timeout=3, verbose=0)[0]
            
            devices = []
            for _, rcv in result:
                mac = rcv.hwsrc
                ip  = rcv.psrc
                vendor = oui_lookup(mac)
                hostname = get_hostname(ip)
                devices.append({
                    "ip": ip, "mac": mac,
                    "vendor": vendor, "hostname": hostname,
                    "services": [], "risk": "INFO", "notes": []
                })
            self.devices = devices
            return devices
        except Exception as e:
            console.print(f"[red]ARP error: {e}[/]" if HAS_RICH else f"ARP error: {e}")
            return self._scan_ping_fallback()

    def _scan_ping_fallback(self) -> list:
        """Fallback: ping sweep without scapy."""
        console.print("[yellow]→ Fallback mode: ping sweep[/]" if HAS_RICH
                      else "→ Fallback mode: ping sweep")
        devices = []
        net = ipaddress.ip_network(self.network, strict=False)
        
        def ping(ip):
            ip = str(ip)
            ret = subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            if ret.returncode == 0:
                hostname = get_hostname(ip)
                return {"ip": ip, "mac": "N/A", "vendor": "N/A",
                        "hostname": hostname, "services": [],
                        "risk": "INFO", "notes": []}
            return None

        with ThreadPoolExecutor(max_workers=50) as ex:
            futures = {ex.submit(ping, ip): ip for ip in net.hosts()}
            for f in as_completed(futures):
                r = f.result()
                if r:
                    devices.append(r)
        
        self.devices = sorted(devices, key=lambda x: socket.inet_aton(x["ip"]))
        return self.devices

# ── Module 2: Web3 Port Scanner ────────────────────────

class PortScanner:
    def __init__(self, timeout=1.0):
        self.timeout = timeout

    def scan_host(self, ip: str, ports: list = None) -> list:
        """Scans Web3 ports on a host."""
        if ports is None:
            ports = list(WEB3_PORTS.keys())
        
        open_ports = []
        
        def check_port(port):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(self.timeout)
                result = s.connect_ex((ip, port))
                s.close()
                if result == 0:
                    service = WEB3_PORTS.get(port, f"Port {port}")
                    banner = self._grab_banner(ip, port)
                    rpc_info = None
                    if port in (8545, 7545, 9545, 8899, 1248, 8008):
                        rpc_info = self._probe_jsonrpc(ip, port)
                    return {"port": port, "service": service,
                            "banner": banner, "rpc_info": rpc_info}
            except Exception:
                pass
            return None

        with ThreadPoolExecutor(max_workers=30) as ex:
            futures = [ex.submit(check_port, p) for p in ports]
            for f in as_completed(futures):
                r = f.result()
                if r:
                    open_ports.append(r)

        return sorted(open_ports, key=lambda x: x["port"])

    def _grab_banner(self, ip: str, port: int, timeout=0.5) -> str:
        try:
            s = socket.socket()
            s.settimeout(timeout)
            s.connect((ip, port))
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(256).decode(errors="ignore").split("\n")[0].strip()
            s.close()
            return banner[:80]
        except Exception:
            return ""

    def _probe_jsonrpc(self, ip: str, port: int) -> dict:
        """Attempts to identify the Ethereum client version via JSON-RPC."""
        if not HAS_REQUESTS:
            return None
        try:
            payload = {"jsonrpc": "2.0", "method": "web3_clientVersion",
                       "params": [], "id": 1}
            r = requests.post(f"http://{ip}:{port}",
                              json=payload, timeout=2)
            data = r.json()
            result = data.get("result", "")
            
            info = {"client": result, "chain_id": None, "accounts_exposed": False}
            
            # Get chain ID
            payload2 = {"jsonrpc": "2.0", "method": "eth_chainId",
                        "params": [], "id": 2}
            r2 = requests.post(f"http://{ip}:{port}",
                               json=payload2, timeout=2)
            chain = r2.json().get("result")
            if chain:
                info["chain_id"] = int(chain, 16)
            
            # Check if accounts are exposed (DANGEROUS)
            payload3 = {"jsonrpc": "2.0", "method": "eth_accounts",
                        "params": [], "id": 3}
            r3 = requests.post(f"http://{ip}:{port}",
                               json=payload3, timeout=2)
            accounts = r3.json().get("result", [])
            if accounts:
                info["accounts_exposed"] = True
                info["accounts"] = accounts
            
            return info
        except Exception:
            return None

# ── Module 3: Web3 Traffic Analyzer ───────────────────────

class TrafficAnalyzer:
    def __init__(self, interface=None, duration=30):
        self.interface = interface
        self.duration = duration
        self.findings = []
        self._stop = threading.Event()

    def start(self):
        if not HAS_SCAPY:
            console.print("[red]Scapy not available. Install with: pip install scapy[/]"
                          if HAS_RICH else "Scapy not available.")
            return []
        
        console.print(f"[cyan]→ Capturing traffic for {self.duration}s "
                      f"on {self.interface or 'default interface'}...[/]"
                      if HAS_RICH else f"→ Capturing traffic {self.duration}s...")
        
        kwargs = {"prn": self._analyze_packet, "store": False,
                  "timeout": self.duration}
        if self.interface:
            kwargs["iface"] = self.interface
        
        # BPF filter for web3/http traffic
        kwargs["filter"] = "tcp port 8545 or tcp port 8546 or tcp port 7545 or tcp port 9545 or tcp port 80 or tcp port 443"
        
        try:
            sniff(**kwargs)
        except Exception as e:
            console.print(f"[red]Capture error: {e}[/]" if HAS_RICH else f"Error: {e}")
        
        return self.findings

    def _analyze_packet(self, pkt):
        try:
            if pkt.haslayer(Raw):
                raw = pkt[Raw].load.decode(errors="ignore")
                
                # Detect JSON-RPC
                if '"jsonrpc"' in raw or '"method"' in raw:
                    self._analyze_jsonrpc(pkt, raw)
                
                # Detect raw transaction signing
                if "eth_sendRawTransaction" in raw:
                    src = pkt[IP].src if pkt.haslayer(IP) else "?"
                    dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
                    self.findings.append({
                        "type": "TX_RAW",
                        "risk": "CRITICAL",
                        "src": src, "dst": dst,
                        "detail": "Raw transaction detected in plaintext",
                        "snippet": raw[:200]
                    })
                
                # Detect MetaMask fingerprint
                if "MetaMask" in raw or "metamask" in raw.lower():
                    src = pkt[IP].src if pkt.haslayer(IP) else "?"
                    self.findings.append({
                        "type": "METAMASK",
                        "risk": "MEDIUM",
                        "src": src, "dst": "",
                        "detail": "MetaMask traffic detected",
                        "snippet": raw[:100]
                    })
                
                # Detect known wallets in User-Agent
                for wallet in ["Trust Wallet", "WalletConnect", "Coinbase Wallet",
                               "Rainbow", "Phantom", "Argent"]:
                    if wallet.lower() in raw.lower():
                        src = pkt[IP].src if pkt.haslayer(IP) else "?"
                        self.findings.append({
                            "type": "WALLET_UA",
                            "risk": "MEDIUM",
                            "src": src, "dst": "",
                            "detail": f"Wallet detected: {wallet}",
                            "snippet": ""
                        })
        except Exception:
            pass

    def _analyze_jsonrpc(self, pkt, raw: str):
        src = pkt[IP].src if pkt.haslayer(IP) else "?"
        dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
        
        try:
            # There may be multiple JSON objects in a single packet
            for match in re.finditer(r'\{[^{}]*"method"\s*:\s*"([^"]+)"[^{}]*\}', raw):
                method = match.group(1)
                risk_info = HIGH_RISK_METHODS.get(method, None)
                risk = "HIGH" if risk_info else "INFO"
                
                self.findings.append({
                    "type": "JSONRPC",
                    "risk": risk,
                    "src": src, "dst": dst,
                    "detail": f"JSON-RPC: {method}" + (f" → {risk_info}" if risk_info else ""),
                    "snippet": match.group(0)[:150]
                })
        except Exception:
            pass

# ── Module 4: Network Security Auditor ──────────────────

class NetworkAuditor:
    def __init__(self, interface=None):
        self.interface = interface
        self.findings = []

    def detect_evil_twin(self) -> list:
        """Detects possible Evil Twin / Honeypot APs by scanning for duplicate SSIDs."""
        results = []
        try:
            # Use iwlist or nmcli
            cmd = ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY", "dev", "wifi"]
            output = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if output.returncode != 0:
                cmd2 = ["iwlist", "scan"]
                output = subprocess.run(cmd2, capture_output=True, text=True, timeout=15)
                return self._parse_iwlist(output.stdout)
            
            ssid_map = {}
            for line in output.stdout.splitlines():
                parts = line.split(":")
                if len(parts) >= 3:
                    ssid = parts[0]
                    bssid = ":".join(parts[1:3]) if len(parts) > 2 else "?"
                    if ssid:
                        ssid_map.setdefault(ssid, []).append(bssid)
            
            for ssid, bssids in ssid_map.items():
                if len(bssids) > 1:
                    results.append({
                        "type": "EVIL_TWIN",
                        "risk": "HIGH",
                        "detail": f"SSID duplicado '{ssid}' en {len(bssids)} BSSIDs → possible Evil Twin",
                        "bssids": bssids
                    })
        except FileNotFoundError:
            results.append({"type": "EVIL_TWIN", "risk": "INFO",
                            "detail": "nmcli/iwlist not available. Install network-manager.",
                            "bssids": []})
        except Exception as e:
            results.append({"type": "EVIL_TWIN", "risk": "INFO",
                            "detail": f"Error scanning WiFi: {e}", "bssids": []})
        
        self.findings.extend(results)
        return results

    def _parse_iwlist(self, output: str) -> list:
        results = []
        ssids = re.findall(r'ESSID:"([^"]+)"', output)
        from collections import Counter
        for ssid, count in Counter(ssids).items():
            if count > 1:
                results.append({
                    "type": "EVIL_TWIN", "risk": "HIGH",
                    "detail": f"SSID '{ssid}' appears {count} times → possible Evil Twin",
                    "bssids": []
                })
        return results

    def check_dns_hijacking(self, targets: list = None) -> list:
        """Checks for DNS hijacking by comparing domain resolutions."""
        if targets is None:
            targets = [
                ("infura.io",         "104.16.0.0/12"),  # Cloudflare range
                ("etherscan.io",      None),
                ("metamask.io",       None),
                ("opensea.io",        None),
                ("uniswap.org",       None),
                ("binance.com",       None),
            ]
        
        results = []
        for domain, expected_range in targets:
            try:
                resolved = socket.gethostbyname(domain)
                suspicious = False
                note = f"{domain} → {resolved}"
                
                if expected_range:
                    net = ipaddress.ip_network(expected_range, strict=False)
                    if ipaddress.ip_address(resolved) not in net:
                        suspicious = True
                
                # Check if resolved IP is private (always suspicious)
                ip_obj = ipaddress.ip_address(resolved)
                if ip_obj.is_private:
                    suspicious = True
                    note += " ⚠ RESOLVES TO PRIVATE IP"
                
                results.append({
                    "domain": domain,
                    "resolved": resolved,
                    "risk": "HIGH" if suspicious else "OK",
                    "detail": note + (" → POSSIBLE DNS HIJACKING" if suspicious else "")
                })
            except socket.gaierror as e:
                results.append({
                    "domain": domain, "resolved": "FAILED",
                    "risk": "MEDIUM", "detail": f"{domain}: DNS resolution failed ({e})"
                })
        
        return results

    def check_rpc_auth(self, ip: str, port: int) -> dict:
        """Checks whether an RPC node is exposed without authentication."""
        if not HAS_REQUESTS:
            return {"auth": "unknown"}
        try:
            payload = {"jsonrpc": "2.0", "method": "eth_blockNumber",
                       "params": [], "id": 1}
            r = requests.post(f"http://{ip}:{port}", json=payload, timeout=2)
            if r.status_code == 200 and "result" in r.json():
                return {"auth": False, "risk": "CRITICAL",
                        "detail": "RPC node with NO authentication - public access"}
            elif r.status_code == 401:
                return {"auth": True, "risk": "OK",
                        "detail": "RPC node protected with authentication"}
        except Exception:
            pass
        return {"auth": "unknown", "risk": "INFO"}

# ── Module 5: SSL/HTTPS Proxy ─────────────────────────────────

class SSLProxy:
    """SSL proxy using mitmproxy to intercept HTTPS/HSTS traffic."""
    
    def __init__(self, port=8080, web3_only=True):
        self.port = port
        self.web3_only = web3_only

    def generate_ca(self):
        """Generates a self-signed CA certificate for the proxy."""
        ca_dir = os.path.expanduser("~/.web3audit/ssl")
        os.makedirs(ca_dir, exist_ok=True)
        ca_key = os.path.join(ca_dir, "ca.key")
        ca_cert = os.path.join(ca_dir, "ca.crt")
        
        if not os.path.exists(ca_cert):
            subprocess.run([
                "openssl", "req", "-new", "-newkey", "rsa:2048",
                "-days", "365", "-nodes", "-x509",
                "-subj", "/CN=Web3Audit-CA/O=Security-Audit",
                "-keyout", ca_key, "-out", ca_cert
            ], check=True, capture_output=True)
            console.print(f"[green]✓ CA generated: {ca_cert}[/]" if HAS_RICH
                          else f"CA generada: {ca_cert}")
        return ca_cert, ca_key

    def start_mitmproxy(self):
        if not HAS_MITMPROXY:
            console.print("[red]mitmproxy not installed. Ejecuta:[/]\n"
                          "  pip install mitmproxy" if HAS_RICH
                          else "mitmproxy not installed.\n  pip install mitmproxy")
            return self._start_manual_proxy()
        
        console.print(f"[cyan]→ Starting SSL proxy on port {self.port}...[/]"
                      if HAS_RICH else f"→ Proxy SSL puerto {self.port}...")
        console.print("[yellow]Configure your device to use proxy: "
                      f"<IP>:{self.port}[/]" if HAS_RICH
                      else f"Configura proxy: <IP>:{self.port}")
        
        # Web3 filtering addon
        script = self._write_addon_script()
        
        cmd = ["mitmdump", f"--listen-port", str(self.port),
               "-s", script, "--set", "ssl_insecure=true"]
        
        try:
            subprocess.run(cmd)
        except KeyboardInterrupt:
            pass

    def _start_manual_proxy(self):
        """Instrucciones para proxy manual con openssl."""
        ca_cert, ca_key = self.generate_ca()
        console.print(Panel(
            f"""[bold]Manual SSL Proxy[/bold]

1. Install mitmproxy:
   [cyan]pip install mitmproxy[/cyan]

2. Or use the built-in proxy:
   [cyan]mitmproxy --listen-port {self.port} -s {self._write_addon_script()}[/cyan]

3. Install the CA certificate on your devices:
   [cyan]{ca_cert}[/cyan]

4. Configure proxy on the device:
   IP: <esta máquina>  Puerto: {self.port}

[yellow]Note on HSTS:[/yellow] Modern browsers enforce HSTS.
To bypass, use --ignore-hosts mode or chrome --ignore-certificate-errors
""",
            title="SSL Proxy Configuration",
            border_style="cyan"
        ) if HAS_RICH else f"Install mitmproxy: pip install mitmproxy")

    def _write_addon_script(self) -> str:
        script_path = os.path.expanduser("~/.web3audit/web3_addon.py")
        os.makedirs(os.path.dirname(script_path), exist_ok=True)
        
        addon_code = '''
"""Web3Audit mitmproxy addon — Filters and analyzes Web3 traffic."""
import json, re
from mitmproxy import http, ctx

WEB3_DOMAINS = [
    "infura.io", "alchemy.com", "etherscan.io", "metamask.io",
    "opensea.io", "uniswap.org", "rpc.ankr.com", "cloudflare-eth.com",
    "mainnet.infura.io", "polygon-rpc.com", "bsc-dataseed.binance.org",
]

HIGH_RISK = ["eth_sendRawTransaction", "eth_sign", "personal_sign",
             "eth_sendTransaction", "wallet_requestPermissions"]

class Web3AuditAddon:
    def request(self, flow: http.HTTPFlow):
        host = flow.request.pretty_host
        is_web3 = any(d in host for d in WEB3_DOMAINS)
        
        content = flow.request.get_text(strict=False) or ""
        is_jsonrpc = '"jsonrpc"' in content
        
        if not (is_web3 or is_jsonrpc):
            return
        
        ctx.log.info(f"[Web3] {flow.request.method} {host}{flow.request.path}")
        
        if is_jsonrpc:
            try:
                data = json.loads(content)
                method = data.get("method", "")
                if method in HIGH_RISK:
                    ctx.log.warn(f"[HIGH RISK] {method} desde {flow.client_conn.address[0]}")
                    ctx.log.warn(f"  Payload: {content[:300]}")
            except Exception:
                pass
        
        # Add audit header
        flow.request.headers["X-Web3Audit"] = "intercepted"

    def response(self, flow: http.HTTPFlow):
        if flow.response:
            # Log responses containing exposed accounts
            content = flow.response.get_text(strict=False) or ""
            if '"accounts"' in content or "0x" in content:
                host = flow.request.pretty_host
                ctx.log.info(f"[Web3-Response] {host}: possible sensitive data")

addons = [Web3AuditAddon()]
'''
        with open(script_path, "w") as f:
            f.write(addon_code)
        return script_path

# ── Module 6: Hardware Wallet Inventory ────────────────────

class HardwareInventory:
    def __init__(self, devices: list):
        self.devices = devices

    def identify(self) -> list:
        """Identifies possible hardware wallets by MAC OUI."""
        found = []
        for dev in self.devices:
            mac = dev.get("mac", "")
            vendor = dev.get("vendor", "")
            
            if vendor and vendor != "Unknown" and vendor != "N/A":
                is_hw_wallet = any(
                    kw in vendor for kw in
                    ["Ledger", "Trezor", "SatoshiLabs", "Coinkite", "Ellipal"]
                )
                if is_hw_wallet:
                    found.append({
                        "ip": dev["ip"], "mac": mac,
                        "vendor": vendor,
                        "type": "HARDWARE_WALLET",
                        "risk": "INFO",
                        "detail": f"Hardware wallet detected: {vendor}"
                    })
                elif any(kw in vendor for kw in ["Raspberry Pi", "VMware"]):
                    found.append({
                        "ip": dev["ip"], "mac": mac,
                        "vendor": vendor,
                        "type": "POSSIBLE_NODE",
                        "risk": "MEDIUM",
                        "detail": f"Possible crypto node: {vendor}"
                    })
        return found

# ── Output / Reports ─────────────────────────────────────────

def print_banner():
    if HAS_RICH:
        console.print(Panel.fit(
            "[bold cyan]WEB3 SECURITY AUDIT TOOL v1.0[/bold cyan]\n"
            "[dim]Web3 network security auditing tool[/dim]\n"
            "[yellow]⚠  For authorized use only — run only on networks you own or have permission to audit[/yellow]",
            border_style="cyan"
        ))
    else:
        print("=" * 60)
        print("  WEB3 SECURITY AUDIT TOOL v1.0")
        print("  ⚠  For authorized use only — run only on networks you own or have permission to audit")
        print("=" * 60)

def print_devices_table(devices: list, port_results: dict = None,
                        hw_inventory: list = None):
    """Main results table."""
    if not HAS_RICH:
        _print_plain_table(devices, port_results)
        return

    table = Table(
        title="📡 Web3 Network Inventory",
        box=box.ROUNDED,
        border_style="cyan",
        show_header=True,
        header_style="bold cyan"
    )
    table.add_column("Local IP",       style="white",      min_width=15)
    table.add_column("MAC / Vendor",   style="dim white",  min_width=25)
    table.add_column("Hostname",       style="dim",        min_width=20)
    table.add_column("Detected Service", style="yellow", min_width=30)
    table.add_column("Risk / Status", style="bold",      min_width=20)

    hw_ips = {h["ip"] for h in (hw_inventory or [])}

    for dev in devices:
        ip = dev["ip"]
        mac_vendor = f"{dev['mac']}\n[dim]{dev['vendor']}[/dim]"
        hostname = dev.get("hostname", "")[:30]
        
        services = []
        risk_level = "INFO"
        risk_notes = []

        # Puertos abiertos
        if port_results and ip in port_results:
            for p in port_results[ip]:
                svc = f":{p['port']} {p['service']}"
                services.append(svc)
                rpc = p.get("rpc_info")
                if rpc:
                    if rpc.get("accounts_exposed"):
                        risk_level = "CRITICAL"
                        risk_notes.append("⛔ Accounts exposed")
                    else:
                        risk_level = "HIGH"
                    chain = rpc.get("chain_id")
                    if chain:
                        risk_notes.append(f"Chain: {chain}")
                    client = rpc.get("client", "")[:30]
                    if client:
                        risk_notes.append(client)

        # Hardware wallet
        if ip in hw_ips:
            hw = next(h for h in hw_inventory if h["ip"] == ip)
            services.append(f"🔑 {hw['vendor']}")
            risk_notes.append(hw["detail"])

        service_str = "\n".join(services) if services else "[dim]—[/dim]"
        
        risk_color = RISK_COLORS.get(risk_level, "white")
        risk_str = f"[{risk_color}]{risk_level}[/]"
        if risk_notes:
            risk_str += "\n[dim]" + "\n".join(risk_notes[:3]) + "[/dim]"

        table.add_row(ip, mac_vendor, hostname, service_str, risk_str)

    console.print(table)

def _print_plain_table(devices, port_results):
    print(f"\n{'Local IP':<16} {'MAC':<18} {'Vendor':<20} {'Servicios':<30} {'Riesgo'}")
    print("-" * 100)
    for dev in devices:
        ip = dev["ip"]
        services = []
        risk = "INFO"
        if port_results and ip in port_results:
            for p in port_results[ip]:
                services.append(f":{p['port']}")
                if p.get("rpc_info"):
                    risk = "HIGH"
        print(f"{ip:<16} {dev['mac']:<18} {dev['vendor']:<20} "
              f"{','.join(services):<30} {risk}")

def print_traffic_findings(findings: list):
    if not findings:
        return
    if HAS_RICH:
        table = Table(title="🔍 Web3 Traffic Analysis",
                      box=box.ROUNDED, border_style="yellow")
        table.add_column("Tipo",    style="cyan",   min_width=15)
        table.add_column("Source", style="white",   min_width=15)
        table.add_column("Risk", style="bold",    min_width=12)
        table.add_column("Detail", style="yellow", min_width=40)
        
        for f in findings:
            risk_color = RISK_COLORS.get(f["risk"], "white")
            table.add_row(
                f["type"], f.get("src", ""),
                f"[{risk_color}]{f['risk']}[/]",
                f["detail"][:80]
            )
        console.print(table)
    else:
        print("\n--- Web3 Traffic ---")
        for f in findings:
            print(f"[{f['risk']}] {f['type']} {f.get('src','')}: {f['detail']}")

def print_dns_results(dns_results: list):
    if HAS_RICH:
        table = Table(title="🌐 DNS Hijacking Check",
                      box=box.ROUNDED, border_style="green")
        table.add_column("Dominio",   min_width=25)
        table.add_column("Resolved IP", min_width=15)
        table.add_column("Status",    min_width=15)
        
        for r in dns_results:
            color_val = RISK_COLORS.get(r["risk"], "white")
            table.add_row(
                r["domain"], r["resolved"],
                f"[{color_val}]{r['risk']} - {r.get('detail','')[:40]}[/]"
            )
        console.print(table)
    else:
        print("\n--- DNS Check ---")
        for r in dns_results:
            print(f"[{r['risk']}] {r['domain']} → {r['resolved']}")

def save_report(data: dict, filename: str = None):
    """Saves JSON report to disk."""
    if filename is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"web3audit_{ts}.json"
    with open(filename, "w") as f:
        json.dump(data, f, indent=2, default=str)
    console.print(f"[green]✓ Report saved: {filename}[/]" if HAS_RICH
                  else f"Report: {filename}")
    return filename

# ── Main CLI ─────────────────────────────────────────────

def check_dependencies():
    missing = []
    if not HAS_SCAPY:
        missing.append("scapy")
    if not HAS_REQUESTS:
        missing.append("requests")
    if not HAS_RICH:
        missing.append("rich")
    if not HAS_MITMPROXY:
        missing.append("mitmproxy (optional, for SSL proxy)")
    
    if missing:
        if HAS_RICH:
            console.print(Panel(
                "[yellow]Missing dependencies:[/yellow]\n" +
                "\n".join(f"  • [cyan]{m}[/cyan]" for m in missing) +
                "\n\n[dim]Install with:[/dim]\n"
                "[cyan]  pip install " + " ".join(
                    m for m in missing if "opcional" not in m
                ) + "[/cyan]",
                title="⚠ Dependencies",
                border_style="yellow"
            ))
        else:
            print(f"Install dependencies: pip install {' '.join(missing)}")

def main():
    parser = argparse.ArgumentParser(
        description="Web3 Security Audit Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 web3audit.py --scan                    # Full network scan
  python3 web3audit.py --scan --network 10.0.0.0/24
  python3 web3audit.py --traffic --duration 60   # Capture 60 seconds
  python3 web3audit.py --dns                     # DNS check only
  python3 web3audit.py --proxy --port 8080       # SSL proxy
  python3 web3audit.py --full                    # All modules
        """
    )
    
    parser.add_argument("--scan",       action="store_true",
                        help="ARP scan + Web3 port detection")
    parser.add_argument("--traffic",    action="store_true",
                        help="Real-time traffic analysis")
    parser.add_argument("--dns",        action="store_true",
                        help="DNS hijacking check")
    parser.add_argument("--evil-twin",  action="store_true",
                        help="Evil Twin / Honeypot AP detection")
    parser.add_argument("--proxy",      action="store_true",
                        help="Start SSL/HTTPS interception proxy")
    parser.add_argument("--full",       action="store_true",
                        help="Run all modules")
    parser.add_argument("--network",    default=None,
                        help="Network to scan (ej: 192.168.1.0/24)")
    parser.add_argument("--interface",  default=None,
                        help="Network interface (ej: eth0, wlan0)")
    parser.add_argument("--duration",   type=int, default=30,
                        help="Traffic capture duration in seconds")
    parser.add_argument("--port",       type=int, default=8080,
                        help="SSL proxy port")
    parser.add_argument("--output",     default=None,
                        help="JSON output file")
    parser.add_argument("--deps",       action="store_true",
                        help="Check dependencies")
    
    args = parser.parse_args()
    
    print_banner()
    
    if args.deps or len(sys.argv) == 1:
        check_dependencies()
        if len(sys.argv) == 1:
            parser.print_help()
            return
    
    # Detect network
    network, local_ip = get_local_network()
    if args.network:
        network = args.network
    
    console.print(f"\n[dim]Network: {network} | Local IP: {local_ip} | "
                  f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]\n"
                  if HAS_RICH else f"Network: {network} | IP: {local_ip}")
    
    report = {
        "timestamp": datetime.now().isoformat(),
        "network": network, "local_ip": local_ip,
        "devices": [], "port_scan": {},
        "traffic": [], "dns": [], "evil_twin": [],
        "hw_inventory": []
    }
    
    # ── Escaneo de red ──────────────────────────────────────
    if args.scan or args.full:
        console.print("[bold cyan]═══ MODULE 1: Network Discovery ═══[/]"
                      if HAS_RICH else "\n=== MODULE 1: Network ===")
        
        scanner = NetworkScanner(network)
        
        if HAS_RICH:
            with Progress(
                SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                transient=True
            ) as progress:
                task = progress.add_task("Scanning hosts...", total=None)
                devices = scanner.scan_arp()
        else:
            devices = scanner.scan_arp()
        
        console.print(f"[green]✓ {len(devices)} host(s) found[/]" if HAS_RICH
                      else f"✓ {len(devices)} hosts")
        
        # Escaneo de puertos
        console.print("\n[bold cyan]═══ MODULE 2: RPC Node Detection ═══[/]"
                      if HAS_RICH else "\n=== MODULE 2: Ports ===")
        
        port_scanner = PortScanner(timeout=1.0)
        port_results = {}
        auditor = NetworkAuditor(args.interface)
        
        for dev in devices:
            ip = dev["ip"]
            console.print(f"  → Scanning {ip}..." if HAS_RICH
                          else f"  Escaneando {ip}...")
            open_ports = port_scanner.scan_host(ip)
            if open_ports:
                port_results[ip] = open_ports
                # Check auth on RPC nodes
                for p in open_ports:
                    if p.get("rpc_info"):
                        auth_check = auditor.check_rpc_auth(ip, p["port"])
                        p["auth_check"] = auth_check
        
        # Hardware inventory
        hw_inv = HardwareInventory(devices).identify()
        
        print_devices_table(devices, port_results, hw_inv)
        
        report["devices"]     = devices
        report["port_scan"]   = port_results
        report["hw_inventory"] = hw_inv
    
    # ── Tráfico ─────────────────────────────────────────────
    if args.traffic or args.full:
        console.print("\n[bold cyan]═══ MODULE 3: Traffic Analysis ═══[/]"
                      if HAS_RICH else "\n=== MODULE 3: Traffic ===")
        analyzer = TrafficAnalyzer(args.interface, args.duration)
        findings = analyzer.start()
        print_traffic_findings(findings)
        report["traffic"] = findings
    
    # ── DNS ─────────────────────────────────────────────────
    if args.dns or args.full:
        console.print("\n[bold cyan]═══ MODULE 4: DNS Audit ═══[/]"
                      if HAS_RICH else "\n=== MODULE 4: DNS ===")
        auditor = NetworkAuditor(args.interface)
        dns_results = auditor.check_dns_hijacking()
        print_dns_results(dns_results)
        report["dns"] = dns_results
    
    # ── Evil Twin ───────────────────────────────────────────
    if args.evil_twin or args.full:
        console.print("\n[bold cyan]═══ MODULE 5: Evil Twin Detection ═══[/]"
                      if HAS_RICH else "\n=== MODULE 5: Evil Twin ===")
        auditor = NetworkAuditor(args.interface)
        et_results = auditor.detect_evil_twin()
        if et_results:
            for r in et_results:
                risk_c = RISK_COLORS.get(r["risk"], "white")
                console.print(f"  [{risk_c}][{r['risk']}][/] {r['detail']}"
                               if HAS_RICH else f"[{r['risk']}] {r['detail']}")
        else:
            console.print("  [green]✓ No duplicate SSIDs detected[/]"
                          if HAS_RICH else "  ✓ OK")
        report["evil_twin"] = et_results
    
    # ── Proxy SSL ───────────────────────────────────────────
    if args.proxy:
        console.print("\n[bold cyan]═══ MODULE 6: SSL/HTTPS Proxy ═══[/]"
                      if HAS_RICH else "\n=== MODULE 6: SSL Proxy ===")
        proxy_svc = SSLProxy(port=args.port)
        proxy_svc.start_mitmproxy()
        return  # Proxy blocks until interrupted
    
    # ── Save report ─────────────────────────────────────
    if any([args.scan, args.traffic, args.dns, args.evil_twin, args.full]):
        filename = save_report(report, args.output)
        
        # Final summary
        total_devices = len(report.get("devices", []))
        total_open    = sum(len(v) for v in report.get("port_scan", {}).values())
        critical = sum(1 for f in report.get("traffic", []) if f.get("risk") == "CRITICAL")
        dns_issues = sum(1 for d in report.get("dns", []) if d.get("risk") == "HIGH")
        
        if HAS_RICH:
            console.print(Panel(
                f"[bold]Audit Summary[/bold]\n\n"
                f"  Hosts discovered:   [cyan]{total_devices}[/cyan]\n"
                f"  Web3 services open:  [yellow]{total_open}[/yellow]\n"
                f"  Critical alerts:     [red]{critical}[/red]\n"
                f"  DNS issues:        {'[red]' if dns_issues else '[green]'}{dns_issues}[/]\n"
                f"  Hardware wallets:     [cyan]{len(report.get('hw_inventory',[]))}[/cyan]",
                border_style="cyan", title="✅ Audit Complete"
            ))
        else:
            print(f"\nSummary: {total_devices} hosts, {total_open} servicios, "
                  f"{critical} critical, {dns_issues} DNS issues")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("⚠  Some features require root (ARP scan, traffic capture)")
        print("   Run with: sudo python3 web3audit.py [options]\n")
    main()
