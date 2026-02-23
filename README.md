# web3audit 🔐

> **A security auditing tool for Web3 networks** — detects exposed RPC nodes, analyzes JSON-RPC traffic, identifies DNS hijacking, intercepts SSL/HTTPS, and inventories hardware wallets on the local network.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

> ⚠️ **Legal notice:** This tool is intended for use on networks you own or have explicit written authorization to audit. Unauthorized use may be illegal. The authors assume no liability for misuse.

---

## Overview

web3audit is a Python-based security auditing tool designed for networks running Web3 infrastructure — Ethereum nodes, IPFS daemons, DApp frontends, hardware wallets, and more. It combines ARP scanning, port probing, traffic analysis, DNS verification, and SSL interception into a single auditing workflow with JSON report output.

It includes a fully automated **isolated lab environment** built on VirtualBox that simulates real-world attack scenarios for testing and learning purposes.

---

## Features

| Module | Description |
|--------|-------------|
| **ARP Scanner** | Discovers all hosts on the network, resolves hostnames, performs OUI lookup |
| **RPC Node Detection** | Scans 26 known Web3 ports, probes JSON-RPC endpoints, flags unauthenticated nodes as CRITICAL |
| **Traffic Analysis** | Captures and classifies JSON-RPC traffic, fingerprints wallets (MetaMask, WalletConnect, Trust Wallet...) |
| **DNS Hijacking Detection** | Resolves critical Web3 domains and alerts on private IP responses |
| **Evil Twin Detection** | Scans for duplicate SSIDs that could indicate rogue access points |
| **SSL Proxy** | mitmproxy integration with auto-generated CA for HTTPS/WSS interception |
| **Hardware Wallet Inventory** | Identifies Ledger, Trezor, Coldcard, Ellipal and Raspberry Pi nodes by MAC OUI |

### Risk levels

- 🔴 **CRITICAL** — Unauthenticated RPC node, raw transaction in plaintext
- 🟡 **HIGH** — `eth_sign`, `personal_sign`, DNS hijacking detected
- 🟡 **MEDIUM** — `eth_accounts` exposed, MetaMask traffic detected
- 🟢 **LOW / INFO** — Informational findings

---

## Requirements

- Python 3.8+
- Linux (Kali or Ubuntu recommended)
- Root/sudo for ARP scanning and traffic capture

### Python dependencies

```bash
pip install scapy requests rich mitmproxy
```

| Package | Required for |
|---------|-------------|
| `scapy` | ARP scan, traffic capture |
| `requests` | JSON-RPC probing |
| `rich` | Terminal UI (tables, colors) — optional, falls back to plain text |
| `mitmproxy` | SSL proxy module — optional |

---

## Installation

```bash
git clone https://github.com/Rocpa/web3audit.git
cd web3audit

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install scapy requests rich mitmproxy

# Verify
sudo python3 web3audit.py --deps
```

---

## Usage

```
sudo python3 web3audit.py [OPTIONS]

Options:
  --scan            ARP discovery + Web3 port scan
  --traffic         Capture and analyze JSON-RPC traffic
  --dns             Check Web3 domains for DNS hijacking
  --evil-twin       Detect duplicate SSIDs (requires wireless interface)
  --proxy           Start SSL/HTTPS interception proxy
  --full            Run all modules except proxy

  --network CIDR    Target network (default: auto-detect, e.g. 192.168.1.0/24)
  --interface IFACE Network interface (e.g. eth0, wlan0)
  --duration N      Traffic capture duration in seconds (default: 30)
  --port N          SSL proxy listening port (default: 8080)
  --output FILE     Save report to JSON file
  --deps            Check installed dependencies
```

### Examples

```bash
# Full audit of local network
sudo python3 web3audit.py --full --network 10.0.0.0/24 --output report.json

# ARP scan + RPC port detection only
sudo python3 web3audit.py --scan --network 192.168.1.0/24

# Capture traffic for 2 minutes on a specific interface
sudo python3 web3audit.py --traffic --interface eth0 --duration 120

# Check DNS hijacking
sudo python3 web3audit.py --dns

# Start SSL proxy on port 8080
sudo python3 web3audit.py --proxy --port 8080
```

### Sample output (scan)

```
═══ MODULE 1: Network Discovery ═══
✓ 5 host(s) found

═══ MODULE 2: RPC Node Detection ═══
  → Scanning 10.10.10.105...
  [CRITICAL] Unauthenticated RPC node - public access
             eth_accounts exposed: 10 accounts
             Client: Ganache/v7.9.2

  → Scanning 10.10.10.106...
  [CRITICAL] Unauthenticated RPC node - public access
             eth_accounts exposed: 3 accounts
             IPFS API open on :5001

═══ Hardware Wallet Inventory ═══
  10.10.10.107  e4:47:90:2d:e0:b5  Ledger SAS  HARDWARE_WALLET
```

---

## Report format

All results are saved as structured JSON:

```json
{
  "timestamp": "2026-02-23T15:00:09.816542",
  "network": "10.10.10.0/24",
  "devices": [...],
  "port_scan": {
    "10.10.10.105": [
      {
        "port": 8545,
        "service": "Ethereum JSON-RPC (HTTP)",
        "rpc_info": {
          "client": "Ganache/v7.9.2",
          "chain_id": 1337,
          "accounts_exposed": true,
          "accounts": ["0xf39Fd6..."]
        },
        "auth_check": {
          "risk": "CRITICAL",
          "detail": "RPC node with no authentication - public access"
        }
      }
    ]
  },
  "traffic": [...],
  "dns": [...],
  "hw_inventory": [...]
}
```

---

## Lab Environment

The repository includes a complete **isolated VirtualBox lab** that simulates real Web3 attack scenarios. No external network required.

### Architecture

```
HOST MACHINE
└── Host-Only Network: 10.10.10.0/24
    ├── VM-ATTACKER     10.10.10.10   Kali Linux   Runs web3audit
    ├── VM-VICTIM       10.10.10.105  Ubuntu 22.04  Ganache + MetaMask traffic simulator
    ├── VM-NODE         10.10.10.106  Ubuntu 22.04  Hardhat + IPFS (no auth — triggers CRITICAL)
    ├── VM-ROGUE        10.10.10.30   Kali Linux   DNS hijacking + ARP spoofing
    └── VM-HARDWARE-SIM 10.10.10.107  Ubuntu 22.04  MAC-spoofed Ledger Nano (OUI E4:47:90)
```

### What each VM simulates

| VM | Simulates | Triggers |
|----|-----------|---------|
| VM-VICTIM | Active MetaMask user with Ganache wallet | `eth_accounts`, `personal_sign`, `eth_sendRawTransaction` traffic |
| VM-NODE | Exposed Geth node + IPFS daemon | CRITICAL: unauthenticated RPC with accounts exposed |
| VM-ROGUE | Malicious DNS server + ARP spoofer | HIGH: DNS hijacking on 17 Web3 domains |
| VM-HARDWARE-SIM | Ledger Nano X on the network | Hardware wallet inventory detection |

### Lab setup

**Step 1 — Create the isolated network (on your host):**
```bash
sudo ./setup_virtualbox_network.sh
```

**Step 2 — Create 5 VMs in VirtualBox:**
- Adapter 1: Host-only → `vboxnet0` (lab network)
- Adapter 2: NAT (internet access for package installation)

See [SETUP_VMS.md](SETUP_VMS.md) for detailed VM creation instructions.

**Step 3 — Run setup scripts on each VM:**
```bash
# VM-ATTACKER (Kali — auto-detects interfaces)
sudo bash setup_attacker.sh

# VM-VICTIM (Ubuntu)
sudo bash setup_victim.sh

# VM-NODE (Ubuntu)
sudo bash setup_node.sh

# VM-ROGUE (Kali)
sudo bash setup_rogue.sh

# VM-HARDWARE-SIM (Ubuntu)
sudo bash setup_hardware_sim.sh
```

**Step 4 — Install lab commands on VM-ATTACKER:**
```bash
sudo bash patch_lab_commands.sh
```

**Step 5 — Run the audit:**
```bash
sudo lab-scan          # ARP scan + RPC detection
sudo lab-traffic       # Traffic capture (60s)
lab-dns                # DNS check (real DNS)
lab-dns-hijack         # DNS check via VM-ROGUE
sudo lab-full          # Full audit with JSON report
```

### Lab test results

After a successful deployment, `lab-full` should detect:

| Finding | VM | Risk |
|---------|----|------|
| Ganache RPC — 10 accounts exposed | VM-VICTIM :8545 | 🔴 CRITICAL |
| Mock Geth — 3 accounts exposed + IPFS | VM-NODE :8545 / :5001 | 🔴 CRITICAL |
| MetaMask traffic + `personal_sign` | VM-VICTIM → VM-ATTACKER | 🟡 HIGH |
| DNS hijacking on 17 Web3 domains | VM-ROGUE :53 | 🟡 HIGH |
| Ledger SAS hardware wallet | VM-HARDWARE-SIM | ℹ️ INFO |

### Attack scenarios

**Scenario A — Normal audit (no active attack):**
```bash
sudo lab-full
```

**Scenario B — DNS hijacking active:**
```bash
lab-dns-hijack   # Points DNS to VM-ROGUE, audits, restores automatically
```

**Scenario C — ARP spoofing MitM:**
```bash
# On VM-ROGUE
sudo /opt/arp_attack.sh

# On VM-ATTACKER — capture intercepted traffic
sudo lab-traffic
```

**Scenario D — SSL proxy interception:**
```bash
# On VM-ATTACKER
sudo lab-proxy

# On VM-VICTIM — configure HTTP proxy → 10.10.10.10:8080
# Install CA: /root/.web3audit/ssl/ca.crt
```

---

## Detected Web3 ports

| Port | Service |
|------|---------|
| 8545 | Ethereum JSON-RPC (HTTP) |
| 8546 | Ethereum JSON-RPC (WebSocket) |
| 30303 | Ethereum P2P (devp2p) |
| 7545 | Ganache (Truffle) |
| 9545 | Hardhat / Anvil |
| 4001 / 5001 | IPFS API |
| 8080 | IPFS Gateway |
| 8899 | Solana JSON-RPC |
| 9944 | Polkadot/Substrate RPC |
| 26657 | Cosmos RPC |
| 4040 | Tron HTTP |

## Hardware wallet OUI database

| OUI | Vendor |
|-----|--------|
| E4:47:90 / D4:F2:19 | Ledger SAS |
| C4:47:33 / 00:20:91 | Trezor / SatoshiLabs |
| AC:67:B2 | Coldcard / Coinkite |
| 00:1A:2B | Ellipal |
| B8:27:EB / DC:A6:32 / E4:5F:01 | Raspberry Pi (possible node) |
| 00:50:56 / 00:0C:29 | VMware (possible VM node) |

---

## Repository structure

```
web3audit/
├── web3audit.py              # Main auditing tool
├── README.md                 # This file
├── SETUP_VMS.md              # Step-by-step VM creation guide
├── setup_virtualbox_network.sh  # Host-side network setup
├── setup_attacker.sh         # VM-ATTACKER setup (Kali)
├── setup_victim.sh           # VM-VICTIM setup (Ubuntu)
├── setup_node.sh             # VM-NODE setup (Ubuntu)
├── setup_rogue.sh            # VM-ROGUE setup (Kali)
├── setup_hardware_sim.sh     # VM-HARDWARE-SIM setup (Ubuntu)
├── patch_lab_commands.sh     # Installs lab-* commands on attacker
└── run_lab_tests.sh          # Automated test suite
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `arp-scan` finds no hosts | Verify adapter is Host-Only, not NAT |
| Ganache not responding | `systemctl status ganache` on VM-VICTIM |
| DNS not hijacking | `systemctl status dns-hijack` on VM-ROGUE; try `sudo python3 /opt/dns_hijack.py` |
| Ledger MAC not detected | `systemctl restart mac-spoof` on VM-HARDWARE-SIM |
| `lab-*` commands not found | Run `sudo bash patch_lab_commands.sh` on VM-ATTACKER |
| Scapy requires root | Always use `sudo` for scan/traffic modules |
| Wrong interface detected | Pass interfaces explicitly: `sudo bash setup_victim.sh enp0s3 enp0s8` |
| netplan warning `ovsdb-server` | Safe to ignore — Open vSwitch not installed |

---

## Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
