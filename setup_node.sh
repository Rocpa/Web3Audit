#!/bin/bash
# =============================================================
#  setup_node.sh — VM-NODE (10.10.10.106)
#  Nodo Ethereum con Hardhat + IPFS expuestos SIN autenticación
#  OS: Ubuntu 22.04 (netplan)
#
#  USO:
#    sudo bash setup_node.sh [iface-lab] [iface-nat]
#    sudo bash setup_node.sh enp0s3 enp0s8
# =============================================================

MY_IP="10.10.10.106"
LAB_IFACE=${1:-""}
NAT_IFACE=${2:-""}

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RESET='\033[0m'

info()  { echo -e "${CYAN}[*]${RESET} $1"; }
ok()    { echo -e "${GREEN}[+]${RESET} $1"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $1"; }
sep()   { echo -e "${CYAN}──────────────────────────────────────────────${RESET}"; }

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║       VM-NODE Setup — Web3 Audit Lab                     ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# ── 1. Auto-detectar interfaces ───────────────────────────────
sep
ALL_IFACES=($(ls /sys/class/net/ | grep -E '^eth|^enp|^ens'))
echo "  Interfaces:"
for iface in "${ALL_IFACES[@]}"; do
    ip_addr=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)
    gw=$(ip route show dev "$iface" 2>/dev/null | grep "^default" | grep -oP 'via \S+' | head -1)
    echo "    $iface  IP: ${ip_addr:-ninguna}  GW: ${gw:-—}"
done
echo ""

if [ -z "$LAB_IFACE" ]; then
    for iface in "${ALL_IFACES[@]}"; do
        ip route show dev "$iface" 2>/dev/null | grep -q "^default" && \
            NAT_IFACE="$iface" || LAB_IFACE="$iface"
    done
    [ ${#ALL_IFACES[@]} -eq 1 ] && LAB_IFACE="${ALL_IFACES[0]}" && NAT_IFACE=""
fi

# Si detección ambigua, preguntar al usuario
if [ -z "$LAB_IFACE" ] || { [ ${#ALL_IFACES[@]} -ge 2 ] && [ -z "$NAT_IFACE" ]; }; then
    warn "Detección ambigua — indica cuál es la interfaz del LAB (Host-Only, recibirá $MY_IP):"
    echo ""
    PS3="  Selecciona número: "
    select picked in "${ALL_IFACES[@]}"; do
        [ -n "$picked" ] && LAB_IFACE="$picked" && break
    done
    for iface in "${ALL_IFACES[@]}"; do
        [ "$iface" != "$LAB_IFACE" ] && NAT_IFACE="$iface"
    done
    echo ""
fi
[ -z "$LAB_IFACE" ] && LAB_IFACE="${ALL_IFACES[0]}"

ok "Lab: $LAB_IFACE → $MY_IP"
[ -n "$NAT_IFACE" ] && ok "NAT: $NAT_IFACE → DHCP" || warn "Sin NAT — añade Adapter 2 en VirtualBox"

# ── 2. Internet via NAT ───────────────────────────────────────
sep
HAS_INTERNET=false
if [ -n "$NAT_IFACE" ]; then
    cat > /etc/netplan/02-nat.yaml << EOF
network:
  version: 2
  ethernets:
    $NAT_IFACE:
      dhcp4: true
EOF
    chmod 600 /etc/netplan/02-nat.yaml
    netplan apply 2>/dev/null; sleep 3
fi
ping -c 1 -W 4 8.8.8.8 &>/dev/null && HAS_INTERNET=true && ok "Internet OK ✓" || \
    warn "Sin internet — instalación parcial"

# ── 3. IP estática del lab ────────────────────────────────────
sep
info "Asignando $MY_IP a $LAB_IFACE..."
cat > /etc/netplan/01-lab.yaml << EOF
network:
  version: 2
  ethernets:
    $LAB_IFACE:
      addresses: [$MY_IP/24]
      dhcp4: false
EOF
chmod 600 /etc/netplan/01-lab.yaml
netplan apply 2>/dev/null; sleep 2
ok "IP lab: $LAB_IFACE → $MY_IP"

# ── 4. APT ────────────────────────────────────────────────────
sep
$HAS_INTERNET && apt-get update -qq 2>&1 | tail -2
apt-get install -y -qq python3 python3-pip curl wget 2>&1 | tail -3

# ── 5. Node.js ────────────────────────────────────────────────
sep
info "Instalando Node.js..."
NODE_OK=false

if $HAS_INTERNET; then
    # Intentar nodesource 20
    if curl -fsSL --connect-timeout 10 https://deb.nodesource.com/setup_20.x | bash - 2>/dev/null; then
        apt-get install -y -qq nodejs 2>/dev/null && NODE_OK=true
    fi
    # Fallback: apt universe
    if ! $NODE_OK; then
        apt-get install -y -qq nodejs npm 2>/dev/null && NODE_OK=true
    fi
else
    apt-get install -y -qq --no-download nodejs npm 2>/dev/null && NODE_OK=true || true
fi

$NODE_OK && ok "Node.js $(node --version 2>/dev/null) ✓" || warn "Node.js no instalado"

# ── 6. Mock RPC con Flask (Python) — no requiere Node.js ──────
#  Este mock es el más importante: expone eth_accounts → CRÍTICO
sep
info "Instalando Flask para mock RPC..."
pip3 install flask -q 2>/dev/null || warn "Flask no instalado"

cat > /opt/mock_rpc.py << 'PYEOF'
#!/usr/bin/env python3
"""
mock_rpc.py — Simula nodo Geth con cuentas expuestas sin auth.
Diseñado para triggear alerta CRÍTICO en web3audit.
"""
from flask import Flask, request, jsonify
import json, datetime

app = Flask(__name__)

FAKE_ACCOUNTS = [
    "0xDead0000000000000000000000000000BeEf0001",
    "0xDead0000000000000000000000000000BeEf0002",
    "0xDead0000000000000000000000000000BeEf0003",
]

RESPONSES = {
    "web3_clientVersion": "Geth/v1.10.0-stable/linux-amd64/go1.16.4",
    "eth_chainId":        "0x1",
    "net_version":        "1",
    "eth_blockNumber":    "0x10D4F9A",
    "eth_accounts":       FAKE_ACCOUNTS,   # ← CRÍTICO
    "eth_gasPrice":       "0x4A817C800",
}

@app.route("/", methods=["POST"])
def rpc():
    try:
        data = request.get_json(force=True)
        method = data.get("method", "")
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {request.remote_addr} → {method}")
        return jsonify({"jsonrpc":"2.0","id":data.get("id",1),
                        "result": RESPONSES.get(method)})
    except Exception as e:
        return jsonify({"jsonrpc":"2.0","id":1,"error":str(e)}), 500

if __name__ == "__main__":
    print("[*] Mock Geth RPC en 0.0.0.0:8545 (eth_accounts expuestas — CRÍTICO)")
    app.run(host="0.0.0.0", port=8545, debug=False)
PYEOF

cat > /etc/systemd/system/mock-rpc.service << 'EOF'
[Unit]
Description=Mock Ethereum RPC (Accounts Exposed - Lab)
After=network.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/mock_rpc.py
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable mock-rpc 2>/dev/null
systemctl start mock-rpc
sleep 2
systemctl is-active mock-rpc &>/dev/null && \
    ok "Mock RPC activo en :8545 (eth_accounts expuestas) ✓" || \
    warn "Mock RPC no arrancó — journalctl -u mock-rpc"

# ── 7. Hardhat (solo si Node.js disponible) ───────────────────
sep
HARDHAT_OK=false
if $NODE_OK; then
    info "Instalando Hardhat..."
    mkdir -p /opt/hardhat-node && cd /opt/hardhat-node
    npm init -y --quiet 2>/dev/null

    if $HAS_INTERNET; then
        npm install --save-dev hardhat @nomicfoundation/hardhat-toolbox \
            --quiet 2>/dev/null && HARDHAT_OK=true || warn "Hardhat no instalado"
    else
        warn "Sin internet — Hardhat no instalado (Mock RPC en :8545 es suficiente)"
    fi

    if $HARDHAT_OK; then
        cat > /opt/hardhat-node/hardhat.config.js << 'EOF'
require("@nomicfoundation/hardhat-toolbox");
module.exports = { networks: { hardhat: {}, localhost: { url: "http://0.0.0.0:9545" } } };
EOF
        cat > /etc/systemd/system/hardhat-node.service << 'EOF'
[Unit]
Description=Hardhat Ethereum Node (Exposed - Lab)
After=network.target
[Service]
Type=simple
WorkingDirectory=/opt/hardhat-node
ExecStart=/usr/bin/npx hardhat node --hostname 0.0.0.0 --port 9545
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable hardhat-node 2>/dev/null
        systemctl start hardhat-node
        ok "Hardhat node en :9545 ✓"
    fi
fi

# ── 8. IPFS (solo con internet) ───────────────────────────────
sep
IPFS_OK=false
if $HAS_INTERNET; then
    info "Instalando IPFS..."
    IPFS_VER="v0.27.0"
    if wget -q --timeout=15 \
        "https://dist.ipfs.tech/kubo/${IPFS_VER}/kubo_${IPFS_VER}_linux-amd64.tar.gz" \
        -O /tmp/ipfs.tar.gz 2>/dev/null; then

        tar -xzf /tmp/ipfs.tar.gz -C /tmp/
        mv /tmp/kubo/ipfs /usr/local/bin/
        ipfs init --profile server 2>/dev/null || true
        ipfs config Addresses.API "/ip4/0.0.0.0/tcp/5001"
        ipfs config Addresses.Gateway "/ip4/0.0.0.0/tcp/8080"

        cat > /etc/systemd/system/ipfs.service << 'EOF'
[Unit]
Description=IPFS Daemon
After=network.target
[Service]
Type=simple
ExecStart=/usr/local/bin/ipfs daemon
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable ipfs 2>/dev/null
        systemctl start ipfs
        IPFS_OK=true
        ok "IPFS activo en :5001 (API) y :8080 (Gateway) ✓"
    else
        warn "No se pudo descargar IPFS"
    fi
else
    warn "Sin internet — IPFS no instalado"
fi

# ── 9. Resumen ────────────────────────────────────────────────
sep
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Resultado                                               ║"
echo "╚══════════════════════════════════════════════════════════╝"

echo -e "  Interfaz lab : ${CYAN}$LAB_IFACE${RESET} → $(ip -4 addr show $LAB_IFACE 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)"
$HAS_INTERNET && echo -e "  Internet     : ${GREEN}OK${RESET}" || echo -e "  Internet     : ${YELLOW}no${RESET}"
systemctl is-active mock-rpc &>/dev/null && \
    echo -e "  Mock RPC     : ${GREEN}:8545 activo (CRÍTICO — cuentas expuestas)${RESET}" || \
    echo -e "  Mock RPC     : ${RED}inactivo${RESET}"
$HARDHAT_OK && echo -e "  Hardhat      : ${GREEN}:9545 activo${RESET}" || echo -e "  Hardhat      : ${YELLOW}no instalado${RESET}"
$IPFS_OK    && echo -e "  IPFS         : ${GREEN}:5001/:8080 activo${RESET}" || echo -e "  IPFS         : ${YELLOW}no instalado${RESET}"

echo ""
if systemctl is-active mock-rpc &>/dev/null; then
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║  ✅ VM-NODE lista (Mock RPC activo)                      ║"
    echo "║                                                          ║"
    echo "║  web3audit detectará esta VM como CRÍTICO                ║"
    echo "║  por eth_accounts expuestas sin autenticación            ║"
    echo "╚══════════════════════════════════════════════════════════╝"
else
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║  ⚠  VM-NODE parcialmente instalada                      ║"
    echo "║  Añade Adapter 2 NAT y re-ejecuta el script             ║"
    echo "╚══════════════════════════════════════════════════════════╝"
fi
