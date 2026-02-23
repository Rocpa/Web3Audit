#!/bin/bash
# =============================================================
#  setup_hardware_sim.sh — VM-HARDWARE-SIM (10.10.10.107)
#  Simula una Ledger Nano en la red via MAC spoofing
#  OS: Ubuntu 22.04 (netplan)
#
#  USO:
#    sudo bash setup_hardware_sim.sh [iface-lab] [iface-nat]
#    sudo bash setup_hardware_sim.sh enp0s3 enp0s8
# =============================================================

MY_IP="10.10.10.107"
LEDGER_OUI="E4:47:90"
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
echo "║    VM-HARDWARE-SIM Setup — Web3 Audit Lab                ║"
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

ok "Lab: $LAB_IFACE → recibirá $MY_IP + MAC Ledger"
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
    warn "Sin internet — se usará solo caché"

# ── 3. MAC Spoofing ───────────────────────────────────────────
sep
info "Aplicando MAC de Ledger SAS (OUI: $LEDGER_OUI)..."
RANDOM_SUFFIX=$(printf '%02X:%02X:%02X' $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)))
LEDGER_MAC="${LEDGER_OUI}:${RANDOM_SUFFIX}"

# Aplicar inmediatamente
ip link set "$LAB_IFACE" down
ip link set "$LAB_IFACE" address "$LEDGER_MAC"
ip link set "$LAB_IFACE" up
sleep 1

MAC_NOW=$(cat /sys/class/net/$LAB_IFACE/address 2>/dev/null)
ok "MAC aplicada: $MAC_NOW"

# ── 4. IP estática con MAC fija en netplan ────────────────────
sep
info "Asignando $MY_IP a $LAB_IFACE..."
cat > /etc/netplan/01-lab.yaml << EOF
network:
  version: 2
  ethernets:
    $LAB_IFACE:
      addresses: [$MY_IP/24]
      dhcp4: false
      macaddress: "$LEDGER_MAC"
EOF
chmod 600 /etc/netplan/01-lab.yaml
netplan apply 2>/dev/null; sleep 2
ok "IP lab: $MY_IP ✓"

# ── 5. Persistencia MAC al arranque ───────────────────────────
cat > /etc/systemd/system/mac-spoof.service << EOF
[Unit]
Description=MAC Spoof — Ledger OUI
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'ip link set $LAB_IFACE down; ip link set $LAB_IFACE address $LEDGER_MAC; ip link set $LAB_IFACE up'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable mac-spoof 2>/dev/null
ok "MAC spoof persistente al arranque ✓"

# ── 6. APT + Flask ────────────────────────────────────────────
sep
$HAS_INTERNET && apt-get update -qq 2>&1 | tail -2
apt-get install -y -qq python3 python3-pip 2>&1 | tail -2 || true
pip3 install flask -q 2>/dev/null || warn "Flask no instalado"

# ── 7. Servicio dummy Ledger Live ─────────────────────────────
sep
info "Creando simulador Ledger Live API..."

cat > /opt/ledger_sim.py << 'PYEOF'
#!/usr/bin/env python3
"""
ledger_sim.py — Simula la API HTTP de Ledger Live Manager.
Permite que web3audit detecte este host como hardware wallet.
"""
from flask import Flask, jsonify, request
import datetime, os

app = Flask(__name__)

DEVICE_INFO = {
    "type": "nanoX", "model": "Nano X",
    "firmwareVersion": "2.1.0", "mcuVersion": "1.11",
    "isBootloader": False, "onboarded": True, "pinValidated": True,
}

@app.route("/", methods=["GET"])
def root():
    return jsonify({"name": "Ledger Live API", "version": "27.0.0", "device": DEVICE_INFO})

@app.route("/device", methods=["GET"])
def device():
    return jsonify(DEVICE_INFO)

@app.route("/status", methods=["GET"])
def status():
    return jsonify({"connected": True, "deviceInfo": DEVICE_INFO,
                    "timestamp": datetime.datetime.now().isoformat()})

@app.route("/", methods=["POST"])
@app.route("/<path:p>", methods=["GET","POST"])
def catch(p=""):
    return jsonify({"status": "ok", "device": DEVICE_INFO})

if __name__ == "__main__":
    mac = open(f'/sys/class/net/{os.environ.get("IFACE","eth0")}/address').read().strip()
    print(f"[*] Ledger Live Simulator :8001  MAC: {mac}")
    app.run(host="0.0.0.0", port=8001, debug=False)
PYEOF

cat > /etc/systemd/system/ledger-sim.service << EOF
[Unit]
Description=Ledger Hardware Wallet Simulator
After=network.target mac-spoof.service

[Service]
Type=simple
Environment=IFACE=$LAB_IFACE
ExecStart=/usr/bin/python3 /opt/ledger_sim.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable ledger-sim 2>/dev/null

if python3 -c "import flask" 2>/dev/null; then
    systemctl start ledger-sim
    sleep 1
    systemctl is-active ledger-sim &>/dev/null && \
        ok "Ledger sim activo en :8001 ✓" || warn "ledger-sim no arrancó"
else
    warn "Flask no disponible — servicio no iniciado"
    warn "Con internet: pip3 install flask && systemctl start ledger-sim"
fi

# ── 8. Resumen ────────────────────────────────────────────────
sep
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Resultado                                               ║"
echo "╚══════════════════════════════════════════════════════════╝"

echo -e "  Interfaz lab : ${CYAN}$LAB_IFACE${RESET}"
echo -e "  MAC actual   : ${CYAN}$(cat /sys/class/net/$LAB_IFACE/address 2>/dev/null)${RESET}  (OUI Ledger SAS)"
echo -e "  IP lab       : ${CYAN}$(ip -4 addr show $LAB_IFACE 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)${RESET}"
$HAS_INTERNET && echo -e "  Internet     : ${GREEN}OK${RESET}" || echo -e "  Internet     : ${YELLOW}no${RESET}"
systemctl is-active ledger-sim &>/dev/null && \
    echo -e "  Ledger sim   : ${GREEN}:8001 activo${RESET}" || \
    echo -e "  Ledger sim   : ${YELLOW}inactivo${RESET}"

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  ✅ VM-HARDWARE-SIM lista                                ║"
echo "║                                                          ║"
echo "║  web3audit detectará esta VM como:                       ║"
echo "║    • OUI Ledger SAS en ARP scan                          ║"
echo "║    • Tipo: HARDWARE_WALLET                               ║"
echo "╚══════════════════════════════════════════════════════════╝"
