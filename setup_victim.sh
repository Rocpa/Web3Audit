#!/bin/bash
# =============================================================
#  setup_victim.sh — VM-VICTIM (10.10.10.105)
#  OS: Ubuntu 22.04 (netplan)
#
#  USO:
#    sudo bash setup_victim.sh [iface-lab] [iface-nat]
#    sudo bash setup_victim.sh enp0s3 enp0s8
#
#  REQUISITO VIRTUALBOX:
#    Adapter 1: Host-Only → red del lab (10.10.10.x)
#    Adapter 2: NAT       → internet para instalar paquetes
# =============================================================

MY_IP="10.10.10.105"
LAB_IFACE=${1:-""}    # se detecta automáticamente si no se pasa
NAT_IFACE=${2:-""}

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RESET='\033[0m'

info()  { echo -e "${CYAN}[*]${RESET} $1"; }
ok()    { echo -e "${GREEN}[+]${RESET} $1"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $1"; }
error() { echo -e "${RED}[ERROR]${RESET} $1"; }
sep()   { echo -e "${CYAN}──────────────────────────────────────────────${RESET}"; }

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║       VM-VICTIM Setup — Web3 Audit Lab                   ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# ── 1. Auto-detectar interfaces ───────────────────────────────
sep
info "Detectando interfaces de red..."
ALL_IFACES=($(ls /sys/class/net/ | grep -E '^eth|^enp|^ens'))

echo "  Interfaces disponibles:"
for iface in "${ALL_IFACES[@]}"; do
    ip_addr=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)
    gw=$(ip route show dev "$iface" 2>/dev/null | grep "^default" | grep -oP 'via \S+' | head -1)
    echo "    $iface  IP: ${ip_addr:-ninguna}  GW: ${gw:-—}"
done
echo ""

# Auto-detección si no se pasaron argumentos
if [ -z "$LAB_IFACE" ]; then
    for iface in "${ALL_IFACES[@]}"; do
        if ip route show dev "$iface" 2>/dev/null | grep -q "^default"; then
            NAT_IFACE="$iface"
        else
            LAB_IFACE="$iface"
        fi
    done
    [ ${#ALL_IFACES[@]} -eq 1 ] && LAB_IFACE="${ALL_IFACES[0]}" && NAT_IFACE=""
fi

# Si la detección es ambigua (ninguna tiene gateway aún), preguntar al usuario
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

ok "Interfaz lab : $LAB_IFACE → recibirá $MY_IP"
[ -n "$NAT_IFACE" ] && ok "Interfaz NAT : $NAT_IFACE → DHCP para internet" || \
    warn "Sin interfaz NAT — sin internet durante la instalación"

# ── 2. Verificar / levantar internet en NAT ───────────────────
sep
HAS_INTERNET=false

if [ -n "$NAT_IFACE" ]; then
    info "Verificando internet en $NAT_IFACE..."
    # Asegurar DHCP en la interfaz NAT via netplan
    NAT_NETPLAN="/etc/netplan/02-nat.yaml"
    cat > "$NAT_NETPLAN" << EOF
network:
  version: 2
  ethernets:
    $NAT_IFACE:
      dhcp4: true
EOF
    chmod 600 "$NAT_NETPLAN"
    netplan apply 2>/dev/null || true
    sleep 3
fi

if ping -c 1 -W 4 8.8.8.8 &>/dev/null; then
    HAS_INTERNET=true
    ok "Internet OK ✓"
else
    warn "Sin internet — se instalará solo lo disponible en caché"
    echo ""
    echo "  Si no tienes Adapter 2 NAT en VirtualBox:"
    echo "    1. Apaga la VM"
    echo "    2. Settings → Network → Adapter 2 → NAT"
    echo "    3. Enciende y re-ejecuta este script"
fi

# ── 3. Configurar IP estática del lab via netplan ─────────────
sep
info "Asignando $MY_IP a $LAB_IFACE via netplan..."

LAB_NETPLAN="/etc/netplan/01-lab.yaml"
cat > "$LAB_NETPLAN" << EOF
network:
  version: 2
  ethernets:
    $LAB_IFACE:
      addresses: [$MY_IP/24]
      dhcp4: false
EOF
chmod 600 "$LAB_NETPLAN"
netplan apply 2>/dev/null
sleep 2

LAB_IP_NOW=$(ip -4 addr show "$LAB_IFACE" 2>/dev/null | grep -oP '(?<=inet )[\d.]+' | head -1)
[ "$LAB_IP_NOW" = "$MY_IP" ] && \
    ok "IP lab confirmada: $LAB_IFACE → $MY_IP ✓" || \
    warn "IP en $LAB_IFACE: ${LAB_IP_NOW:-ninguna} (puede tardar unos segundos)"

# ── 4. APT ────────────────────────────────────────────────────
sep
if $HAS_INTERNET; then
    info "Actualizando listas APT..."
    apt-get update -qq 2>&1 | tail -2
fi

info "Instalando dependencias base..."
apt-get install -y -qq curl wget python3 python3-pip 2>&1 | tail -3 || \
    warn "Algunos paquetes no disponibles"

# ── 5. Node.js — usar apt en lugar de curl a nodesource ───────
sep
info "Instalando Node.js..."

# Intentar primero desde repositorio apt estándar (sin curl externo)
NODE_OK=false

if $HAS_INTERNET; then
    # Método 1: nodesource via script (requiere internet)
    info "Intentando Node.js 20 desde nodesource..."
    if curl -fsSL --connect-timeout 10 https://deb.nodesource.com/setup_20.x | bash - 2>/dev/null; then
        apt-get install -y -qq nodejs 2>/dev/null && NODE_OK=true
    fi

    # Método 2: nodejs desde apt universe (versión más antigua pero funcional)
    if ! $NODE_OK; then
        warn "nodesource falló — usando nodejs desde apt universe..."
        apt-get install -y -qq nodejs npm 2>/dev/null && NODE_OK=true
    fi
else
    # Sin internet: intentar desde caché
    apt-get install -y -qq --no-download nodejs npm 2>/dev/null && NODE_OK=true || true
fi

if $NODE_OK; then
    NODE_VER=$(node --version 2>/dev/null || echo "?")
    ok "Node.js instalado: $NODE_VER"
else
    warn "Node.js NO instalado — Ganache no funcionará hasta tener internet"
fi

# ── 6. Ganache ────────────────────────────────────────────────
sep
GANACHE_OK=false
if $NODE_OK && $HAS_INTERNET; then
    info "Instalando Ganache..."
    npm install -g ganache --quiet 2>/dev/null && GANACHE_OK=true || \
        warn "Ganache no instalado"
elif $NODE_OK; then
    # Intentar desde caché npm
    npm install -g ganache --prefer-offline --quiet 2>/dev/null && GANACHE_OK=true || true
fi

$GANACHE_OK && ok "Ganache instalado ✓" || warn "Ganache no instalado"

# ── 7. Python deps ────────────────────────────────────────────
sep
info "Instalando Python deps (requests, websockets)..."
pip3 install requests websockets -q 2>/dev/null || \
    warn "pip3 install falló sin internet"

# ── 8. Ganache como servicio systemd ─────────────────────────
sep
if $GANACHE_OK; then
    info "Configurando Ganache como servicio..."

    MNEMONIC="test test test test test test test test test test test junk"
    GANACHE_BIN=$(which ganache 2>/dev/null || echo "/usr/local/bin/ganache")

    cat > /etc/systemd/system/ganache.service << EOF
[Unit]
Description=Ganache Ethereum Testnet (Web3 Lab)
After=network.target

[Service]
Type=simple
User=root
ExecStart=$GANACHE_BIN \\
    --host 0.0.0.0 \\
    --port 8545 \\
    --chain.chainId 1337 \\
    --mnemonic "$MNEMONIC" \\
    --accounts 10 \\
    --defaultBalanceEther 100 \\
    --logging.verbose false
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable ganache 2>/dev/null
    systemctl start ganache
    sleep 3

    if systemctl is-active ganache &>/dev/null; then
        ok "Ganache activo en :8545 ✓"
    else
        warn "Ganache no arrancó — comprueba: journalctl -u ganache"
    fi
else
    warn "Saltando servicio Ganache (no instalado)"
fi

# ── 9. Simulador de tráfico MetaMask ─────────────────────────
sep
info "Creando simulador de tráfico MetaMask..."

cat > /opt/tx_simulator.py << 'PYEOF'
#!/usr/bin/env python3
"""
tx_simulator.py — Simula tráfico MetaMask / dApp contra Ganache.
Genera llamadas JSON-RPC variadas para que web3audit las detecte.
"""
import requests, json, time, sys

GANACHE_URL = "http://10.10.10.105:8545"
ACCOUNTS = [
    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
]

def rpc(method, params=[]):
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "MetaMask/11.0.0",
        "Origin": "chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn",
    }
    try:
        r = requests.post(GANACHE_URL,
            json={"jsonrpc":"2.0","method":method,"params":params,"id":1},
            headers=headers, timeout=5)
        res = r.json().get("result","?")
        print(f"  [{method}] → {str(res)[:60]}")
        return res
    except Exception as e:
        print(f"  [{method}] ERROR: {e}")

SCENARIOS = [
    lambda: [rpc("eth_chainId"), rpc("net_version"), rpc("eth_accounts"),
             rpc("wallet_requestPermissions", [{"eth_accounts":{}}])],
    lambda: [rpc("eth_getBalance", [ACCOUNTS[0], "latest"]),
             rpc("eth_blockNumber"), rpc("eth_gasPrice")],
    lambda: [rpc("eth_sign", [ACCOUNTS[0],
             "0x" + "Autorizo esta transacción".encode().hex()]),
             rpc("personal_sign", ["0x48656c6c6f", ACCOUNTS[0]])],
    lambda: [rpc("eth_sendTransaction", [{"from":ACCOUNTS[0],"to":ACCOUNTS[1],
             "value":hex(int(0.01*1e18)),"gas":hex(21000)}])],
    lambda: [rpc("eth_sendRawTransaction", ["0x" + "a"*200])],
]

interval = int(sys.argv[1]) if len(sys.argv) > 1 else 15
print(f"[TX Simulator] Iniciado → {GANACHE_URL}  (intervalo: {interval}s)")
i = 0
while True:
    print(f"\n─── Ciclo {i+1}: {SCENARIOS[i%len(SCENARIOS)].__doc__ or 'escenario'}")
    SCENARIOS[i % len(SCENARIOS)]()
    i += 1
    time.sleep(interval)
PYEOF

chmod +x /opt/tx_simulator.py

# Servicio simulador
cat > /etc/systemd/system/tx-simulator.service << 'EOF'
[Unit]
Description=MetaMask Traffic Simulator
After=ganache.service

[Service]
Type=simple
ExecStartPre=/bin/sleep 5
ExecStart=/usr/bin/python3 /opt/tx_simulator.py 15
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
if $GANACHE_OK; then
    systemctl enable tx-simulator 2>/dev/null
    systemctl start tx-simulator
    ok "Simulador de tráfico activo ✓"
else
    warn "Simulador creado pero no iniciado (espera a que Ganache esté disponible)"
    warn "Cuando instales Ganache: systemctl start tx-simulator"
fi

# ── 10. Resumen ───────────────────────────────────────────────
sep
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Resultado                                               ║"
echo "╚══════════════════════════════════════════════════════════╝"

echo -e "  Interfaz lab : ${CYAN}$LAB_IFACE${RESET} → $(ip -4 addr show $LAB_IFACE 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)"
[ -n "$NAT_IFACE" ] && \
echo -e "  Interfaz NAT : ${CYAN}$NAT_IFACE${RESET} → $(ip -4 addr show $NAT_IFACE 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)"
$HAS_INTERNET  && echo -e "  Internet     : ${GREEN}OK${RESET}" || echo -e "  Internet     : ${YELLOW}sin conexión${RESET}"
$NODE_OK       && echo -e "  Node.js      : ${GREEN}$(node --version 2>/dev/null)${RESET}" || echo -e "  Node.js      : ${RED}no instalado${RESET}"
$GANACHE_OK    && echo -e "  Ganache      : ${GREEN}activo en :8545${RESET}" || echo -e "  Ganache      : ${RED}no instalado${RESET}"
echo ""

if $GANACHE_OK; then
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║  ✅ VM-VICTIM lista                                      ║"
    echo "║                                                          ║"
    echo "║  Ganache RPC  → 10.10.10.105:8545                        ║"
    echo "║  TX Simulator → cada 15s                                 ║"
    echo "║                                                          ║"
    echo "║  Logs:                                                   ║"
    echo "║    journalctl -fu ganache                                ║"
    echo "║    journalctl -fu tx-simulator                           ║"
    echo "╚══════════════════════════════════════════════════════════╝"
else
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║  ⚠  VM-VICTIM instalada parcialmente                    ║"
    echo "║                                                          ║"
    echo "║  Añade Adapter 2 NAT en VirtualBox y re-ejecuta:        ║"
    echo "║    sudo bash setup_victim.sh                             ║"
    echo "╚══════════════════════════════════════════════════════════╝"
fi
