#!/bin/bash
# =============================================================
#  setup_attacker.sh — VM-ATTACKER (10.10.10.10)
#  OS: Kali Linux (NetworkManager/nmcli)
#
#  USO NORMAL — el script detecta todo automáticamente:
#    sudo bash setup_attacker.sh
#
#  USO MANUAL si la detección falla:
#    sudo bash setup_attacker.sh [iface-lab] [iface-nat]
#    sudo bash setup_attacker.sh eth0 eth1
#
#  REQUISITO VIRTUALBOX:
#    Adapter 1: Host-Only  → red del lab (10.10.10.x)
#    Adapter 2: NAT        → internet para instalar paquetes
#    El orden eth0/eth1 puede estar invertido — este script
#    lo detecta automáticamente por el gateway.
# =============================================================

MY_IP="10.10.10.10"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RESET='\033[0m'

info()  { echo -e "${CYAN}[*]${RESET} $1"; }
ok()    { echo -e "${GREEN}[+]${RESET} $1"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $1"; }
error() { echo -e "${RED}[ERROR]${RESET} $1"; }
sep()   { echo -e "${CYAN}──────────────────────────────────────────────${RESET}"; }

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║       VM-ATTACKER Setup — Web3 Audit Lab                 ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# ── 1. Auto-detectar interfaces NAT vs Host-Only ──────────────
sep
info "Detectando interfaces de red..."
echo ""

# Listar todas las interfaces ethernet activas
ALL_IFACES=($(ls /sys/class/net/ | grep -E '^eth|^enp|^ens'))

if [ ${#ALL_IFACES[@]} -eq 0 ]; then
    error "No se encontraron interfaces ethernet."
    exit 1
fi

echo "  Interfaces detectadas:"
for iface in "${ALL_IFACES[@]}"; do
    ip_addr=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)
    gw=$(ip route show dev "$iface" 2>/dev/null | grep default | grep -oP 'via \S+' | head -1)
    mac=$(cat /sys/class/net/$iface/address 2>/dev/null)
    echo "    $iface  IP: ${ip_addr:-ninguna}  GW: ${gw:-—}  MAC: $mac"
done
echo ""

# Arg manual: el usuario especificó las interfaces
if [ -n "$1" ] && [ -n "$2" ]; then
    LAB_IFACE="$1"
    NAT_IFACE="$2"
    info "Interfaces especificadas manualmente: lab=$LAB_IFACE  nat=$NAT_IFACE"
else
    # Auto-detección:
    # La interfaz NAT tiene un default gateway
    # La interfaz Host-Only NO tiene gateway (red aislada)
    NAT_IFACE=""
    LAB_IFACE=""

    for iface in "${ALL_IFACES[@]}"; do
        if ip route show dev "$iface" 2>/dev/null | grep -q "^default"; then
            NAT_IFACE="$iface"
        else
            # Si tiene una IP en rango 10.10.10.x ya asignada, es el lab
            ip_now=$(ip -4 addr show "$iface" 2>/dev/null | grep -oP '(?<=inet )[\d.]+' | head -1)
            if [[ "$ip_now" == 10.10.10.* ]]; then
                LAB_IFACE="$iface"
            fi
        fi
    done

    # Si no encontramos lab iface por IP, usamos la que NO es NAT
    if [ -z "$LAB_IFACE" ]; then
        for iface in "${ALL_IFACES[@]}"; do
            [ "$iface" != "$NAT_IFACE" ] && LAB_IFACE="$iface" && break
        done
    fi

    # Con solo una interfaz
    if [ ${#ALL_IFACES[@]} -eq 1 ]; then
        LAB_IFACE="${ALL_IFACES[0]}"
        NAT_IFACE=""
    fi
fi

# Verificar resultado
if [ -z "$LAB_IFACE" ]; then
    error "No se pudo determinar la interfaz del lab."
    echo ""
    echo "  Especifícala manualmente:"
    echo "    sudo bash setup_attacker.sh <iface-lab> <iface-nat>"
    echo "    sudo bash setup_attacker.sh eth0 eth1"
    exit 1
fi

ok "Interfaz del lab  : $LAB_IFACE  → recibirá IP $MY_IP"
[ -n "$NAT_IFACE" ] && \
    ok "Interfaz NAT/inet : $NAT_IFACE  → mantiene DHCP para internet" || \
    warn "Solo una interfaz detectada — sin internet externo"

# ── 2. Encontrar la conexión nmcli de la interfaz del lab ─────
sep
info "Buscando conexión nmcli para $LAB_IFACE..."

# Buscar por Device en nmcli
LAB_CON=$(nmcli -t -f NAME,DEVICE con show 2>/dev/null | \
          grep ":${LAB_IFACE}$" | cut -d: -f1 | head -1)

# Si no está activa, buscar en todas las conexiones por el campo interface-name
if [ -z "$LAB_CON" ]; then
    LAB_CON=$(nmcli -t -f NAME,connection.interface-name con show 2>/dev/null | \
              grep ":${LAB_IFACE}$" | cut -d: -f1 | head -1)
fi

# Último recurso: listar y dejar que el usuario elija
if [ -z "$LAB_CON" ]; then
    warn "No se encontró conexión nmcli para $LAB_IFACE."
    echo ""
    echo "  Conexiones disponibles:"
    nmcli con show | awk 'NR>1 {printf "    [%d] %s\n", NR-1, $0}'
    echo ""
    echo "  Intenta activar primero la conexión de $LAB_IFACE:"
    echo "    nmcli con up \"nombre-conexion\""
    echo "  Luego re-ejecuta: sudo bash setup_attacker.sh $LAB_IFACE $NAT_IFACE"

    # Intentar con la primera conexión ethernet disponible como fallback
    LAB_CON=$(nmcli -t -f NAME,TYPE con show 2>/dev/null | \
              grep ":802-3-ethernet$" | cut -d: -f1 | head -1)
    if [ -n "$LAB_CON" ]; then
        warn "Usando conexión de fallback: '$LAB_CON'"
    else
        exit 1
    fi
fi

ok "Conexión nmcli del lab: '$LAB_CON'"

# ── 3. Asegurar DHCP en NAT y verificar internet ──────────────
sep
HAS_INTERNET=false

if [ -n "$NAT_IFACE" ]; then
    info "Asegurando DHCP en interfaz NAT ($NAT_IFACE)..."

    NAT_CON=$(nmcli -t -f NAME,DEVICE con show 2>/dev/null | \
              grep ":${NAT_IFACE}$" | cut -d: -f1 | head -1)

    if [ -n "$NAT_CON" ]; then
        nmcli con mod "$NAT_CON" ipv4.method auto ipv4.addresses "" ipv4.gateway "" 2>/dev/null || true
        nmcli con up "$NAT_CON" &>/dev/null || true
        sleep 3
    else
        # Crear conexión DHCP para la interfaz NAT si no existe
        warn "Creando conexión DHCP para $NAT_IFACE..."
        nmcli con add type ethernet con-name "NAT-Internet" ifname "$NAT_IFACE" \
            ipv4.method auto 2>/dev/null || true
        nmcli con up "NAT-Internet" &>/dev/null || true
        sleep 3
    fi

    if ping -c 1 -W 3 8.8.8.8 &>/dev/null; then
        HAS_INTERNET=true
        NAT_IP=$(ip -4 addr show "$NAT_IFACE" 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)
        ok "Internet OK via $NAT_IFACE ($NAT_IP)"
    else
        warn "NAT activo pero sin ping a 8.8.8.8"
    fi
else
    ping -c 1 -W 3 8.8.8.8 &>/dev/null && HAS_INTERNET=true || true
fi

$HAS_INTERNET || warn "Sin internet — se instalarán solo paquetes en caché"

# ── 4. Asignar IP estática al lab en LAB_IFACE ────────────────
sep
info "Asignando $MY_IP a '$LAB_CON' ($LAB_IFACE)..."

nmcli con mod "$LAB_CON" \
    ipv4.method manual \
    ipv4.addresses "$MY_IP/24" \
    ipv4.gateway "" \
    ipv4.dns ""

nmcli con up "$LAB_CON"
sleep 2

# Verificar que quedó bien
LAB_IP_NOW=$(ip -4 addr show "$LAB_IFACE" 2>/dev/null | grep -oP '(?<=inet )[\d.]+' | head -1)
if [ "$LAB_IP_NOW" = "$MY_IP" ]; then
    ok "IP lab confirmada: $LAB_IFACE → $LAB_IP_NOW ✓"
else
    warn "IP actual en $LAB_IFACE: ${LAB_IP_NOW:-ninguna} (esperada $MY_IP)"
    warn "Puede tardar unos segundos en aplicarse."
fi

# ── 5. APT ────────────────────────────────────────────────────
sep
info "Verificando repositorios APT..."
if ! grep -rq "kali" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null; then
    echo "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware" \
        > /etc/apt/sources.list
    warn "Repos Kali añadidos"
fi

if $HAS_INTERNET; then
    info "Actualizando listas APT..."
    apt-get update -qq 2>&1 | tail -2
fi

# ── 6. Paquetes del sistema ───────────────────────────────────
sep
info "Instalando paquetes del sistema..."
apt-get install -y -qq \
    python3 python3-pip python3-venv \
    curl wget net-tools nmap \
    wireshark tshark tcpdump \
    openssl ca-certificates \
    iproute2 arp-scan dsniff 2>&1 | tail -5 || \
warn "Algunos paquetes no disponibles sin internet"
ok "Paquetes sistema: hecho"

# ── 7. Entorno Python ─────────────────────────────────────────
sep
info "Creando entorno virtual Python..."
mkdir -p /opt/web3lab
python3 -m venv /opt/web3lab/venv
source /opt/web3lab/venv/bin/activate
pip install --upgrade pip -q 2>/dev/null || true

FAILED_PKGS=()
for pkg in scapy requests rich mitmproxy; do
    info "Instalando $pkg..."
    RETRIES=0
    until pip install "$pkg" -q 2>/dev/null || [ $RETRIES -ge 3 ]; do
        warn "Reintentando $pkg ($((++RETRIES))/3)..."
        sleep 4
    done
    pip show "$pkg" &>/dev/null && ok "$pkg ✓" || { warn "$pkg ✗"; FAILED_PKGS+=("$pkg"); }
done

# ── 8. web3audit.py ───────────────────────────────────────────
sep
info "Buscando web3audit.py..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB3_FOUND=false
for loc in "$SCRIPT_DIR/web3audit.py" ~/web3audit.py /tmp/web3audit.py; do
    if [ -f "$loc" ]; then
        cp "$loc" /opt/web3lab/web3audit.py
        chmod +x /opt/web3lab/web3audit.py
        ok "web3audit.py → /opt/web3lab/"
        WEB3_FOUND=true; break
    fi
done
$WEB3_FOUND || warn "web3audit.py no encontrado → cópialo a /opt/web3lab/"

# ── 9. Alias ──────────────────────────────────────────────────
sed -i '/# Web3Lab aliases/,/# End Web3Lab/d' /root/.bashrc 2>/dev/null || true
cat >> /root/.bashrc << BASHRC
# Web3Lab aliases
_w3a() { source /opt/web3lab/venv/bin/activate && python3 /opt/web3lab/web3audit.py "\$@"; }
alias web3audit='_w3a'
alias lab-scan='sudo bash -c "source /opt/web3lab/venv/bin/activate && python3 /opt/web3lab/web3audit.py --scan --network 10.10.10.0/24"'
alias lab-traffic='sudo bash -c "source /opt/web3lab/venv/bin/activate && python3 /opt/web3lab/web3audit.py --traffic --interface $LAB_IFACE --duration 60"'
alias lab-dns='_w3a --dns'
alias lab-full='sudo bash -c "source /opt/web3lab/venv/bin/activate && python3 /opt/web3lab/web3audit.py --full --network 10.10.10.0/24 --output /tmp/lab_report.json"'
lab-dns-hijack() {
    echo "[*] DNS → VM-ROGUE (10.10.10.30)"
    echo "nameserver 10.10.10.30" | sudo tee /etc/resolv.conf >/dev/null
    _w3a --dns
    echo "[*] Restaurando DNS 8.8.8.8"
    echo "nameserver 8.8.8.8" | sudo tee /etc/resolv.conf >/dev/null
}
# End Web3Lab
BASHRC
ok "Alias configurados"

# ── 10. CA mitmproxy ──────────────────────────────────────────
sep
mkdir -p /root/.web3audit/ssl
openssl req -new -newkey rsa:2048 -days 365 -nodes -x509 \
    -subj "/CN=Web3Lab-CA/O=Lab-Security" \
    -keyout /root/.web3audit/ssl/ca.key \
    -out /root/.web3audit/ssl/ca.crt 2>/dev/null
ok "CA mitmproxy generada"

# Copiar run_lab_tests.sh si está junto al script
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$SCRIPT_DIR/run_lab_tests.sh" ] && \
    cp "$SCRIPT_DIR/run_lab_tests.sh" /opt/web3lab/ && \
    chmod +x /opt/web3lab/run_lab_tests.sh && ok "run_lab_tests.sh copiado"

# ── 11. Resumen ───────────────────────────────────────────────
sep
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Resultado                                               ║"
echo "╚══════════════════════════════════════════════════════════╝"

source /opt/web3lab/venv/bin/activate
ALL_OK=true
for pkg in scapy requests rich mitmproxy; do
    pip show "$pkg" &>/dev/null && \
        echo -e "  ${GREEN}✓${RESET} $pkg" || \
        { echo -e "  ${RED}✗${RESET} $pkg  → pip install $pkg"; ALL_OK=false; }
done

[ -f /opt/web3lab/web3audit.py ] && \
    echo -e "  ${GREEN}✓${RESET} web3audit.py" || \
    { echo -e "  ${RED}✗${RESET} web3audit.py  → cp a /opt/web3lab/"; ALL_OK=false; }

echo ""
echo -e "  Interfaz lab : ${CYAN}$LAB_IFACE${RESET} → $(ip -4 addr show $LAB_IFACE 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)"
[ -n "$NAT_IFACE" ] && \
    echo -e "  Interfaz NAT : ${CYAN}$NAT_IFACE${RESET} → $(ip -4 addr show $NAT_IFACE 2>/dev/null | grep -oP '(?<=inet )\S+' | head -1)"
$HAS_INTERNET && \
    echo -e "  Internet     : ${GREEN}OK${RESET}" || \
    echo -e "  Internet     : ${YELLOW}sin conexión${RESET}"

echo ""
if $ALL_OK; then
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║  ✅ VM-ATTACKER lista                                    ║"
    echo "║                                                          ║"
    echo "║  Siguiente paso:  source ~/.bashrc                       ║"
    echo "║                                                          ║"
    echo "║    lab-scan          escaneo ARP + puertos RPC           ║"
    echo "║    lab-traffic       captura tráfico 60s                 ║"
    echo "║    lab-dns           verificación DNS (real)             ║"
    echo "║    lab-dns-hijack    verificación DNS via VM-ROGUE        ║"
    echo "║    lab-full          auditoría completa                  ║"
    echo "╚══════════════════════════════════════════════════════════╝"
else
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║  ⚠  Instalación parcial — faltan paquetes Python         ║"
    echo "║                                                          ║"
    echo "║  Con internet activo vuelve a ejecutar:                  ║"
    echo "║    sudo bash setup_attacker.sh                           ║"
    echo "╚══════════════════════════════════════════════════════════╝"
fi
