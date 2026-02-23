#!/bin/bash
# =============================================================
#  setup_virtualbox_network.sh
#  Ejecutar en el HOST (tu máquina física) antes de crear las VMs
#  Crea la red Host-Only aislada para el laboratorio
# =============================================================

set -e

NETWORK_NAME="web3lab"
NETWORK_IP="10.10.10.1"
NETWORK_MASK="255.255.255.0"
DHCP_LOWER="10.10.10.100"
DHCP_UPPER="10.10.10.200"

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║        Web3 Audit Lab — Configuración VirtualBox         ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# Detectar VBoxManage
if ! command -v VBoxManage &>/dev/null; then
    echo "[ERROR] VBoxManage no encontrado. Instala VirtualBox primero."
    echo "  Ubuntu/Debian: sudo apt install virtualbox"
    echo "  macOS:         brew install --cask virtualbox"
    exit 1
fi

echo "[*] Creando red Host-Only: $NETWORK_NAME"

# Crear la interfaz Host-Only
HOSTONLY_IF=$(VBoxManage hostonlyif create 2>&1 | grep -oP "(?<=Interface ').*(?=')")
echo "[+] Interfaz creada: $HOSTONLY_IF"

# Configurar IP
VBoxManage hostonlyif ipconfig "$HOSTONLY_IF" \
    --ip "$NETWORK_IP" \
    --netmask "$NETWORK_MASK"
echo "[+] IP configurada: $NETWORK_IP/$NETWORK_MASK"

# Configurar DHCP (para asignación automática si se prefiere)
VBoxManage dhcpserver add \
    --ifname "$HOSTONLY_IF" \
    --ip "$NETWORK_IP" \
    --netmask "$NETWORK_MASK" \
    --lowerip "$DHCP_LOWER" \
    --upperip "$DHCP_UPPER" \
    --enable 2>/dev/null || \
VBoxManage dhcpserver modify \
    --ifname "$HOSTONLY_IF" \
    --ip "$NETWORK_IP" \
    --netmask "$NETWORK_MASK" \
    --lowerip "$DHCP_LOWER" \
    --upperip "$DHCP_UPPER" \
    --enable

echo "[+] DHCP: $DHCP_LOWER — $DHCP_UPPER"
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  RED CREADA CORRECTAMENTE                                ║"
echo "║                                                          ║"
echo "║  Al crear cada VM en VirtualBox:                         ║"
echo "║  → Adaptador de Red → Host-Only → $HOSTONLY_IF           ║"
echo "║                                                          ║"
echo "║  IPs estáticas a configurar manualmente en cada VM:      ║"
echo "║    VM-ATTACKER    → 10.10.10.10                          ║"
echo "║    VM-VICTIM      → 10.10.10.105                          ║"
echo "║    VM-ROGUE       → 10.10.10.30                          ║"
echo "║    VM-NODE        → 10.10.10.106                          ║"
echo "║    VM-HARDWARE-SIM→ 10.10.10.107                          ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# Guardar nombre de interfaz para referencia
echo "$HOSTONLY_IF" > .hostonly_interface
echo "[*] Interfaz guardada en .hostonly_interface"
