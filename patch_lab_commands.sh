#!/bin/bash
# =============================================================
#  patch_lab_commands.sh
#  Instala los comandos lab-* en /usr/local/bin
#  Ejecutar en VM-ATTACKER si los alias no funcionan
#  sudo bash patch_lab_commands.sh [interfaz-lab]
# =============================================================

LAB_IFACE=${1:-eth0}

GREEN='\033[0;32m'; CYAN='\033[0;36m'; RESET='\033[0m'
ok()   { echo -e "${GREEN}[+]${RESET} $1"; }
info() { echo -e "${CYAN}[*]${RESET} $1"; }

info "Instalando comandos lab-* en /usr/local/bin..."

# Detectar interfaz si no se pasó argumento
if [ "$LAB_IFACE" = "eth0" ]; then
    detected=$(ip -4 addr show 2>/dev/null | grep "10\.10\.10\." | \
               grep -oP '(?<=\s)\S+$' | head -1)
    [ -n "$detected" ] && LAB_IFACE="$detected"
fi
info "Interfaz lab detectada: $LAB_IFACE"

cat > /usr/local/bin/web3audit << 'EOF'
#!/bin/bash
source /opt/web3lab/venv/bin/activate
exec python3 /opt/web3lab/web3audit.py "$@"
EOF

cat > /usr/local/bin/lab-scan << 'EOF'
#!/bin/bash
source /opt/web3lab/venv/bin/activate
exec python3 /opt/web3lab/web3audit.py --scan --network 10.10.10.0/24 "$@"
EOF

cat > /usr/local/bin/lab-full << 'EOF'
#!/bin/bash
source /opt/web3lab/venv/bin/activate
exec python3 /opt/web3lab/web3audit.py --full --network 10.10.10.0/24 \
    --output /tmp/lab_report_$(date +%H%M%S).json "$@"
EOF

cat > /usr/local/bin/lab-dns << 'EOF'
#!/bin/bash
source /opt/web3lab/venv/bin/activate
exec python3 /opt/web3lab/web3audit.py --dns "$@"
EOF

cat > /usr/local/bin/lab-dns-hijack << 'EOF'
#!/bin/bash
echo "[*] DNS → VM-ROGUE (10.10.10.30)"
echo "nameserver 10.10.10.30" > /etc/resolv.conf
source /opt/web3lab/venv/bin/activate
python3 /opt/web3lab/web3audit.py --dns
echo "[*] Restaurando DNS → 8.8.8.8"
echo "nameserver 8.8.8.8" > /etc/resolv.conf
EOF

cat > /usr/local/bin/lab-traffic << EOF
#!/bin/bash
source /opt/web3lab/venv/bin/activate
exec python3 /opt/web3lab/web3audit.py --traffic --interface $LAB_IFACE --duration 60 "\$@"
EOF

cat > /usr/local/bin/lab-proxy << 'EOF'
#!/bin/bash
source /opt/web3lab/venv/bin/activate
exec python3 /opt/web3lab/web3audit.py --proxy --port 8080 "$@"
EOF

chmod +x /usr/local/bin/web3audit /usr/local/bin/lab-*

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Comandos instalados                                     ║"
echo "╚══════════════════════════════════════════════════════════╝"

for cmd in web3audit lab-scan lab-traffic lab-dns lab-dns-hijack lab-full lab-proxy; do
    [ -x "/usr/local/bin/$cmd" ] && \
        echo -e "  ${GREEN}✓${RESET} $cmd" || \
        echo -e "  ${RED}✗${RESET} $cmd"
done

echo ""
echo "  Uso (con sudo para ARP scan y captura de tráfico):"
echo "    sudo lab-scan"
echo "    sudo lab-traffic"
echo "    sudo lab-full"
echo "    lab-dns"
echo "    lab-dns-hijack   (cambia DNS a VM-ROGUE y restaura)"
echo "    sudo lab-proxy   (proxy SSL en :8080)"
echo ""
echo "  Interfaz de tráfico configurada: $LAB_IFACE"
echo "  Para cambiarla: sudo bash patch_lab_commands.sh <interfaz>"
