#!/bin/bash
# =============================================================
#  run_lab_tests.sh — VM-ATTACKER (10.10.10.10)
#  Suite de tests completa para validar web3audit
#  Ejecutar después de tener todas las VMs activas
# =============================================================

VENV="/opt/web3lab/venv"
AUDIT="python3 /opt/web3lab/web3audit.py"
NETWORK="10.10.10.0/24"
REPORT_DIR="/tmp/lab_reports"
IFACE=${1:-eth0}

# IPs del laboratorio
IP_VICTIM="10.10.10.105"
IP_NODE="10.10.10.106"
IP_ROGUE="10.10.10.30"
IP_HWSIM="10.10.10.107"

# Activar venv si existe
[ -f "$VENV/bin/activate" ] && source "$VENV/bin/activate"

mkdir -p "$REPORT_DIR"

# Colores ANSI
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

banner() {
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}║${RESET}  ${BOLD}$1${RESET}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════╝${RESET}"
}

pass() { echo -e "  ${GREEN}[PASS]${RESET} $1"; }
fail() { echo -e "  ${RED}[FAIL]${RESET} $1"; }
info() { echo -e "  ${YELLOW}[INFO]${RESET} $1"; }
step() { echo -e "\n  ${CYAN}[TEST $1]${RESET} $2"; }

TOTAL=0; PASSED=0; FAILED=0

run_test() {
    local id="$1" desc="$2"
    shift 2
    ((TOTAL++))
    step "$id" "$desc"
    if eval "$@"; then
        pass "$desc"
        ((PASSED++))
    else
        fail "$desc (código: $?)"
        ((FAILED++))
    fi
}

# ═══════════════════════════════════════════════════════════
banner "FASE 0: Conectividad previa"
# ═══════════════════════════════════════════════════════════

echo ""
info "Verificando que las VMs responden..."

for vm_ip in 10.10.10.105 10.10.10.30 10.10.10.106 10.10.10.107; do
    if ping -c 1 -W 2 "$vm_ip" &>/dev/null; then
        pass "VM $vm_ip alcanzable"
    else
        fail "VM $vm_ip NO responde — ¿está encendida?"
    fi
done

# ═══════════════════════════════════════════════════════════
banner "FASE 1: Escaneo ARP y Detección de Hosts"
# ═══════════════════════════════════════════════════════════

TEST_REPORT="$REPORT_DIR/test1_scan.json"
info "Ejecutando escaneo ARP en $NETWORK..."

$AUDIT --scan --network "$NETWORK" --output "$TEST_REPORT" 2>&1 | tail -20

run_test "1.1" "Reporte JSON generado" \
    "[ -f '$TEST_REPORT' ]"

run_test "1.2" "VM-VICTIM ($IP_VICTIM) detectada" \
    "grep -q '$IP_VICTIM' '$TEST_REPORT' 2>/dev/null"

run_test "1.3" "VM-NODE ($IP_NODE) detectada" \
    "grep -q '$IP_NODE' '$TEST_REPORT' 2>/dev/null"

run_test "1.4" "VM-HARDWARE-SIM ($IP_HWSIM) detectada" \
    "grep -q '$IP_HWSIM' '$TEST_REPORT' 2>/dev/null"

# ═══════════════════════════════════════════════════════════
banner "FASE 2: Detección de Servicios RPC"
# ═══════════════════════════════════════════════════════════

info "Probando conectividad manual a servicios RPC..."

run_test "2.1" "Ganache :8545 en VM-VICTIM responde" \
    "curl -s -X POST http://$IP_VICTIM:8545 \
     -H 'Content-Type: application/json' \
     -d '{\"jsonrpc\":\"2.0\",\"method\":\"eth_blockNumber\",\"params\":[],\"id\":1}' \
     | grep -q result"

run_test "2.2" "Mock RPC :8545 en VM-NODE responde" \
    "curl -s -X POST http://$IP_NODE:8545 \
     -H 'Content-Type: application/json' \
     -d '{\"jsonrpc\":\"2.0\",\"method\":\"eth_accounts\",\"params\":[],\"id\":1}' \
     | grep -q '0xDead'"

run_test "2.3" "Hardhat :9545 en VM-NODE responde" \
    "curl -s -X POST http://$IP_NODE:9545 \
     -H 'Content-Type: application/json' \
     -d '{\"jsonrpc\":\"2.0\",\"method\":\"eth_chainId\",\"params\":[],\"id\":1}' \
     | grep -q result"

run_test "2.4" "IPFS API :5001 en VM-NODE responde" \
    "curl -s http://$IP_NODE:5001/api/v0/id --max-time 3 | grep -q ID"

run_test "2.5" "Alerta CRÍTICO: eth_accounts expuestas en VM-NODE" \
    "curl -s -X POST http://$IP_NODE:8545 \
     -d '{\"jsonrpc\":\"2.0\",\"method\":\"eth_accounts\",\"params\":[],\"id\":1}' \
     -H 'Content-Type: application/json' | python3 -c \
     'import json,sys; d=json.load(sys.stdin); exit(0 if d.get(\"result\") else 1)'"

# ═══════════════════════════════════════════════════════════
banner "FASE 3: Análisis de Tráfico JSON-RPC"
# ═══════════════════════════════════════════════════════════

TRAFFIC_REPORT="$REPORT_DIR/test3_traffic.json"
info "Capturando tráfico 45s mientras VM-VICTIM genera txs..."
info "(Asegúrate de que tx-simulator.service está activo en VM-VICTIM)"

# Lanzar captura en background y también generar tráfico local
$AUDIT --traffic --interface "$IFACE" --duration 45 \
       --output "$TRAFFIC_REPORT" 2>&1 &
AUDIT_PID=$!

# Generar tráfico de prueba adicional desde aquí
sleep 3
info "Generando tráfico de prueba adicional..."

# Simular MetaMask User-Agent
for method in eth_accounts eth_blockNumber "personal_sign"; do
    curl -s -X POST "http://$IP_VICTIM:8545" \
         -H 'Content-Type: application/json' \
         -H 'User-Agent: MetaMask/11.0.0' \
         -d "{\"jsonrpc\":\"2.0\",\"method\":\"$method\",\"params\":[],\"id\":1}" \
         > /dev/null 2>&1 || true
done

wait $AUDIT_PID 2>/dev/null || true

run_test "3.1" "Reporte de tráfico generado" \
    "[ -f '$TRAFFIC_REPORT' ]"

run_test "3.2" "Al menos 1 hallazgo de tráfico registrado" \
    "python3 -c \"import json; d=json.load(open('$TRAFFIC_REPORT')); exit(0 if len(d.get('traffic',[])) > 0 else 1)\" 2>/dev/null"

# ═══════════════════════════════════════════════════════════
banner "FASE 4: Verificación DNS Anti-Hijacking"
# ═══════════════════════════════════════════════════════════

DNS_REPORT="$REPORT_DIR/test4_dns.json"

# Configurar DNS de VM-ROGUE temporalmente para el test
ORIGINAL_DNS=$(cat /etc/resolv.conf | grep nameserver | head -1 | awk '{print $2}')
echo "nameserver $IP_ROGUE" > /etc/resolv.conf
info "DNS apuntado a VM-ROGUE ($IP_ROGUE) para test de hijacking..."

$AUDIT --dns --output "$DNS_REPORT" 2>&1

run_test "4.1" "Reporte DNS generado" \
    "[ -f '$DNS_REPORT' ]"

run_test "4.2" "DNS check detecta dominios resueltos" \
    "python3 -c \"import json; d=json.load(open('$DNS_REPORT')); exit(0 if len(d.get('dns',[])) > 0 else 1)\" 2>/dev/null"

run_test "4.3" "Detecta resolución a IP privada (DNS hijack)" \
    "python3 -c \"
import json
d = json.load(open('$DNS_REPORT'))
risks = [r for r in d.get('dns',[]) if r.get('risk') in ('ALTO','CRÍTICO')]
exit(0 if risks else 1)
\" 2>/dev/null"

info "Restaurando DNS original ($ORIGINAL_DNS)..."
echo "nameserver $ORIGINAL_DNS" > /etc/resolv.conf

# ═══════════════════════════════════════════════════════════
banner "FASE 5: Hardware Wallet Inventory"
# ═══════════════════════════════════════════════════════════

HW_REPORT="$REPORT_DIR/test5_hw.json"
$AUDIT --scan --network "$NETWORK" --output "$HW_REPORT" 2>&1 | tail -5

run_test "5.1" "Hardware wallet detectada por OUI" \
    "python3 -c \"
import json
d = json.load(open('$HW_REPORT'))
hw = d.get('hw_inventory', [])
exit(0 if any('Ledger' in h.get('vendor','') for h in hw) else 1)
\" 2>/dev/null"

run_test "5.2" "IP de hardware wallet correcta ($IP_HWSIM)" \
    "python3 -c \"
import json
d = json.load(open('$HW_REPORT'))
hw = d.get('hw_inventory', [])
exit(0 if any(h.get('ip') == '$IP_HWSIM' for h in hw) else 1)
\" 2>/dev/null"

# ═══════════════════════════════════════════════════════════
banner "FASE 6: Proxy SSL (verificación de configuración)"
# ═══════════════════════════════════════════════════════════

run_test "6.1" "mitmproxy instalado" \
    "command -v mitmdump &>/dev/null"

run_test "6.2" "CA autofirmada generada" \
    "[ -f '/root/.web3audit/ssl/ca.crt' ]"

run_test "6.3" "Addon Web3 creado" \
    "[ -f '/root/.web3audit/web3_addon.py' ]"

# Test rápido: lanzar proxy 5s y verificar que arranca
info "Test rápido del proxy SSL (5 segundos)..."
timeout 5 $AUDIT --proxy --port 18080 > /dev/null 2>&1 &
PROXY_PID=$!
sleep 2

run_test "6.4" "Puerto proxy escuchando" \
    "nc -z localhost 18080 2>/dev/null"

kill $PROXY_PID 2>/dev/null || true
wait $PROXY_PID 2>/dev/null || true

# ═══════════════════════════════════════════════════════════
banner "RESUMEN FINAL"
# ═══════════════════════════════════════════════════════════

echo ""
echo -e "  Tests totales:  ${BOLD}$TOTAL${RESET}"
echo -e "  ${GREEN}Pasados:${RESET}        ${BOLD}$PASSED${RESET}"
echo -e "  ${RED}Fallidos:${RESET}       ${BOLD}$FAILED${RESET}"
echo ""

PCT=$(( PASSED * 100 / TOTAL ))
if [ "$PCT" -ge 90 ]; then
    echo -e "  ${GREEN}${BOLD}✓ LABORATORIO FUNCIONAL ($PCT% tests pasados)${RESET}"
elif [ "$PCT" -ge 60 ]; then
    echo -e "  ${YELLOW}${BOLD}⚠ LABORATORIO PARCIAL ($PCT% tests pasados)${RESET}"
    echo -e "  ${YELLOW}  Revisa los tests fallidos y verifica que las VMs estén activas${RESET}"
else
    echo -e "  ${RED}${BOLD}✗ LABORATORIO CON PROBLEMAS ($PCT% tests pasados)${RESET}"
    echo -e "  ${RED}  Verifica que todas las VMs estén encendidas y configuradas${RESET}"
fi

echo ""
echo -e "  Reportes guardados en: ${CYAN}$REPORT_DIR/${RESET}"
ls -la "$REPORT_DIR/"*.json 2>/dev/null || true

echo ""
