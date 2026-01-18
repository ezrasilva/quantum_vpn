#!/bin/bash

# Configurações do Teste
DURATION=300            # 5 minutos
BITRATE="5M"            # 5 Mbps (Simula vídeo HD)
LOG_FILE=${1:-"/scripts/video_metrics.json"}
TEST_START=$(date +%s)
PCAP_FILE_AB="/scripts/video_capture_ab_$(date +%s).pcap"
PCAP_FILE_CD="/scripts/video_capture_cd_$(date +%s).pcap"

echo "[VIDEO-TEST] 1. Iniciando servidores UDP no Bob (porta 5201) e Dave (porta 5202)..."
docker exec -d bob iperf3 -s -p 5201
docker exec -d dave iperf3 -s -p 5202

echo "[VIDEO-TEST] 2. Aguardando servidores subirem..."
sleep 2

# Timestamp de início para sincronizar com o CSV do controlador
START_TIME=$(date +%s.%N)
echo "[VIDEO-TEST] Timestamp de Início: $START_TIME"

# Inicia capturas de pacotes em background para ambos os pares
echo "[VIDEO-TEST] Iniciando capturas tcpdump (ESP + UDP, all interfaces)..."
docker exec -d alice tcpdump -i any -w "$PCAP_FILE_AB" 'esp or (udp port 5201)' 2>/dev/null
docker exec -d carol tcpdump -i any -w "$PCAP_FILE_CD" 'esp or (udp port 5202)' 2>/dev/null
sleep 2  # Aguarda tcpdump estar pronto

echo "[VIDEO-TEST] 3. Iniciando streaming simulado em PARALELO:"
echo "   -> Alice -> Bob (192.168.100.11:5201)"
echo "   -> Carol -> Dave (192.168.100.13:5202)"
echo "   -> Modo: UDP, Bitrate: $BITRATE, Duração: ${DURATION}s"

# Define caminhos de saída para ambos os pares
LOG_FILE_AB="${LOG_FILE%.json}_alice_bob.json"
LOG_FILE_CD="${LOG_FILE%.json}_carol_dave.json"

DOCKER_LOG_AB="/scripts/$LOG_FILE_AB"
DOCKER_LOG_CD="/scripts/$LOG_FILE_CD"

# Alice -> Bob (background)
docker exec -d alice iperf3 -c 192.168.100.11 -p 5201 -u -b $BITRATE --length 1400 -t $DURATION -i 1 -J --get-server-output --logfile "$DOCKER_LOG_AB"

# Carol -> Dave (background)
docker exec -d carol iperf3 -c 192.168.100.13 -p 5202 -u -b $BITRATE --length 1400 -t $DURATION -i 1 -J --get-server-output --logfile "$DOCKER_LOG_CD"

echo "[VIDEO-TEST] Aguardando $DURATION segundos para conclusão dos testes paralelos..."
sleep $DURATION

# Caminhos no host para agregação
if [[ "$DOCKER_LOG_PATH" == /scripts/* ]]; then
    TMP_FILE_HOST="$(pwd)/scripts/$(basename "$DOCKER_LOG_PATH")"
else
    TMP_FILE_HOST="$DOCKER_LOG_PATH"
fi
AGG_FILE_HOST="$(pwd)/scripts/video_combined.json"

echo "[VIDEO-TEST] Agregando resultado em: $AGG_FILE_HOST"
TMP_PATH="$TMP_FILE_HOST" AGG_PATH="$AGG_FILE_HOST" python3 - << 'PY'
import json, os
tmp = os.environ['TMP_PATH']
agg = os.environ['AGG_PATH']
with open(tmp, 'r') as f:
    data = json.load(f)
try:
    with open(agg, 'r') as f:
        arr = json.load(f)
        if not isinstance(arr, list):
            arr = [arr]
except Exception:
    arr = []
arr.append(data)
with open(agg, 'w') as f:
    json.dump(arr, f, indent=2)
PY

TEST_END=$(date +%s)
TEST_DURATION=$((TEST_END - TEST_START))

# Aguarda tcpdump finalizar a escrita
echo "[VIDEO-TEST] Finalizando capturas tcpdump..."
sleep 2
docker exec alice pkill -SIGTERM tcpdump 2>/dev/null || true
docker exec carol pkill -SIGTERM tcpdump 2>/dev/null || true
sleep 1

# Agregar resultados de ambos os pares
AGG_FILE_HOST="$(pwd)/scripts/video_combined.json"
echo "[VIDEO-TEST] Agregando resultados em: $AGG_FILE_HOST"

for pair_log in "$LOG_FILE_AB" "$LOG_FILE_CD"; do
    TMP_FILE_HOST="$(pwd)/scripts/$pair_log"
    if [ -f "$TMP_FILE_HOST" ]; then
        TMP_PATH="$TMP_FILE_HOST" AGG_PATH="$AGG_FILE_HOST" python3 - << 'PY'
import json, os
tmp = os.environ['TMP_PATH']
agg = os.environ['AGG_PATH']
with open(tmp, 'r') as f:
    data = json.load(f)
try:
    with open(agg, 'r') as f:
        arr = json.load(f)
        if not isinstance(arr, list):
            arr = [arr]
except Exception:
    arr = []
arr.append(data)
with open(agg, 'w') as f:
    json.dump(arr, f, indent=2)
PY
    fi
done

# Analisar PCAPs com tshark
for pcap_pair in "$PCAP_FILE_AB:alice" "$PCAP_FILE_CD:carol"; do
    PCAP=$(echo $pcap_pair | cut -d: -f1)
    NODE=$(echo $pcap_pair | cut -d: -f2)
    PCAP_HOST="$(pwd)/scripts/$(basename "$PCAP")"
    PCAP_ANALYSIS="${PCAP_HOST%.pcap}_analysis.txt"
    echo "[VIDEO-TEST] Analisando captura $NODE com tshark..."
    docker exec $NODE tshark -r "$PCAP" -q -z io,stat,1 > "$PCAP_ANALYSIS" 2>/dev/null || echo "[AVISO] tshark não disponível ou pcap vazio para $NODE"
done

echo "[VIDEO-TEST] Testes paralelos finalizados em ${TEST_DURATION}s (esperado: ${DURATION}s)"
echo "[VIDEO-TEST] Arquivo combinado: $AGG_FILE_HOST"
echo "[VIDEO-TEST] Métricas Alice-Bob: $(pwd)/scripts/$LOG_FILE_AB"
echo "[VIDEO-TEST] Métricas Carol-Dave: $(pwd)/scripts/$LOG_FILE_CD"
echo "[VIDEO-TEST] Captura Alice-Bob: $(pwd)/scripts/$(basename $PCAP_FILE_AB)"
echo "[VIDEO-TEST] Captura Carol-Dave: $(pwd)/scripts/$(basename $PCAP_FILE_CD)"