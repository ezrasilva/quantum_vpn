#!/bin/bash

# Configurações do Teste
DURATION=300            # 5 minutos
BITRATE="5M"            # 5 Mbps (Simula vídeo HD)
LOG_FILE=${1:-"/scripts/video_metrics.json"}
TEST_START=$(date +%s)

echo "[VIDEO-TEST] 1. Iniciando servidor UDP no Bob..."
docker exec -d bob iperf3 -s

echo "[VIDEO-TEST] 2. Aguardando servidor subir..."
sleep 2

# Timestamp de início para sincronizar com o CSV do controlador
START_TIME=$(date +%s.%N)
echo "[VIDEO-TEST] Timestamp de Início: $START_TIME"

echo "[VIDEO-TEST] 3. Iniciando streaming simulado (Alice -> Bob)..."
echo "   -> Modo: UDP"
echo "   -> Bitrate: $BITRATE"
echo "   -> Duração: ${DURATION}s"

# Comando iperf3 para UDP (-u):
# -b: Banda fixa (importante para medir jitter, senão ele inunda a rede)
# -J: Saída JSON para gráficos
# --len 1400: Tamanho do pacote próximo ao MTU real
if [[ "$LOG_FILE" != /* ]]; then
    # Se não for caminho absoluto, assume /scripts/
    DOCKER_LOG_PATH="/scripts/$LOG_FILE"
else
    DOCKER_LOG_PATH="$LOG_FILE"
fi

# Executa iperf3 com caminho resolvido no container
docker exec alice iperf3 -c 192.168.100.11 -u -b $BITRATE --length 1400 -t $DURATION -i 1 -J --get-server-output --logfile "$DOCKER_LOG_PATH"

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
echo "[VIDEO-TEST] Teste finalizado em ${TEST_DURATION}s (esperado: ${DURATION}s)"
echo "[VIDEO-TEST] Arquivo combinado: $AGG_PATH"
echo "[VIDEO-TEST] Métricas salvas em: $DOCKER_LOG_PATH"