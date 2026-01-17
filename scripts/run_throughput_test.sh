#!/bin/bash

# Duração do teste em segundos (ex: 300s = 5 minutos)
DURATION=300
OUTPUT_FILE=${1:-"throughput_results.json"}
TEST_START=$(date +%s)

echo "[TESTE] Iniciando servidor iperf3 no Bob..."
docker exec -d bob iperf3 -s

echo "[TESTE] Aguardando servidor iniciar..."
sleep 2

# Registra o Timestamp de INÍCIO (importante para sincronizar com o CSV do controlador)
START_TIME=$(date +%s.%N)
echo "[TESTE] Timestamp de Inicio (Unix): $START_TIME"

echo "[TESTE] Iniciando cliente iperf3 na Alice (enviando para Bob por $DURATION segundos)..."
# O flag -J gera saída JSON. O flag --logfile salva em arquivo (no container, mapeado para host)
docker exec alice iperf3 -c 192.168.100.11 -t $DURATION -J --logfile /scripts/$OUTPUT_FILE

# Caminhos no host para agregação
TMP_FILE_HOST="$(pwd)/scripts/$OUTPUT_FILE"
AGG_FILE_HOST="$(pwd)/scripts/throughput_combined.json"

# Agrega o resultado em um único JSON (lista)
echo "[TESTE] Agregando resultado em $AGG_FILE_HOST"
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
echo "[TESTE] Teste finalizado em ${TEST_DURATION}s (esperado: ${DURATION}s)"