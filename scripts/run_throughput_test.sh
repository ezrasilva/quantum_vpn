#!/bin/bash

# Duração do teste em segundos (ex: 300s = 5 minutos)
DURATION=300
OUTPUT_FILE=${1:-"throughput_results.json"}
TEST_START=$(date +%s)

echo "[TESTE] Iniciando servidores iperf3 no Bob (porta 5201) e Dave (porta 5202)..."
docker exec -d bob iperf3 -s -p 5201
docker exec -d dave iperf3 -s -p 5202

echo "[TESTE] Aguardando servidores iniciarem..."
sleep 2

# Registra o Timestamp de INÍCIO (importante para sincronizar com o CSV do controlador)
START_TIME=$(date +%s.%N)
echo "[TESTE] Timestamp de Inicio (Unix): $START_TIME"

echo "[TESTE] Iniciando clientes iperf3 em PARALELO:"
echo "   -> Alice -> Bob (192.168.100.11:5201)"
echo "   -> Carol -> Dave (192.168.100.13:5202)"

# Alice -> Bob (background)
OUTPUT_AB="${OUTPUT_FILE%.json}_alice_bob.json"
docker exec -d alice iperf3 -c 192.168.100.11 -p 5201 -t $DURATION -J --logfile /scripts/$OUTPUT_AB

# Carol -> Dave (background)
OUTPUT_CD="${OUTPUT_FILE%.json}_carol_dave.json"
docker exec -d carol iperf3 -c 192.168.100.13 -p 5202 -t $DURATION -J --logfile /scripts/$OUTPUT_CD

echo "[TESTE] Aguardando $DURATION segundos para conclusão dos testes paralelos..."
sleep $DURATION

# Agregar resultados de ambos os pares
AGG_FILE_HOST="$(pwd)/scripts/throughput_combined.json"
echo "[TESTE] Agregando resultados em $AGG_FILE_HOST"

for pair_file in "$OUTPUT_AB" "$OUTPUT_CD"; do
    TMP_FILE_HOST="$(pwd)/scripts/$pair_file"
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

TEST_END=$(date +%s)
TEST_DURATION=$((TEST_END - TEST_START))
echo "[TESTE] Testes paralelos finalizados em ${TEST_DURATION}s (esperado: ${DURATION}s)"
echo "[TESTE] Resultados: Alice-Bob + Carol-Dave agregados em $AGG_FILE_HOST"