#!/bin/bash

# Teste de transferência de arquivo real (HTTP download via Python) em PARALELO
# Gera arquivos nos servidores, serve via http.server, baixa nos clientes e mede tempo/vazão
# Uso: ./run_file_transfer_test.sh [output_json] [size_mb]

OUTPUT_FILE=${1:-"file_transfer_results.json"}
SIZE_MB=${2:-200}
TEST_START=$(date +%s)

echo "[FILE] Preparando arquivos de ${SIZE_MB} MB no Bob e Dave..."
docker exec bob bash -c "dd if=/dev/zero of=/scripts/large_bob.bin bs=1M count=${SIZE_MB} status=none"
docker exec dave bash -c "dd if=/dev/zero of=/scripts/large_dave.bin bs=1M count=${SIZE_MB} status=none"

echo "[FILE] Iniciando servidores HTTP:"
echo "   -> Bob na porta 8080"
echo "   -> Dave na porta 8081"
docker exec -d bob python3 -m http.server 8080 --directory /scripts
docker exec -d dave python3 -m http.server 8081 --directory /scripts
sleep 2

START_TIME=$(date +%s.%N)
echo "[FILE] Timestamp de início: $START_TIME"

echo "[FILE] Baixando arquivos em PARALELO:"
echo "   -> Alice <- Bob (192.168.100.11:8080)"
echo "   -> Carol <- Dave (192.168.100.13:8081)"

# Alice <- Bob (background)
docker exec -d alice python3 - << 'PY'
import time, urllib.request
url = 'http://192.168.100.11:8080/large_bob.bin'
out_path = '/scripts/downloaded_alice.bin'
start = time.time()
urllib.request.urlretrieve(url, out_path)
end = time.time()
with open('/scripts/alice_download_time.txt', 'w') as f:
    f.write(f"{end-start}")
PY

# Carol <- Dave (background)
docker exec -d carol python3 - << 'PY'
import time, urllib.request
url = 'http://192.168.100.13:8081/large_dave.bin'
out_path = '/scripts/downloaded_carol.bin'
start = time.time()
urllib.request.urlretrieve(url, out_path)
end = time.time()
with open('/scripts/carol_download_time.txt', 'w') as f:
    f.write(f"{end-start}")
PY

echo "[FILE] Aguardando conclusão dos downloads..."
sleep $((SIZE_MB / 10 + 10))  # Estimativa: ~10MB/s + margem

# Ler durações de ambos os downloads
DURATION_AB=$(docker exec alice cat /scripts/alice_download_time.txt 2>/dev/null || echo "0")
DURATION_CD=$(docker exec carol cat /scripts/carol_download_time.txt 2>/dev/null || echo "0")

# Calcular vazão em Mbps para ambos
THROUGHPUT_AB=$(python3 - << PY
size_mb = float(${SIZE_MB})
duration = float(${DURATION_AB}) if float(${DURATION_AB}) > 0 else 0.000001
mbps = (size_mb * 8.0) / duration
print(f"{mbps:.3f}")
PY
)

THROUGHPUT_CD=$(python3 - << PY
size_mb = float(${SIZE_MB})
duration = float(${DURATION_CD}) if float(${DURATION_CD}) > 0 else 0.000001
mbps = (size_mb * 8.0) / duration
print(f"{mbps:.3f}")
PY
)

# Salvar resultados JSON individuais
OUTPUT_AB="${OUTPUT_FILE%.json}_alice_bob.json"
OUTPUT_CD="${OUTPUT_FILE%.json}_carol_dave.json"

TMP_FILE_AB="$(pwd)/scripts/${OUTPUT_AB}"
TMP_FILE_CD="$(pwd)/scripts/${OUTPUT_CD}"

cat > "$TMP_FILE_AB" << JSON
{
  "pair": "alice-bob",
  "size_mb": ${SIZE_MB},
  "duration_sec": ${DURATION_AB},
  "throughput_mbps": ${THROUGHPUT_AB},
  "start_ts": "${START_TIME}",
  "end_ts": "$(date +%s.%N)",
  "server": "bob",
  "client": "alice"
}
JSON

cat > "$TMP_FILE_CD" << JSON
{
  "pair": "carol-dave",
  "size_mb": ${SIZE_MB},
  "duration_sec": ${DURATION_CD},
  "throughput_mbps": ${THROUGHPUT_CD},
  "start_ts": "${START_TIME}",
  "end_ts": "$(date +%s.%N)",
  "server": "dave",
  "client": "carol"
}
JSON

# Agregar em arquivo combinado
AGG_FILE_HOST="$(pwd)/scripts/file_transfer_combined.json"
echo "[FILE] Agregando resultados em: $AGG_FILE_HOST"

for pair_file in "$OUTPUT_AB" "$OUTPUT_CD"; do
    TMP_PATH="$(pwd)/scripts/$pair_file" AGG_PATH="$AGG_FILE_HOST" python3 - << 'PY'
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
done

# Encerrar servidores HTTP
echo "[FILE] Encerrando servidores HTTP..."
docker exec bob pkill -f "http.server" 2>/dev/null || true
docker exec dave pkill -f "http.server" 2>/dev/null || true

TEST_END=$(date +%s)
TEST_DURATION=$((TEST_END - TEST_START))
echo "[FILE] Testes paralelos finalizados em ${TEST_DURATION}s"
echo "[FILE] Alice-Bob: ${THROUGHPUT_AB} Mbps"
echo "[FILE] Carol-Dave: ${THROUGHPUT_CD} Mbps"
echo "[FILE] Resultado agregado: $AGG_FILE_HOST"
