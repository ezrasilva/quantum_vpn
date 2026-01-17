#!/bin/bash

# Define diretório base absoluto
BASE_DIR="/home/esdras/quantum_vpn/scripts"
# Arquivo de saída
OUTPUT_FILE="$BASE_DIR/resource_metrics.csv"

# Variável de controle para parar o loop
RUNNING=1

# Captura tempo inicial
START_TIME=$(date +%s.%N)

# Handler para sinais de encerramento
cleanup_monitor() {
    echo "[MONITOR] Recebido sinal de parada. Encerrando coleta..."
    RUNNING=0
}

# Registrar trap para SIGTERM e SIGINT
trap cleanup_monitor SIGTERM SIGINT

echo "[MONITOR] Iniciando coleta de recursos (CPU/RAM)..."
echo "[MONITOR] Pressione CTRL+C para parar."

# Loop de coleta (intervalo de ~1s)
while [ $RUNNING -eq 1 ]; do
    # Usa timestamp absoluto Unix para consistência com experiment_metrics.csv
    TIMESTAMP=$(date +%s.%N)
    
    # Coleta stats de Alice e Orchestrator
    # Formato customizado do docker stats para facilitar o parsing
    # {{.Name}},{{.CPUPerc}},{{.MemUsage}}
    docker stats alice orchestrator --no-stream --format "{{.Name}},{{.CPUPerc}},{{.MemUsage}}" 2>/dev/null | while read line; do
        
        # Limpeza de strings (remove %, MiB, GiB para ficar só número)
        # Exemplo entrada: alice,12.5%,50.2MiB / 1GiB
        
        CONTAINER=$(echo $line | cut -d',' -f1)
        CPU_RAW=$(echo $line | cut -d',' -f2 | tr -d '%')
        MEM_RAW=$(echo $line | cut -d',' -f3 | awk '{print $1}' | tr -d 'MiB' | tr -d 'GiB')
        
        # Salva no CSV: timestamp,container,cpu_perc,mem_mib (timestamp absoluto Unix)
        echo "$TIMESTAMP,$CONTAINER,$CPU_RAW,$MEM_RAW" >> $OUTPUT_FILE
    done
    
    sleep 1
done

echo "[MONITOR] Coleta encerrada. Dados salvos em $OUTPUT_FILE"