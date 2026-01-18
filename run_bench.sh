#!/bin/bash

# Duração total do experimento: 30 minutos = 1800 segundos
DURATION_DEFAULT=1800
DURATION=${2:-$DURATION_DEFAULT}
START_TIME=$(date +%s)

# Função para mostrar tempo decorrido
show_elapsed() {
    local current=$(date +%s)
    local elapsed=$((current - START_TIME))
    local mins=$((elapsed / 60))
    local secs=$((elapsed % 60))
    echo "[⏱ Elapsed: ${mins}m${secs}s]"
}

# Controle de time-box (preenchimento até DURATION)
# Use terceiro argumento "no-timebox" para desativar
TIMEBOX=1
if [ "$3" = "no-timebox" ]; then
    TIMEBOX=0
fi
# CONFIGURAÇÕES DE REDE (pode ser customizado)
# Valores: perfect, lan, wifi-good, wifi-medium, wifi-poor, 4g-good, 4g-medium, 4g-poor, satellite, 3g, congested
NETWORK_PROFILE=${1:-"perfect"}

# Número de iterações de teste (2 throughput + 2 video + 2 filetransfer)
NUM_ITERATIONS=2

# Calcula duração estimada real dos testes
TEST_ESTIMATE=$((NUM_ITERATIONS * 345))  # 2 iterações × (300s throughput + 30s video + 15s pauses)

# Função para verificar se ainda há tempo disponível
check_time_remaining() {
    local current=$(date +%s)
    local elapsed=$((current - START_TIME))
    local remaining=$((DURATION - elapsed))
    if [ $remaining -le 0 ]; then
        echo "[TIMEOUT] Tempo limite de $DURATION s atingido. Encerrando experimento..."
        return 1
    fi
    return 0
}

echo "=============================================="
echo "Iniciando Benchmark Quantum VPN"
echo "Iterações: $NUM_ITERATIONS (2 throughput + 2 video + 2 filetransfer)"
if [ $TIMEBOX -eq 1 ]; then
    echo "Modo: TIME-BOX (máximo $DURATION s, encerra ao atingir)"
else
    echo "Modo: NO-TIMEBOX (apenas $NUM_ITERATIONS iterações de teste ~$TEST_ESTIMATE s)"
fi
echo "Perfil de Rede: $NETWORK_PROFILE"
echo "Saída de métricas: scripts/experiment_metrics.csv"
echo "=============================================="

# Função de limpeza
cleanup() {
    echo ""
    echo "=============================================="
    echo "Encerrando experimento..."
    
    # Mata o processo de logs se estiver rodando
    if [ -n "$LOG_PID" ]; then
        kill $LOG_PID 2>/dev/null
    fi
    
    # Mata o monitor de recursos se estiver rodando
    if [ -n "$MONITOR_PID" ]; then
        echo "[Cleanup] Parando monitor de recursos (PID $MONITOR_PID)..."
        kill -TERM $MONITOR_PID 2>/dev/null
        wait $MONITOR_PID 2>/dev/null
    fi
    
    docker compose down
    echo "Ambiente desligado."
    exit
}

# Captura sinais para encerramento gracioso
trap cleanup SIGINT SIGTERM

# IMPORTANTE: Limpar métricas ANTES de tudo
echo "[+] Limpando arquivos de métricas anteriores..."
rm -f scripts/experiment_metrics.csv scripts/resource_metrics.csv

# 1. Reset do Ambiente
echo "[+] Reiniciando containers (clean start)..."
docker compose down > /dev/null 2>&1
echo "[+] Aguardando 5s para limpeza completa de processos..."
sleep 5
docker compose up -d
echo "[+] Containers iniciados, aguardando 30s para estabilização dos túneis..."
sleep 30
show_elapsed
echo "[✓] Setup completo"
echo ""

# 1.5 Aplicar perfil de rede (antes dos testes)
validate_network_profile() {
    valid_profiles="perfect lan wifi-good wifi-medium wifi-poor 4g-good 4g-medium 4g-poor satellite 3g congested"
    for profile in $valid_profiles; do
        if [ "$NETWORK_PROFILE" = "$profile" ]; then
            return 0
        fi
    done
    return 1
}

if [ "$NETWORK_PROFILE" != "perfect" ]; then
    echo "[+] Aplicando perfil de rede: $NETWORK_PROFILE"
    if validate_network_profile; then
        python3 scripts/simulate_network_conditions.py --profile "$NETWORK_PROFILE"
        if [ $? -eq 0 ]; then
            echo "[✓] Perfil de rede aplicado com sucesso"
            sleep 3
        else
            echo "[!] Aviso: Falha ao aplicar perfil de rede"
        fi
    else
        echo "[!] Erro: Perfil inválido: $NETWORK_PROFILE"
        echo "    Perfis válidos: perfect lan wifi-good wifi-medium wifi-poor 4g-good 4g-medium 4g-poor satellite 3g congested"
        exit 1
    fi
fi

# 2. Monitoramento de Logs (Background)
echo "[+] Iniciando monitoramento de logs do Orchestrator..."
docker logs -f orchestrator &
LOG_PID=$!

# 2.5 Monitoramento de Recursos (Background)
echo "[+] Iniciando monitoramento de recursos (CPU/Memória)..."
# Limpa arquivo anterior para evitar acúmulo de dados
echo "timestamp,container,cpu_perc,mem_mib" > scripts/resource_metrics.csv
bash scripts/monitor_resources.sh &
MONITOR_PID=$!

# 3. Loop de Testes (5 Iterações)
# Garante permissão de execução
chmod +x scripts/run_throughput_test.sh scripts/run_video_simulation.sh scripts/run_file_transfer_test.sh

echo "[+] Iniciando bateria de testes ($NUM_ITERATIONS loops sequenciais)..."

for i in $(seq 1 $NUM_ITERATIONS); do
    # Verifica tempo restante antes de iniciar iteração
    if ! check_time_remaining; then
        echo "[TIMEOUT] Abortando antes da iteração $i"
        break
    fi
    
    ITER_START=$(date +%s)
    echo ""
    echo "---------------------------------------------------------"
    echo ">>> ITERAÇÃO $i/$NUM_ITERATIONS - Iniciada às $(date)"
    show_elapsed
    echo "---------------------------------------------------------"

    # A. Throughput Test
    THROUGHPUT_LOG="throughput_iter_${i}.json"
    echo "[Iter $i] Rodando run_throughput_test.sh (Log: $THROUGHPUT_LOG)..."
    ./scripts/run_throughput_test.sh "$THROUGHPUT_LOG"
    if [ $? -ne 0 ]; then
        echo "[ERRO] Falha no teste de throughput (Iter $i)"
    fi
    
    # Verifica tempo após throughput
    if ! check_time_remaining; then
        echo "[TIMEOUT] Tempo esgotado após throughput da iteração $i"
        break
    fi
    
    echo "[Iter $i] Pause de 5s..."
    sleep 5

    # B. Video Simulation
    VIDEO_LOG="video_iter_${i}.json"
    echo "[Iter $i] Rodando run_video_simulation.sh (Log: $VIDEO_LOG)..."
    ./scripts/run_video_simulation.sh "$VIDEO_LOG"
    if [ $? -ne 0 ]; then
        echo "[ERRO] Falha na simulação de vídeo (Iter $i)"
    fi

    # C. File Transfer (download HTTP real)
    FILE_LOG="file_transfer_iter_${i}.json"
    echo "[Iter $i] Rodando run_file_transfer_test.sh (Log: $FILE_LOG)..."
    ./scripts/run_file_transfer_test.sh "$FILE_LOG" 200
    if [ $? -ne 0 ]; then
        echo "[ERRO] Falha no teste de transferência de arquivo (Iter $i)"
    fi

    ITER_END=$(date +%s)
    ITER_DURATION=$((ITER_END - ITER_START))
    echo "[Iter $i] Concluída em $ITER_DURATION segundos."
    show_elapsed
    
    # Verifica tempo após video
    if ! check_time_remaining; then
        echo "[TIMEOUT] Tempo esgotado após video da iteração $i"
        break
    fi
    
    # Pequena pausa entre iterações
    if [ $i -lt $NUM_ITERATIONS ]; then
        echo "[Status] Aguardando 10s para próxima iteração..."
        sleep 10
    fi
done

echo ""
echo "---------------------------------------------------------"
echo "[+] Todas as $NUM_ITERATIONS iterações de teste foram concluídas (ou timeout atingido)."
show_elapsed
END_TIME=$(date +%s)
TOTAL_DURATION=$((END_TIME - START_TIME))
echo "[✓] Tempo total de execução: $((TOTAL_DURATION / 60))m $((TOTAL_DURATION % 60))s"
echo "---------------------------------------------------------"
echo ""

# 3.0 Calcular jitter por intervalo (vídeo)
echo "[+] Calculando jitter por intervalo (vídeo)..."
python3 scripts/calculate_jitter.py scripts/video_combined.json -o scripts/video_combined_with_jitter.json
if [ $? -eq 0 ]; then
    echo "[✓] Jitter calculado: scripts/video_combined_with_jitter.json"
else
    echo "[!] Aviso: Falha ao calcular jitter — prosseguindo sem arquivo com jitter"
fi

# 3.1 Armazenar métricas por perfil
METRICS_DIR="metrics/$NETWORK_PROFILE"
echo "[+] Arquivando métricas em: $METRICS_DIR"
mkdir -p "$METRICS_DIR"

if [ -f scripts/experiment_metrics.csv ]; then
    cp -f scripts/experiment_metrics.csv "$METRICS_DIR/experiment_metrics.csv"
fi
if [ -f scripts/resource_metrics.csv ]; then
    cp -f scripts/resource_metrics.csv "$METRICS_DIR/resource_metrics.csv"
fi
if [ -f scripts/throughput_combined.json ]; then
    cp -f scripts/throughput_combined.json "$METRICS_DIR/throughput_combined.json"
fi
if [ -f scripts/video_combined.json ]; then
    cp -f scripts/video_combined.json "$METRICS_DIR/video_combined.json"
fi
if [ -f scripts/video_combined_with_jitter.json ]; then
    cp -f scripts/video_combined_with_jitter.json "$METRICS_DIR/video_combined_with_jitter.json"
fi
if [ -f scripts/file_transfer_combined.json ]; then
    cp -f scripts/file_transfer_combined.json "$METRICS_DIR/file_transfer_combined.json"
fi

echo ""
echo "=========================================="
echo "           BENCHMARK COMPLETO"
echo "=========================================="
show_elapsed
FINAL_TIME=$(date +%s)
TOTAL_DURATION=$((FINAL_TIME - START_TIME))
echo "⏱ Tempo total: $((TOTAL_DURATION / 60))m $((TOTAL_DURATION % 60))s"
echo "📊 Perfil de rede: $NETWORK_PROFILE"
echo "💾 Métricas salvas em: $METRICS_DIR"
echo "=========================================="
echo ""

echo "[Cleanup] Limpando regras de rede..."
python3 scripts/simulate_network_conditions.py --clear 2>/dev/null || true
# 4. Preenchimento de Tempo (Time Boxing), opcional
if [ $TIMEBOX -eq 1 ]; then
    CURRENT_TIME=$(date +%s)
    ELAPSED=$((CURRENT_TIME - START_TIME))
    REMAINING=$((DURATION - ELAPSED))

    if [ $REMAINING -gt 0 ]; then
            echo "[Time-Box] Aguardando $REMAINING segundos para completar a janela de $DURATION s..."
            sleep $REMAINING
    else
            echo "[Time-Box] O tempo de execução ($ELAPSED s) excedeu a janela configurada ($DURATION s)."
    fi
else
    echo "[Time-Box] Desativado (no-timebox). Prosseguindo para encerramento."
fi

# 5. Fim
cleanup
