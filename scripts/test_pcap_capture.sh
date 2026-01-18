#!/bin/bash
# Script de teste rápido da captura PCAP

echo "[TEST] Iniciando captura em background..."
PCAP_TEST="/scripts/test_capture.pcap"
docker exec -d alice tcpdump -i eth0 -w "$PCAP_TEST" 'esp or (udp port 5201)' 2>/dev/null

echo "[TEST] Aguardando 2s..."
sleep 2

echo "[TEST] Gerando tráfego UDP de teste (Alice -> Bob)..."
docker exec -d bob nc -u -l 5201
sleep 1
docker exec alice bash -c "echo 'test packet' | nc -u 192.168.100.11 5201"

echo "[TEST] Aguardando mais 3s para captura..."
sleep 3

echo "[TEST] Parando tcpdump..."
docker exec alice pkill -SIGTERM tcpdump 2>/dev/null || true
sleep 2

echo "[TEST] Verificando tamanho do PCAP..."
docker exec alice ls -lh "$PCAP_TEST"

echo "[TEST] Contando pacotes capturados..."
docker exec alice tcpdump -r "$PCAP_TEST" 2>/dev/null | wc -l

echo "[TEST] Limpando..."
docker exec alice rm -f "$PCAP_TEST"
docker exec bob pkill nc 2>/dev/null || true

echo "[TEST] Teste concluído!"
