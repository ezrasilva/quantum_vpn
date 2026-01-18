#!/bin/bash
#
# Script para análise detalhada de arquivos .pcap gerados durante testes
# Uso: ./analyze_pcap.sh video_capture_12345.pcap
#

set -e

PCAP_FILE=$1

if [ -z "$PCAP_FILE" ]; then
    echo "Uso: $0 <arquivo.pcap>"
    exit 1
fi

if [ ! -f "$PCAP_FILE" ]; then
    echo "Erro: Arquivo não encontrado: $PCAP_FILE"
    exit 1
fi

OUTPUT_BASE="${PCAP_FILE%.pcap}"
echo "═══════════════════════════════════════════════════════"
echo "   Análise de Captura de Pacotes"
echo "═══════════════════════════════════════════════════════"
echo "Arquivo: $PCAP_FILE"
echo ""

# 1. Estatísticas gerais
echo "[1/4] Estatísticas Gerais..."
tshark -r "$PCAP_FILE" -q -z io,stat,1 > "${OUTPUT_BASE}_stats.txt"
echo "    ✓ Salvo em: ${OUTPUT_BASE}_stats.txt"

# 2. Análise de streams RTP (se houver)
echo "[2/4] Análise de Streams RTP..."
tshark -r "$PCAP_FILE" -q -z rtp,streams > "${OUTPUT_BASE}_rtp.txt" 2>/dev/null || echo "    (Nenhum stream RTP detectado)"

# 3. Latências entre pacotes (inter-packet delay)
echo "[3/4] Calculando latências entre pacotes..."
tshark -r "$PCAP_FILE" -T fields -e frame.number -e frame.time_relative -e udp.length -E header=y -E separator=, > "${OUTPUT_BASE}_timing.csv"
echo "    ✓ Salvo em: ${OUTPUT_BASE}_timing.csv"

# 4. Resumo de perdas (gaps em sequence numbers se for RTP)
echo "[4/4] Verificando perdas de pacotes..."
TOTAL_PACKETS=$(tshark -r "$PCAP_FILE" -Y "udp" | wc -l)
echo "    Total de pacotes UDP: $TOTAL_PACKETS"

# Se detectar RTP, mostra perdas
RTP_LOST=$(tshark -r "$PCAP_FILE" -Y "rtp" -T fields -e rtp.p_type -e rtp.seq 2>/dev/null | awk 'NR>1{if($2!=prev+1 && prev!=""){lost++}} {prev=$2} END{print lost+0}')
if [ "$RTP_LOST" != "" ] && [ "$RTP_LOST" -gt 0 ]; then
    echo "    Pacotes RTP perdidos (estimados): $RTP_LOST"
fi

echo ""
echo "═══════════════════════════════════════════════════════"
echo "Análise completa! Arquivos gerados:"
echo "  • ${OUTPUT_BASE}_stats.txt    (estatísticas gerais)"
echo "  • ${OUTPUT_BASE}_rtp.txt      (análise RTP)"
echo "  • ${OUTPUT_BASE}_timing.csv   (timing de pacotes)"
echo "═══════════════════════════════════════════════════════"
