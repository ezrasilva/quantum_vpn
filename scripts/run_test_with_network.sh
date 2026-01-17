#!/bin/bash
#
# Script integrado para executar testes com simulação de condições de rede
# 
# Uso: ./run_test_with_network.sh [perfil] [tipo_teste] [iterações]
#
# Exemplos:
#   ./run_test_with_network.sh wifi-poor video 5
#   ./run_test_with_network.sh 4g-medium throughput 3
#   ./run_test_with_network.sh perfect video 1
#

set -e

# Cores para output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configurações padrão
NETWORK_PROFILE=${1:-"wifi-medium"}
TEST_TYPE=${2:-"video"}
ITERATIONS=${3:-5}

echo -e "${BLUE}╔═══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║   Teste de Rede com Condições Simuladas              ║${NC}"
echo -e "${BLUE}╚═══════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}Configurações:${NC}"
echo -e "  Perfil de Rede: ${YELLOW}$NETWORK_PROFILE${NC}"
echo -e "  Tipo de Teste:  ${YELLOW}$TEST_TYPE${NC}"
echo -e "  Iterações:      ${YELLOW}$ITERATIONS${NC}"
echo ""

# Verificar se os containers estão rodando
if ! docker ps | grep -q "alice"; then
    echo -e "${RED}❌ Containers não estão rodando!${NC}"
    echo -e "${YELLOW}Execute: docker-compose up -d${NC}"
    exit 1
fi

# Aplicar condições de rede
echo -e "${GREEN}📡 Aplicando condições de rede...${NC}"
python3 simulate_network_conditions.py --profile "$NETWORK_PROFILE"

if [ $? -ne 0 ]; then
    echo -e "${RED}❌ Erro ao aplicar condições de rede!${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}✓ Condições de rede aplicadas com sucesso${NC}"
echo ""
echo -e "${BLUE}Aguardando 3 segundos para estabilização...${NC}"
sleep 3

# Executar testes
echo ""
echo -e "${GREEN}🚀 Iniciando testes...${NC}"
echo ""

case $TEST_TYPE in
    "video")
        SCRIPT="run_video_simulation.sh"
        OUTPUT_BASE="video_iter"
        COMBINED="video_combined.json"
        ;;
    "throughput")
        SCRIPT="run_throughput_test.sh"
        OUTPUT_BASE="throughput_iter"
        COMBINED="throughput_combined.json"
        ;;
    *)
        echo -e "${RED}❌ Tipo de teste inválido: $TEST_TYPE${NC}"
        echo -e "${YELLOW}Use: video ou throughput${NC}"
        exit 1
        ;;
esac

# Limpar arquivo combinado anterior
if [ -f "$COMBINED" ]; then
    echo -e "${YELLOW}⚠ Removendo arquivo anterior: $COMBINED${NC}"
    rm -f "$COMBINED"
fi

# Executar iterações
for i in $(seq 1 $ITERATIONS); do
    echo -e "${BLUE}═══════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}  Iteração $i de $ITERATIONS${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════${NC}"
    
    OUTPUT_FILE="${OUTPUT_BASE}_${i}.json"
    
    # Executar teste
    bash "$SCRIPT" "$OUTPUT_FILE"
    
    if [ $? -ne 0 ]; then
        echo -e "${RED}❌ Erro na iteração $i!${NC}"
        exit 1
    fi
    
    echo -e "${GREEN}✓ Iteração $i completa${NC}"
    
    # Aguardar entre iterações (exceto na última)
    if [ $i -lt $ITERATIONS ]; then
        echo -e "${BLUE}Aguardando 10 segundos antes da próxima iteração...${NC}"
        sleep 10
    fi
    echo ""
done

# Adicionar jitter aos intervalos
echo ""
echo -e "${GREEN}📊 Calculando jitter nos intervalos...${NC}"
python3 calculate_jitter.py "$COMBINED" -o "${COMBINED%.json}_with_jitter.json"

if [ $? -eq 0 ]; then
    echo -e "${GREEN}✓ Jitter calculado: ${COMBINED%.json}_with_jitter.json${NC}"
else
    echo -e "${YELLOW}⚠ Aviso: Erro ao calcular jitter (usando arquivo original)${NC}"
fi

# Limpar condições de rede
echo ""
echo -e "${GREEN}🧹 Limpando condições de rede...${NC}"
python3 simulate_network_conditions.py --clear

# Mostrar resumo
echo ""
echo -e "${BLUE}╔═══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║              Testes Concluídos!                       ║${NC}"
echo -e "${BLUE}╚═══════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}Resultados salvos:${NC}"
echo -e "  • Arquivo combinado: ${YELLOW}$COMBINED${NC}"
echo -e "  • Com jitter:        ${YELLOW}${COMBINED%.json}_with_jitter.json${NC}"
echo -e "  • Iterações:         ${YELLOW}${OUTPUT_BASE}_1.json ... ${OUTPUT_BASE}_${ITERATIONS}.json${NC}"
echo ""
echo -e "${GREEN}Para gerar gráficos, execute:${NC}"
echo -e "  ${YELLOW}python3 plot.py${NC}"
echo ""
