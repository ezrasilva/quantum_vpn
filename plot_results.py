import pandas as pd
import json
import matplotlib.pyplot as plt
import seaborn as sns
import os
import numpy as np
import re
import sys

print("=== INICIANDO SCRIPT DE PLOTAGEM (MODO DEBUG) ===")

# --- 1. CONFIGURAÇÃO DE DIRETÓRIOS ---
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
print(f"Diretório do Script: {SCRIPT_DIR}")

# Lista de locais prováveis onde os dados podem estar
POSSIBLE_DIRS = [
    os.path.join(SCRIPT_DIR, 'metrics', 'wan-fiber'),
    os.path.join(SCRIPT_DIR, 'metrics', 'perfect'),
    os.path.join(SCRIPT_DIR, 'metrics', 'lan'),
    'metrics/sequencial', 
    'metrics/perfect', 
    '.'
]

BASE_DIR = None
for d in POSSIBLE_DIRS:
    print(f"Verificando pasta: {d} ...", end=" ")
    if os.path.exists(d) and os.path.isdir(d):
        # Verifica se tem pelo menos um CSV ou JSON importante
        files = os.listdir(d)
        if any(f.endswith('.csv') for f in files) or any(f.endswith('.json') for f in files):
            BASE_DIR = d
            print("ENCONTRADO (Contém dados!)")
            break
        else:
            print("Existe, mas está vazia de dados.")
    else:
        print("Não encontrada.")

if BASE_DIR is None:
    print("\n[ERRO CRÍTICO] Não encontrei nenhuma pasta com arquivos .csv ou .json.")
    print("Certifique-se de que está rodando o script na raiz do projeto ou perto da pasta 'metrics'.")
    sys.exit(1)

OUTPUT_DIR = os.path.join(BASE_DIR, 'figures_hq')
os.makedirs(OUTPUT_DIR, exist_ok=True)
print(f"Diretório Base de Dados: {os.path.abspath(BASE_DIR)}")
print(f"Diretório de Saída das Figuras: {os.path.abspath(OUTPUT_DIR)}")

# --- 2. ESTILO VIBRANTE (ALTO CONTRASTE) ---
try:
    sns.set_context("paper", font_scale=1.4)
    sns.set_style("whitegrid")
    plt.rcParams.update({
        'font.family': 'sans-serif',
        'font.weight': 'bold',
        'axes.labelweight': 'bold',
        'axes.titleweight': 'bold',
        'lines.linewidth': 2.5,
        'axes.grid': True,
        'grid.alpha': 0.5,
        'grid.linestyle': '--',
        'figure.autolayout': True
    })
except Exception as e:
    print(f"[AVISO] Erro ao configurar estilo (não crítico): {e}")

# --- 3. FUNÇÕES DE CARREGAMENTO ---
def load_csv_robust(filename, required_cols=None):
    path = os.path.join(BASE_DIR, filename)
    if not os.path.exists(path):
        print(f"  [X] Arquivo CSV faltando: {filename}")
        return None
    
    try:
        df = pd.read_csv(path, skipinitialspace=True)
        df.columns = df.columns.str.strip()
        
        HEADER_EXP = ["timestamp", "cycle", "connection", "event_type", "value_ms", "status_code", "details"]
        HEADER_RES = ["timestamp", "container", "cpu_perc", "mem_mib"]

        if required_cols and not set(required_cols).issubset(df.columns):
            if len(df.columns) == len(HEADER_EXP):
                print(f"  [!] Aplicando cabeçalho manual em {filename} (Experimento)")
                df = pd.read_csv(path, names=HEADER_EXP, skipinitialspace=True)
            elif len(df.columns) == len(HEADER_RES):
                print(f"  [!] Aplicando cabeçalho manual em {filename} (Recursos)")
                df = pd.read_csv(path, names=HEADER_RES, skipinitialspace=True)
        
        print(f"  [OK] CSV carregado: {filename} ({len(df)} linhas)")
        return df
    except Exception as e:
        print(f"  [ERRO] Falha ao ler {filename}: {e}")
        return None

def load_json(filename):
    path = os.path.join(BASE_DIR, filename)
    if not os.path.exists(path): 
        print(f"  [X] Arquivo JSON faltando: {filename}")
        return []
    try:
        with open(path, 'r') as f: 
            data = json.load(f)
            print(f"  [OK] JSON carregado: {filename}")
            return data
    except Exception as e:
        print(f"  [ERRO] JSON inválido {filename}: {e}")
        return []

def parse_iperf_server_text(text):
    loss_data = []
    pattern = re.compile(r"\[\s*\d+\]\s*(\d+\.\d+)-(\d+\.\d+)\s+sec.*?(\d+)/(\d+)\s+\(([\d\.]+)%\)")
    for m in pattern.findall(text):
        start, end, lost, total, percent = m
        if float(end) - float(start) > 5.0: continue
        loss_data.append({'RelativeTime': float(end), 'LossPct': float(percent)})
    return loss_data

def save_plot(filename):
    outfile = os.path.join(OUTPUT_DIR, filename)
    try:
        plt.savefig(outfile, dpi=300, bbox_inches='tight')
        print(f"  -> FIGURA SALVA: {outfile}")
        plt.close('all')
    except Exception as e:
        print(f"  [ERRO] Não foi possível salvar {filename}: {e}")

# ==========================================
# PLOTAGENS
# ==========================================

def plot_latency_breakdown():
    print("\n--- 1. Gerando Latência ---")
    df = load_csv_robust('experiment_metrics.csv', required_cols=['event_type'])
    if df is None or df.empty: 
        print("  [PULANDO] Sem dados de latência.")
        return
    
    val_col = 'value_ms' if 'value_ms' in df.columns else 'duration_ms'
    stages = ['QKD_FETCH', 'PQC_GEN', 'HKDF_MIX', 'PUSH_KEY_NODE1', 'PUSH_KEY_NODE2', 'TUNNEL_REKEY']
    df = df[df['event_type'].isin(stages)].copy()
    
    if df.empty:
        print("  [PULANDO] CSV existe, mas não tem eventos de chave.")
        return

    pretty_names = {
        'QKD_FETCH': 'Busca QKD', 'PQC_GEN': 'Geração PQC', 'HKDF_MIX': 'Fusão Híbrida',
        'PUSH_KEY_NODE1': 'Injeção (Nó 1)', 'PUSH_KEY_NODE2': 'Injeção (Nó 2)', 'TUNNEL_REKEY': 'Negociação IKE'
    }
    df['Etapa'] = df['event_type'].map(pretty_names)

    pivot = df.pivot_table(index='cycle', columns='Etapa', values=val_col, aggfunc='mean')
    
    # Cores Vivas (Set2)
    colors = sns.color_palette("Set2", n_colors=len(pivot.columns))
    
    ax = pivot.plot(kind='bar', stacked=True, figsize=(12, 6), color=colors, width=0.9, edgecolor='black', linewidth=0.7)
    
    plt.title('Composição da Latência de Troca de Chaves', pad=15)
    plt.xlabel('Ciclo de Rotação')
    plt.ylabel('Tempo (ms)')
    
    n = len(pivot)
    step = max(1, n // 10)
    plt.xticks(range(0, n, step), pivot.index[::step], rotation=0)
    plt.legend(bbox_to_anchor=(0.5, 1.15), loc='upper center', ncol=3, frameon=False, fontsize='small')
    save_plot('fig_latency_hq.png')

def plot_throughput():
    print("\n--- 2. Gerando Throughput ---")
    data = load_json('throughput_combined.json')
    if not data: return

    points = []
    curr_t = 0
    for run in data:
        if isinstance(run, list): run = run[0]
        if 'intervals' not in run: continue
        for interval in run['intervals']:
            mbps = interval['sum']['bits_per_second'] / 1e6
            points.append({'Tempo': interval['sum']['start'] + curr_t, 'Mbps': mbps})
        curr_t += run.get('end', {}).get('sum_sent', {}).get('seconds', 300) + 10

    if not points: 
        print("  [PULANDO] JSON carregado, mas sem pontos de dados.")
        return
    
    df = pd.DataFrame(points)

    plt.figure(figsize=(12, 6))
    
    # Cores Sólidas e Fortes
    color_line = '#006400' # Verde Escuro
    color_fill = '#32CD32' # Verde Lima
    
    plt.fill_between(df['Tempo'], df['Mbps'], color=color_fill, alpha=0.6)
    plt.plot(df['Tempo'], df['Mbps'], color=color_line, linewidth=2.5, label='Vazão TCP')
    
    mean_val = df['Mbps'].mean()
    plt.axhline(mean_val, color='#B22222', linestyle='--', linewidth=2, label=f'Média ({mean_val:.1f} Mbps)')

    plt.title('Vazão TCP Durante Rotação de Chaves')
    plt.ylabel('Throughput (Mbps)')
    plt.xlabel('Tempo (s)')
    plt.legend(frameon=True, framealpha=1, facecolor='white', edgecolor='black')
    plt.ylim(bottom=0)
    save_plot('fig_throughput_hq.png')

def plot_video_stacked():
    print("\n--- 3. Gerando Vídeo (Jitter + Perda) ---")
    data = load_json('video_combined_with_jitter.json')
    if not data: 
        print("  Tentando fallback para video_combined.json...")
        data = load_json('video_combined.json')
    if not data: return

    jitter_pts, loss_pts = [], []
    curr_t = 0

    for run in data:
        if isinstance(run, list): run = run[0]
        
        # Jitter
        if 'intervals' in run:
            for interval in run['intervals']:
                streams = interval.get('streams', [])
                if not streams: continue
                t = streams[0]['start'] + curr_t
                avg_j = np.mean([s.get('jitter_ms', 0) for s in streams])
                jitter_pts.append({'Tempo': t, 'Jitter': avg_j})

        # Perda
        run_loss = []
        if 'server_output_text' in run:
            run_loss = parse_iperf_server_text(run['server_output_text'])
        
        if not run_loss and 'intervals' in run:
             for interval in run['intervals']:
                streams = interval.get('streams', [])
                if not streams: continue
                lost = sum([s.get('lost_packets', 0) for s in streams])
                total = sum([s.get('packets', 0) for s in streams])
                pct = (lost/total*100) if total > 0 else 0
                run_loss.append({'RelativeTime': streams[0]['end'], 'LossPct': pct})

        for p in run_loss:
            loss_pts.append({'Tempo': p['RelativeTime'] + curr_t, 'Perda': p['LossPct']})

        curr_t += 310

    if not jitter_pts:
        print("  [PULANDO] Sem dados de jitter extraídos.")
        return

    df_j = pd.DataFrame(jitter_pts)
    df_l = pd.DataFrame(loss_pts)
    
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 8), sharex=True)

    # Cores Fortes
    color_jitter_line = '#00008B' # Azul Escuro
    color_jitter_fill = '#4169E1' # Azul Real
    color_loss = '#DC143C'        # Vermelho Carmesim

    # JITTER
    ax1.fill_between(df_j['Tempo'], df_j['Jitter'], color=color_jitter_fill, alpha=0.5)
    ax1.plot(df_j['Tempo'], df_j['Jitter'], color=color_jitter_line, linewidth=2.0, label='Jitter')
    ax1.set_ylabel('Jitter (ms)', color=color_jitter_line)
    ax1.set_title('Métricas de Streaming de Vídeo (UDP)')
    ax1.legend(loc='upper right', frameon=True, framealpha=1)
    ax1.tick_params(axis='y', labelcolor=color_jitter_line)
    ax1.set_ylim(bottom=0)

    # PERDA (BARRAS SÓLIDAS)
    if not df_l.empty:
        ax2.bar(df_l['Tempo'], df_l['Perda'], color=color_loss, width=1.5, alpha=1.0, label='Perda')
        max_loss = df_l['Perda'].max()
        if max_loss > 0:
            ax2.set_ylim(0, max(max_loss * 1.3, 0.5))
        else:
            ax2.text(0.5, 0.5, "Perda: 0.0%", transform=ax2.transAxes, ha='center', fontsize=14, color='black')
            ax2.set_ylim(0, 1)
    
    ax2.set_ylabel('Perda (%)', color=color_loss)
    ax2.set_xlabel('Tempo Decorrido (s)')
    ax2.legend(loc='upper right', frameon=True, framealpha=1)
    ax2.tick_params(axis='y', labelcolor=color_loss)

    plt.tight_layout()
    save_plot('fig_video_stacked_hq.png')

def plot_resources_combined():
    print("\n--- 4. Gerando Recursos ---")
    df = load_csv_robust('resource_metrics.csv', required_cols=['container', 'cpu_perc'])
    if df is None or df.empty: return

    if df['cpu_perc'].dtype == object:
         df['cpu_perc'] = df['cpu_perc'].astype(str).str.replace('%', '').astype(float)
    if 'mem_mib' in df.columns and df['mem_mib'].dtype == object:
         df['mem_mib'] = df['mem_mib'].astype(str).str.replace('MiB', '', case=False).str.strip().astype(float)

    start = df['timestamp'].min()
    df['Time'] = df['timestamp'] - start

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 10), sharex=True)
    palette = sns.color_palette("deep", n_colors=df['container'].nunique())

    sns.lineplot(data=df, x='Time', y='cpu_perc', hue='container', palette=palette, ax=ax1, linewidth=2.5)
    ax1.set_ylabel('CPU (%)')
    ax1.set_title('Consumo de Recursos')
    ax1.legend(loc='upper right', ncol=2, frameon=True, framealpha=1)

    if 'mem_mib' in df.columns:
        sns.lineplot(data=df, x='Time', y='mem_mib', hue='container', palette=palette, ax=ax2, linewidth=2.5, legend=False)
        ax2.set_ylabel('Memória (MiB)')
        ax2.set_xlabel('Tempo Decorrido (s)')
        ax2.set_ylim(bottom=0)

    plt.tight_layout()
    save_plot('fig_resources_combined_hq.png')

if __name__ == "__main__":
    plot_latency_breakdown()
    plot_throughput()
    plot_video_stacked()
    plot_resources_combined()
    print("\n=== CONCLUÍDO ===")