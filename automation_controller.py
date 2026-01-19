import subprocess
import time
import json
import os
import sys
import threading
import argparse
import logging
from concurrent.futures import ThreadPoolExecutor

# --- CONFIGURAÇÕES GERAIS ---
SCRIPTS_DIR = "./scripts"
METRICS_FILE = os.path.join(SCRIPTS_DIR, "experiment_metrics.csv")
RESOURCE_FILE = os.path.join(SCRIPTS_DIR, "resource_metrics.csv")

# Configuração de Logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s - %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger("QuantumBench")

class ExperimentController:
    def __init__(self, duration, profile, iterations):
        self.duration = duration
        self.profile = profile
        self.iterations = iterations
        self.start_time = time.time()
        self.running = True
        self.containers = ['alice', 'bob', 'carol', 'dave', 'orchestrator']
        
        os.makedirs(SCRIPTS_DIR, exist_ok=True)

    def run_cmd(self, cmd, detached=False, shell=False, ignore_errors=False):
        try:
            if detached:
                return subprocess.Popen(cmd, shell=shell, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                return subprocess.run(cmd, shell=shell, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            if not ignore_errors:
                logger.error(f"Erro ao executar '{cmd}': {e.stderr}")
            return None

    def docker_exec(self, container, cmd, detached=False, ignore_errors=False):
        full_cmd = f"docker exec {'-d' if detached else ''} {container} {cmd}"
        return self.run_cmd(full_cmd, shell=True, detached=detached, ignore_errors=ignore_errors)

    def install_iperf(self, container):
        """Tenta instalar iperf3 via APK (Alpine) ou APT (Debian/Ubuntu)"""
        # 1. Verifica se já existe
        check = self.run_cmd(f"docker exec {container} which iperf3", shell=True, ignore_errors=True)
        if check and check.returncode == 0:
            return # Já instalado

        logger.info(f"🛠️  Instalando iperf3 em {container}...")
        
        # 2. Tenta APK (Alpine)
        res_apk = self.run_cmd(f"docker exec {container} apk add --no-cache iperf3", shell=True, ignore_errors=True)
        if res_apk and res_apk.returncode == 0:
            return

        # 3. Tenta APT (Debian/Ubuntu)
        # update é crucial em imagens debian recém iniciadas
        self.run_cmd(f"docker exec {container} apt-get update", shell=True, ignore_errors=True)
        res_apt = self.run_cmd(f"docker exec {container} apt-get install -y iperf3", shell=True, ignore_errors=True)
        
        if not res_apt or res_apt.returncode != 0:
            logger.error(f"❌ Falha crítica: Não foi possível instalar iperf3 em {container}.")

    def setup_environment(self):
        logger.info("♻️  Reiniciando ambiente SDN (Clean Start)...")
        self.run_cmd("docker compose down", shell=True)
        time.sleep(5)
        self.run_cmd("docker compose up -d", shell=True)
        
        logger.info("⏳ Aguardando 30s para estabilização dos túneis...")
        time.sleep(30)
        
        if self.profile != "perfect":
            logger.info(f"🌐 Aplicando perfil de rede: {self.profile}")
            self.run_cmd(f"python3 {SCRIPTS_DIR}/simulate_network_conditions.py --profile {self.profile}", shell=True)
        
        # Instalação Robusta de Dependências
        logger.info("🛠️  Verificando dependências nos containers...")
        with ThreadPoolExecutor(max_workers=4) as executor:
            for c in self.containers:
                if c != 'orchestrator':
                    executor.submit(self.install_iperf, c)

        # Limpa arquivos antigos
        for f in [METRICS_FILE, RESOURCE_FILE]:
            if os.path.exists(f): os.remove(f)
        
        with open(RESOURCE_FILE, 'w') as f:
            f.write("timestamp,container,cpu_perc,mem_mib\n")

    def monitor_resources_thread(self):
        logger.info("📈 Iniciando monitoramento de recursos (CPU/RAM)...")
        while self.running:
            try:
                ts = time.time()
                cmd = "docker stats " + " ".join(self.containers) + " --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}}'"
                res = self.run_cmd(cmd, shell=True, ignore_errors=True)
                
                if res and res.stdout:
                    with open(RESOURCE_FILE, 'a') as f:
                        for line in res.stdout.strip().split('\n'):
                            if not line: continue
                            parts = line.split(',')
                            if len(parts) >= 3:
                                name = parts[0]
                                cpu = parts[1].replace('%', '')
                                mem = parts[2].split('/')[0].strip().replace('MiB', '').replace('GiB', '')
                                f.write(f"{ts},{name},{cpu},{mem}\n")
            except Exception:
                pass
            time.sleep(1)

    def run_throughput_test(self, iteration):
        logger.info(f"🚀 [Iter {iteration}] Iniciando Teste de Throughput TCP (300s)...")
        duration = 300
        
        # 1. Inicia Servidores (Mata antigos primeiro)
        self.docker_exec("bob", "pkill iperf3", ignore_errors=True)
        self.docker_exec("dave", "pkill iperf3", ignore_errors=True)
        
        self.docker_exec("bob", "iperf3 -s -p 5201", detached=True)
        self.docker_exec("dave", "iperf3 -s -p 5202", detached=True)
        time.sleep(2)
        
        # 2. Executa Clientes
        def run_client(container, target_ip, port):
            cmd = f"iperf3 -c {target_ip} -p {port} -t {duration} -J"
            res = self.run_cmd(f"docker exec {container} {cmd}", shell=True)
            return json.loads(res.stdout) if res else None

        results = []
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(run_client, "alice", "192.168.100.11", 5201),
                executor.submit(run_client, "carol", "192.168.100.13", 5202)
            ]
            for f in futures:
                if f.result(): results.append(f.result())

        self._append_to_json(results, "throughput_combined.json")
        logger.info(f"✅ [Iter {iteration}] Throughput concluído.")

    def run_video_test(self, iteration):
        logger.info(f"🎥 [Iter {iteration}] Iniciando Simulação de Vídeo UDP (300s)...")
        duration = 300
        bitrate = "5M"
        
        self.docker_exec("bob", "pkill iperf3", ignore_errors=True)
        self.docker_exec("dave", "pkill iperf3", ignore_errors=True)
        self.docker_exec("bob", "iperf3 -s -p 5201", detached=True)
        self.docker_exec("dave", "iperf3 -s -p 5202", detached=True)
        time.sleep(2)
        
        def run_udp(container, target_ip, port):
            cmd = f"iperf3 -c {target_ip} -p {port} -u -b {bitrate} -t {duration} -J"
            res = self.run_cmd(f"docker exec {container} {cmd}", shell=True)
            return json.loads(res.stdout) if res else None

        results = []
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(run_udp, "alice", "192.168.100.11", 5201),
                executor.submit(run_udp, "carol", "192.168.100.13", 5202)
            ]
            for f in futures:
                if f.result(): results.append(f.result())

        self._append_to_json(results, "video_combined.json")
        logger.info(f"✅ [Iter {iteration}] Vídeo concluído.")

    def run_file_transfer(self, iteration):
        # PROVA REAL: ARQUIVO PRÉ-CRIADO
        logger.info(f"📂 [Iter {iteration}] Iniciando Transferência de Arquivo REAL (500MB)...")
        size_mb = 500
        file_path = "/tmp/real_test_file.bin"
        
        # 1. Cria o arquivo na ORIGEM se não existir
        # Usa /dev/urandom para estressar a criptografia (dados não comprimíveis)
        logger.info("   -> Verificando/Gerando arquivos em Alice e Carol...")
        gen_cmd = f"dd if=/dev/urandom of={file_path} bs=1M count={size_mb} status=none"
        
        # Check simples para ver se arquivo já existe (economiza tempo no ciclo 2)
        check_alice = self.run_cmd(f"docker exec alice ls {file_path}", shell=True, ignore_errors=True)
        
        if not check_alice or check_alice.returncode != 0:
            with ThreadPoolExecutor(max_workers=2) as executor:
                executor.submit(self.docker_exec, "alice", gen_cmd)
                executor.submit(self.docker_exec, "carol", gen_cmd)
        else:
            logger.info("      [Info] Arquivos já existem. Pulando criação.")

        # 2. Sobe Servidores iperf3 no DESTINO
        self.docker_exec("bob", "pkill iperf3", ignore_errors=True)
        self.docker_exec("dave", "pkill iperf3", ignore_errors=True)
        self.docker_exec("bob", "iperf3 -s -p 5201", detached=True)
        self.docker_exec("dave", "iperf3 -s -p 5202", detached=True)
        time.sleep(2)

        # 3. Envia usando iperf3 -F (File Mode)
        def run_file_send(container, target_ip, port):
            # -F: Lê do arquivo no disco
            cmd = f"iperf3 -c {target_ip} -p {port} -F {file_path} -J"
            res = self.run_cmd(f"docker exec {container} {cmd}", shell=True)
            return json.loads(res.stdout) if res else None

        results = []
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(run_file_send, "alice", "192.168.100.11", 5201),
                executor.submit(run_file_send, "carol", "192.168.100.13", 5202)
            ]
            for f in futures:
                if f.result(): results.append(f.result())

        self._append_to_json(results, "file_transfer_combined.json")
        logger.info(f"✅ [Iter {iteration}] Transferência de arquivo concluída.")

    def _append_to_json(self, new_data, filename):
        path = os.path.join(SCRIPTS_DIR, filename)
        data = []
        if os.path.exists(path):
            try:
                with open(path, 'r') as f: data = json.load(f)
            except: pass
        
        if isinstance(new_data, list): data.extend(new_data)
        else: data.append(new_data)
            
        with open(path, 'w') as f: json.dump(data, f, indent=2)

    def archive_metrics(self):
        dest_dir = f"metrics_sdn_real/{self.profile}"
        os.makedirs(dest_dir, exist_ok=True)
        logger.info(f"💾 Arquivando métricas em {dest_dir}...")
        
        files = [
            "experiment_metrics.csv", "resource_metrics.csv",
            "throughput_combined.json", "video_combined.json",
            "file_transfer_combined.json"
        ]
        for fname in files:
            src = os.path.join(SCRIPTS_DIR, fname)
            if os.path.exists(src):
                self.run_cmd(f"cp {src} {dest_dir}/", shell=True)

    def cleanup(self):
        self.running = False
        logger.info("🧹 Limpando ambiente...")
        self.run_cmd(f"python3 {SCRIPTS_DIR}/simulate_network_conditions.py --clear", shell=True)
        self.run_cmd("docker compose down", shell=True)

    def run(self):
        try:
            self.setup_environment()
            
            mon_thread = threading.Thread(target=self.monitor_resources_thread)
            mon_thread.start()
            
            for i in range(1, self.iterations + 1):
                logger.info(f"\n--- INICIANDO ITERAÇÃO {i}/{self.iterations} ---")
                
                self.run_throughput_test(i)
                time.sleep(5)
                
                self.run_video_test(i)
                time.sleep(5)
                
                self.run_file_transfer(i)
                
                logger.info(f"--- FIM ITERAÇÃO {i} ---\n")
                
                if i < self.iterations:
                    logger.info("💤 Intervalo entre ciclos (10 min)...")
                    time.sleep(600)
            
            self.archive_metrics()
            
        except KeyboardInterrupt:
            logger.warning("⚠️ Interrompido pelo usuário!")
        finally:
            self.cleanup()
            if 'mon_thread' in locals():
                mon_thread.join(timeout=5)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Orquestrador SDN Prova Real")
    parser.add_argument("--profile", default="wan-fiber", help="Perfil de Rede")
    parser.add_argument("--iterations", type=int, default=2, help="Ciclos de teste")
    
    args = parser.parse_args()
    bench = ExperimentController(0, args.profile, args.iterations)
    bench.run()