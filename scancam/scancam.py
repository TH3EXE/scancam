import nmap
import os
import datetime
import subprocess
import csv
from PIL import ImageGrab
import time
import socket

class SCANCAM:
def __init__(self):
self.hosts_ativos = []
self.cameras_detectadas = []
self.protocolos_vulneraveis = []
self.relatorio_path = f"SCANCAM_RELATORIO_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
self.folder_evidencias = "evidencias_scancam"
os.makedirs(self.folder_evidencias, exist_ok=True)

def verificar_rede_local(self):
print("### [PASSO 1] VARRENDO REDE LOCAL ###")
# Detecta a faixa de IP da rede local
comando = "ip route show | grep default"
resultado = subprocess.run(comando, shell=True, capture_output=True, text=True)
faixa_ip = resultado.stdout.split().<span class="citation-group citation-pending"><span class="citation-pill">2</span></span>strip()

# Extrai a faixa (ex: 192.168.1.0/24)
if "/" not in faixa_ip:
ip_base = ".".join(faixa_ip.split(".")[:3]) + ".0/24"
else:
ip_base = faixa_ip

print(f"Faixa de IP detectada: {ip_base}")

# Escaneia hosts ativos
nm = nmap.PortScanner()
nm.scan(hosts=ip_base, arguments="-sn -PE")

for host in nm.all_hosts():
if nm[host].state() == "up":
self.hosts_ativos.append(host)
print(f"Host ativo: {host}")

print(f"\nTotal de hosts ativos: {len(self.hosts_ativos)}\n")

def detectar_cameras(self):
print("### [PASSO 2] DETECTANDO CÂMERAS IP ###")
# Portas comuns de câmeras IP: 554 (RTSP), 80 (HTTP), 8080 (HTTP), 443 (HTTPS), 1935 (RTMP), 8081 (ONVIF)
portas_cameras = "554,80,8080,443,1935,8081"

for host in self.hosts_ativos:
print(f"\nScanneando {host} para câmeras...")
nm = nmap.PortScanner()
nm.scan(hosts=host, ports=portas_cameras, arguments="-Pn -sV -oG -")

if host in nm.all_hosts():
for proto in nm[host].all_protocols():
lports = nm[host][proto].keys()
for port in lports:
servico = nm[host][proto][port]['name']
versao = nm[host][proto][port]['version']
if "camera" in servico.lower() or "dvrdvs" in servico.lower() or port in [554, 8081]:
camera_info = {
"host": host,
"porta": port,
"protocolo": proto,
"servico": servico,
"versao": versao,
"evidencia": None
}
self.cameras_detectadas.append(camera_info)
print(f"✅ Câmera detectada! {host}:{port} ({servico} - {versao})")
self.tirar_print(host, port, camera_info)

def tirar_print(self, host, porta, camera_info):
# Tenta capturar a tela (funciona melhor se o Nmap abrir um navegador ou RTSP)
try:
img = ImageGrab.grab()
timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
nome_evidencia = f"cam_{host.replace('.', '_')}_porta_{porta}_{timestamp}.png"
caminho_evidencia = os.path.join(self.folder_evidencias, nome_evidencia)
img.save(caminho_evidencia)
camera_info["evidencia"] = caminho_evidencia
print(f"📸 Print salvo: {caminho_evidencia}")
except Exception as e:
print(f"⚠️ Não foi possível capturar print para {host}:{porta}. Erro: {e}")

def verificar_protocolos_vulneraveis(self):
print("\n### [PASSO 3] MAPEANDO PROTOCOLOS VULNERÁVEIS ###")
# Portas vulneráveis comuns: SMB (445), FTP (21), Telnet (23), SSH (22 mal configurado)
portas_vulneraveis = "445,21,23,22,8000,9000,7000"

for host in self.hosts_ativos:
print(f"\nScanneando {host} para protocolos vulneráveis...")
nm = nmap.PortScanner()
nm.scan(hosts=host, ports=portas_vulneraveis, arguments="-Pn -sV --script vuln")

if host in nm.all_hosts():
for proto in nm[host].all_protocols():
lports = nm[host][proto].keys()
for port in lports:
servico = nm[host][proto][port]['name']
estado = nm[host][proto][port]['state']
versao = nm[host][proto][port].get('version', 'desconhecida')

if estado == "open":
vulnerabilidades = nm[host][proto][port].get('script', {}).get('vulns', {})
if vulnerabilidades:
protocolo_info = {
"host": host,
"porta": port,
"protocolo": proto,
"servico": servico,
"versao": versao,
"vulnerabilidades": list(vulnerabilidades.keys())
}
self.protocolos_vulneraveis.append(protocolo_info)
print(f"🚨 Protocolo vulnerável! {host}:{port} ({servico} - {versao}) - Vulns: {list(vulnerabilidades.keys())}")
else:
protocolo_info = {
"host": host,
"porta": port,
"protocolo": proto,
"servico": servico,
"versao": versao,
"vulnerabilidades": ["Sem vulnerabilidades detectadas pelo NSE (script vuln)"]
}
self.protocolos_vulneraveis.append(protocolo_info)
print(f"⚠️ Protocolo aberto {host}:{port} ({servico} - {versao}) - Verifique manualmente")

def gerar_relatorio(self):
print("\n### [PASSO 4] GERANDO RELATÓRIO FINAL ###")
with open(self.relatorio_path, "w") as f:
f.write("="*50 + "\n")
f.write(f"RELATÓRIO SCANCAM - {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
f.write("="*50 + "\n\n")

# Seção 1: Resumo
f.write("### RESUMO DA ANÁLISE ###\n")
f.write(f"- Hosts ativos: {len(self.hosts_ativos)}\n")
f.write(f"- Câmeras detectadas: {len(self.cameras_detectadas)}\n")
f.write(f"- Protocolos vulneráveis: {len(self.protocolos_vulneraveis)}\n\n")

# Seção 2: Hosts Ativos
f.write("### HOSTS ATIVOS NA REDE ###\n")
for host in self.hosts_ativos:
f.write(f"- {host}\n")

# Seção 3: Câmeras Detecadas
f.write("\n### CÂMERAS DETECTADAS ###\n")
for cam in self.cameras_detectadas:
f.write(f"\n- Host: {cam['host']}\n")
f.write(f" Porta: {cam['porta']}\n")
f.write(f" Protocolo: {cam['protocolo']}\n")
f.write(f" Serviço: {cam['servico']}\n")
f.write(f" Versão: {cam['versao']}\n")
if cam["evidencia"]:
f.write(f" Evidência: {cam['evidencia']}\n")

# Seção 4: Protocolos Vulneráveis
f.write("\n### PROTOCOLOS VULNERÁVEIS DETECTADOS ###\n")
for proto in self.protocolos_vulneraveis:
f.write(f"\n- Host: {proto['host']}\n")
f.write(f" Porta: {proto['porta']}\n")
f.write(f" Protocolo: {proto['protocolo']}\") + " (OPEN)\n"
f.write(f" Serviço: {proto['servico']}\n")
f.write(f" Versão: {proto['versao']}\n")
f.write(f" Vulnerabilidades: {', '.join(proto['vulnerabilidades'])}\n")

print(f"\n📄 Relatório salvo em:./{self.relatorio_path}")
print(f"📁 Evidências salvas em:./{self.folder_evidencias}")

def executar_scancam(self):
print("🚀 INICIANDO SCANCAM...\n")
self.verificar_rede_local()
self.detectar_cameras()
self.verificar_protocolos_vulneraveis()
self.gerar_relatorio()
print("\n✅ SCANCAM FINALIZADO COM SUCESSO!\n")

if __name__ == "__main__":
scanner = SCANCAM()
scanner.executar_scancam()
