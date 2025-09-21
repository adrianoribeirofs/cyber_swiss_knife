EXEMPLOS COMPLETOS DE USO:

CyberSwissKnife - Canivete Suíço para Cybersecurity
==================================================
Script Python completo para tarefas comuns de cybersecurity.

Autor: adrianoribeiro
Versão: 1.0.0
Python: 3.8+

Funcionalidades:
- Conversão de dados (Base64, Hex, URL, ROT13, Hash)
- Ferramentas de rede (subnet calculator, port scanner)
- Criptografia básica (César, XOR, gerador de senhas)
- Utilitários (extração de strings, análise de entropy, parser de logs)

Uso:
    python cyber_swiss_knife.py <módulo> <operação> [argumentos]
    
Exemplos:
    python cyber_swiss_knife.py conversion base64 encode "Hello World"
    python cyber_swiss_knife.py network subnet 192.168.1.0/24
    python cyber_swiss_knife.py crypto caesar encrypt "secret" 13
    python cyber_swiss_knife.py utils strings arquivo.bin



1. CONVERSÕES:
   # Encode Base64
   python cyber_swiss_knife.py conversion base64 encode "Sensitive Data"
   
   # Decode Base64  
   python cyber_swiss_knife.py conversion base64 decode "U2Vuc2l0aXZlIERhdGE="
   
   # Hash de arquivo (via pipe)
   cat arquivo.txt | python cyber_swiss_knife.py conversion hash - --algorithm sha256
   
   # ROT13 para ofuscação simples
   python cyber_swiss_knife.py conversion rot13 encode "secret message"

2. FERRAMENTAS DE REDE:
   # Análise completa de subnet
   python cyber_swiss_knife.py network subnet 10.0.0.0/16 --json
   
   # Scanner de portas comuns
   python cyber_swiss_knife.py network port-scan 192.168.1.1 --ports 21,22,23,25,53,80,110,443,993,995
   
   # Scanner de range de portas
   python cyber_swiss_knife.py network port-scan target.com --ports 80-90,443,8000-8080
   
   # Validação em lote (via script)
   for ip in $(cat ips.txt); do
     python cyber_swiss_knife.py network validate-ip $ip --json
   done

3. CRIPTOGRAFIA:
   # Cifra de César com shift personalizado
   python cyber_swiss_knife.py crypto caesar encrypt "attack at dawn" --shift 7
   
   # XOR simples
   python cyber_swiss_knife.py crypto xor encrypt "confidential" --key "mykey123"
   
   # Geração de senhas para diferentes contextos
   python cyber_swiss_knife.py crypto generate-password --length 20 --symbols
   python cyber_swiss_knife.py crypto generate-password --length 8 --no-symbols  # Para sistemas legacy

4. UTILITÁRIOS:
   # Análise forense de binários
   python cyber_swiss_knife.py utils strings malware.exe --min-length 8
   
   # Detecção de dados criptografados (alta entropy)
   python cyber_swiss_knife.py utils entropy arquivo_suspeito.bin
   
   # Parse de logs Apache/Nginx
   python cyber_swiss_knife.py utils parse-logs access.log --ips --urls --json
   
   # Validação de regex para parsing
   python cyber_swiss_knife.py utils validate-regex "\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}" --test-string "IP: 192.168.1.1"

5. INTEGRAÇÃO COM PIPELINES:
   # Pipe para análise de múltiplos arquivos
   find /var/log -name "*.log" -exec python cyber_swiss_knife.py utils parse-logs {} \;
   
   # Análise de entropy em lote
   find . -type f -exec python cyber_swiss_knife.py utils entropy {} \; | grep "entropy.*[7-9]\."
   
   # Extração de strings e grep
   python cyber_swiss_knife.py utils strings binary.exe | grep -i "password\|key\|secret"

6. SCRIPTS AUTOMATIZADOS:
   # Script de reconhecimento de rede
   #!/bin/bash
   NETWORK="192.168.1.0/24"
   python cyber_swiss_knife.py network subnet $NETWORK --json > network_info.json
   
   # Scan de portas em paralelo
   for host in $(nmap -sL $NETWORK | grep -oP '\d+\.\d+\.\d+\.\d+'); do
     python cyber_swiss_knife.py network port-scan $host --ports 22,80,443 &
   done
   wait

DICAS DE PERFORMANCE:
- Use --json para parsing automatizado
- Para port scanning, ajuste --timeout conforme a rede
- Em análises de entropy, valores > 7.0 indicam provável criptografia
- Para logs grandes, use ferramentas unix (head, tail) antes do parsing
- Strings de arquivos binários grandes podem consumir muita memória

CONSIDERAÇÕES DE SEGURANÇA:
- Nunca execute em redes sem autorização
- Port scanning pode ser detectado por IDS/IPS
- Dados sensíveis em operações de hash ficam em logs
- Use ambiente isolado para análise de malware
- ROT13 e César são ofuscação, não criptografia real

TROUBLESHOOTING:
- Erro de permissão: Execute com sudo se necessário
- Timeout em port scan: Aumente --timeout ou reduza threads
- Memoria insuficiente: Use arquivos menores ou processe em chunks
- Encoding issues: Use --verbose para debug detalhado