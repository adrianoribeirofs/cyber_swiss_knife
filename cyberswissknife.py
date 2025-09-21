#!/usr/bin/env python3
"""
CyberSwissKnife - Canivete Suíço para Cybersecurity
==================================================
Script Python completo para tarefas comuns de cybersecurity.

Autor: Claude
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
"""

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import logging
import math
import os
import random
import re
import socket
import string
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union


# Configuração de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('CyberSwissKnife')


class CyberSwissKnifeError(Exception):
    """Exceção base para erros do CyberSwissKnife"""
    pass


class ConversionModule:
    """Módulo para conversões de dados"""
    
    @staticmethod
    def base64_encode(data: str) -> str:
        """Codifica string em Base64"""
        try:
            encoded_bytes = base64.b64encode(data.encode('utf-8'))
            return encoded_bytes.decode('utf-8')
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na codificação Base64: {e}")
    
    @staticmethod
    def base64_decode(data: str) -> str:
        """Decodifica string Base64"""
        try:
            decoded_bytes = base64.b64decode(data.encode('utf-8'))
            return decoded_bytes.decode('utf-8')
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na decodificação Base64: {e}")
    
    @staticmethod
    def hex_encode(data: str) -> str:
        """Codifica string em hexadecimal"""
        try:
            return data.encode('utf-8').hex()
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na codificação hex: {e}")
    
    @staticmethod
    def hex_decode(data: str) -> str:
        """Decodifica string hexadecimal"""
        try:
            return bytes.fromhex(data).decode('utf-8')
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na decodificação hex: {e}")
    
    @staticmethod
    def url_encode(data: str) -> str:
        """Codifica URL"""
        try:
            return urllib.parse.quote(data)
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na codificação URL: {e}")
    
    @staticmethod
    def url_decode(data: str) -> str:
        """Decodifica URL"""
        try:
            return urllib.parse.unquote(data)
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na decodificação URL: {e}")
    
    @staticmethod
    def rot13_encode(data: str) -> str:
        """Codifica string com ROT13"""
        try:
            result = ""
            for char in data:
                if char.isalpha():
                    ascii_offset = ord('A') if char.isupper() else ord('a')
                    result += chr((ord(char) - ascii_offset + 13) % 26 + ascii_offset)
                else:
                    result += char
            return result
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na codificação ROT13: {e}")
    
    @staticmethod
    def rot13_decode(data: str) -> str:
        """Decodifica string ROT13 (mesma operação da codificação)"""
        return ConversionModule.rot13_encode(data)
    
    @staticmethod
    def calculate_hash(data: str, algorithm: str) -> str:
        """Calcula hash da string"""
        algorithms = {
            'md5': hashlib.md5,
            'sha1': hashlib.sha1,
            'sha256': hashlib.sha256,
            'sha512': hashlib.sha512
        }
        
        if algorithm.lower() not in algorithms:
            raise CyberSwissKnifeError(f"Algoritmo não suportado: {algorithm}")
        
        try:
            hash_obj = algorithms[algorithm.lower()]()
            hash_obj.update(data.encode('utf-8'))
            return hash_obj.hexdigest()
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro no cálculo do hash: {e}")


class NetworkModule:
    """Módulo para ferramentas de rede"""
    
    @staticmethod
    def calculate_subnet(network: str) -> Dict[str, Union[str, int]]:
        """Calcula informações da sub-rede"""
        try:
            net = ipaddress.IPv4Network(network, strict=False)
            return {
                'network': str(net.network_address),
                'netmask': str(net.netmask),
                'broadcast': str(net.broadcast_address),
                'first_host': str(next(net.hosts())) if net.num_addresses > 2 else str(net.network_address),
                'last_host': str(list(net.hosts())[-1]) if net.num_addresses > 2 else str(net.broadcast_address),
                'num_hosts': net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses,
                'prefix_length': net.prefixlen
            }
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro no cálculo da sub-rede: {e}")
    
    @staticmethod
    def validate_ip(ip: str) -> Dict[str, Union[str, bool]]:
        """Valida endereço IP"""
        result = {'ip': ip, 'valid': False, 'type': None, 'private': None}
        
        try:
            ip_obj = ipaddress.ip_address(ip)
            result['valid'] = True
            result['type'] = f"IPv{ip_obj.version}"
            result['private'] = ip_obj.is_private
        except ValueError:
            pass
        
        return result
    
    @staticmethod
    def validate_cidr(cidr: str) -> Dict[str, Union[str, bool]]:
        """Valida notação CIDR"""
        result = {'cidr': cidr, 'valid': False}
        
        try:
            ipaddress.IPv4Network(cidr, strict=False)
            result['valid'] = True
        except ValueError:
            try:
                ipaddress.IPv6Network(cidr, strict=False)
                result['valid'] = True
            except ValueError:
                pass
        
        return result
    
    @staticmethod
    def ip_to_binary(ip: str) -> Dict[str, str]:
        """Converte IP para binário"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.version == 4:
                binary = '.'.join([format(int(octet), '08b') for octet in ip.split('.')])
            else:
                # IPv6
                binary = ':'.join([format(int(group, 16), '016b') for group in ip.split(':')])
            
            return {'ip': ip, 'binary': binary}
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na conversão para binário: {e}")
    
    @staticmethod
    def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
        """Escaneia uma porta específica"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((host, port))
                return result == 0
        except Exception:
            return False
    
    @staticmethod
    def port_scanner(host: str, ports: List[int], timeout: float = 1.0, max_threads: int = 100) -> Dict[str, List[int]]:
        """Scanner de portas com threading"""
        open_ports = []
        closed_ports = []
        
        def scan_worker(port):
            if NetworkModule.scan_port(host, port, timeout):
                open_ports.append(port)
            else:
                closed_ports.append(port)
        
        try:
            with ThreadPoolExecutor(max_workers=max_threads) as executor:
                futures = [executor.submit(scan_worker, port) for port in ports]
                for future in as_completed(futures):
                    future.result()  # Aguarda conclusão
        except Exception as e:
            logger.error(f"Erro no scanner de portas: {e}")
        
        return {
            'host': host,
            'open_ports': sorted(open_ports),
            'closed_ports': sorted(closed_ports),
            'total_scanned': len(ports)
        }


class CryptoModule:
    """Módulo para operações criptográficas básicas"""
    
    @staticmethod
    def caesar_encrypt(text: str, shift: int) -> str:
        """Cifra de César - criptografia"""
        try:
            result = ""
            for char in text:
                if char.isalpha():
                    ascii_offset = ord('A') if char.isupper() else ord('a')
                    result += chr((ord(char) - ascii_offset + shift) % 26 + ascii_offset)
                else:
                    result += char
            return result
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na cifra de César: {e}")
    
    @staticmethod
    def caesar_decrypt(text: str, shift: int) -> str:
        """Cifra de César - descriptografia"""
        return CryptoModule.caesar_encrypt(text, -shift)
    
    @staticmethod
    def xor_encrypt(text: str, key: str) -> str:
        """XOR encrypt/decrypt"""
        try:
            result = ""
            key_length = len(key)
            for i, char in enumerate(text):
                result += chr(ord(char) ^ ord(key[i % key_length]))
            return result
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na operação XOR: {e}")
    
    @staticmethod
    def xor_decrypt(text: str, key: str) -> str:
        """XOR decrypt (mesma operação do encrypt)"""
        return CryptoModule.xor_encrypt(text, key)
    
    @staticmethod
    def generate_password(length: int = 12, include_symbols: bool = True, 
                         include_numbers: bool = True, include_uppercase: bool = True,
                         include_lowercase: bool = True) -> str:
        """Gerador de senhas seguras"""
        if length < 1:
            raise CyberSwissKnifeError("Tamanho da senha deve ser maior que 0")
        
        characters = ""
        if include_lowercase:
            characters += string.ascii_lowercase
        if include_uppercase:
            characters += string.ascii_uppercase
        if include_numbers:
            characters += string.digits
        if include_symbols:
            characters += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        if not characters:
            raise CyberSwissKnifeError("Pelo menos um tipo de caractere deve ser incluído")
        
        try:
            password = ''.join(random.SystemRandom().choice(characters) for _ in range(length))
            return password
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na geração da senha: {e}")


class UtilsModule:
    """Módulo de utilitários"""
    
    @staticmethod
    def extract_strings(file_path: str, min_length: int = 4) -> List[str]:
        """Extrai strings de arquivos binários"""
        strings = []
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                current_string = ""
                
                for byte in data:
                    if 32 <= byte <= 126:  # Caracteres imprimíveis ASCII
                        current_string += chr(byte)
                    else:
                        if len(current_string) >= min_length:
                            strings.append(current_string)
                        current_string = ""
                
                # Adiciona última string se válida
                if len(current_string) >= min_length:
                    strings.append(current_string)
                    
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro na extração de strings: {e}")
        
        return strings
    
    @staticmethod
    def calculate_entropy(file_path: str) -> Dict[str, float]:
        """Calcula entropy de arquivo"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            if not data:
                return {'entropy': 0.0, 'file_size': 0}
            
            # Conta frequência de cada byte
            byte_counts = {}
            for byte in data:
                byte_counts[byte] = byte_counts.get(byte, 0) + 1
            
            # Calcula entropy
            entropy = 0.0
            file_size = len(data)
            
            for count in byte_counts.values():
                probability = count / file_size
                entropy -= probability * math.log2(probability)
            
            return {
                'entropy': entropy,
                'file_size': file_size,
                'max_entropy': 8.0,
                'normalized_entropy': entropy / 8.0
            }
            
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro no cálculo de entropy: {e}")
    
    @staticmethod
    def parse_logs(file_path: str, extract_ips: bool = True, extract_urls: bool = True) -> Dict[str, List[str]]:
        """Parser de logs para extrair IPs e URLs"""
        results = {'ips': [], 'urls': []}
        
        # Regex patterns
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        url_pattern = r'https?://[^\s<>"{}|\\^`[\]]+'
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    if extract_ips:
                        ips = re.findall(ip_pattern, line)
                        for ip in ips:
                            # Valida IP antes de adicionar
                            if UtilsModule._is_valid_ip(ip) and ip not in results['ips']:
                                results['ips'].append(ip)
                    
                    if extract_urls:
                        urls = re.findall(url_pattern, line)
                        for url in urls:
                            if url not in results['urls']:
                                results['urls'].append(url)
                                
        except Exception as e:
            raise CyberSwissKnifeError(f"Erro no parsing de logs: {e}")
        
        return results
    
    @staticmethod
    def _is_valid_ip(ip: str) -> bool:
        """Valida endereço IP"""
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_regex(pattern: str, test_string: str = None) -> Dict[str, Union[bool, str, List[str]]]:
        """Valida expressão regular"""
        result = {'valid': False, 'error': None, 'matches': []}
        
        try:
            compiled_pattern = re.compile(pattern)
            result['valid'] = True
            
            if test_string:
                matches = compiled_pattern.findall(test_string)
                result['matches'] = matches
                
        except re.error as e:
            result['error'] = str(e)
        except Exception as e:
            result['error'] = f"Erro inesperado: {e}"
        
        return result


class CyberSwissKnife:
    """Classe principal do CyberSwissKnife"""
    
    def __init__(self):
        self.conversion = ConversionModule()
        self.network = NetworkModule()
        self.crypto = CryptoModule()
        self.utils = UtilsModule()
    
    def run(self, args):
        """Executa o comando baseado nos argumentos"""
        try:
            if args.module == 'conversion':
                return self._handle_conversion(args)
            elif args.module == 'network':
                return self._handle_network(args)
            elif args.module == 'crypto':
                return self._handle_crypto(args)
            elif args.module == 'utils':
                return self._handle_utils(args)
            else:
                raise CyberSwissKnifeError(f"Módulo não reconhecido: {args.module}")
                
        except CyberSwissKnifeError as e:
            logger.error(f"Erro: {e}")
            return {'error': str(e)}
        except Exception as e:
            logger.error(f"Erro inesperado: {e}")
            return {'error': f"Erro inesperado: {e}"}
    
    def _handle_conversion(self, args):
        """Manipula operações de conversão"""
        operation = args.operation
        data = args.data
        
        if operation == 'base64':
            action = args.action
            if action == 'encode':
                return {'result': self.conversion.base64_encode(data)}
            elif action == 'decode':
                return {'result': self.conversion.base64_decode(data)}
        
        elif operation == 'hex':
            action = args.action
            if action == 'encode':
                return {'result': self.conversion.hex_encode(data)}
            elif action == 'decode':
                return {'result': self.conversion.hex_decode(data)}
        
        elif operation == 'url':
            action = args.action
            if action == 'encode':
                return {'result': self.conversion.url_encode(data)}
            elif action == 'decode':
                return {'result': self.conversion.url_decode(data)}
        
        elif operation == 'rot13':
            action = args.action
            if action == 'encode':
                return {'result': self.conversion.rot13_encode(data)}
            elif action == 'decode':
                return {'result': self.conversion.rot13_decode(data)}
        
        elif operation == 'hash':
            algorithm = args.algorithm
            return {'result': self.conversion.calculate_hash(data, algorithm)}
        
        raise CyberSwissKnifeError(f"Operação não reconhecida: {operation}")
    
    def _handle_network(self, args):
        """Manipula operações de rede"""
        operation = args.operation
        
        if operation == 'subnet':
            network = args.network
            return self.network.calculate_subnet(network)
        
        elif operation == 'validate-ip':
            ip = args.ip
            return self.network.validate_ip(ip)
        
        elif operation == 'validate-cidr':
            cidr = args.cidr
            return self.network.validate_cidr(cidr)
        
        elif operation == 'ip-to-binary':
            ip = args.ip
            return self.network.ip_to_binary(ip)
        
        elif operation == 'port-scan':
            host = args.host
            ports = args.ports
            timeout = args.timeout
            return self.network.port_scanner(host, ports, timeout)
        
        raise CyberSwissKnifeError(f"Operação não reconhecida: {operation}")
    
    def _handle_crypto(self, args):
        """Manipula operações criptográficas"""
        operation = args.operation
        
        if operation == 'caesar':
            action = args.action
            text = args.text
            shift = args.shift
            
            if action == 'encrypt':
                return {'result': self.crypto.caesar_encrypt(text, shift)}
            elif action == 'decrypt':
                return {'result': self.crypto.caesar_decrypt(text, shift)}
        
        elif operation == 'xor':
            action = args.action
            text = args.text
            key = args.key
            
            if action == 'encrypt':
                return {'result': self.crypto.xor_encrypt(text, key)}
            elif action == 'decrypt':
                return {'result': self.crypto.xor_decrypt(text, key)}
        
        elif operation == 'generate-password':
            length = args.length
            include_symbols = args.symbols
            include_numbers = args.numbers
            include_uppercase = args.uppercase
            include_lowercase = args.lowercase
            
            return {'result': self.crypto.generate_password(
                length, include_symbols, include_numbers, 
                include_uppercase, include_lowercase
            )}
        
        raise CyberSwissKnifeError(f"Operação não reconhecida: {operation}")
    
    def _handle_utils(self, args):
        """Manipula operações utilitárias"""
        operation = args.operation
        
        if operation == 'strings':
            file_path = args.file
            min_length = args.min_length
            strings = self.utils.extract_strings(file_path, min_length)
            return {'result': strings, 'count': len(strings)}
        
        elif operation == 'entropy':
            file_path = args.file
            return self.utils.calculate_entropy(file_path)
        
        elif operation == 'parse-logs':
            file_path = args.file
            extract_ips = args.ips
            extract_urls = args.urls
            return self.utils.parse_logs(file_path, extract_ips, extract_urls)
        
        elif operation == 'validate-regex':
            pattern = args.pattern
            test_string = args.test_string
            return self.utils.validate_regex(pattern, test_string)
        
        raise CyberSwissKnifeError(f"Operação não reconhecida: {operation}")


def create_parser():
    """Cria o parser de argumentos CLI"""
    parser = argparse.ArgumentParser(
        description='CyberSwissKnife - Canivete Suíço para Cybersecurity',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos de uso:

CONVERSÃO:
    %(prog)s conversion base64 encode "Hello World"
    %(prog)s conversion hex decode "48656c6c6f"
    %(prog)s conversion hash "password" --algorithm sha256
    %(prog)s conversion rot13 encode "secret message"

REDE:
    %(prog)s network subnet 192.168.1.0/24
    %(prog)s network validate-ip 192.168.1.1
    %(prog)s network port-scan 192.168.1.1 --ports 80,443,22
    %(prog)s network ip-to-binary 192.168.1.1

CRIPTOGRAFIA:
    %(prog)s crypto caesar encrypt "hello" --shift 13
    %(prog)s crypto xor encrypt "secret" --key "mykey"
    %(prog)s crypto generate-password --length 16

UTILITÁRIOS:
    %(prog)s utils strings arquivo.bin --min-length 6
    %(prog)s utils entropy arquivo.bin
    %(prog)s utils parse-logs access.log --ips --urls
    %(prog)s utils validate-regex "\\d+" --test-string "abc123def"

OUTPUT JSON:
    %(prog)s network subnet 192.168.1.0/24 --json
        """
    )
    
    parser.add_argument('--json', action='store_true', 
                       help='Output em formato JSON')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Modo verbose (logging detalhado)')
    
    subparsers = parser.add_subparsers(dest='module', help='Módulos disponíveis')
    
    # MÓDULO CONVERSÃO
    conv_parser = subparsers.add_parser('conversion', help='Operações de conversão')
    conv_subparsers = conv_parser.add_subparsers(dest='operation')
    
    # Base64
    base64_parser = conv_subparsers.add_parser('base64')
    base64_parser.add_argument('action', choices=['encode', 'decode'])
    base64_parser.add_argument('data')
    
    # Hex
    hex_parser = conv_subparsers.add_parser('hex')
    hex_parser.add_argument('action', choices=['encode', 'decode'])
    hex_parser.add_argument('data')
    
    # URL
    url_parser = conv_subparsers.add_parser('url')
    url_parser.add_argument('action', choices=['encode', 'decode'])
    url_parser.add_argument('data')
    
    # ROT13
    rot13_parser = conv_subparsers.add_parser('rot13')
    rot13_parser.add_argument('action', choices=['encode', 'decode'])
    rot13_parser.add_argument('data')
    
    # Hash
    hash_parser = conv_subparsers.add_parser('hash')
    hash_parser.add_argument('data')
    hash_parser.add_argument('--algorithm', '-a', 
                            choices=['md5', 'sha1', 'sha256', 'sha512'],
                            default='sha256')
    
    # MÓDULO REDE
    net_parser = subparsers.add_parser('network', help='Ferramentas de rede')
    net_subparsers = net_parser.add_subparsers(dest='operation')
    
    # Subnet
    subnet_parser = net_subparsers.add_parser('subnet')
    subnet_parser.add_argument('network', help='Rede no formato CIDR (ex: 192.168.1.0/24)')
    
    # Validate IP
    validate_ip_parser = net_subparsers.add_parser('validate-ip')
    validate_ip_parser.add_argument('ip')
    
    # Validate CIDR
    validate_cidr_parser = net_subparsers.add_parser('validate-cidr')
    validate_cidr_parser.add_argument('cidr')
    
    # IP to Binary
    ip_binary_parser = net_subparsers.add_parser('ip-to-binary')
    ip_binary_parser.add_argument('ip')
    
    # Port Scanner
    port_scan_parser = net_subparsers.add_parser('port-scan')
    port_scan_parser.add_argument('host')
    port_scan_parser.add_argument('--ports', required=True,
                                 help='Portas separadas por vírgula (ex: 80,443,22)')
    port_scan_parser.add_argument('--timeout', type=float, default=1.0)
    
    # MÓDULO CRYPTO
    crypto_parser = subparsers.add_parser('crypto', help='Operações criptográficas')
    crypto_subparsers = crypto_parser.add_subparsers(dest='operation')
    
    # Caesar
    caesar_parser = crypto_subparsers.add_parser('caesar')
    caesar_parser.add_argument('action', choices=['encrypt', 'decrypt'])
    caesar_parser.add_argument('text')
    caesar_parser.add_argument('--shift', '-s', type=int, required=True)
    
    # XOR
    xor_parser = crypto_subparsers.add_parser('xor')
    xor_parser.add_argument('action', choices=['encrypt', 'decrypt'])
    xor_parser.add_argument('text')
    xor_parser.add_argument('--key', '-k', required=True)
    
    # Generate Password
    genpass_parser = crypto_subparsers.add_parser('generate-password')
    genpass_parser.add_argument('--length', '-l', type=int, default=12)
    genpass_parser.add_argument('--symbols', action='store_true', default=True)
    genpass_parser.add_argument('--no-symbols', dest='symbols', action='store_false')
    genpass_parser.add_argument('--numbers', action='store_true', default=True)
    genpass_parser.add_argument('--no-numbers', dest='numbers', action='store_false')
    genpass_parser.add_argument('--uppercase', action='store_true', default=True)
    genpass_parser.add_argument('--no-uppercase', dest='uppercase', action='store_false')
    genpass_parser.add_argument('--lowercase', action='store_true', default=True)
    genpass_parser.add_argument('--no-lowercase', dest='lowercase', action='store_false')
    
    # MÓDULO UTILS
    utils_parser = subparsers.add_parser('utils', help='Utilitários diversos')
    utils_subparsers = utils_parser.add_subparsers(dest='operation')
    
    # Extract Strings
    strings_parser = utils_subparsers.add_parser('strings')
    strings_parser.add_argument('file')
    strings_parser.add_argument('--min-length', type=int, default=4)
    
    # Entropy
    entropy_parser = utils_subparsers.add_parser('entropy')
    entropy_parser.add_argument('file')
    
    # Parse Logs
    logs_parser = utils_subparsers.add_parser('parse-logs')
    logs_parser.add_argument('file')
    logs_parser.add_argument('--ips', action='store_true', default=True)
    logs_parser.add_argument('--no-ips', dest='ips', action='store_false')
    logs_parser.add_argument('--urls', action='store_true', default=True)
    logs_parser.add_argument('--no-urls', dest='urls', action='store_false')
    
    # Validate Regex
    regex_parser = utils_subparsers.add_parser('validate-regex')
    regex_parser.add_argument('pattern')
    regex_parser.add_argument('--test-string', '-t')
    
    return parser


def parse_ports(ports_str: str) -> List[int]:
    """Parse string de portas em lista de inteiros"""
    try:
        ports = []
        for part in ports_str.split(','):
            if '-' in part:
                # Range de portas (ex: 80-90)
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            else:
                # Porta única
                ports.append(int(part.strip()))
        return sorted(list(set(ports)))  # Remove duplicatas e ordena
    except ValueError as e:
        raise CyberSwissKnifeError(f"Formato de portas inválido: {ports_str}")


def format_output(data: dict, json_output: bool = False) -> str:
    """Formata output baseado na preferência do usuário"""
    if json_output:
        return json.dumps(data, indent=2, ensure_ascii=False)
    
    # Formato legível para humanos
    if 'error' in data:
        return f"❌ Erro: {data['error']}"
    
    output = []
    
    for key, value in data.items():
        if key == 'result':
            if isinstance(value, list):
                if len(value) <= 10:
                    output.append(f"📋 Resultado: {', '.join(map(str, value))}")
                else:
                    output.append(f"📋 Resultado: {len(value)} itens encontrados")
                    output.append(f"   Primeiros 10: {', '.join(map(str, value[:10]))}")
            else:
                output.append(f"📋 Resultado: {value}")
        elif key == 'count':
            output.append(f"📊 Total: {value}")
        elif key == 'entropy':
            output.append(f"🔢 Entropy: {value:.4f}")
        elif key == 'file_size':
            output.append(f"📁 Tamanho: {value} bytes")
        elif key == 'normalized_entropy':
            output.append(f"📊 Entropy Normalizada: {value:.4f} ({value*100:.1f}%)")
        elif key == 'open_ports':
            if value:
                output.append(f"🟢 Portas Abertas: {', '.join(map(str, value))}")
            else:
                output.append("🔴 Nenhuma porta aberta encontrada")
        elif key == 'closed_ports':
            if len(value) <= 10:
                output.append(f"🔴 Portas Fechadas: {', '.join(map(str, value))}")
            else:
                output.append(f"🔴 Portas Fechadas: {len(value)} portas")
        elif key == 'ips':
            if value:
                output.append(f"🌐 IPs Encontrados ({len(value)}): {', '.join(value[:10])}")
                if len(value) > 10:
                    output.append(f"   ... e mais {len(value) - 10}")
            else:
                output.append("🌐 Nenhum IP encontrado")
        elif key == 'urls':
            if value:
                output.append(f"🔗 URLs Encontradas ({len(value)}): {value[0] if value else ''}")
                if len(value) > 1:
                    output.append(f"   ... e mais {len(value) - 1}")
            else:
                output.append("🔗 Nenhuma URL encontrada")
        elif key == 'valid':
            output.append(f"✅ Válido: {'Sim' if value else 'Não'}")
        elif key == 'matches':
            if value:
                output.append(f"🎯 Matches: {', '.join(value[:5])}")
                if len(value) > 5:
                    output.append(f"   ... e mais {len(value) - 5}")
            else:
                output.append("🎯 Nenhum match encontrado")
        else:
            # Formatação genérica
            if isinstance(value, (str, int, float)):
                output.append(f"{key.replace('_', ' ').title()}: {value}")
            elif isinstance(value, list) and len(value) <= 5:
                output.append(f"{key.replace('_', ' ').title()}: {', '.join(map(str, value))}")
    
    return '\n'.join(output) if output else "✅ Operação concluída com sucesso"


def run_tests():
    """Executa testes unitários básicos"""
    print("🧪 Executando testes básicos...")
    
    # Testa módulo de conversão
    conv = ConversionModule()
    
    # Teste Base64
    original = "Hello World"
    encoded = conv.base64_encode(original)
    decoded = conv.base64_decode(encoded)
    assert decoded == original, "Teste Base64 falhou"
    
    # Teste Hash
    hash_result = conv.calculate_hash("test", "sha256")
    expected = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    assert hash_result == expected, "Teste Hash falhou"
    
    # Testa módulo de rede
    net = NetworkModule()
    
    # Teste validação IP
    result = net.validate_ip("192.168.1.1")
    assert result['valid'] == True, "Teste validação IP falhou"
    
    # Teste cálculo subnet
    subnet_info = net.calculate_subnet("192.168.1.0/24")
    assert subnet_info['num_hosts'] == 254, "Teste subnet falhou"
    
    # Testa módulo crypto
    crypto = CryptoModule()
    
    # Teste César
    encrypted = crypto.caesar_encrypt("abc", 1)
    assert encrypted == "bcd", "Teste César falhou"
    
    # Teste geração de senha
    password = crypto.generate_password(10)
    assert len(password) == 10, "Teste geração senha falhou"
    
    print("✅ Todos os testes passaram!")


def main():
    """Função principal"""
    parser = create_parser()
    
    if len(sys.argv) == 1:
        parser.print_help()
        return
    
    # Comando especial para testes
    if len(sys.argv) == 2 and sys.argv[1] == '--test':
        run_tests()
        return
    
    args = parser.parse_args()
    
    # Configura logging
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Validações específicas
    if hasattr(args, 'ports') and args.ports:
        try:
            args.ports = parse_ports(args.ports)
        except CyberSwissKnifeError as e:
            print(f"❌ {e}")
            return 1
    
    # Executa operação
    knife = CyberSwissKnife()
    result = knife.run(args)
    
    # Formata e exibe resultado
    output = format_output(result, args.json)
    print(output)
    
    # Retorna código de erro se houve problema
    return 1 if 'error' in result else 0


if __name__ == '__main__':
    try:
        exit_code = main()
        sys.exit(exit_code)
    except KeyboardInterrupt:
        print("\n🛑 Operação cancelada pelo usuário")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Erro fatal: {e}")
        print(f"❌ Erro fatal: {e}")
        sys.exit(1)

