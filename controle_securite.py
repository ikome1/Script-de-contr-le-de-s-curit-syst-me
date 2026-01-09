#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Script de Contrôle de Sécurité Système
Hardening automatisé avec vérification des permissions, services et mises à jour
"""

import argparse
import subprocess
import sys
import os
import stat
import json
import platform
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Tuple
import re

# Codes couleur ANSI
class Colors:
    RESET = '\033[0m'
    BOLD = '\033[1m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'

# Services dangereux communs (à désactiver si non nécessaires)
DANGEROUS_SERVICES = {
    'telnet': {
        'risk': 'critical',
        'description': 'Service non chiffré - Remplacer par SSH',
        'recommendation': 'Désactiver: sudo systemctl disable telnet'
    },
    'ftp': {
        'risk': 'high',
        'description': 'FTP non sécurisé - Utiliser SFTP/FTPS',
        'recommendation': 'Désactiver si non utilisé: sudo systemctl disable vsftpd'
    },
    'rsh': {
        'risk': 'critical',
        'description': 'Remote Shell non sécurisé',
        'recommendation': 'Désactiver: sudo systemctl disable rsh'
    },
    'rlogin': {
        'risk': 'critical',
        'description': 'Remote Login non sécurisé',
        'recommendation': 'Désactiver: sudo systemctl disable rlogin'
    },
    'tftp': {
        'risk': 'high',
        'description': 'TFTP non sécurisé',
        'recommendation': 'Désactiver si non utilisé: sudo systemctl disable tftp'
    },
    'xinetd': {
        'risk': 'medium',
        'description': 'Service réseau générique - Vérifier la configuration',
        'recommendation': 'Vérifier la configuration et désactiver si non utilisé'
    }
}

# Fichiers et répertoires critiques avec permissions recommandées
CRITICAL_FILES = {
    '/etc/passwd': {'owner': 'root', 'perms': '0644'},
    '/etc/shadow': {'owner': 'root', 'perms': '0640'},
    '/etc/group': {'owner': 'root', 'perms': '0644'},
    '/etc/gshadow': {'owner': 'root', 'perms': '0640'},
    '/etc/sudoers': {'owner': 'root', 'perms': '0440'},
    '/etc/crontab': {'owner': 'root', 'perms': '0600'},
    '/etc/cron.d': {'owner': 'root', 'perms': '0755'},
    '/etc/ssh/sshd_config': {'owner': 'root', 'perms': '0600'},
    '/root': {'owner': 'root', 'perms': '0700'},
    '/etc': {'owner': 'root', 'perms': '0755'}
}

class SecurityAuditor:
    def __init__(self, check_permissions: bool = True, check_services: bool = True, 
                 check_updates: bool = True):
        self.check_permissions = check_permissions
        self.check_services = check_services
        self.check_updates = check_updates
        self.system = platform.system().lower()
        self.issues = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': []
        }
    
    def is_root(self) -> bool:
        """Vérifie si le script est exécuté en tant que root"""
        return os.geteuid() == 0
    
    def run_command(self, command: List[str]) -> Tuple[bool, str]:
        """Exécute une commande système"""
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=30,
                check=False
            )
            return result.returncode == 0, result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return False, "Commande timeout"
        except Exception as e:
            return False, str(e)
    
    def check_file_permissions(self, filepath: str, expected_owner: str, expected_perms: str) -> Optional[Dict]:
        """Vérifie les permissions d'un fichier"""
        if not os.path.exists(filepath):
            return {
                'file': filepath,
                'issue': 'Fichier introuvable',
                'severity': 'low'
            }
        
        try:
            stat_info = os.stat(filepath)
            current_perms = oct(stat_info.st_mode)[-3:]
            
            # Vérifie les permissions
            if current_perms != expected_perms:
                return {
                    'file': filepath,
                    'current_perms': current_perms,
                    'expected_perms': expected_perms,
                    'issue': f'Permissions incorrectes: {current_perms} (attendu: {expected_perms})',
                    'severity': 'high',
                    'recommendation': f'chmod {expected_perms} {filepath}'
                }
            
            # Vérifie le propriétaire (nécessite root)
            if self.is_root():
                import pwd
                file_uid = stat_info.st_uid
                try:
                    file_owner = pwd.getpwuid(file_uid).pw_name
                    if file_owner != expected_owner:
                        return {
                            'file': filepath,
                            'current_owner': file_owner,
                            'expected_owner': expected_owner,
                            'issue': f'Propriétaire incorrect: {file_owner} (attendu: {expected_owner})',
                            'severity': 'high',
                            'recommendation': f'chown {expected_owner} {filepath}'
                        }
                except KeyError:
                    pass
            
            return None
            
        except Exception as e:
            return {
                'file': filepath,
                'issue': f'Erreur lors de la vérification: {str(e)}',
                'severity': 'medium'
            }
    
    def check_critical_files_permissions(self):
        """Vérifie les permissions des fichiers critiques"""
        print(f"{Colors.BLUE}[*] Vérification des permissions des fichiers critiques...{Colors.RESET}")
        
        for filepath, expected in CRITICAL_FILES.items():
            if not os.path.exists(filepath):
                continue
            
            issue = self.check_file_permissions(
                filepath,
                expected['owner'],
                expected['perms']
            )
            
            if issue:
                self.issues[issue['severity']].append(issue)
                print(f"  {Colors.YELLOW}[!] {filepath}: {issue['issue']}{Colors.RESET}")
            else:
                print(f"  {Colors.GREEN}[+] {filepath}: OK{Colors.RESET}")
        
        print()
    
    def check_world_writable_files(self):
        """Détecte les fichiers accessibles en écriture par tous"""
        print(f"{Colors.BLUE}[*] Recherche de fichiers accessibles en écriture par tous...{Colors.RESET}")
        
        dangerous_paths = ['/etc', '/usr/bin', '/usr/sbin', '/bin', '/sbin', '/root']
        world_writable_found = []
        
        for path in dangerous_paths:
            if not os.path.exists(path):
                continue
            
            try:
                for root, dirs, files in os.walk(path):
                    # Limite la profondeur pour éviter les scans trop longs
                    depth = root[len(path):].count(os.sep)
                    if depth > 3:
                        dirs[:] = []
                        continue
                    
                    for name in files:
                        filepath = os.path.join(root, name)
                        try:
                            stat_info = os.stat(filepath)
                            if stat_info.st_mode & stat.S_IWOTH:  # World writable
                                world_writable_found.append(filepath)
                        except (OSError, PermissionError):
                            continue
            except (OSError, PermissionError):
                continue
        
        if world_writable_found:
            for filepath in world_writable_found[:10]:  # Limite à 10
                issue = {
                    'file': filepath,
                    'issue': 'Fichier accessible en écriture par tous (world-writable)',
                    'severity': 'high',
                    'recommendation': f'chmod o-w {filepath}'
                }
                self.issues['high'].append(issue)
                print(f"  {Colors.RED}[!] {filepath}{Colors.RESET}")
            
            if len(world_writable_found) > 10:
                print(f"  {Colors.YELLOW}... et {len(world_writable_found) - 10} autres fichiers{Colors.RESET}")
        else:
            print(f"  {Colors.GREEN}[+] Aucun fichier world-writable dangereux trouvé{Colors.RESET}")
        
        print()
    
    def check_dangerous_services_linux(self):
        """Vérifie les services dangereux actifs (Linux)"""
        if self.system != 'linux':
            return
        
        print(f"{Colors.BLUE}[*] Vérification des services dangereux...{Colors.RESET}")
        
        # Vérifie systemd
        success, output = self.run_command(['which', 'systemctl'])
        if success:
            for service_name, service_info in DANGEROUS_SERVICES.items():
                # Vérifie si le service existe
                success, output = self.run_command(['systemctl', 'list-unit-files', '--type=service'])
                if service_name in output.lower():
                    # Vérifie si le service est actif
                    success, status_output = self.run_command(['systemctl', 'is-active', service_name])
                    if success and 'active' in status_output.lower():
                        issue = {
                            'service': service_name,
                            'status': 'active',
                            'risk': service_info['risk'],
                            'description': service_info['description'],
                            'recommendation': service_info['recommendation'],
                            'severity': service_info['risk']
                        }
                        self.issues[service_info['risk']].append(issue)
                        print(f"  {Colors.RED}[!] Service {service_name} est ACTIF - {service_info['description']}{Colors.RESET}")
                    else:
                        print(f"  {Colors.GREEN}[+] Service {service_name} est inactif ou non installé{Colors.RESET}")
        
        print()
    
    def check_dangerous_services_macos(self):
        """Vérifie les services dangereux actifs (macOS)"""
        if self.system != 'darwin':
            return
        
        print(f"{Colors.BLUE}[*] Vérification des services réseau...{Colors.RESET}")
        print(f"  {Colors.YELLOW}[!] Vérification macOS limitée - utilisez les outils système{Colors.RESET}")
        print()
    
    def check_pending_updates_linux(self):
        """Vérifie les mises à jour manquantes (Linux)"""
        if self.system != 'linux':
            return
        
        print(f"{Colors.BLUE}[*] Vérification des mises à jour système...{Colors.RESET}")
        
        # Détecte le gestionnaire de paquets
        package_managers = {
            'apt': ['apt', 'list', '--upgradable'],
            'yum': ['yum', 'check-update'],
            'dnf': ['dnf', 'check-update'],
            'pacman': ['pacman', '-Qu']
        }
        
        updates_found = False
        
        for pm, cmd in package_managers.items():
            success, _ = self.run_command(['which', pm])
            if success:
                success, output = self.run_command(cmd)
                if success and output.strip():
                    # Compte les mises à jour
                    lines = [l for l in output.split('\n') if l.strip() and not l.startswith(('Listing', 'Reading', 'Building', '/'))]
                    update_count = len(lines)
                    
                    if update_count > 0:
                        updates_found = True
                        issue = {
                            'package_manager': pm,
                            'update_count': update_count,
                            'issue': f'{update_count} mise(s) à jour disponible(s)',
                            'severity': 'medium',
                            'recommendation': f'Mettre à jour avec: sudo {pm} update && sudo {pm} upgrade'
                        }
                        self.issues['medium'].append(issue)
                        print(f"  {Colors.YELLOW}[!] {update_count} mise(s) à jour disponible(s) ({pm}){Colors.RESET}")
                    else:
                        print(f"  {Colors.GREEN}[+] Système à jour{Colors.RESET}")
                    break
        
        if not updates_found:
            print(f"  {Colors.YELLOW}[!] Impossible de détecter le gestionnaire de paquets{Colors.RESET}")
        
        print()
    
    def check_pending_updates_macos(self):
        """Vérifie les mises à jour manquantes (macOS)"""
        if self.system != 'darwin':
            return
        
        print(f"{Colors.BLUE}[*] Vérification des mises à jour macOS...{Colors.RESET}")
        
        success, output = self.run_command(['softwareupdate', '--list'])
        if success and output.strip():
            # Compte les mises à jour
            update_count = len([l for l in output.split('\n') if l.strip() and '*' in l])
            
            if update_count > 0:
                issue = {
                    'system': 'macOS',
                    'update_count': update_count,
                    'issue': f'{update_count} mise(s) à jour disponible(s)',
                    'severity': 'medium',
                    'recommendation': 'Installer les mises à jour avec: softwareupdate --install --all'
                }
                self.issues['medium'].append(issue)
                print(f"  {Colors.YELLOW}[!] {update_count} mise(s) à jour disponible(s){Colors.RESET}")
            else:
                print(f"  {Colors.GREEN}[+] Système à jour{Colors.RESET}")
        else:
            print(f"  {Colors.YELLOW}[!] Impossible de vérifier les mises à jour{Colors.RESET}")
        
        print()
    
    def audit(self) -> Dict:
        """Lance l'audit complet"""
        print(f"{Colors.CYAN}[*] Démarrage de l'audit de sécurité système{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Système: {platform.system()} {platform.release()}{Colors.RESET}\n")
        
        if not self.is_root():
            print(f"{Colors.YELLOW}[!] Avertissement: Certaines vérifications nécessitent des privilèges root{Colors.RESET}\n")
        
        if self.check_permissions:
            self.check_critical_files_permissions()
            self.check_world_writable_files()
        
        if self.check_services:
            if self.system == 'linux':
                self.check_dangerous_services_linux()
            elif self.system == 'darwin':
                self.check_dangerous_services_macos()
        
        if self.check_updates:
            if self.system == 'linux':
                self.check_pending_updates_linux()
            elif self.system == 'darwin':
                self.check_pending_updates_macos()
        
        print(f"{Colors.GREEN}[+] Audit terminé{Colors.RESET}\n")
        
        return self.issues

class ReportGenerator:
    def __init__(self, system_info: Dict, audit_results: Dict, output_dir: str = 'reports'):
        self.system_info = system_info
        self.audit_results = audit_results
        self.output_dir = output_dir
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if not Path(output_dir).exists():
            Path(output_dir).mkdir(parents=True)
    
    def generate_txt_report(self) -> str:
        """Génère un rapport texte"""
        filename = Path(self.output_dir) / f'rapport_securite_{self.timestamp}.txt'
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=" * 80 + "\n")
            f.write("RAPPORT D'AUDIT DE SÉCURITÉ SYSTÈME\n")
            f.write("=" * 80 + "\n\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Système: {self.system_info.get('system', 'Unknown')}\n")
            f.write(f"Release: {self.system_info.get('release', 'Unknown')}\n\n")
            
            # Résumé
            total_critical = len(self.audit_results.get('critical', []))
            total_high = len(self.audit_results.get('high', []))
            total_medium = len(self.audit_results.get('medium', []))
            total_low = len(self.audit_results.get('low', []))
            
            f.write("-" * 80 + "\n")
            f.write("RÉSUMÉ\n")
            f.write("-" * 80 + "\n\n")
            f.write(f"CRITIQUE: {total_critical}\n")
            f.write(f"ÉLEVÉ:    {total_high}\n")
            f.write(f"MOYEN:    {total_medium}\n")
            f.write(f"FAIBLE:   {total_low}\n")
            f.write(f"TOTAL:    {total_critical + total_high + total_medium + total_low}\n\n")
            
            # Détails par sévérité
            for severity in ['critical', 'high', 'medium', 'low']:
                issues = self.audit_results.get(severity, [])
                if issues:
                    f.write("=" * 80 + "\n")
                    f.write(f"[{severity.upper()}]\n")
                    f.write("=" * 80 + "\n\n")
                    
                    for i, issue in enumerate(issues, 1):
                        f.write(f"{i}. {issue.get('file', issue.get('service', 'N/A'))}\n")
                        f.write(f"   Problème: {issue.get('issue', 'N/A')}\n")
                        
                        if issue.get('description'):
                            f.write(f"   Description: {issue['description']}\n")
                        
                        if issue.get('recommendation'):
                            f.write(f"   Recommandation: {issue['recommendation']}\n")
                        
                        f.write("\n")
            
            # Recommandations générales
            f.write("=" * 80 + "\n")
            f.write("RECOMMANDATIONS GÉNÉRALES\n")
            f.write("=" * 80 + "\n\n")
            f.write("1. Corriger tous les problèmes CRITIQUE et ÉLEVÉ immédiatement\n")
            f.write("2. Vérifier et corriger les permissions des fichiers critiques\n")
            f.write("3. Désactiver tous les services inutiles\n")
            f.write("4. Mettre à jour le système régulièrement\n")
            f.write("5. Implémenter un système de surveillance continue\n")
            f.write("6. Effectuer des audits de sécurité réguliers\n\n")
        
        return str(filename)
    
    def generate_json_report(self) -> str:
        """Génère un rapport JSON"""
        filename = Path(self.output_dir) / f'rapport_securite_{self.timestamp}.json'
        
        report = {
            'metadata': {
                'system': self.system_info.get('system', 'Unknown'),
                'release': self.system_info.get('release', 'Unknown'),
                'audit_date': datetime.now().isoformat(),
                'report_version': '1.0'
            },
            'audit_results': self.audit_results,
            'summary': {
                'critical': len(self.audit_results.get('critical', [])),
                'high': len(self.audit_results.get('high', [])),
                'medium': len(self.audit_results.get('medium', [])),
                'low': len(self.audit_results.get('low', []))
            }
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        
        return str(filename)

def main():
    parser = argparse.ArgumentParser(
        description='Script de Contrôle de Sécurité Système',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  sudo python3 controle_securite.py
  python3 controle_securite.py --no-permissions
  python3 controle_securite.py --output-dir mes_rapports
        """
    )
    
    parser.add_argument('--no-permissions', action='store_true',
                       help='Ne pas vérifier les permissions des fichiers')
    parser.add_argument('--no-services', action='store_true',
                       help='Ne pas vérifier les services')
    parser.add_argument('--no-updates', action='store_true',
                       help='Ne pas vérifier les mises à jour')
    parser.add_argument('--output-dir', '-o',
                       default='reports',
                       help='Répertoire de sortie (défaut: reports)')
    parser.add_argument('--json-only', action='store_true',
                       help='Générer uniquement le rapport JSON')
    parser.add_argument('--txt-only', action='store_true',
                       help='Générer uniquement le rapport TXT')
    
    args = parser.parse_args()
    
    # Lance l'audit
    auditor = SecurityAuditor(
        check_permissions=not args.no_permissions,
        check_services=not args.no_services,
        check_updates=not args.no_updates
    )
    
    results = auditor.audit()
    
    # Génère les rapports
    system_info = {
        'system': platform.system(),
        'release': platform.release()
    }
    
    report_gen = ReportGenerator(system_info, results, args.output_dir)
    
    # Affiche le résumé
    print(f"{Colors.BOLD}{'='*80}{Colors.RESET}")
    print(f"{Colors.BOLD}RÉSUMÉ DE L'AUDIT{Colors.RESET}")
    print(f"{Colors.BOLD}{'='*80}{Colors.RESET}\n")
    
    total_critical = len(results.get('critical', []))
    total_high = len(results.get('high', []))
    total_medium = len(results.get('medium', []))
    total_low = len(results.get('low', []))
    
    if total_critical > 0:
        print(f"{Colors.RED}CRITIQUE: {total_critical}{Colors.RESET}")
    else:
        print(f"{Colors.GREEN}CRITIQUE: 0{Colors.RESET}")
    
    if total_high > 0:
        print(f"{Colors.YELLOW}ÉLEVÉ:    {total_high}{Colors.RESET}")
    else:
        print(f"{Colors.GREEN}ÉLEVÉ:    0{Colors.RESET}")
    
    if total_medium > 0:
        print(f"{Colors.BLUE}MOYEN:    {total_medium}{Colors.RESET}")
    else:
        print(f"{Colors.GREEN}MOYEN:    0{Colors.RESET}")
    
    if total_low > 0:
        print(f"{Colors.CYAN}FAIBLE:   {total_low}{Colors.RESET}")
    else:
        print(f"{Colors.GREEN}FAIBLE:   0{Colors.RESET}")
    
    print()
    
    # Génère les fichiers
    if not args.json_only:
        txt_file = report_gen.generate_txt_report()
        print(f"{Colors.GREEN}[+] Rapport TXT généré: {txt_file}{Colors.RESET}")
    
    if not args.txt_only:
        json_file = report_gen.generate_json_report()
        print(f"{Colors.GREEN}[+] Rapport JSON généré: {json_file}{Colors.RESET}")
    
    print()

if __name__ == '__main__':
    main()

