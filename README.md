# 🛡️ Script de Contrôle de Sécurité Système

Outil de hardening automatisé pour vérifier les permissions des fichiers, détecter les services dangereux actifs et vérifier les mises à jour manquantes.

## ✨ Fonctionnalités

- ✅ **Vérification des permissions fichiers** - Vérifie les permissions des fichiers critiques du système
- 🔐 **Détection de fichiers world-writable** - Identifie les fichiers accessibles en écriture par tous
- 🚨 **Détection de services dangereux** - Identifie et signale les services actifs dangereux
- 📦 **Vérification des mises à jour** - Détecte les mises à jour système manquantes
- 🎯 **Classification des risques** - Classe les problèmes par niveau de sévérité
- 📝 **Rapports détaillés** - Génère des rapports en format TXT et JSON
- 🐧 **Multi-plateforme** - Support Linux et macOS

## 📋 Prérequis

- Python 3.6 ou supérieur
- Privilèges root recommandés pour certaines vérifications (Linux)
- Accès aux commandes système (systemctl, apt/yum/dnf, etc.)

## 🚀 Installation

Aucune dépendance externe requise - utilise uniquement les bibliothèques standard de Python.

```bash
# Rendre le script exécutable (optionnel)
chmod +x controle_securite.py
```

## 📖 Utilisation

### Utilisation de base

```bash
# Avec privilèges root (recommandé pour toutes les vérifications)
sudo python3 controle_securite.py

# Sans root (certaines vérifications seront limitées)
python3 controle_securite.py
```

### Options disponibles

```bash
python3 controle_securite.py [options]
```

**Options :**

- `--no-permissions` : Ne pas vérifier les permissions des fichiers
- `--no-services` : Ne pas vérifier les services dangereux
- `--no-updates` : Ne pas vérifier les mises à jour
- `--output-dir, -o DIR` : Répertoire de sortie pour les rapports (défaut: `reports`)
- `--json-only` : Générer uniquement le rapport JSON
- `--txt-only` : Générer uniquement le rapport TXT

### Exemples d'utilisation

**Audit complet (recommandé) :**
```bash
sudo python3 controle_securite.py
```

**Audit sans vérification des permissions :**
```bash
python3 controle_securite.py --no-permissions
```

**Audit uniquement des services :**
```bash
sudo python3 controle_securite.py --no-permissions --no-updates
```

**Sauvegarder dans un répertoire personnalisé :**
```bash
sudo python3 controle_securite.py --output-dir mes_rapports
```

**Générer uniquement le rapport JSON :**
```bash
sudo python3 controle_securite.py --json-only
```

## 🔍 Vérifications effectuées

### Permissions des fichiers critiques

Vérifie les permissions des fichiers et répertoires critiques :

- `/etc/passwd` - Doit être 0644 (root)
- `/etc/shadow` - Doit être 0640 (root) - Critique !
- `/etc/group` - Doit être 0644 (root)
- `/etc/gshadow` - Doit être 0640 (root)
- `/etc/sudoers` - Doit être 0440 (root)
- `/etc/crontab` - Doit être 0600 (root)
- `/etc/cron.d` - Doit être 0755 (root)
- `/etc/ssh/sshd_config` - Doit être 0600 (root)
- `/root` - Doit être 0700 (root)
- `/etc` - Doit être 0755 (root)

### Fichiers world-writable dangereux

Détecte les fichiers accessibles en écriture par tous dans :
- `/etc`
- `/usr/bin`, `/usr/sbin`
- `/bin`, `/sbin`
- `/root`

### Services dangereux

Identifie les services actifs dangereux :

- **telnet** - CRITIQUE - Service non chiffré
- **ftp** - ÉLEVÉ - FTP non sécurisé
- **rsh** - CRITIQUE - Remote Shell non sécurisé
- **rlogin** - CRITIQUE - Remote Login non sécurisé
- **tftp** - ÉLEVÉ - TFTP non sécurisé
- **xinetd** - MOYEN - Service réseau générique

### Mises à jour système

Vérifie les mises à jour manquantes via :
- **apt** (Debian/Ubuntu)
- **yum** (RedHat/CentOS 7)
- **dnf** (RedHat/CentOS 8+/Fedora)
- **pacman** (Arch Linux)
- **softwareupdate** (macOS)

## 📝 Format des rapports

### Rapport TXT

Le rapport TXT contient :
- Informations système (OS, release)
- Résumé statistique par niveau de sévérité
- Liste détaillée de tous les problèmes détectés
- Recommandations pour chaque problème
- Recommandations générales de sécurité

### Rapport JSON

Le rapport JSON contient toutes les informations structurées :
- Métadonnées (système, date d'audit)
- Résultats complets de l'audit
- Résumé statistique

**Exemple de structure JSON:**
```json
{
  "metadata": {
    "system": "Linux",
    "release": "5.15.0",
    "audit_date": "2024-01-15T10:30:00",
    "report_version": "1.0"
  },
  "audit_results": {
    "critical": [...],
    "high": [...],
    "medium": [...],
    "low": [...]
  },
  "summary": {
    "critical": 2,
    "high": 5,
    "medium": 3,
    "low": 1
  }
}
```

## ⚠️ Privilèges root

Certaines vérifications nécessitent des privilèges root :

- Vérification du propriétaire des fichiers système
- Vérification des services système
- Accès aux fichiers protégés (`/etc/shadow`, etc.)

**Recommandation :** Utilisez `sudo` pour un audit complet :

```bash
sudo python3 controle_securite.py
```

## 🔧 Corrections recommandées

### Permissions incorrectes

```bash
# Exemple : Corriger les permissions de /etc/shadow
sudo chmod 0640 /etc/shadow
sudo chown root:shadow /etc/shadow
```

### Fichiers world-writable

```bash
# Retirer les permissions d'écriture pour les autres
sudo chmod o-w /chemin/vers/fichier
```

### Services dangereux

```bash
# Désactiver un service dangereux
sudo systemctl stop telnet
sudo systemctl disable telnet
```

### Mises à jour système

**Debian/Ubuntu:**
```bash
sudo apt update
sudo apt upgrade
```

**RedHat/CentOS/Fedora:**
```bash
sudo yum update
# ou
sudo dnf update
```

**macOS:**
```bash
softwareupdate --install --all
```

## 🎯 Niveaux de sévérité

### 🔴 CRITIQUE
- Services non sécurisés actifs (telnet, rsh, rlogin)
- Permissions critiques incorrectes (`/etc/shadow`, `/etc/sudoers`)

### 🟠 ÉLEVÉ
- Services FTP non sécurisés actifs
- Fichiers world-writable dans des répertoires critiques
- Permissions incorrectes sur fichiers sensibles

### 🔵 MOYEN
- Mises à jour système manquantes
- Services génériques actifs (xinetd)
- Permissions légèrement incorrectes

### 🟢 FAIBLE
- Fichiers manquants (peut être normal)
- Problèmes mineurs de configuration

## 🐛 Dépannage

**Erreur : "Permission denied"**
- Utilisez `sudo` pour exécuter le script
- Vérifiez les permissions d'accès aux fichiers

**Erreur : "Command not found" (systemctl, apt, etc.)**
- Vérifiez que les outils système sont installés
- Certaines vérifications sont spécifiques au système d'exploitation

**Aucun service détecté**
- Sur macOS, la détection des services est limitée
- Certains systèmes peuvent utiliser d'autres gestionnaires de services

**Faux positifs**
- Certaines configurations légitimes peuvent être signalées
- Vérifiez toujours manuellement avant de corriger

## 📚 Ressources

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks/)
- [Linux Security Hardening](https://linux-audit.com/)
- [OWASP Security Configuration](https://owasp.org/)

## 📄 Licence

Ce projet est fourni tel quel, à des fins éducatives.

## 👤 Auteur

Script de Contrôle de Sécurité Système - Projet Python

## ⚠️ Avertissements

- ⚠️ **Testez sur un système de développement avant de l'utiliser en production**
- ⚠️ **Certaines corrections peuvent affecter le fonctionnement du système**
- ⚠️ **Faites des sauvegardes avant d'appliquer les corrections**
- ⚠️ **Comprenez les changements avant de les appliquer**

---

**Note** : Utilisez cet outil pour améliorer la sécurité de vos systèmes. Le hardening est un processus continu.

