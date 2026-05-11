# 📱 OWASP UnCrackable Level 3 - Static Reverse Engineering

**Auteur :** [@omniduck404](https://github.com/omniduck404)  
**Cible :** `UnCrackable-Level3.apk` (Android)  
**Méthodologie :** 100% Analyse Statique (JNI, ARM64, Bypass O-LLVM)

## 🎯 TL;DR
Résolution du challenge UnCrackable Level 3 de l'OWASP en utilisant une approche purement statique pour contourner les protections anti-root/anti-debug et extraire le flag caché dans une librairie native obfusquée avec O-LLVM.

## 🛠️ Outils utilisés
* **Extraction & Décompilation Java :** Jadx, apktool
* **Recherche de code :** `rg` (ripgrep)
* **Reverse Engineering Natif (ARM64) :** Ghidra
* **Traitement de données :** CyberChef

## 🚀 Résultat
Flag récupéré avec succès : `making owasp great again`

👉 **[Lire le Write-Up complet et détaillé avec mon cheminement technique ici](WRITEUP.md)**
