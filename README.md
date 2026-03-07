# Projet Blockchain - Signature et Chiffrement ECC

## 📋 Table des matières
1. [Description du projet](#description-du-projet)
2. [Architecture globale](#architecture-globale)
3. [Technologies utilisées](#technologies-utilisées)
4. [Installation](#installation)
5. [Guide d'utilisation](#guide-dutilisation)
6. [Démonstration pas à pas](#démonstration-pas-à-pas)
7. [Sécurité et attaques simulées](#sécurité-et-attaques-simulées)
8. [Structure des dossiers](#structure-des-dossiers)
9. [Explication technique](#explication-technique)
10. [Auteurs]: DIAWANE Ramatoulaye & BENZEKRY Awa Aimée

---
![Dashboard](inferface1.png)

## 🎯 Description du projet

Ce mini-projet implémente un système de **sécurité cryptographique** inspiré des mécanismes utilisés dans les **blockchains**. Il permet à deux utilisateurs (Alice et Bob) d'échanger des fichiers de manière sécurisée en utilisant :

- **Signature numérique** (ECDSA) pour prouver l'authenticité
- **Chiffrement hybride** (ECDH + AES) pour la confidentialité
- **Hachage** (SHA-256) pour l'intégrité

Le projet simule également des **attaques** (Rama le traître) pour démontrer l'efficacité de la sécurité.

---

## 🏗 Architecture globale

┌─────────────────┐ ┌─────────────────┐
│ ALICE │ │ BOB │
│ (Expéditeur) │ │ (Destinataire) │
└────────┬────────┘ └────────┬────────┘
│ │
│ 1. Génère ses clés │
│ • clé signature (ECDSA) │
│ • clé échange (ECDH) │
│ │
│ │ 2. Génère ses clés
│ │ • clé signature
│ │ • clé échange (ECDH)
│ │
│◄──────────────────────────────────────│
│ Envoie sa clé publique ECDH │
│ │
│ 3. Prépare le fichier │
│ • Calcule le hash (SHA-256) │
│ • Signe le hash (ECDSA) │
│ • Dérive clé AES (ECDH) │
│ • Chiffre le fichier (AES) │
│ │
│ 4. Envoie le packet │
│ ┌──────────────────────┐ │
│ │ packet/ │ │
│ │ ├─ fichier.enc │──────────►│
│ │ ├─ signature.sig │ │
│ │ ├─ clés publiques │ │
│ │ └─ metadata.json │ │
│ └──────────────────────┘ │
│ │
│ │ 5. Traite le packet
│ │ • Reconstruit clé AES
│ │ • Déchiffre le fichier
│ │ • Vérifie la signature
│ │ • Vérifie l'intégrité
│ │
│ ✅│❌ Résultat
│ │

text

---

## 🛠 Technologies utilisées

| Technologie | Rôle | Justification |
|------------|------|---------------|
| **Python 3** | Langage | Portable, riche en bibliothèques crypto |
| **ECDSA** (Elliptic Curve Digital Signature Algorithm) | Signature | Authentification de l'expéditeur |
| **ECDH** (Elliptic Curve Diffie-Hellman) | Échange de clés | Génération d'un secret partagé |
| **AES-256** | Chiffrement symétrique | Confidentialité des données |
| **SHA-256** | Hachage | Intégrité du fichier |
| **HKDF** | Dérivation de clé | Renforcement de la clé AES |

### Schéma du flux cryptographique
┌──────────────┐
│ Fichier clair │
└──────┬───────┘
│
▼
┌──────────────┐ ┌──────────────────┐
│ SHA-256 │────►│ Hash du fichier │
└──────────────┘ └────────┬─────────┘
│
┌─────────▼─────────┐
│ Signature ECDSA │◄─── Clé privée Alice
└─────────┬─────────┘
│
▼
┌─────────────┐
│ signature.sig│
└─────────────┘

┌──────────────┐ ┌──────────────────┐
│ Clé privée │ │ Clé publique │
│ ECDH Alice │────►│ ECDH Bob │
└──────────────┘ └────────┬─────────┘
│
┌─────────▼─────────┐
│ Secret partagé │
│ (ECDH) │
└─────────┬─────────┘
│
┌─────────▼─────────┐
│ HKDF (SHA-256) │
└─────────┬─────────┘
│
┌─────────▼─────────┐
│ Clé AES-256 │
└─────────┬─────────┘
│
┌─────────▼─────────┐
│ Chiffrement AES │◄─── IV aléatoire
└─────────┬─────────┘
│
┌─────────────┐
│ fichier.enc │
└─────────────┘

text

---

## 📦 Installation

### Prérequis
- Python 3.8 ou supérieur
- pip (gestionnaire de paquets)

### Étapes

1. **Cloner le repository**
```bash
git clone https://github.com/votre-repo/projet-blockchain.git
cd projet-blockchain
Créer un environnement virtuel (optionnel mais recommandé)

bash
python -m venv .venv
# Sur Windows
.venv\Scripts\activate
# Sur Linux/Mac
source .venv/bin/activate
Installer les dépendances

bash
pip install cryptography
Vérifier l'installation

bash
python -c "from cryptography.hazmat.primitives.asymmetric import ec; print('✅ OK')"
🚀 Guide d'utilisation
Rôle d'Alice (Expéditeur)
bash
python alice.py
Menu :

Le script génère automatiquement les clés au premier lancement

Entre le chemin du fichier à envoyer

Entre le chemin de la clé publique ECDH de Bob

Résultat : Dossier packet/ créé avec tous les fichiers sécurisés.

Rôle de Bob (Destinataire)
bash
python bob.py
Menu :

Générer mes clés (à faire une fois)

Traiter un packet reçu d'Alice

Quitter

Résultat : Fichier déchiffré dans received_files/ et verdict final.

👣 Démonstration pas à pas
Scénario 1 : Échange normal (sans attaque)
1. Bob génère ses clés

bash
python bob.py
# Choix 1
text
[Bob] Clés générées avec succès dans bob_workspace
🔑 À envoyer à Alice :
  - bob_workspace/bob_ecdh_pub.pem
2. Bob envoie sa clé publique à Alice

bash
cp bob_workspace/bob_ecdh_pub.pem .
3. Alice prépare le fichier

bash
python alice.py
# Entre: message.txt
# Entre: bob_ecdh_pub.pem
text
[Alice] Packet créé avec succès dans packet
4. Bob reçoit et vérifie

bash
python bob.py
# Choix 2
# Entre: packet
text
✅ SUCCÈS : Signature valide - Fichier authentique
📁 Fichier déchiffré : received_files/DECRYPTED_message.txt
Schéma du succès
text
┌─────┐         ┌──────┐         ┌─────┐
│Alice│         │Réseau│         │Bob  │
└──┬──┘         └──┬───┘         └──┬──┘
   │               │                 │
   │   message.txt │                 │
   │──────────────►│                 │
   │               │                 │
   │   Signe +     │                 │
   │   Chiffre     │                 │
   │               │                 │
   │   packet/     │                 │
   │──────────────►│                 │
   │               │                 │
   │               │   packet/       │
   │               │────────────────►│
   │               │                 │
   │               │                 │   Vérifie
   │               │                 │   Déchiffre
   │               │                 │
   │               │                 │   ✅ VALIDE
   │               │                 │
🔪 Sécurité et attaques simulées
Scénario 2 : Rama corrompt le fichier
bash
# Après qu'Alice ait créé le packet
echo "CORRUPTION" >> packet/message.txt.enc

# Bob traite
python bob.py
Résultat :

text
❌ ERREUR DE DÉCHIFFREMENT : Fichier corrompu
🔪 Rama a probablement modifié le fichier !
Scénario 3 : Rama falsifie la signature
bash
# Après la création du packet
echo "FAKE" >> packet/signature.sig

# Bob traite
python bob.py
Résultat :

text
❌ ÉCHEC : Signature invalide - Fichier non authentique
🔪 Rama a tenté de falsifier la signature !
Scénario 4 : Rama modifie les métadonnées
bash
# Modifie le hash dans metadata.json
python -c "
import json
with open('packet/metadata.json', 'r') as f:
    data = json.load(f)
data['original_hash'] = '0'*64
with open('packet/metadata.json', 'w') as f:
    json.dump(data, f)
"

# Bob traite
python bob.py
Résultat :

text
❌ ÉCHEC : Fichier altéré - Corruption détectée
🔪 Rama a modifié le contenu !
Schéma de l'attaque détectée
text
┌─────┐         ┌─────────┐         ┌─────┐
│Alice│         │ Rama │            │Bob  │
└──┬──┘         └────┬────┘         └──┬──┘
   │                 │                 │
   │   packet/       │                 │
   │────────────────►│                 │
   │                 │                 │
   │                 │   MODIFIE !     │
   │                 │   ┌──────────┐  │
   │                 │   │• fichier │  │
   │                 │   │• signature│ │
   │                 │   │• metadata │ │
   │                 │   └──────────┘  │
   │                 │                 │
   │                 │   packet/        │
   │                 │────────────────►│
   │                 │                 │
   │                 │                 │   ❌ ÉCHEC
   │                 │                 │   Corruption
   │                 │                 │   détectée !
   │                 │                 │
📁 Structure des dossiers
text
alice_workspace/
│
├── 📜 alice.py              # Script d'Alice (expéditeur)
├── 📜 bob.py                 # Script de Bob (destinataire)
├── 📜 rama_attack.py         # Script de simulation d'attaque
├── 📜 message.txt            # Fichier exemple à envoyer
├── 📜 README.md              # Ce fichier
│
├── 📁 alice_workspace/       # Clés privées d'Alice
│   ├── 🔒 alice_sign_priv.pem
│   ├── 🔒 alice_ecdh_priv.pem
│   ├── 🔓 alice_sign_pub.pem
│   └── 🔓 alice_ecdh_pub.pem
│
├── 📁 bob_workspace/         # Clés privées de Bob
│   ├── 🔒 bob_sign_priv.pem
│   ├── 🔒 bob_ecdh_priv.pem
│   ├── 🔓 bob_sign_pub.pem
│   └── 🔓 bob_ecdh_pub.pem
│
├── 📦 packet/                 # Packet à envoyer
│   ├── 📄 message.txt.enc    # Fichier chiffré
│   ├── 📄 signature.sig       # Signature
│   ├── 🔓 alice_sign_pub.pem
│   ├── 🔓 alice_ecdh_pub.pem
│   └── 📄 metadata.json       # Métadonnées
│
└── 📁 received_files/         # Fichiers déchiffrés par Bob
    └── 📄 DECRYPTED_message.txt
Légende
🔒 Clé privée : À garder SECRÈTE (jamais partagée)

🔓 Clé publique : À partager

📄 Fichier : Donnée

📦 Dossier : Conteneur

🔬 Explication technique
1. Génération des clés (ECDSA et ECDH)
python
# Clé pour signature (ECDSA)
sign_key = ec.generate_private_key(ec.SECP256R1())

# Clé pour échange (ECDH)
ecdh_key = ec.generate_private_key(ec.SECP256R1())
2. Signature du fichier (ECDSA)
python
# Hash du fichier
file_hash = hashlib.sha256(fichier).digest()

# Signature
signature = sign_key.sign(file_hash, ec.ECDSA(hashes.SHA256()))
3. Échange de clé (ECDH)
python
# Alice : secret = ECDH(ma_cliv_privée, clé_publique_Bob)
shared_secret = alice_ecdh_priv.exchange(ec.ECDH(), bob_ecdh_pub)

# Bob : secret = ECDH(ma_cliv_privée, clé_publique_Alice)
shared_secret = bob_ecdh_priv.exchange(ec.ECDH(), alice_ecdh_pub)
4. Dérivation de la clé AES (HKDF)
python
aes_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b'fichier-chiffrement'
).derive(shared_secret)
5. Chiffrement (AES-256-CBC)
python
iv = os.urandom(16)
cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
encryptor = cipher.encryptor()
data_encrypted = encryptor.update(data) + encryptor.finalize()
6. Vérification (Signature + Hash)
python
# Vérification signature
try:
    alice_sign_pub.verify(signature, file_hash, ec.ECDSA(hashes.SHA256()))
    print("✅ Signature valide")
except InvalidSignature:
    print("❌ Signature invalide")

# Vérification intégrité
if computed_hash == metadata_hash:
    print("✅ Intégrité vérifiée")
else:
    print("❌ Fichier altéré")
📊 Résultats des tests
Test	Action	Résultat attendu	Résultat obtenu
1	Envoi normal	✅ Succès	✅ Succès
2	Fichier corrompu	❌ Échec déchiffrement	❌ Échec
3	Signature falsifiée	❌ Signature invalide	❌ Invalide
4	Métadonnées modifiées	❌ Hash incorrect	❌ Altéré
5	Clé publique remplacée	❌ Secret différent	❌ Échec
👥 Auteurs
Alice (Étudiante A) - Expéditeur

Génération des clés

Signature et chiffrement

Création du packet

Bob (Étudiant B) - Destinataire

Génération des clés

Déchiffrement et vérification

Détection d'intrusions

🏁 Conclusion
Ce projet démontre avec succès les principes fondamentaux de la cryptographie utilisée dans les blockchains :

✅ Authenticité : La signature ECDSA prouve l'identité de l'expéditeur
✅ Confidentialité : Le chiffrement AES protège le contenu
✅ Intégrité : Le hash SHA-256 détecte toute modification
✅ Non-répudiation : L'expéditeur ne peut nier avoir envoyé le fichier
✅ Résistance aux attaques : Toute tentative de corruption est détectée

Le système est robuste et prêt à être utilisé dans des applications réelles nécessitant des échanges sécurisés de fichiers.

Le lien du démo : https://blockchain-project-iota-mauve.vercel.app/