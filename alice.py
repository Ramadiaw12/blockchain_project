#!/usr/bin/env python3
"""
Module pour Alice - Expéditeur
Mini-projet : Signature et Chiffrement d'un fichier avec ECC
Rôle : Générer ses clés, signer et chiffrer un fichier pour Bob
"""

import os
import json
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hmac
from cryptography.exceptions import InvalidSignature

class Alice:
    """
    Classe représentant Alice (l'expéditeur)
    Gère la génération des clés, la signature et le chiffrement
    """
    
    def __init__(self, working_dir="alice_workspace"):
        """
        Initialise Alice avec son répertoire de travail
        
        Args:
            working_dir (str): Répertoire où Alice stocke ses clés privées
        """
        self.working_dir = Path(working_dir)
        self.working_dir.mkdir(exist_ok=True)
        
        # Chemins pour les clés privées
        self.sign_priv_path = self.working_dir / "alice_sign_priv.pem"
        self.ecdh_priv_path = self.working_dir / "alice_ecdh_priv.pem"
        
        # Clés publiques (seront partagées)
        self.sign_pub_key = None
        self.ecdh_pub_key = None
        
        # Métadonnées du fichier traité
        self.metadata = {}
        
    def generate_keys(self):
        """
        Génère les deux paires de clés pour Alice :
        1. Clé ECDSA pour la signature
        2. Clé ECDH pour l'échange de clé
        """
        print("[Alice] Génération des clés en cours...")
        
        # 1. Génération de la clé pour signature (ECDSA)
        sign_private_key = ec.generate_private_key(ec.SECP256R1())
        sign_public_key = sign_private_key.public_key()
        
        # 2. Génération de la clé pour échange (ECDH)
        ecdh_private_key = ec.generate_private_key(ec.SECP256R1())
        ecdh_public_key = ecdh_private_key.public_key()
        
        # Sauvegarde des clés privées
        self._save_private_key(sign_private_key, self.sign_priv_path)
        self._save_private_key(ecdh_private_key, self.ecdh_priv_path)
        
        # Stockage des clés publiques
        self.sign_pub_key = sign_public_key
        self.ecdh_pub_key = ecdh_public_key
        
        # Sauvegarde des clés publiques pour partage
        self._save_public_key(sign_public_key, self.working_dir / "alice_sign_pub.pem")
        self._save_public_key(ecdh_public_key, self.working_dir / "alice_ecdh_pub.pem")
        
        print(f"[Alice] Clés générées avec succès dans {self.working_dir}")
        
    def _save_private_key(self, private_key, filepath):
        """
        Sauvegarde une clé privée au format PEM
        
        Args:
            private_key: Clé privée à sauvegarder
            filepath: Chemin de destination
        """
        with open(filepath, 'wb') as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
    
    def _save_public_key(self, public_key, filepath):
        """
        Sauvegarde une clé publique au format PEM
        
        Args:
            public_key: Clé publique à sauvegarder
            filepath: Chemin de destination
        """
        with open(filepath, 'wb') as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
    
    def load_keys(self):
        """
        Charge les clés privées d'Alice depuis les fichiers
        
        Returns:
            tuple: (clé_privée_signature, clé_privée_ecdh)
        """
        print("[Alice] Chargement des clés...")
        
        # Chargement de la clé privée de signature
        with open(self.sign_priv_path, 'rb') as f:
            sign_private_key = serialization.load_pem_private_key(
                f.read(),
                password=None
            )
        
        # Chargement de la clé privée ECDH
        with open(self.ecdh_priv_path, 'rb') as f:
            ecdh_private_key = serialization.load_pem_private_key(
                f.read(),
                password=None
            )
        
        self.sign_pub_key = sign_private_key.public_key()
        self.ecdh_pub_key = ecdh_private_key.public_key()
        
        return sign_private_key, ecdh_private_key
    
    def compute_file_hash(self, filepath):
        """
        Calcule le hash SHA-256 d'un fichier
        
        Args:
            filepath: Chemin du fichier à hacher
            
        Returns:
            bytes: Hash SHA-256 du fichier
        """
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            # Lecture par blocs pour les gros fichiers
            for block in iter(lambda: f.read(4096), b''):
                sha256.update(block)
        return sha256.digest()
    
    def sign_file(self, filepath, sign_private_key):
        """
        Signe un fichier avec la clé privée ECDSA
        
        Args:
            filepath: Chemin du fichier à signer
            sign_private_key: Clé privée pour la signature
            
        Returns:
            bytes: Signature du fichier
        """
        print(f"[Alice] Signature du fichier {filepath}...")
        
        # Calcul du hash du fichier
        file_hash = self.compute_file_hash(filepath)
        self.metadata['original_hash'] = file_hash.hex()
        
        # Signature du hash
        signature = sign_private_key.sign(
            file_hash,
            ec.ECDSA(hashes.SHA256())
        )
        
        print(f"[Alice] Signature générée ({len(signature)} octets)")
        return signature
    
    def derive_aes_key(self, ecdh_private_key, bob_ecdh_pub_key):
        """
        Dérive une clé AES à partir d'un secret partagé ECDH
        
        Args:
            ecdh_private_key: Clé privée ECDH d'Alice
            bob_ecdh_pub_key: Clé publique ECDH de Bob
            
        Returns:
            bytes: Clé AES (32 octets pour AES-256)
        """
        print("[Alice] Établissement du secret partagé avec Bob...")
        
        # Calcul du secret partagé ECDH
        shared_secret = ecdh_private_key.exchange(ec.ECDH(), bob_ecdh_pub_key)
        
        # Dérivation d'une clé AES à partir du secret partagé
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,  # 32 octets pour AES-256
            salt=None,
            info=b'fichier-chiffrement'
        )
        aes_key = hkdf.derive(shared_secret)
        
        print(f"[Alice] Clé AES dérivée avec succès")
        return aes_key
    
    def encrypt_file(self, input_filepath, aes_key, output_filepath):
        """
        Chiffre un fichier avec AES-256 en mode CBC
        
        Args:
            input_filepath: Fichier à chiffrer
            aes_key: Clé AES (32 octets)
            output_filepath: Fichier chiffré de sortie
            
        Returns:
            bytes: Vecteur d'initialisation (IV) utilisé
        """
        print(f"[Alice] Chiffrement du fichier {input_filepath}...")
        
        # Génération d'un IV aléatoire
        iv = os.urandom(16)
        
        # Création du chiffreur AES
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        
        # Lecture et chiffrement du fichier
        with open(input_filepath, 'rb') as f_in, open(output_filepath, 'wb') as f_out:
            # Écrire l'IV en premier (nécessaire pour le déchiffrement)
            f_out.write(iv)
            
            # Chiffrer le contenu
            while True:
                chunk = f_in.read(4096)
                if len(chunk) == 0:
                    break
                elif len(chunk) % 16 != 0:
                    # Padding PKCS7 pour le dernier bloc
                    padding = 16 - (len(chunk) % 16)
                    chunk += bytes([padding]) * padding
                
                encrypted_chunk = encryptor.update(chunk)
                f_out.write(encrypted_chunk)
            
            # Finaliser
            f_out.write(encryptor.finalize())
        
        print(f"[Alice] Fichier chiffré : {output_filepath}")
        return iv
    
    def prepare_packet(self, input_filepath, bob_ecdh_pub_key_path, output_dir="packet"):
        """
        Prépare le dossier packet/ avec tous les éléments sécurisés
        
        Args:
            input_filepath: Fichier à traiter
            bob_ecdh_pub_key_path: Chemin vers la clé publique ECDH de Bob
            output_dir: Dossier de destination
        """
        print("\n" + "="*50)
        print("[Alice] Préparation du packet sécurisé pour Bob")
        print("="*50)
        
        # Chargement des clés privées d'Alice
        sign_priv, ecdh_priv = self.load_keys()
        
        # Chargement de la clé publique de Bob
        with open(bob_ecdh_pub_key_path, 'rb') as f:
            bob_ecdh_pub = serialization.load_pem_public_key(f.read())
        
        # Création du dossier packet
        packet_dir = Path(output_dir)
        packet_dir.mkdir(exist_ok=True)
        
        # Métadonnées du fichier original
        file_stat = os.stat(input_filepath)
        self.metadata['original_filename'] = os.path.basename(input_filepath)
        self.metadata['original_size'] = file_stat.st_size
        
        # 1. Signature du fichier
        signature = self.sign_file(input_filepath, sign_priv)
        
        # Sauvegarde de la signature
        sig_path = packet_dir / "signature.sig"
        with open(sig_path, 'wb') as f:
            f.write(signature)
        
        # 2. Dérivation de la clé AES via ECDH
        aes_key = self.derive_aes_key(ecdh_priv, bob_ecdh_pub)
        
        # 3. Chiffrement du fichier
        encrypted_file = packet_dir / f"{self.metadata['original_filename']}.enc"
        self.encrypt_file(input_filepath, aes_key, encrypted_file)
        
        # 4. Copie des clés publiques d'Alice
        self._copy_public_keys(packet_dir)
        
        # 5. Création du fichier de métadonnées
        self.metadata['encrypted_filename'] = encrypted_file.name
        self.metadata['signature_filename'] = sig_path.name
        self.metadata['alice_sign_pub'] = 'alice_sign_pub.pem'
        self.metadata['alice_ecdh_pub'] = 'alice_ecdh_pub.pem'
        
        meta_path = packet_dir / "metadata.json"
        with open(meta_path, 'w') as f:
            json.dump(self.metadata, f, indent=2)
        
        print("\n" + "="*50)
        print(f"[Alice] Packet créé avec succès dans {packet_dir}")
        print("Contenu du packet :")
        for item in packet_dir.iterdir():
            print(f"  - {item.name}")
        print("="*50)
    
    def _copy_public_keys(self, dest_dir):
        """
        Copie les clés publiques d'Alice dans le dossier de destination
        
        Args:
            dest_dir: Dossier de destination
        """
        # Sauvegarde des clés publiques actuelles
        self._save_public_key(self.sign_pub_key, dest_dir / "alice_sign_pub.pem")
        self._save_public_key(self.ecdh_pub_key, dest_dir / "alice_ecdh_pub.pem")
        
        # Alternative: copier depuis le répertoire de travail si déjà existantes
        # Mais ici on les génère à nouveau à partir des clés privées chargées


def main():
    """
    Fonction principale pour démonstration
    """
    print("=== Mini-projet Blockchain - Rôle d'Alice (Expéditeur) ===\n")
    
    # 1. Initialisation d'Alice
    alice = Alice()
    
    # 2. Génération des clés (à faire une seule fois)
    if not (alice.sign_priv_path.exists() and alice.ecdh_priv_path.exists()):
        alice.generate_keys()
    else:
        print("[Alice] Clés déjà existantes, chargement...")
        alice.load_keys()
    
    # 3. Préparation du packet pour Bob
    # Note: Bob doit avoir envoyé sa clé publique ECDH à Alice
    input_file = input("Entrez le chemin du fichier à envoyer: ").strip()
    bob_pub_key = input("Entrez le chemin de la clé publique ECDH de Bob: ").strip()
    
    if os.path.exists(input_file) and os.path.exists(bob_pub_key):
        alice.prepare_packet(input_file, bob_pub_key)
    else:
        print("Erreur: Fichier ou clé publique de Bob introuvable!")

if __name__ == "__main__":
    main()