#!/usr/bin/env python3
"""
Module pour Bob - Destinataire
Mini-projet : Signature et Chiffrement d'un fichier avec ECC
Rôle : Générer ses clés, déchiffrer et vérifier les fichiers reçus d'Alice
Auteur : Bob (Étudiant B)
"""

import os
import json
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature

class Bob:
    """
    Classe représentant Bob (le destinataire)
    Gère la génération des clés, le déchiffrement et la vérification
    """
    
    def __init__(self, working_dir="bob_workspace"):
        """
        Initialise Bob avec son répertoire de travail
        
        Args:
            working_dir (str): Répertoire où Bob stocke ses clés privées
        """
        self.working_dir = Path(working_dir)
        self.working_dir.mkdir(exist_ok=True)
        
        # Chemins pour les clés privées de Bob
        self.sign_priv_path = self.working_dir / "bob_sign_priv.pem"
        self.ecdh_priv_path = self.working_dir / "bob_ecdh_priv.pem"
        
        # Clés publiques de Bob
        self.sign_pub_key = None
        self.ecdh_pub_key = None
        
    def generate_keys(self):
        """
        Génère les deux paires de clés pour Bob :
        1. Clé ECDSA pour la signature
        2. Clé ECDH pour l'échange de clé
        """
        print("[Bob] Génération des clés en cours...")
        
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
        self._save_public_key(sign_public_key, self.working_dir / "bob_sign_pub.pem")
        self._save_public_key(ecdh_public_key, self.working_dir / "bob_ecdh_pub.pem")
        
        print(f"[Bob] Clés générées avec succès dans {self.working_dir}")
        print("\n À envoyer à Alice :")
        print(f"  - {self.working_dir}/bob_ecdh_pub.pem (clé publique ECDH)")
        
    def _save_private_key(self, private_key, filepath):
        """Sauvegarde une clé privée au format PEM"""
        with open(filepath, 'wb') as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
    
    def _save_public_key(self, public_key, filepath):
        """Sauvegarde une clé publique au format PEM"""
        with open(filepath, 'wb') as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
    
    def load_private_keys(self):
        """
        Charge les clés privées de Bob
        
        Returns:
            Clé privée ECDH de Bob
        """
        print("[Bob] Chargement de mes clés privées...")
        
        try:
            with open(self.ecdh_priv_path, 'rb') as f:
                ecdh_private = serialization.load_pem_private_key(f.read(), password=None)
            return ecdh_private
        except FileNotFoundError:
            print("[Bob] Clés privées introuvables ! Génère d'abord tes clés (option 1)")
            return None
    
    def derive_aes_key(self, ecdh_private_key, alice_ecdh_pub_key):
        """
        Dérive la même clé AES qu'Alice à partir du secret partagé ECDH
        
        Args:
            ecdh_private_key: Clé privée ECDH de Bob
            alice_ecdh_pub_key: Clé publique ECDH d'Alice
            
        Returns:
            bytes: Clé AES (32 octets)
        """
        print("[Bob] Établissement du secret partagé avec Alice...")
        
        # Calcul du secret partagé ECDH
        shared_secret = ecdh_private_key.exchange(ec.ECDH(), alice_ecdh_pub_key)
        
        # Dérivation de la clé AES
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'fichier-chiffrement'
        )
        aes_key = hkdf.derive(shared_secret)
        
        print("[Bob] Clé AES dérivée avec succès")
        return aes_key
    
    def decrypt_file(self, encrypted_filepath, aes_key, output_filepath):
        """
        Déchiffre un fichier chiffré avec AES-256-CBC
        
        Args:
            encrypted_filepath: Fichier chiffré
            aes_key: Clé AES
            output_filepath: Fichier déchiffré
            
        Returns:
            bool: True si déchiffrement réussi, False sinon
        """
        print(f"[Bob] Déchiffrement du fichier {encrypted_filepath}...")
        
        try:
            with open(encrypted_filepath, 'rb') as f_in:
                # Lire l'IV (premiers 16 octets)
                iv = f_in.read(16)
                
                # Vérifier qu'on a bien lu l'IV
                if len(iv) != 16:
                    raise ValueError("Fichier trop court ou corrompu - IV manquant")
                
                # Lire le reste du fichier chiffré
                encrypted_data = f_in.read()
                
                # Vérifier que les données chiffrées ne sont pas vides
                if len(encrypted_data) == 0:
                    raise ValueError("Fichier chiffré vide")
            
            # Créer le déchiffreur
            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            
            # Déchiffrer
            try:
                decrypted_data = decryptor.update(encrypted_data) + decryptor.finalize()
            except ValueError as e:
                if "multiple of the block length" in str(e):
                    raise ValueError("Fichier corrompu - Données chiffrées invalides (Mallory a modifié le fichier !)")
                else:
                    raise
            
            # Enlever le padding PKCS7
            padding_length = decrypted_data[-1]
            if padding_length > 16:
                raise ValueError("Padding invalide - Fichier corrompu")
            
            decrypted_data = decrypted_data[:-padding_length]
            
            # Sauvegarder
            with open(output_filepath, 'wb') as f_out:
                f_out.write(decrypted_data)
            
            print(f"[Bob]  Fichier déchiffré : {output_filepath}")
            return True
            
        except Exception as e:
            print(f"[Bob]  ERREUR DE DÉCHIFFREMENT : {e}")
            print("[Bob]   Le fichier a été corrompu pendant le transport ou par Mallory !")
            return False
    
    def verify_signature(self, filepath, signature_path, alice_sign_pub_key):
        """
        Vérifie la signature d'un fichier
        
        Args:
            filepath: Fichier à vérifier
            signature_path: Fichier de signature
            alice_sign_pub_key: Clé publique d'Alice pour la signature
            
        Returns:
            bool: True si signature valide
        """
        print("[Bob] Vérification de la signature...")
        
        try:
            # Calculer le hash du fichier
            sha256 = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for block in iter(lambda: f.read(4096), b''):
                    sha256.update(block)
            file_hash = sha256.digest()
            
            # Lire la signature
            with open(signature_path, 'rb') as f:
                signature = f.read()
            
            # Vérifier la signature
            alice_sign_pub_key.verify(
                signature,
                file_hash,
                ec.ECDSA(hashes.SHA256())
            )
            print("[Bob] Signature valide !")
            return True
            
        except InvalidSignature:
            print("[Bob]  Signature invalide !")
            return False
        except Exception as e:
            print(f"[Bob]  Erreur lors de la vérification : {e}")
            return False
    
    def process_received_packet(self, packet_dir, output_dir="received_files"):
        """
        Traite un packet reçu d'Alice
        
        Args:
            packet_dir: Dossier contenant les fichiers d'Alice
            output_dir: Dossier où sauvegarder les fichiers déchiffrés
        """
        print("\n" + "="*60)
        print("[Bob] Traitement du packet reçu d'Alice")
        print("="*60)
        
        packet_path = Path(packet_dir)
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        try:
            # 1. Charger les métadonnées
            metadata_path = packet_path / "metadata.json"
            if not metadata_path.exists():
                raise FileNotFoundError("metadata.json introuvable")
            
            with open(metadata_path, 'r') as f:
                metadata = json.load(f)
            
            print(f"\n Métadonnées du fichier :")
            print(f"  - Nom original : {metadata['original_filename']}")
            print(f"  - Taille : {metadata['original_size']} octets")
            print(f"  - Hash original : {metadata['original_hash'][:16]}...")
            
            # 2. Charger la clé publique ECDH d'Alice
            alice_ecdh_path = packet_path / "alice_ecdh_pub.pem"
            if not alice_ecdh_path.exists():
                raise FileNotFoundError("Clé publique ECDH d'Alice introuvable")
            
            with open(alice_ecdh_path, 'rb') as f:
                alice_ecdh_pub = serialization.load_pem_public_key(f.read())
            
            # 3. Charger la clé publique signature d'Alice
            alice_sign_path = packet_path / "alice_sign_pub.pem"
            if not alice_sign_path.exists():
                raise FileNotFoundError("Clé publique signature d'Alice introuvable")
            
            with open(alice_sign_path, 'rb') as f:
                alice_sign_pub = serialization.load_pem_public_key(f.read())
            
            # 4. Charger ma clé privée ECDH
            ecdh_private = self.load_private_keys()
            if ecdh_private is None:
                return
            
            # 5. Dériver la clé AES
            aes_key = self.derive_aes_key(ecdh_private, alice_ecdh_pub)
            
            # 6. Déchiffrer le fichier
            encrypted_file = packet_path / metadata['encrypted_filename']
            if not encrypted_file.exists():
                raise FileNotFoundError(f"Fichier chiffré {metadata['encrypted_filename']} introuvable")
            
            decrypted_file = output_path / f"DECRYPTED_{metadata['original_filename']}"
            
            # Si le déchiffrement échoue, on s'arrête là
            if not self.decrypt_file(encrypted_file, aes_key, decrypted_file):
                print("\n" + "="*60)
                print(" ÉCHEC : Fichier corrompu - Déchiffrement impossible")
                print(" Mallory a probablement modifié le fichier !")
                print("="*60)
                return
            
            # 7. Vérifier la signature (uniquement si déchiffrement réussi)
            signature_file = packet_path / metadata['signature_filename']
            if not signature_file.exists():
                raise FileNotFoundError(f"Signature {metadata['signature_filename']} introuvable")
            
            is_valid = self.verify_signature(decrypted_file, signature_file, alice_sign_pub)
            
            # 8. Vérifier l'intégrité avec le hash
            print("[Bob] Vérification de l'intégrité du fichier...")
            computed_hash = hashlib.sha256()
            with open(decrypted_file, 'rb') as f:
                for block in iter(lambda: f.read(4096), b''):
                    computed_hash.update(block)
            
            hash_valid = (computed_hash.hexdigest() == metadata['original_hash'])
            if hash_valid:
                print("[Bob]  Intégrité vérifiée")
            else:
                print("[Bob]  Fichier altéré - Les hash ne correspondent pas")
            
            # 9. Résultat final
            print("\n" + "="*60)
            if is_valid and hash_valid:
                print(" SUCCÈS : Signature valide - Fichier authentique")
                print(f" Fichier déchiffré : {decrypted_file}")
            elif not is_valid:
                print(" ÉCHEC : Signature invalide - Fichier non authentique")
                print(" Mallory a tenté de falsifier la signature !")
            else:
                print(" ÉCHEC : Fichier altéré - Corruption détectée")
                print(" Mallory a modifié le contenu !")
            print("="*60)
            
        except FileNotFoundError as e:
            print(f"\n[Bob]  ERREUR : {e}")
            print("Le packet est incomplet ou invalide !")
        except json.JSONDecodeError:
            print("\n[Bob]  ERREUR : Fichier metadata.json corrompu")
        except Exception as e:
            print(f"\n[Bob]  ERREUR CRITIQUE : {e}")
            print("Le packet est invalide ou corrompu !")


def main():
    """
    Fonction principale pour Bob
    """
    print("=== Mini-projet Blockchain - Rôle de Bob (Destinataire) ===\n")
    
    bob = Bob()
    
    # Menu principal
    while True:
        print("\n Que veux-tu faire ?")
        print("1. Générer mes clés")
        print("2. Traiter un packet reçu d'Alice")
        print("3. Quitter")
        
        choix = input("\nTon choix (1-3) : ").strip()
        
        if choix == "1":
            bob.generate_keys()
            print("\n N'oublie pas d'envoyer ta clé publique ECDH à Alice !")
            
        elif choix == "2":
            # Demander le dossier packet
            packet_path = input("Chemin du dossier packet reçu d'Alice : ").strip()
            if Path(packet_path).exists():
                bob.process_received_packet(packet_path)
            else:
                print(" Dossier introuvable !")
                
        elif choix == "3":
            print("Au revoir Bob !")
            break
        else:
            print("Choix invalide")


if __name__ == "__main__":
    main()