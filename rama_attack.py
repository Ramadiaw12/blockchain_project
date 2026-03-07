# rama_attack.py - Simulation d'une attaque MITM
import json
import os
from pathlib import Path

print(" rama (la traître) intercepte le packet...")

# 1. rama copie le packet
packet_path = Path("packet")
intercepted_path = Path("packet_intercepted")

if not packet_path.exists():
    print(" Le dossier packet n'existe pas !")
    exit(1)

# 2. Rama modifie le contenu
print("\n Rama modifie le fichier chiffré...")
with open(intercepted_path / "message.txt.enc", 'ab') as f:
    f.write(b"RAMA_CORRUPTION_DATA")

# 3. rama modifie les métadonnées
print(" Rama falsifie les métadonnées...")
with open(intercepted_path / "metadata.json", 'r') as f:
    metadata = json.load(f)

# rama change le nom du fichier dans les métadonnées
metadata['original_filename'] = "MALICIOUS_FILE.txt"
metadata['original_hash'] = "0" * 64  # Faux hash

with open(intercepted_path / "metadata.json", 'w') as f:
    json.dump(metadata, f, indent=2)

# 4. Rama remplace la clé publique par la sienne (optionnel)
print(" Rama tente de remplacer les clés...")

print("\n Attaque préparée !")
print(f"Dossier corrompu : {intercepted_path}")
print("\n Contenu du packet corrompu :")
for f in intercepted_path.iterdir():
    size = f.stat().st_size
    print(f"  - {f.name} ({size} octets)")