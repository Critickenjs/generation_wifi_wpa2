# Générateur de 4-way WPA2-PSK handshake (pcap)

## But

Ce script `wpa_gen.py` crée un fichier PCAP contenant un échange 4-way WPA2-PSK (AP <-> client) minimal, il peut etre utilisé pour des tests hors-ligne du style aircrack-ng.

## Notions importantes

- **EAPOL (Extensible Authentication Protocol over LAN)**
  - Protocole utilisé pour transporter les messages d'authentification (ici les messages du 4-way handshake) entre le client et l'AP sur des trames 802.11 Data.
  - Dans le script : l'en-tête EAPOL est construit par `build_eapol_packet()` et encapsulé dans des paquets 802.11 via `create_dot11_eapol()`.

- **MIC (Message Integrity Code)**
  - Valeur de contrôle (HMAC-SHA1 tronqué) calculée sur le payload EAPOL avec la KCK (Key Confirmation Key). Permet de protéger l'intégrité des messages 2, 3 et 4.
  - Dans le script : `compute_mic(kck, eapol_payload)` calcule le MIC; le champ MIC est mis à zéro lors du calcul puis remplacé par la valeur correcte.

- **Nonces (ANonce, SNonce)**
  - ANonce : nonce (32 octets) généré par l'AP et envoyé dans le message 1.
  - SNonce : nonce généré par le client et envoyé dans le message 2.
  - Les nonces servent à dériver la PTK (pairwise transient key) et empêchent la réutilisation des clés.
  - Dans le script : `random_nonce()` génère ANonce et SNonce; ils sont imprimés et inclus dans les trames M1/M2/M3/M4.

- **PMK, PTK, KCK, KEK**
  - PMK (Pairwise Master Key) : dérivé de la passphrase et du SSID via PBKDF2-SHA1 (fonction `pbkdf2_sha1`).
  - PTK (Pairwise Transient Key) : dérivé du PMK, des adresses MAC et nonces via la fonction PRF (ici `prf512`).
  - KCK (Key Confirmation Key) : premiers 16 octets de la PTK, utilisé pour calculer le MIC.
  - KEK (Key Encryption Key) : octets 16..31 de la PTK, utilisé pour chiffrer des Key Data (GTK) quand nécessaire.
  - Dans le script : PMK calculé par `pbkdf2_sha1()`, PTK par `prf512()`, puis `KCK = ptk[0:16]` et `KEK = ptk[16:32]`.

- **GTK (Group Temporal Key)**
  - Clé de chiffrement utilisée pour le trafic de diffusion/multidiffusion du réseau.
  - Dans un 4-way réel, la GTK est envoyée chiffrée dans M3 (Key Data). Ici le script met un GTK de démonstration dans `key_data_m3` (champ `gtk`).

- **ToDS / FromDS et les adresses 802.11**
  - Les champs ToDS/FromDS (inclus dans FCfield) indiquent la direction des trames Data en relation avec l'AP (distribution system).
    - AP -> Client : FromDS = 1
    - Client -> AP : ToDS = 1
  - Le script règle `FCfield` dans `create_dot11_eapol()` en fonction de l'adresse source pour que les adresses (`addr1`, `addr2`, `addr3`) soient cohérentes.

- **Replay Counter**
  - Compteur 64-bit utilisé pour éviter la réinjection de messages anciens. Chaque message 4-way contient un replay counter; il doit augmenter entre M1/M3 (et être repris par le client pour M2/M4).
  - Dans le script : `replay_counter` initialisé à 1 et incrémenté pour M3.

- **Structure EAPOL-Key (champs importants)**
  - Key Descriptor Version, Key Information (flags), Key Length, Replay Counter, Key Nonce (ANonce/SNonce), Key IV, Key RSC, Reserved, Key MIC, Key Data Length, Key Data.
  - Le script assemble cette structure dans `build_eapol_key_frame()`.

### Mapping rapide vers le script

- `SSID`, `PASSPHRASE` : informations réseau en clair en haut du fichier.
- `AP_MAC`, `CLIENT_MAC` : adresses MAC utilisées pour construire les paquets.
- `pbkdf2_sha1()` : calcule le PMK à partir de la passphrase et du SSID.
- `prf512()` : dérive la PTK à partir du PMK, des MACs et des nonces.
- `compute_mic()` : calcule le MIC via HMAC-SHA1 (tronqué à 16 octets) en utilisant la KCK.
- `build_eapol_key_frame()` / `build_eapol_packet()` : assemblent les octets EAPOL-Key et l'en-tête EAPOL.
- `create_dot11_eapol()` : enveloppe l'EAPOL dans un paquet 802.11 (RadioTap + Dot11 + LLC/SNAP + Raw).
