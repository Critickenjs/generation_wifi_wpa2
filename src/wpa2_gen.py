# wpa2_gen.py

import os, struct, random
from binascii import hexlify, unhexlify
from scapy.all import *
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import HMAC, SHA1

# Configuration
SSID = b"Reseau_Test_1"
PASSPHRASE = b"password123456"
AP_MAC = "00:11:22:33:44:55"
CLIENT_MAC = "aa:bb:cc:dd:ee:ff"
OUTFILE = "wpa2_handshake.pcap"

def random_nonce():
    return os.urandom(32)

def pbkdf2_sha1(passphrase, ssid, iterations=4096, dklen=32):
    return PBKDF2(passphrase, ssid, dklen, count=iterations, hmac_hash_module=SHA1)

def prf512(key, A, B):
    blen = 64
    i = 0
    R = b""
    while len(R) < blen:
        h = HMAC.new(key, digestmod=SHA1)
        h.update(A)
        h.update(b'\x00')
        h.update(B)
        h.update(struct.pack("B", i))
        R += h.digest()
        i += 1
    return R[:blen]

def mac_to_bytes(mac):
    return unhexlify(mac.replace(":", ""))

def compute_mic(kck, eapol_payload):
    h = HMAC.new(kck, digestmod=SHA1)
    h.update(eapol_payload)
    return h.digest()[:16]

def build_eapol_key_frame(key_info, replay_counter, nonce, mic, key_data=b'', key_length=0):
    """Construit une trame EAPOL Key selon IEEE 802.11i"""
    frame = b''
    frame += struct.pack('B', 2)              # Key Descriptor Version (2 = EAPOL-Key)
    frame += struct.pack('!H', key_info)      # Key Information
    frame += struct.pack('!H', key_length)    # Key Length
    frame += struct.pack('!Q', replay_counter) # Replay Counter
    frame += nonce                             # Key Nonce (32 bytes)
    frame += b'\x00' * 16                      # EAPOL Key IV (16 bytes)
    frame += b'\x00' * 8                       # Key RSC (8 bytes)
    frame += b'\x00' * 8                       # Reserved (8 bytes)
    frame += mic                               # Key MIC (16 bytes)
    frame += struct.pack('!H', len(key_data))  # Key Data Length
    frame += key_data                          # Key Data
    return frame

def build_eapol_packet(eapol_key_frame):
    """Encapsule la trame EAPOL Key dans un paquet EAPOL"""
    eapol = b''
    eapol += struct.pack('B', 1)              # Protocol Version (802.1X-2001)
    eapol += struct.pack('B', 3)              # Packet Type (3 = EAPOL-Key)
    eapol += struct.pack('!H', len(eapol_key_frame))  # Packet Body Length
    eapol += eapol_key_frame
    return eapol

def create_dot11_eapol(src_mac, dst_mac, bssid, eapol_data):
    """Crée un paquet 802.11 Data contenant EAPOL avec flags ToDS/FromDS corrects."""
    radiotap = RadioTap()

    # Définir FCfield selon la direction :
    # - AP -> Client  : from-DS = 1 (0x02)
    # - Client -> AP  : to-DS   = 1 (0x01)
    if src_mac.lower() == AP_MAC.lower():
        fc = 0x02  # from-DS
    else:
        fc = 0x01  # to-DS

    dot11 = Dot11(
        type=2,        # Data
        subtype=0,     # Data (non-QoS)
        FCfield=fc,
        addr1=dst_mac, # Receiver Address (destination)
        addr2=src_mac, # Transmitter Address (source)
        addr3=bssid    # BSSID
    )

    # LLC/SNAP header pour EAPOL
    llc = LLC(dsap=0xaa, ssap=0xaa, ctrl=3)
    snap = SNAP(OUI=0x000000, code=0x888e)  # 0x888e = EAPOL

    packet = radiotap / dot11 / llc / snap / Raw(load=eapol_data)
    return packet


def generate_handshake():
    print(f"[+] Génération du handshake WPA2")
    print(f"    SSID: {SSID.decode()}")
    print(f"    Passphrase: {PASSPHRASE.decode()}")
    print(f"    AP MAC: {AP_MAC}")
    print(f"    Client MAC: {CLIENT_MAC}")
    
    # Calculer PMK
    pmk = pbkdf2_sha1(PASSPHRASE, SSID)
    print(f"\n[+] PMK: {hexlify(pmk).decode()}")
    
    # Générer nonces
    anonce = random_nonce()
    snonce = random_nonce()
    print(f"[+] ANonce: {hexlify(anonce).decode()}")
    print(f"[+] SNonce: {hexlify(snonce).decode()}")
    
    # Calculer PTK
    A = b"Pairwise key expansion"
    mac1 = mac_to_bytes(AP_MAC)
    mac2 = mac_to_bytes(CLIENT_MAC)
    
    B = (mac1 + mac2) if mac1 < mac2 else (mac2 + mac1)
    B += (anonce + snonce) if anonce < snonce else (snonce + anonce)
    
    ptk = prf512(pmk, A, B)
    KCK = ptk[0:16]  # Key Confirmation Key
    KEK = ptk[16:32] # Key Encryption Key
    
    print(f"[+] KCK: {hexlify(KCK).decode()}")
    
    replay_counter = 1
    packets = []
    
    # Beacon frame
    print("\n[+] Création du beacon...")
    beacon = RadioTap()
    beacon /= Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=AP_MAC, addr3=AP_MAC)
    beacon /= Dot11Beacon(cap=0x3104)
    beacon /= Dot11Elt(ID="SSID", info=SSID)
    beacon /= Dot11Elt(ID="Rates", info=b'\x82\x84\x8b\x96\x0c\x12\x18\x24')
    beacon /= Dot11Elt(ID="DSset", info=b'\x06')
    
    # RSN Information Element (WPA2)
    rsn_info = (
        b'\x01\x00'              # RSN Version
        b'\x00\x0f\xac\x04'      # Group Cipher Suite (CCMP)
        b'\x01\x00'              # Pairwise Cipher Suite Count
        b'\x00\x0f\xac\x04'      # Pairwise Cipher Suite (CCMP)
        b'\x01\x00'              # AKM Suite Count
        b'\x00\x0f\xac\x02'      # AKM Suite (PSK)
        b'\x00\x00'              # RSN Capabilities
    )
    beacon /= Dot11Elt(ID=48, info=rsn_info)
    packets.append(beacon)
    
    # Message 1: AP -> Client (ANonce)
    print("[+] Message 1/4: AP -> Client")
    key_info_m1 = 0x008a  # Key MIC=0, Secure=0, Error=0, Request=0, Encrypted=0, SMK=0
    eapol_key_m1 = build_eapol_key_frame(
        key_info=key_info_m1,
        replay_counter=replay_counter,
        nonce=anonce,
        mic=b'\x00' * 16,
        key_length=16
    )
    eapol_m1 = build_eapol_packet(eapol_key_m1)
    pkt_m1 = create_dot11_eapol(AP_MAC, CLIENT_MAC, AP_MAC, eapol_m1)
    packets.append(pkt_m1)
    
    # Message 2: Client -> AP (SNonce + MIC)
    print("[+] Message 2/4: Client -> AP")
    key_info_m2 = 0x010a  # Key MIC=1
    
    # Construire M2 sans MIC pour calculer le MIC
    eapol_key_m2_no_mic = build_eapol_key_frame(
        key_info=key_info_m2,
        replay_counter=replay_counter,
        nonce=snonce,
        mic=b'\x00' * 16,
        key_length=0
    )
    eapol_m2_no_mic = build_eapol_packet(eapol_key_m2_no_mic)
    
    # Calculer MIC
    mic_m2 = compute_mic(KCK, eapol_m2_no_mic)
    print(f"    MIC: {hexlify(mic_m2).decode()}")
    
    # Reconstruire M2 avec le bon MIC
    eapol_key_m2 = build_eapol_key_frame(
        key_info=key_info_m2,
        replay_counter=replay_counter,
        nonce=snonce,
        mic=mic_m2,
        key_length=0
    )
    eapol_m2 = build_eapol_packet(eapol_key_m2)
    pkt_m2 = create_dot11_eapol(CLIENT_MAC, AP_MAC, AP_MAC, eapol_m2)
    packets.append(pkt_m2)
    
    # Message 3: AP -> Client (ANonce + GTK + MIC)
    print("[+] Message 3/4: AP -> Client")
    key_info_m3 = 0x13ca  # Install=1, ACK=1, MIC=1, Secure=1, Encrypted=1
    replay_counter += 1
    
    # GTK (dummy pour l'exemple)
    gtk = os.urandom(32)
    key_data_m3 = b'\xdd\x26\x00\x0f\xac\x01\x01\x00' + gtk
    
    # Construire M3 sans MIC
    eapol_key_m3_no_mic = build_eapol_key_frame(
        key_info=key_info_m3,
        replay_counter=replay_counter,
        nonce=anonce,
        mic=b'\x00' * 16,
        key_data=key_data_m3,
        key_length=16
    )
    eapol_m3_no_mic = build_eapol_packet(eapol_key_m3_no_mic)
    
    # Calculer MIC
    mic_m3 = compute_mic(KCK, eapol_m3_no_mic)
    print(f"    MIC: {hexlify(mic_m3).decode()}")
    
    # Reconstruire M3 avec le bon MIC
    eapol_key_m3 = build_eapol_key_frame(
        key_info=key_info_m3,
        replay_counter=replay_counter,
        nonce=anonce,
        mic=mic_m3,
        key_data=key_data_m3,
        key_length=16
    )
    eapol_m3 = build_eapol_packet(eapol_key_m3)
    pkt_m3 = create_dot11_eapol(AP_MAC, CLIENT_MAC, AP_MAC, eapol_m3)
    packets.append(pkt_m3)
    
    # Message 4: Client -> AP (MIC)
    print("[+] Message 4/4: Client -> AP")
    key_info_m4 = 0x030a  # MIC=1, Secure=1
    
    # Construire M4 sans MIC
    eapol_key_m4_no_mic = build_eapol_key_frame(
        key_info=key_info_m4,
        replay_counter=replay_counter,
        nonce=b'\x00' * 32,
        mic=b'\x00' * 16,
        key_length=0
    )
    eapol_m4_no_mic = build_eapol_packet(eapol_key_m4_no_mic)
    
    # Calculer MIC
    mic_m4 = compute_mic(KCK, eapol_m4_no_mic)
    print(f"    MIC: {hexlify(mic_m4).decode()}")
    
    # Reconstruire M4 avec le bon MIC
    eapol_key_m4 = build_eapol_key_frame(
        key_info=key_info_m4,
        replay_counter=replay_counter,
        nonce=b'\x00' * 32,
        mic=mic_m4,
        key_length=0
    )
    eapol_m4 = build_eapol_packet(eapol_key_m4)
    pkt_m4 = create_dot11_eapol(CLIENT_MAC, AP_MAC, AP_MAC, eapol_m4)
    packets.append(pkt_m4)
    
    print(f"\n[+] Écriture de {OUTFILE}...")
    wrpcap(OUTFILE, packets)
    print(f"[+] Terminé! {len(packets)} paquets écrits")

if __name__ == "__main__":
    generate_handshake()