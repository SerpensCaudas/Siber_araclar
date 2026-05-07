#!/usr/bin/env python3
"""
Packet Sniffer - SerpensCaudas
Bilişim Sistemleri ve Teknolojileri -
Root/sudo yetkisi gerektirir. Yalnızca kendi ağınızda kullanın.
"""

import socket
import struct
import textwrap
import argparse
import sys
from datetime import datetime

# Renk kodları
YESIL  = "\033[92m"
MAVI   = "\033[94m"
SARI   = "\033[93m"
KIRMIZI= "\033[91m"
SIFIR  = "\033[0m"
GRI    = "\033[90m"


# ─── Protokol ayrıştırıcılar ───────────────────────────────

def ethernet_coz(veri):
    """Ethernet başlığını çöz (14 byte)."""
    hedef, kaynak, proto = struct.unpack("! 6s 6s H", veri[:14])
    return {
        "hedef" : mac_formatla(hedef),
        "kaynak": mac_formatla(kaynak),
        "proto" : socket.htons(proto),
        "veri"  : veri[14:]
    }


def mac_formatla(baytlar):
    return ":".join(f"{b:02x}" for b in baytlar)


def ipv4_coz(veri):
    """IPv4 başlığını çöz."""
    versiyon_uzunluk = veri[0]
    baslik_uzunluk = (versiyon_uzunluk & 0xF) * 4
    ttl, proto, kaynak, hedef = struct.unpack("! 8x B B 2x 4s 4s", veri[:20])
    return {
        "proto" : proto,
        "ttl"   : ttl,
        "kaynak": ipv4_formatla(kaynak),
        "hedef" : ipv4_formatla(hedef),
        "veri"  : veri[baslik_uzunluk:]
    }


def ipv4_formatla(addr):
    return ".".join(str(b) for b in addr)


def tcp_coz(veri):
    """TCP başlığını çöz."""
    kaynak_port, hedef_port, seq, ack, ofset_rezerv_bayrak = struct.unpack(
        "! H H L L H", veri[:14]
    )
    ofset = (ofset_rezerv_bayrak >> 12) * 4
    bayraklar = {
        "URG": bool(ofset_rezerv_bayrak & 0x020),
        "ACK": bool(ofset_rezerv_bayrak & 0x010),
        "PSH": bool(ofset_rezerv_bayrak & 0x008),
        "RST": bool(ofset_rezerv_bayrak & 0x004),
        "SYN": bool(ofset_rezerv_bayrak & 0x002),
        "FIN": bool(ofset_rezerv_bayrak & 0x001),
    }
    aktif = [k for k, v in bayraklar.items() if v]
    return {
        "kaynak_port": kaynak_port,
        "hedef_port" : hedef_port,
        "seq"        : seq,
        "ack"        : ack,
        "bayraklar"  : aktif,
        "veri"       : veri[ofset:]
    }


def udp_coz(veri):
    """UDP başlığını çöz."""
    kaynak_port, hedef_port, uzunluk = struct.unpack("! H H 2x H", veri[:8])
    return {
        "kaynak_port": kaynak_port,
        "hedef_port" : hedef_port,
        "uzunluk"    : uzunluk,
        "veri"       : veri[8:]
    }


def icmp_coz(veri):
    """ICMP başlığını çöz."""
    tur, kod, checksum = struct.unpack("! B B H", veri[:4])
    turler = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable",
              11: "Time Exceeded", 5: "Redirect"}
    return {
        "tur"     : tur,
        "tur_adi" : turler.get(tur, f"Tür-{tur}"),
        "kod"     : kod,
        "checksum": checksum,
        "veri"    : veri[4:]
    }


def dns_coz(veri):
    """Basit DNS sorgu adı çıkar."""
    try:
        i, sonuc = 12, []
        while i < len(veri):
            uzunluk = veri[i]
            if uzunluk == 0:
                break
            sonuc.append(veri[i+1:i+1+uzunluk].decode(errors="ignore"))
            i += uzunluk + 1
        return ".".join(sonuc)
    except:
        return "?"


def http_analiz(veri):
    """HTTP isteği/cevabını tespit et."""
    try:
        metin = veri.decode(errors="ignore")
        ilk_satir = metin.split("\r\n")[0]
        if any(m in ilk_satir for m in ["GET", "POST", "PUT", "DELETE", "HTTP/"]):
            return ilk_satir[:80]
    except:
        pass
    return None


# ─── Yazdırma ──────────────────────────────────────────────

def veri_yazdir(veri, girinti=2):
    """Ham veriyi hex + ASCII olarak göster."""
    if not veri:
        return
    bosluk = " " * girinti
    for i in range(0, min(len(veri), 64), 16):
        satir = veri[i:i+16]
        hex_k  = " ".join(f"{b:02x}" for b in satir)
        ascii_k = "".join(chr(b) if 32 <= b < 127 else "." for b in satir)
        print(f"{GRI}{bosluk}{i:04x}  {hex_k:<48}  {ascii_k}{SIFIR}")


def paket_yazdir(sayac, eth, ip=None, tasiyi=None, tur="?", filtre=None, verbose=False):
    zaman = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    # Filtre uygula
    if filtre:
        if filtre == "tcp"  and tur != "TCP":  return
        if filtre == "udp"  and tur != "UDP":  return
        if filtre == "icmp" and tur != "ICMP": return
        if filtre == "dns"  and tur != "DNS":  return
        if filtre == "http" and tur != "HTTP": return

    renk = {"TCP": YESIL, "UDP": MAVI, "ICMP": SARI,
            "DNS": KIRMIZI, "HTTP": KIRMIZI}.get(tur, SIFIR)

    print(f"\n{renk}[{sayac:04d}] {zaman} ── {tur}{SIFIR}")

    if ip:
        print(f"  IP  {ip['kaynak']} → {ip['hedef']}  TTL:{ip['ttl']}")

    if tasiyi:
        if tur in ("TCP", "HTTP"):
            bayrak_str = ",".join(tasiyi.get("bayraklar", []))
            print(f"  TCP {tasiyi['kaynak_port']} → {tasiyi['hedef_port']}  [{bayrak_str}]")
            http = http_analiz(tasiyi.get("veri", b""))
            if http:
                print(f"  HTTP► {http}")
        elif tur == "UDP":
            print(f"  UDP {tasiyi['kaynak_port']} → {tasiyi['hedef_port']}  {tasiyi['uzunluk']}B")
        elif tur == "DNS":
            print(f"  DNS {tasiyi['kaynak_port']} → {tasiyi['hedef_port']}")
            sorgu = dns_coz(tasiyi.get("veri", b""))
            if sorgu:
                print(f"  Sorgu: {sorgu}")
        elif tur == "ICMP":
            print(f"  ICMP {tasiyi['tur_adi']} (kod:{tasiyi['kod']})")

    if verbose and tasiyi:
        veri_yazdir(tasiyi.get("veri", b""))


# ─── Ana sniffer döngüsü ───────────────────────────────────

def yakala(arayuz=None, filtre=None, limit=0, verbose=False, pcap=None):
    print("=" * 55)
    print("   PACKET SNIFFER  |  SerpensCaudas")
    print("=" * 55)
    print(f"  Filtre  : {filtre or 'hepsi'}")
    print(f"  Limit   : {limit or 'sınırsız'}")
    print(f"  Başladı : {datetime.now().strftime('%H:%M:%S')}")
    print(f"  Dur     : Ctrl+C")
    print("=" * 55)

    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        if arayuz:
            conn.bind((arayuz, 0))
    except PermissionError:
        print("[!] Root yetkisi gerekli: sudo python3 packet_sniffer.py")
        sys.exit(1)
    except OSError as e:
        print(f"[!] Socket hatası: {e}")
        sys.exit(1)

    pcap_f = None
    if pcap:
        pcap_f = open(pcap, "a")
        pcap_f.write(f"# Packet Sniffer Log - {datetime.now()}\n")

    sayac = 0
    try:
        while True:
            ham_veri, _ = conn.recvfrom(65535)
            eth = ethernet_coz(ham_veri)
            ip, tasiyi, tur = None, None, "ETH"

            if eth["proto"] == 8:  # IPv4
                ip = ipv4_coz(eth["veri"])

                if ip["proto"] == 6:   # TCP
                    tasiyi = tcp_coz(ip["veri"])
                    tur = "HTTP" if tasiyi["hedef_port"] in (80, 8080) or tasiyi["kaynak_port"] in (80, 8080) else "TCP"

                elif ip["proto"] == 17:  # UDP
                    tasiyi = udp_coz(ip["veri"])
                    tur = "DNS" if tasiyi["hedef_port"] == 53 or tasiyi["kaynak_port"] == 53 else "UDP"

                elif ip["proto"] == 1:   # ICMP
                    tasiyi = icmp_coz(ip["veri"])
                    tur = "ICMP"

            sayac += 1
            paket_yazdir(sayac, eth, ip, tasiyi, tur, filtre, verbose)

            if pcap_f and ip:
                pcap_f.write(f"{datetime.now()} | {tur} | {ip['kaynak']} → {ip['hedef']}\n")

            if limit and sayac >= limit:
                print(f"\n[i] {limit} paket yakalandı. Durduruluyor.")
                break

    except KeyboardInterrupt:
        print(f"\n\n[i] Durduruldu. Toplam: {sayac} paket")
    finally:
        conn.close()
        if pcap_f:
            pcap_f.close()
            print(f"[i] Log kaydedildi: {pcap}")


# ─── CLI ───────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Packet Sniffer - SerpensCaudas"
    )
    parser.add_argument("-i", "--arayuz", help="Ağ arayüzü (örn: eth0, wlan0)")
    parser.add_argument("-f", "--filtre",
                        choices=["tcp", "udp", "icmp", "dns", "http"],
                        help="Protokol filtresi")
    parser.add_argument("-n", "--limit", type=int, default=0,
                        help="Kaç paket yakalanacak (0=sınırsız)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Ham veri göster (hex)")
    parser.add_argument("-o", "--cikti", help="Log dosyasına kaydet")

    args = parser.parse_args()
    yakala(args.arayuz, args.filtre, args.limit, args.verbose, args.cikti)


if __name__ == "__main__":
    main()