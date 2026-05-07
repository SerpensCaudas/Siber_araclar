#!/usr/bin/env python3
"""
Port Scanner - SerpensCaudas
Bilişim Sistemleri ve Teknolojileri -
Yalnızca izinli sistemlerde kullanın.
"""

import socket
import threading
import argparse
from datetime import datetime

MAX_THREAD = 200
TIMEOUT    = 0.5

SERVISLER = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}

acik_portlar = []
kilit = threading.Lock()
semaphore = threading.Semaphore(MAX_THREAD)


def servis_adi(port):
    if port in SERVISLER:
        return SERVISLER[port]
    try:
        return socket.getservbyport(port)
    except:
        return "bilinmiyor"


def banner_al(host, port):
    try:
        s = socket.socket()
        s.settimeout(1)
        s.connect((host, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner[:60] if banner else None
    except:
        return None


def port_tara(host, port, banner=False):
    with semaphore:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        sonuc = s.connect_ex((host, port))
        s.close()
        if sonuc == 0:
            servis = servis_adi(port)
            ban = banner_al(host, port) if banner else None
            with kilit:
                acik_portlar.append((port, servis, ban))


def ip_coz(hedef):
    try:
        return socket.gethostbyname(hedef)
    except socket.gaierror:
        print(f"[!] Host çözümlenemedi: {hedef}")
        exit(1)


def tara(hedef, baslangic, bitis, banner):
    ip = ip_coz(hedef)

    print("=" * 55)
    print("    PORT SCANNER  |  SerpensCaudas")
    print("=" * 55)
    print(f"  Hedef  : {hedef} ({ip})")
    print(f"  Port   : {baslangic} - {bitis}")
    print(f"  Başladı: {datetime.now().strftime('%H:%M:%S')}")
    print("-" * 55)

    threadler = []
    for port in range(baslangic, bitis + 1):
        t = threading.Thread(target=port_tara, args=(ip, port, banner))
        threadler.append(t)
        t.start()

    for t in threadler:
        t.join()

    acik_portlar.sort()

    print(f"\n{'PORT':<8} {'SERVİS':<15} {'BANNER'}")
    print("-" * 55)

    if acik_portlar:
        for port, servis, ban in acik_portlar:
            print(f"{port:<8} {servis:<15} {ban or '-'}")
    else:
        print("  Açık port bulunamadı.")

    print("-" * 55)
    print(f"  Bitti  : {datetime.now().strftime('%H:%M:%S')}")
    print(f"  Sonuç  : {len(acik_portlar)} açık port")
    print("=" * 55)


def main():
    parser = argparse.ArgumentParser(description="Port Scanner - SerpensCaudas")
    parser.add_argument("-t", "--hedef", required=True, help="Hedef IP veya domain")
    parser.add_argument("-p", "--portlar", default="1-1024", help="Port aralığı (örn: 1-1024)")
    parser.add_argument("-b", "--banner", action="store_true", help="Banner grabbing yap")
    args = parser.parse_args()

    try:
        baslangic, bitis = map(int, args.portlar.split("-"))
    except:
        print("[!] Port formatı hatalı. Örnek: 1-1024")
        exit(1)

    if baslangic < 1 or bitis > 65535 or baslangic > bitis:
        print("[!] Port aralığı geçersiz. (1-65535)")
        exit(1)

    tara(args.hedef, baslangic, bitis, args.banner)


if __name__ == "__main__":
    main()