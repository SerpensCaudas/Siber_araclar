#!/usr/bin/env python3
"""
WiFi Ağ Tarayıcı - SerpensCaudas
Bilişim Sistemleri ve Teknolojileri -
Yalnızca kendi ağınızda kullanın.
"""

import subprocess
import platform
import sys
from datetime import datetime


def baslik():
    print("=" * 60)
    print("     WiFi AĞ TARAYICI  |  SerpensCaudas")
    print("=" * 60)


def sinyal_cubuk(rssi):
    """RSSI değerini görsel çubuğa çevir."""
    if rssi >= -50:
        return "████████ Mükemmel"
    elif rssi >= -60:
        return "██████░░ İyi"
    elif rssi >= -70:
        return "████░░░░ Orta"
    elif rssi >= -80:
        return "██░░░░░░ Zayıf"
    else:
        return "░░░░░░░░ Çok Zayıf"


def linux_tara():
    """Linux üzerinde nmcli ile WiFi tara."""
    try:
        # nmcli dene
        sonuc = subprocess.run(
            ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi"],
            capture_output=True, text=True, timeout=15
        )
        aglar = []
        for satir in sonuc.stdout.strip().split("\n"):
            if not satir:
                continue
            parcalar = satir.split(":")
            if len(parcalar) >= 5:
                ssid     = parcalar[0] or "<Gizli>"
                bssid    = ":".join(parcalar[1:7])
                kanal    = parcalar[7] if len(parcalar) > 7 else "?"
                sinyal   = int(parcalar[8]) if len(parcalar) > 8 and parcalar[8].isdigit() else 0
                guvenlik = parcalar[9] if len(parcalar) > 9 else "?"
                # nmcli sinyal 0-100 → RSSI tahmini
                rssi = sinyal - 100
                aglar.append({
                    "ssid": ssid, "bssid": bssid,
                    "kanal": kanal, "sinyal": sinyal,
                    "rssi": rssi, "guvenlik": guvenlik
                })
        return aglar
    except FileNotFoundError:
        pass

    try:
        # iwlist dene
        sonuc = subprocess.run(
            ["sudo", "iwlist", "wlan0", "scan"],
            capture_output=True, text=True, timeout=15
        )
        aglar = []
        ag = {}
        for satir in sonuc.stdout.split("\n"):
            satir = satir.strip()
            if "ESSID:" in satir:
                ag["ssid"] = satir.split('"')[1] if '"' in satir else "<Gizli>"
            elif "Address:" in satir:
                ag["bssid"] = satir.split("Address:")[1].strip()
            elif "Channel:" in satir:
                ag["kanal"] = satir.split(":")[1].strip()
            elif "Signal level=" in satir:
                try:
                    ag["rssi"] = int(satir.split("Signal level=")[1].split(" ")[0])
                except:
                    ag["rssi"] = -100
                ag["sinyal"] = ag["rssi"] + 100
            elif "Encryption key:" in satir:
                ag["guvenlik"] = "WPA" if "on" in satir else "Açık"
            elif satir.startswith("Cell") and ag:
                aglar.append(ag)
                ag = {}
        if ag:
            aglar.append(ag)
        return aglar
    except Exception as e:
        print(f"[!] Hata: {e}")
        return []


def windows_tara():
    """Windows üzerinde netsh ile WiFi tara."""
    try:
        sonuc = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=Bssid"],
            capture_output=True, text=True, timeout=15,
            encoding="cp1254", errors="ignore"
        )
        aglar = []
        ag = {}
        for satir in sonuc.stdout.split("\n"):
            satir = satir.strip()
            if satir.startswith("SSID") and "BSSID" not in satir:
                if ag:
                    aglar.append(ag)
                ag = {"ssid": satir.split(":")[1].strip() if ":" in satir else "?",
                      "bssid": "?", "kanal": "?", "rssi": -70, "sinyal": 30, "guvenlik": "?"}
            elif "BSSID" in satir and ":" in satir:
                ag["bssid"] = satir.split(":", 1)[1].strip()
            elif "Sinyal" in satir or "Signal" in satir:
                try:
                    yuzde = int(satir.split(":")[1].strip().replace("%", ""))
                    ag["sinyal"] = yuzde
                    ag["rssi"] = yuzde - 100
                except:
                    pass
            elif "Kimlik Do" in satir or "Authentication" in satir:
                ag["guvenlik"] = satir.split(":")[1].strip() if ":" in satir else "?"
            elif "Kanal" in satir or "Channel" in satir:
                ag["kanal"] = satir.split(":")[1].strip() if ":" in satir else "?"
        if ag:
            aglar.append(ag)
        return aglar
    except Exception as e:
        print(f"[!] Hata: {e}")
        return []


def yazdir(aglar):
    if not aglar:
        print("\n[!] Hiç ağ bulunamadı. Root/admin yetkisi gerekebilir.")
        return

    print(f"\n{'#':<4} {'SSID':<22} {'BSSID':<20} {'KNL':<5} {'SİNYAL':<8} {'GÜVENLİK':<12} DURUM")
    print("-" * 85)

    for i, ag in enumerate(aglar, 1):
        ssid     = ag.get("ssid", "?")[:20]
        bssid    = ag.get("bssid", "?")[:18]
        kanal    = str(ag.get("kanal", "?"))[:4]
        sinyal   = str(ag.get("sinyal", "?"))
        guvenlik = ag.get("guvenlik", "?")[:10]
        rssi     = ag.get("rssi", -100)
        cubuk    = sinyal_cubuk(rssi)

        print(f"{i:<4} {ssid:<22} {bssid:<20} {kanal:<5} {sinyal+'%':<8} {guvenlik:<12} {cubuk}")

    print("-" * 85)
    print(f"  Toplam: {len(aglar)} ağ bulundu")
    print(f"  Zaman : {datetime.now().strftime('%H:%M:%S')}")
    print("=" * 60)


def main():
    baslik()
    sistem = platform.system()
    print(f"  Sistem : {sistem}")
    print(f"  Tarih  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Durum  : Taranıyor...\n")

    if sistem == "Linux":
        aglar = linux_tara()
    elif sistem == "Windows":
        aglar = windows_tara()
    else:
        print("[!] Bu işletim sistemi desteklenmiyor.")
        sys.exit(1)

    yazdir(aglar)


if __name__ == "__main__":
    main()