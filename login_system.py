#!/usr/bin/env python3
"""
Basit Login Sistemi - SerpensCaudas
Bilişim Sistemleri ve Teknolojileri -
Şifreler SHA-256 + salt ile hashlenir, SQLite'a kaydedilir.
"""

import hashlib
import sqlite3
import secrets
import getpass
import os
from datetime import datetime

DB_DOSYA = "kullanicilar.db"
MAX_DENEME = 3          # Başarısız giriş limiti
KILITLENME_SN = 60      # Saniye cinsinden kilitlenme süresi

# Kilitli hesapları bellekte tut {kullanici_adi: kilit_zamani}
kilitli = {}


# ─── Veritabanı ────────────────────────────────────────────

def db_baglanti():
    return sqlite3.connect(DB_DOSYA)


def db_olustur():
    with db_baglanti() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS kullanicilar (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                kullanici TEXT    UNIQUE NOT NULL,
                hash      TEXT    NOT NULL,
                salt      TEXT    NOT NULL,
                rol       TEXT    DEFAULT 'kullanici',
                olusturma TEXT    NOT NULL,
                son_giris TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS giris_log (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                kullanici TEXT NOT NULL,
                zaman     TEXT NOT NULL,
                basarili  INTEGER NOT NULL,
                ip        TEXT DEFAULT 'localhost'
            )
        """)
        conn.commit()


# ─── Şifre işlemleri ───────────────────────────────────────

def sifre_hashle(sifre, salt=None):
    if salt is None:
        salt = secrets.token_hex(32)
    karma = hashlib.sha256((salt + sifre).encode()).hexdigest()
    return karma, salt
def sifre_dogrula(girilen, kayitli_hash, salt):
    karma, _ = sifre_hashle(girilen, salt)
    return secrets.compare_digest(karma, kayitli_hash)


def sifre_guclu_mu(sifre):
    """Şifre güç kontrolü."""
    hatalar = []
    if len(sifre) < 8:
        hatalar.append("En az 8 karakter olmalı")
    if not any(c.isupper() for c in sifre):
        hatalar.append("En az 1 büyük harf içermeli")
    if not any(c.isdigit() for c in sifre):
        hatalar.append("En az 1 rakam içermeli")
    return hatalar


# ─── Kullanıcı işlemleri ───────────────────────────────────

def kayit_ol(kullanici, sifre, rol="kullanici"):
    hatalar = sifre_guclu_mu(sifre)
    if hatalar:
        print("[!] Şifre yeterince güçlü değil:")
        for h in hatalar:
            print(f"    - {h}")
        return False

    karma, salt = sifre_hashle(sifre)
    zaman = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        with db_baglanti() as conn:
            conn.execute(
                "INSERT INTO kullanicilar (kullanici, hash, salt, rol, olusturma) VALUES (?,?,?,?,?)",
                (kullanici, karma, salt, rol, zaman)
            )
            conn.commit()
        print(f"[✓] '{kullanici}' başarıyla kaydedildi.")
        return True
    except sqlite3.IntegrityError:
        print(f"[!] '{kullanici}' kullanıcı adı zaten mevcut.")
        return False


def giris_yap(kullanici, sifre):
    # Kilitlenme kontrolü
    if kullanici in kilitli:
        gecen = (datetime.now() - kilitli[kullanici]).seconds
        if gecen < KILITLENME_SN:
            kalan = KILITLENME_SN - gecen
            print(f"[!] Hesap kilitli. {kalan} saniye bekleyin.")
            return None

    with db_baglanti() as conn:
        satir = conn.execute(
            "SELECT hash, salt, rol, son_giris FROM kullanicilar WHERE kullanici=?",
            (kullanici,)
        ).fetchone()

    zaman = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if satir and sifre_dogrula(sifre, satir[0], satir[1]):
        # Başarılı giriş
        with db_baglanti() as conn:
            conn.execute(
                "UPDATE kullanicilar SET son_giris=? WHERE kullanici=?",
                (zaman, kullanici)
            )
            conn.execute(
                "INSERT INTO giris_log (kullanici, zaman, basarili) VALUES (?,?,1)",
                (kullanici, zaman)
            )
            conn.commit()

        kilitli.pop(kullanici, None)
        return {"kullanici": kullanici, "rol": satir[2], "son_giris": satir[3]}
    else:
        # Başarısız giriş
        with db_baglanti() as conn:
            conn.execute(
                "INSERT INTO giris_log (kullanici, zaman, basarili) VALUES (?,?,0)",
                (kullanici, zaman)
            )
            # Son başarısız deneme sayısını say
            deneme = conn.execute(
                "SELECT COUNT(*) FROM giris_log WHERE kullanici=? AND basarili=0 AND zaman > datetime('now','-5 minutes')",
                (kullanici,)
            ).fetchone()[0]
            conn.commit()

        if deneme >= MAX_DENEME:
            kilitli[kullanici] = datetime.now()
            print(f"[!] Çok fazla başarısız deneme. Hesap {KILITLENME_SN}sn kilitlendi.")
        else:
            kalan = MAX_DENEME - deneme
            print(f"[!] Hatalı kullanıcı adı veya şifre. ({kalan} deneme hakkı kaldı)")
        return None


def sifre_degistir(kullanici, eski_sifre, yeni_sifre):
    oturum = giris_yap(kullanici, eski_sifre)
    if not oturum:
        return False

    hatalar = sifre_guclu_mu(yeni_sifre)
    if hatalar:
        print("[!] Yeni şifre yeterince güçlü değil:")
        for h in hatalar:
            print(f"    - {h}")
        return False

    karma, salt = sifre_hashle(yeni_sifre)
    with db_baglanti() as conn:
        conn.execute(
            "UPDATE kullanicilar SET hash=?, salt=? WHERE kullanici=?",
            (karma, salt, kullanici)
        )
        conn.commit()
    print("[✓] Şifre başarıyla güncellendi.")
    return True


def kullanicilari_listele():
    with db_baglanti() as conn:
        satirlar = conn.execute(
            "SELECT kullanici, rol, olusturma, son_giris FROM kullanicilar"
        ).fetchall()

    print(f"\n{'KULLANICI':<20} {'ROL':<15} {'OLUŞTURMA':<22} SON GİRİŞ")
    print("-" * 75)
    for s in satirlar:
        print(f"{s[0]:<20} {s[1]:<15} {s[2]:<22} {s[3] or '-'}")
    print(f"\nToplam: {len(satirlar)} kullanıcı")


# ─── Ana menü ──────────────────────────────────────────────

def baslik():
    os.system("clear" if os.name == "posix" else "cls")
    print("=" * 50)
    print("   LOGIN SİSTEMİ  |  SerpensCaudas")
    print("=" * 50)


def menu():
    db_olustur()

    # Varsayılan admin hesabı oluştur
    with db_baglanti() as conn:
        var = conn.execute(
            "SELECT 1 FROM kullanicilar WHERE kullanici='admin'"
        ).fetchone()
    if not var:
        kayit_ol("admin", "Admin123", "admin")
        print("  [i] Varsayılan admin: admin / Admin123\n")

    while True:
        baslik()
        print("  1. Giriş Yap")
        print("  2. Kayıt Ol")
        print("  3. Şifre Değiştir")
        print("  4. Kullanıcıları Listele (admin)")
        print("  5. Çıkış")
        print("-" * 50)

        secim = input("  Seçim: ").strip()

        if secim == "1":
            print("\n── Giriş ──")
            k = input("  Kullanıcı adı: ").strip()
            s = getpass.getpass("  Şifre: ")
            oturum = giris_yap(k, s)
            if oturum:
                print(f"\n[✓] Hoş geldin, {oturum['kullanici']}! ({oturum['rol']})")
                if oturum["son_giris"]:
                    print(f"    Son giriş: {oturum['son_giris']}")
            input("\n  Devam için Enter...")

        elif secim == "2":
            print("\n── Kayıt ──")
            k = input("  Kullanıcı adı: ").strip()
            s = getpass.getpass("  Şifre: ")
            s2 = getpass.getpass("  Şifre tekrar: ")
            if s != s2:
                print("[!] Şifreler eşleşmiyor.")
            else:
                kayit_ol(k, s)
            input("\n  Devam için Enter...")

        elif secim == "3":
            print("\n── Şifre Değiştir ──")
            k = input("  Kullanıcı adı: ").strip()
            e = getpass.getpass("  Mevcut şifre: ")
            y = getpass.getpass("  Yeni şifre: ")
            sifre_degistir(k, e, y)
            input("\n  Devam için Enter...")

        elif secim == "4":
            print("\n── Kullanıcı Listesi ──")
            k = input("  Admin kullanıcı adı: ").strip()
            s = getpass.getpass("  Admin şifresi: ")
            oturum = giris_yap(k, s)
            if oturum and oturum["rol"] == "admin":
                kullanicilari_listele()
            elif oturum:
                print("[!] Bu işlem için admin yetkisi gerekli.")
            input("\n  Devam için Enter...")

        elif secim == "5":
            print("\n[i] Çıkılıyor...")
            break
        else:
            print("[!] Geçersiz seçim.")
            input("  Devam için Enter...")


if __name__ == "__main__":
    menu()