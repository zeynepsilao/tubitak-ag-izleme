"""Yerel JSONL + eşleşen Ethernet PCAP → bankloganomaly CSV. Ağ çağrısı yapmaz."""
import argparse
import csv
import io
import json
import re
import struct
from pathlib import Path

BASLIK = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")
BAYRAKLAR = ((2, "SYN"), (1, "FIN"), (4, "RST"), (8, "PSH"), (16, "ACK"),
             (32, "URG"), (64, "ECE"), (128, "CWR"))
TURLER = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
          16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}


def veri(ham, p):
    """Yalnızca eksiksiz, parçalanmamış ve C çıktısıyla eşleşen taşıma verisi."""
    if len(ham) < 34:
        return b""
    if ham[12:14] == b"\x08\x00" and ham[14] >> 4 == 4:
        i = 14 + 4 * (ham[14] & 15)
        son = 14 + int.from_bytes(ham[16:18], "big")
        if i < 34 or int.from_bytes(ham[20:22], "big") & 0x3fff:
            return b""
        tur = ham[23]
    elif ham[12:14] == b"\x86\xdd" and len(ham) >= 54 and ham[14] >> 4 == 6:
        i, tur = 54, ham[20]
        son = 54 + int.from_bytes(ham[18:20], "big")
        while tur in (0, 43, 60, 51):
            if i + 2 > min(son, len(ham)):
                return b""
            uzunluk = (ham[i+1]+2)*4 if tur == 51 else (ham[i+1]+1)*8
            tur, i = ham[i], i + uzunluk
    else:
        return b""
    if son > len(ham) or i + 8 > son:
        return b""
    if struct.unpack_from("!HH", ham, i) != (p["sport"], p["dport"]):
        return b""
    if tur == 17 and p["protocol"] == "UDP":
        n = int.from_bytes(ham[i+4:i+6], "big")
        if 8 <= n <= son-i:
            return ham[i+8:i+n]
    if tur == 6 and p["protocol"] == "TCP" and i+20 <= son:
        n = (ham[i+12] >> 4)*4
        if 20 <= n <= son-i:
            return ham[i+n:son]
    return b""


def dns(b):
    if len(b) < 17:
        return None
    kimlik, bayrak, soru = struct.unpack_from("!HHH", b)
    if not soru or bayrak & 0x7800:
        return None
    i, ad = 12, []
    while i < min(len(b), 267):
        n = b[i]
        i += 1
        if n == 0:
            break
        parca = b[i:i+n]
        if n > 63 or len(parca) != n or not re.fullmatch(rb"[a-zA-Z0-9_*-]+", parca):
            return None
        ad.append(parca.decode("ascii"))
        i += n
    else:
        return None
    if i+4 > len(b) or not ad:
        return None
    tur, sinif = struct.unpack_from("!HH", b, i)
    if sinif != 1:
        return None
    yanit = " response" if bayrak & 0x8000 else ""
    hata = "No such name " if yanit and bayrak & 15 == 3 else ""
    return f"Standard query{yanit} 0x{kimlik:04x} {hata}{TURLER.get(tur, 'TYPE'+str(tur))} {'.'.join(ad)}"


def http(b):
    # Sadece ilk satır. Sorgu parametreleri, başlıklar ve gövde CSV'ye girmez.
    ilk, ayrac, _ = b[:2048].partition(b"\r\n")
    if not ayrac:
        return None
    yanit = re.match(rb"HTTP/1\.[01] [1-5][0-9]{2}(?: |$)", ilk)
    if yanit:
        return yanit[0].decode("ascii").strip()
    istek = re.fullmatch(rb"(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH) (/[!-~]*) (HTTP/1\.[01])", ilk)
    if istek:
        yol = re.split(rb"[?#]", istek[2])[0][:160]
        return b" ".join((istek[1], yol, istek[3])).decode("ascii")
    return None


def bilgi(p, ham):
    prot = p["protocol"]
    if prot in ("TCP", "UDP") and "sport" in p and "dport" in p:
        bas = f'{p["sport"]}  >  {p["dport"]}'
        if prot == "TCP":
            metin = http(veri(ham, p))
            if metin:
                return "HTTP", metin
            flags = ", ".join(ad for bit, ad in BAYRAKLAR if p.get("tcp_flags", 0) & bit)
            ek = "".join(f" {ad}={p[k]}" for k, ad in
                         (("seq","Seq"), ("ack","Ack"), ("win","Win"), ("tcp_len","Len")) if k in p)
            return prot, f"{bas} [{flags}]{ek}"
        if 53 in (p["sport"], p["dport"]):
            metin = dns(veri(ham, p))
            if metin:
                return "DNS", metin
        return prot, bas + (f' Len={p["udp_length"]-8}' if "udp_length" in p else "")
    if prot == "ARP" and p.get("src") and p.get("dst"):
        if "[ARP] Request Opcode=1 " in p.get("info", ""):
            return prot, f'Who has {p["dst"]}? Tell {p["src"]}'
        if "[ARP] Reply Opcode=2 " in p.get("info", "") and p.get("sender_mac"):
            return prot, f'{p["src"]} is at {p["sender_mac"]}'
    if prot in ("ICMP", "ICMPv6") and "type" in p:
        tur = p["type"]
        if p.get("code") == 0 and tur in ((8, 0) if prot == "ICMP" else (128, 129)):
            return prot, "Echo (ping) " + ("request" if tur in (8,128) else "reply")
        return prot, f'Type={tur} Code={p.get("code", "")}'
    return prot, prot


def csv_bloklari(log, pcap=None, adet=None):
    """Uygulamanın kendi little-endian, mikrosaniye hassasiyetli PCAP biçimi."""
    if pcap and pcap.read(24) != struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65536, 1):
        raise ValueError("Bu uygulamaya ait Ethernet PCAP bekleniyor.")
    buf = io.StringIO(newline="")
    yaz = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    yaz.writerow(BASLIK)
    n = 0
    for n, satir in enumerate(log, 1):
        p = json.loads(satir)
        ham = b""
        if pcap:
            hdr = pcap.read(16)
            if len(hdr) != 16:
                raise ValueError(f"PCAP eksik, paket {n}")
            sn, us, boy, tel = struct.unpack("<IIII", hdr)
            if (boy > 65536 or boy != p["captured"] or tel != p["length"]
                    or abs(sn + us / 1e6 - p["epoch"]) > 0.0000005):
                raise ValueError(f"JSONL ve PCAP uyuşmuyor, paket {n}")
            ham = pcap.read(boy)
            if len(ham) != boy:
                raise ValueError(f"PCAP eksik, paket {n}")
        prot, info = bilgi(p, ham)
        yaz.writerow((p["no"], format(p["time"], ".6f"), p.get("src") or p.get("src_mac") or "UNKNOWN",
                      p.get("dst") or p.get("dst_mac") or "UNKNOWN", prot, p["length"], info))
        if n % 256 == 0:
            yield buf.getvalue().encode()
            buf.seek(0)
            buf.truncate()
        if n == adet:
            break
    if not n or (adet is not None and n != adet) or (adet is None and pcap and pcap.read(1)):
        raise ValueError("Kayıt boş veya paket sayıları eşleşmiyor.")
    if buf.tell():
        yield buf.getvalue().encode()


def csv_yaz(log, pcap, hedef, adet=None):
    """Yeni ve benzersiz bir dosya kullan. Hatalı kısmi dosyayı bırakma."""
    with Path(hedef).open("xb") as cikti:
        try:
            for blok in csv_bloklari(log, pcap, adet):
                cikti.write(blok)
            cikti.flush()
        except BaseException:
            cikti.close()
            Path(hedef).unlink(missing_ok=True)
            raise


if __name__ == "__main__":
    from contextlib import nullcontext
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("jsonl", type=Path)
    a.add_argument("csv", type=Path)
    a.add_argument("--pcap", type=Path, help="Aynı oturumun PCAP kaydı (DNS ve HTTP için)")
    args = a.parse_args()
    with args.jsonl.open("rb") as log, (args.pcap.open("rb") if args.pcap else nullcontext()) as ham:
        csv_yaz(log, ham, args.csv)
