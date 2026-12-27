"""Yerel canlı panel için başlık ipuçları. Yükü saklamaz, şifre çözmez."""
from collections import OrderedDict
from donusturucu import veri

SURUM = {1: "v1", 0x6B3343CF: "v2"}
TURLER = {20: "Şifre ayarı değişimi", 21: "Uyarı", 22: "El sıkışma", 23: "Uygulama verisi"}


def tls(b):
    if len(b) < 5 or b[0] not in TURLER or b[1] != 3 or b[2] not in (1, 2, 3):
        return None
    n = int.from_bytes(b[3:5], "big")
    if n > 18432 or (not n and b[0] != 23):
        return None
    if b[0] == 20 and (n != 1 or b[5:6] != b"\x01"):
        return None
    durum = "kayıt bu segmentte tam" if len(b) >= n + 5 else "devamı bu segmentte yok"
    return "TLS?", f"TLS kayıt başlığı · {TURLER[b[0]]} · {n} B · {durum}. Sürüm belirlenmedi."


class Katman:
    def __init__(self):
        self.akimlar = OrderedDict()

    def incele(self, p, ham):
        if p["protocol"] not in ("TCP", "UDP") or "sport" not in p or "dport" not in p:
            return
        b = veri(ham, p)
        if not b:
            return
        bulgu = tls(b) if p["protocol"] == "TCP" else self.quic(p, b)
        if bulgu:
            p["katman"], p["katman_notu"] = bulgu

    def quic(self, p, b):
        if not p.get("src") or not p.get("dst"):
            return None
        anahtar = tuple(sorted(((p["src"], p["sport"]), (p["dst"], p["dport"]))))
        zaman = p["time"]
        once, adet, surum = self.akimlar.pop(anahtar, (zaman, 0, None))
        if not 0 <= zaman - once <= 60:
            adet, surum = 0, None
        if len(b) < 21 or not b[0] & 0x40:
            return None
        if b[0] & 0x80:
            surum = SURUM.get(int.from_bytes(b[1:5], "big"))
            hedef = b[5]
            if not surum or hedef > 20 or 6 + hedef >= len(b):
                return None
            kaynak = b[6 + hedef]
            if kaynak > 20 or len(b) < 7 + hedef + kaynak + 16:
                return None
            sonuc = "QUIC " + surum + "?", "Uzun başlık · sürüm ve bağlantı kimliği uzunlukları uyumlu."
        else:
            if not surum and 443 not in (p["sport"], p["dport"]):
                return None
            adet = min(adet + 1, 3)
            if surum:
                sonuc = "QUIC?", "Kısa başlık · aynı akışta QUIC " + surum + " uzun başlığı görüldü."
            elif adet >= 3:
                sonuc = "QUIC?", "UDP 443 · art arda en az üç uyumlu kısa başlık. Düşük güven."
            else:
                sonuc = None
        self.akimlar[anahtar] = zaman, adet, surum
        if len(self.akimlar) > 4096:
            self.akimlar.popitem(last=False)
        return sonuc
