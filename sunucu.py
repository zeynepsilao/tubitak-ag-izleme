"""Yerel panel. Python 3.11+, tek sunucu işlemi, aynı anda tek yakalama."""
import asyncio
from katman import Katman
from donusturucu import csv_bloklari, csv_yaz
import heapq
import time
import psutil
import json
import os
import secrets
import struct
import tempfile
import subprocess
import sys
import webbrowser
from collections import deque
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from http.client import HTTPConnection, HTTPException as HTTPExceptionClient

import uvicorn
from fastapi.responses import StreamingResponse
from fastapi import HTTPException, FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

ROOT = Path(__file__).resolve().parent
EXE = ROOT / "ag_dinleyici.exe"
DIST = ROOT / "tubitak" / "dist"
URL = "http://127.0.0.1:8100"
kilit = asyncio.Lock()


def ortam():
    env = os.environ.copy()
    npcap = Path(env.get("SystemRoot", "C:/Windows")) / "System32" / "Npcap"
    env["PATH"] = str(npcap) + os.pathsep + env.get("PATH", "")
    return env


@asynccontextmanager
async def motor(*args):
    p = await asyncio.create_subprocess_exec(
        str(EXE), *args, env=ortam(), cwd=ROOT,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        yield p
    finally:
        if p.returncode is None:
            with suppress(ProcessLookupError):
                p.kill()
        # Yoğun trafikte dolu boruyu da boşalt.
        await p.communicate()


async def kartlar():
    async with motor("--list") as p:
        data, _ = await asyncio.wait_for(p.communicate(), 10)
        if p.returncode:
            raise RuntimeError("Kartlar okunamadı. Npcap kurulumunu kontrol et.")
        return json.loads(data.decode("utf-8", errors="replace"))


# Tek oturum, iki geçici dosya. Ham veri WebSocket üzerinden gönderilmez.
arsivler = {}
SINIR = 1024 ** 3


class Oturum:
    def __init__(self):
        self.trafik = None
        self.kod = secrets.token_urlsafe(32)
        self.toplam = 0
        self.boy = {"pcap": 24, "jsonl": 0}
        self.indiriliyor = set()
        self.dosyalar = {}
        try:
            for tur in self.boy:
                self.dosyalar[tur] = tempfile.TemporaryFile()
            # Little-endian classic PCAP, microseconds, Ethernet only.
            self.dosyalar["pcap"].write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65536, 1))
        except Exception:
            self.sil()
            raise

    def ekle(self, satir, paket, ham):
        if sum(self.boy.values()) + len(satir) + 16 + len(ham) > SINIR:
            raise RuntimeError("1 GiB geçici kayıt sınırına ulaşıldı. Yakalama durdu, kaydı indirebilirsin.")
        sn, us = satir.split(b'"epoch":', 1)[1].split(b',', 1)[0].split(b'.')
        baslik = struct.pack("<IIII", int(sn), int(us), len(ham), paket["length"])
        self.dosyalar["jsonl"].write(satir)
        self.dosyalar["pcap"].write(baslik + ham)
        self.boy["pcap"] += 16 + len(ham)
        self.boy["jsonl"] += len(satir)
        self.toplam += 1

    def bitir(self):
        for f in self.dosyalar.values():
            f.flush()
        if self.toplam:
            arsivler[self.kod] = self

    def sil(self):
        arsivler.pop(self.kod, None)
        for tur, f in self.dosyalar.items():
            if tur not in self.indiriliyor:
                with suppress(OSError):
                    f.close()


def yerel_macler():
    try:
        return {a.address.replace("-", ":").upper()
                for adresler in psutil.net_if_addrs().values() for a in adresler
                if a.family == psutil.AF_LINK and a.address
                and a.address.replace("-", ":") != "00:00:00:00:00:00"}
    except (OSError, psutil.Error):
        return set()


class Trafik:
    """Oturum toplamları ve son 60 tamamlanmış işlem saniyesi."""
    def __init__(self, macler):
        self.macler = macler
        self.bas = time.monotonic()
        self.saniye = 0
        self.gecmis = deque(maxlen=60)
        self.an = [0, 0]
        self.protokol = {}
        self.ipler = {}
        self.portlar = {}
        self.yon = [0, 0, 0]
        self.toplam = [0, 0]

    def ilerle(self):
        simdi = int(time.monotonic() - self.bas)
        if simdi == self.saniye:
            return False
        self.gecmis.append(self.an)
        self.gecmis.extend([[0, 0]] * min(60, simdi - self.saniye - 1))
        self.an = [0, 0]
        self.saniye = simdi
        return True

    def ekle(self, p):
        self.ilerle()
        boy = p["length"]
        prot = p["protocol"]
        for c in (self.toplam, self.an, self.protokol.setdefault(p.get("katman", prot), [0, 0])):
            c[0] += 1
            c[1] += boy
        for ip in {p.get("src"), p.get("dst")} - {None}:
            self.ipler[ip] = self.ipler.get(ip, 0) + boy
        if "dport" in p:
            port = f'{prot} / {p["dport"]}'
            self.portlar[port] = self.portlar.get(port, 0) + 1
        gelen = p.get("dst_mac") in self.macler
        giden = p.get("src_mac") in self.macler
        self.yon[2 if gelen == giden else int(giden)] += boy

    def ozet(self, aktif):
        self.ilerle()
        def ilk(bilgi):
            return heapq.nlargest(5, bilgi.items(), key=lambda x: x[1])
        return {"aktif": aktif, "toplam": self.toplam, "yon": self.yon,
                "seri": list(self.gecmis), "sure": self.saniye,
                "protokol": self.protokol, "ipler": ilk(self.ipler),
                "portlar": ilk(self.portlar)}


async def akis(ws, kart, kayit):
    macler = await asyncio.to_thread(yerel_macler)
    async with motor("--record", kart) as p:
        ilk = await asyncio.wait_for(p.stdout.readline(), 12)
        if not ilk or json.loads(ilk).get("ready") is not True:
            raise RuntimeError("Kart açılamadı. Npcap iznini kontrol et veya başka bir kart seç.")
        kayit.trafik = trafik = Trafik(macler)
        await ws.send_json({"durum": "Yakalanıyor", "aktif": True, "grafik": trafik.ozet(True)})
        son = deque(maxlen=500)
        katman = Katman()

        async def oku():
            while satir := await p.stdout.readline():
                paket = json.loads(satir)
                n = paket["captured"]
                if not 0 <= n <= 65536:
                    raise RuntimeError("Geçersiz paket boyutu.")
                ham = await p.stdout.readexactly(n)
                kayit.ekle(satir, paket, ham)
                katman.incele(paket, ham)
                trafik.ekle(paket)
                son.append(paket)
                if kayit.toplam % 128 == 0:
                    await asyncio.sleep(0)
            raise RuntimeError("Yakalama işlemi kapandı. Kart bağlantısını kontrol et.")

        async def gonder():
            son_saniye = 0
            while True:
                await asyncio.sleep(0.25)
                trafik.ilerle()
                mesaj = {}
                if son:
                    mesaj.update(paketler=list(son), toplam=kayit.toplam)
                    son.clear()
                if trafik.saniye != son_saniye:
                    mesaj["grafik"] = trafik.ozet(True)
                    son_saniye = trafik.saniye
                if mesaj:
                    await ws.send_json(mesaj)

        async def durdur():
            while True:
                if (await ws.receive_json()).get("komut") == "dur":
                    return

        tasks = [asyncio.create_task(f()) for f in (oku, gonder, durdur)]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if son:
            await ws.send_json({"paketler": list(son), "toplam": kayit.toplam})


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])


@app.get("/api/analiz/saglik")
def analiz_saglik():
    """Sadece sabit yerel servis. Yönlendirme, proxy ve paket aktarımı yok."""
    bag = HTTPConnection("127.0.0.1", 8200, timeout=3)
    try:
        bag.request("GET", "/saglik", headers={"Accept": "application/json"})
        yanit = bag.getresponse()
        if yanit.status != 200:
            return {"durum": "uyumsuz"}
        veri = json.loads(yanit.read(8193))
        if (not isinstance(veri, dict) or veri.get("durum") != "calisiyor"
                or veri.get("llm_arka_ucu") not in ("sahte", "yerel", "deepseek")
                or not isinstance(veri.get("takma_ad"), bool)
                or type(veri.get("yuklu_kayit")) is not int
                or not isinstance(veri.get("model"), str)):
            return {"durum": "uyumsuz"}
        return {"durum": "bagli", "mod": veri["llm_arka_ucu"],
                "model": veri["model"][:100], "maskeleme": veri["takma_ad"],
                "kayit": veri["yuklu_kayit"]}
    except (ValueError, HTTPExceptionClient, RecursionError):
        return {"durum": "uyumsuz"}
    except TimeoutError:
        return {"durum": "zaman"}
    except OSError:
        return {"durum": "kapali"}
    finally:
        bag.close()


@app.get("/indir/{kod}/{tur}")
async def indir(kod: str, tur: str):
    kayit = arsivler.get(kod)
    if not kayit or tur not in ("csv", "pcap", "jsonl"):
        raise HTTPException(404)
    kaynaklar = {"pcap", "jsonl"} if tur == "csv" else {tur}
    if kaynaklar & kayit.indiriliyor:
        raise HTTPException(409, "Diğer indirme tamamlandıktan sonra tekrar dene.")
    kayit.indiriliyor.update(kaynaklar)

    async def bloklar():
        try:
            for ad in kaynaklar:
                kayit.dosyalar[ad].seek(0)
            if tur == "csv":
                veri = csv_bloklari(kayit.dosyalar["jsonl"], kayit.dosyalar["pcap"], kayit.toplam)
                while blok := await asyncio.to_thread(next, veri, None):
                    yield blok
                return
            f = kayit.dosyalar[tur]
            kalan = kayit.boy[tur]
            while kalan:
                veri = await asyncio.to_thread(f.read, min(262144, kalan))
                if not veri:
                    raise OSError("Eksik dosya")
                kalan -= len(veri)
                yield veri
        finally:
            kayit.indiriliyor.difference_update(kaynaklar)
            if kod not in arsivler:
                for ad in kaynaklar:
                    kayit.dosyalar[ad].close()

    headers = {
        "Content-Disposition": f'attachment; filename="ag-{kod[:8]}.{tur}"',
        "Cache-Control": "no-store"}
    if tur != "csv":
        headers["Content-Length"] = str(kayit.boy[tur])
    return StreamingResponse(bloklar(), media_type="text/csv" if tur == "csv" else "application/octet-stream",
                             headers=headers)


def analiz_gonder(kayit):
    saglik = analiz_saglik()
    if saglik.get("mod") != "sahte":
        return {"hata": "Yerel test servisini AnalizTest.cmd ile başlatıp tekrar dene."}
    klasor = ROOT / "venv" / "analiz313" / "analiz-test"
    kod = secrets.token_hex(16)
    hedef = klasor / (kod + ".csv")
    bag = HTTPConnection("127.0.0.1", 8200, timeout=180)
    try:
        log, ham = kayit.dosyalar["jsonl"], kayit.dosyalar["pcap"]
        log.seek(0)
        ham.seek(0)
        csv_yaz(log, ham, hedef, kayit.toplam)
        bag.request("POST", "/yerel/oturum", json.dumps({"islem": kod}),
                    {"Content-Type": "application/json"})
        cevap = bag.getresponse()
        if cevap.status == 404:
            return {"hata": "Kayıt bulunamadı. Güncel AnalizTest.cmd ile servisi yeniden başlat."}
        if cevap.status == 409:
            return {"hata": "Servis meşgul. Biraz sonra tekrar dene."}
        if cevap.status != 200:
            return {"hata": "Analiz tamamlanamadı. İkinci terminali ve model sürümünü kontrol et."}
        sinir = 16 * 1024 * 1024
        govde = cevap.read(sinir + 1)
        if len(govde) > sinir:
            return {"hata": "Olay ayrıntıları 16 MB sınırını aştı. Daha kısa bir kayıtla tekrar dene."}
        sonuc = json.loads(govde)
        if (not isinstance(sonuc, dict) or sonuc.get("paket") != kayit.toplam
                or not isinstance(sonuc.get("model"), bool)
                or not isinstance(sonuc.get("ornek"), list)
                or not all(type(sonuc.get(k)) is int for k in ("oturum","ozellik","alarm","olay"))):
            return {"hata": "Servis sonucu kayıtla uyuşmadı."}
        return sonuc
    except TimeoutError:
        return {"hata": "Analiz süresi doldu. Daha kısa bir kayıtla tekrar dene."}
    except (OSError, ValueError, HTTPExceptionClient, KeyError):
        return {"hata": "CSV hazırlanamadı veya servis yanıt vermedi. Kayıt hâlâ indirilebilir."}
    finally:
        bag.close()
        hedef.unlink(missing_ok=True)


@app.websocket("/nic")
async def baglan(ws: WebSocket):
    if ws.headers.get("origin") != URL:
        await ws.close(code=1008)
        return
    await ws.accept()
    kayit = None
    try:
        liste = await kartlar()
        await ws.send_json({"kartlar": liste, "durum": "Kart seç" if liste else "Kart bulunamadı"})
        while True:
            mesaj = await ws.receive_json()
            if mesaj.get("komut") == "analiz":
                if not kayit or kayit.kod not in arsivler:
                    sonuc = {"hata": "Önce yakalamayı durdur."}
                elif kayit.indiriliyor:
                    sonuc = {"hata": "İndirme tamamlanınca tekrar dene."}
                else:
                    kayit.indiriliyor.update(("pcap", "jsonl"))
                    try:
                        sonuc = await asyncio.to_thread(analiz_gonder, kayit)
                    except OSError:
                        sonuc = {"hata": "Geçici CSV işlemi başarısız. Analiz klasörünü kontrol et."}
                    finally:
                        kayit.indiriliyor.clear()
                await ws.send_json({"analiz": sonuc})
                continue
            if mesaj.get("komut") == "sil" and kayit:
                kayit.sil()
                kayit = None
                await ws.send_json({"silindi": True, "durum": "Geçici kayıt silindi"})
                continue
            if mesaj.get("komut") != "basla":
                continue
            kart = mesaj.get("kart")
            if kart not in [k["id"] for k in liste]:
                await ws.send_json({"durum": "Geçersiz kart", "aktif": False})
            elif kilit.locked():
                await ws.send_json({"durum": "Başka sekmede yakalama açık", "aktif": False})
            elif kayit and kayit.toplam:
                await ws.send_json({"durum": "Önce geçici kaydı sil.", "aktif": False})
            else:
                kayit = Oturum()
                durum = "Durduruldu"
                try:
                    async with kilit:
                        await akis(ws, kart, kayit)
                except RuntimeError as exc:
                    durum = str(exc)
                except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                    durum = "Yakalama kesildi. Disk alanını ve motoru kontrol et."
                try:
                    kayit.bitir()
                except OSError:
                    durum = "Geçici kayıt yazılamadı. Disk alanını kontrol et."
                    kayit.sil()
                await ws.send_json({"durum": durum, "aktif": False, "toplam": kayit.toplam,
                                    "grafik": kayit.trafik.ozet(False) if kayit.trafik else None,
                                    "kod": kayit.kod if kayit.kod in arsivler else None})
                if kayit.kod not in arsivler:
                    kayit.sil()
                    kayit = None
    except WebSocketDisconnect:
        pass
    except (OSError, ValueError, RuntimeError, asyncio.TimeoutError):
        with suppress(Exception):
            await ws.send_json({"durum": "Motor yanıt vermedi. EXE, Npcap ve sürümü kontrol et.", "aktif": False})
            await ws.close()

    finally:
        if kayit:
            kayit.sil()

app.mount("/", StaticFiles(directory=DIST, html=True, check_dir=False))

async def baslat():
    if not (DIST / "index.html").is_file() or not EXE.is_file():
        sys.exit("Önce ag_dinleyici.exe ve tubitak/dist oluşturulmalı.")
    config = uvicorn.Config(app, host="127.0.0.1", port=8100, ws_max_size=4096,
                            access_log=False, log_config=None)
    server = uvicorn.Server(config)
    async def tarayici():
        while not server.started:
            await asyncio.sleep(0.1)
        await asyncio.to_thread(webbrowser.open, URL)
    ac = asyncio.create_task(tarayici())
    try:
        await server.serve()
    finally:
        ac.cancel()


if __name__ == "__main__":
    asyncio.run(baslat())
