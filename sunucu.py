"""Yerel panel. Python 3.11+, tek sunucu işlemi, aynı anda tek yakalama."""
import asyncio
import json
import os
import subprocess
import sys
import webbrowser
from collections import deque
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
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


async def akis(ws, kart):
    async with motor("--live", kart) as p:
        ilk = await asyncio.wait_for(p.stdout.readline(), 12)
        if not ilk or json.loads(ilk).get("ready") is not True:
            raise RuntimeError("Kart açılamadı. Npcap iznini kontrol et veya başka bir kart seç.")
        await ws.send_json({"durum": "Yakalanıyor", "aktif": True})
        son = deque(maxlen=200)
        toplam = 0

        async def oku():
            nonlocal toplam
            while satir := await p.stdout.readline():
                son.append(json.loads(satir))
                toplam += 1
                if toplam % 128 == 0:
                    await asyncio.sleep(0)
            raise RuntimeError("Yakalama işlemi kapandı. Kart bağlantısını kontrol et.")

        async def gonder():
            while True:
                await asyncio.sleep(0.25)
                if son:
                    grup = list(son)
                    son.clear()
                    await ws.send_json({"paketler": grup, "toplam": toplam})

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
            await ws.send_json({"paketler": list(son), "toplam": toplam})


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])


@app.websocket("/nic")
async def baglan(ws: WebSocket):
    if ws.headers.get("origin") != URL:
        await ws.close(code=1008)
        return
    await ws.accept()
    try:
        liste = await kartlar()
        await ws.send_json({"kartlar": liste, "durum": "Kart seç" if liste else "Kart bulunamadı"})
        while True:
            mesaj = await ws.receive_json()
            if mesaj.get("komut") != "basla":
                continue
            kart = mesaj.get("kart")
            if kart not in [k["id"] for k in liste]:
                await ws.send_json({"durum": "Geçersiz kart", "aktif": False})
            elif kilit.locked():
                await ws.send_json({"durum": "Başka sekmede yakalama açık", "aktif": False})
            else:
                try:
                    async with kilit:
                        await akis(ws, kart)
                    await ws.send_json({"durum": "Durduruldu", "aktif": False})
                except RuntimeError as exc:
                    await ws.send_json({"durum": str(exc), "aktif": False})
    except WebSocketDisconnect:
        pass
    except (OSError, ValueError, RuntimeError, asyncio.TimeoutError):
        with suppress(Exception):
            await ws.send_json({"durum": "Motor yanıt vermedi. EXE, Npcap ve sürümü kontrol et.", "aktif": False})
            await ws.close()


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
