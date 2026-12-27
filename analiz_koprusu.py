"""Sadece bu bilgisayardaki geçici kayıtları işle. LLM çağrısı yapma."""
import os
import re
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from tehdit_llm.hat import hatti_yukle, kaydi_puanla, oturumlu_paketler
from tehdit_llm.olaylar import olaylari_grupla
from tehdit_llm.servis import saglik

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
app.get("/saglik")(saglik)
kilit = Lock()


@app.post("/yerel/oturum")
def incele(istek: dict):
    kod = istek.get("islem")
    if not isinstance(kod, str) or not re.fullmatch("[a-f0-9]{32}", kod):
        raise HTTPException(400, "Geçersiz işlem")
    kok = Path(os.environ["IZINLI_KLASOR"]).resolve()
    csv = (kok / (kod + ".csv")).resolve()
    if csv.parent != kok or not csv.is_file():
        raise HTTPException(404, "Kayıt bulunamadı")
    if not kilit.acquire(blocking=False):
        raise HTTPException(409, "Analiz sürüyor")
    try:
        hat = hatti_yukle(os.environ["HAT_KLASORU"])
        model = Path(os.environ["MODEL_PAKETI"])
        var = model.is_file()
        if var:
            oturum, paket = kaydi_puanla(hat, csv, model)
        else:
            paket = oturumlu_paketler(hat, csv, "mixed:" + kod, 15)
            oturum = hat.add_rule_alerts(paket, hat.engineer_session_features(paket))
            oturum["alert"] = oturum["rule_alert"].astype(int)
            oturum["alert_sources"] = oturum["alert"].map({1: "rules", 0: ""})
        olaylar = olaylari_grupla(oturum)
        return {
            "model": var, "paket": len(paket), "oturum": len(oturum),
            "ozellik": len(hat.FEATURE_COLUMNS), "alarm": int(oturum["alert"].sum()),
            "olay": len(olaylar),
            "ornek": [{"id": o.olay_id, "adet": len(o.oturum_idleri),
                       "kaynak": list(o.alarm_kaynaklari), "sn": round(o.baslangic, 3)}
                      for o in olaylar[:20]]
        }
    finally:
        kilit.release()
