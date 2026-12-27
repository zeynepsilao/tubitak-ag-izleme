"""Sadece bu bilgisayardaki geçici kayıtları işle. LLM çağrısı yapma."""
import joblib
import os
import re
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from tehdit_llm.hat import hatti_yukle, oturumlu_paketler
from tehdit_llm.olaylar import olaylari_grupla
from tehdit_llm.servis import saglik

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
app.get("/saglik")(saglik)
kilit = Lock()


def ayrintilar(oturum, paket, olaylar, paket_model):
    # Tahmin hattının kararlarını koru. IF ham skoru çıktı tablosunda tutulmuyor.
    katman = paket_model.get("anomaly_layer")
    esik = paket_model.get("decision_threshold")
    if katman is not None:
        kolonlar = katman["feature_columns"]
        oturum = oturum.copy()
        oturum["if_skor"] = -katman["model"].score_samples(oturum[kolonlar])
        if not ((oturum["if_skor"] >= katman["threshold"]) == oturum["anomaly_alert"]).all():
            raise ValueError("Isolation Forest skor ve karar uyuşmazlığı")
    alarm = oturum["alert"].eq(1)
    kisa = oturum["packet_count"].le(3)
    gruplar = {}
    for ad, sec in [("1–3 paket", kisa), ("4+ paket", ~kisa),
                    ("Tek yönlü", oturum["forward_packet_ratio"].eq(1)),
                    ("DNS içeren", oturum["dns_ratio"].gt(0)),
                    ("Servis portu bilinmiyor", oturum["service_port"].eq(0))]:
        gruplar[ad] = [int((alarm & sec).sum()), int(sec.sum())]
    alarmlar = oturum.loc[alarm]
    dagilim = {k: int(v) for k, v in alarmlar["alert_sources"].value_counts().items()}
    protokoller = paket.groupby("session_id")["protocol"].unique().to_dict()
    adresler = {}

    def takma(adres):
        return adresler.setdefault(adres, f"Uç {len(adresler)+1}")

    dizin = {}
    for r in alarmlar.itertuples():
        dizin[r.session_id] = {
            "no": str(r.session_id).split(":")[-1],
            "bas": float(r.start_time), "son": float(r.end_time),
            "kim": takma(r.initiator), "hedef": takma(r.responder),
            "tur": ", ".join(protokoller[r.session_id]),
            "port": int(r.service_port), "paket": int(r.packet_count),
            "bayt": int(r.total_bytes), "kaynak": r.alert_sources.split("+"),
            "kural": r.rule_reason or "",
            "rf": float(r.anomaly_probability) if esik is not None else None,
            "ifSkor": float(r.if_skor) if katman is not None else None,
        }
    return {
        "dagilim": dagilim, "gruplar": gruplar,
        "rfEsik": float(esik) if esik is not None else None,
        "ifEsik": float(katman["threshold"]) if katman is not None else None,
        "ornek": [{"id": o.olay_id, "adet": len(o.oturum_idleri),
                   "kaynak": list(o.alarm_kaynaklari), "sn": round(o.baslangic, 3),
                   "satirlar": [dizin[s] for s in o.oturum_idleri]} for o in olaylar]
    }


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
        ayar = joblib.load(model) if var else {}
        paket = oturumlu_paketler(hat, csv, "mixed:" + kod, ayar.get("session_gap_seconds", 15))
        oturum = hat.add_rule_alerts(paket, hat.engineer_session_features(paket))
        if var:
            oturum = hat.predict_anomalies(ayar, oturum)
        else:
            oturum["alert"] = oturum["rule_alert"].astype(int)
            oturum["alert_sources"] = oturum["alert"].map({1: "rules", 0: ""})
        olaylar = olaylari_grupla(oturum)
        return {
            "model": var, "paket": len(paket), "oturum": len(oturum),
            "ozellik": len(hat.FEATURE_COLUMNS), "alarm": int(oturum["alert"].sum()),
            "olay": len(olaylar),
            **ayrintilar(oturum, paket, olaylar, ayar),
        }
    finally:
        kilit.release()
