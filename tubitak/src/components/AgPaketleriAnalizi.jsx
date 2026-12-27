import { useState, useRef, useEffect } from "react";
import Tablo from "./Tablo";
import { protokoller, paketler } from "../veri";

function CanliKayit({ gorunur, grafikYaz, analiz, analizYaz }) {
  const [kod, kaydet] = useState(null);
  const bag = useRef(null);
  const [kartlar, listele] = useState([]);
  const [kart, sec] = useState("");
  const [durum, bildir] = useState("Bağlanıyor…");
  const [aktif, calis] = useState(false);
  const [bekle, beklet] = useState(false);
  const [satirlar, yaz] = useState([]);
  const [donuk, dondur] = useState(null);
  const [toplam, say] = useState(0);
  const [detay, goster] = useState(null);
  const [arama, ara] = useState("");

  useEffect(() => {
    const ws = new WebSocket("ws://127.0.0.1:8100/nic");
    bag.current = ws;
    let hata = false;
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.analiz) {
        analizYaz(m.analiz);
        beklet(false);
      }
      if (m.silindi || m.aktif) analizYaz(null);
      if (m.grafik) grafikYaz(m.grafik);
      if (m.silindi) grafikYaz(null);
      if (m.kod) kaydet(m.kod);
      if (m.toplam != null) say(m.toplam);
      if (m.silindi) {
        kaydet(null);
        yaz([]);
        say(0);
        goster(null);
        beklet(false);
      }
      if (m.kartlar) listele(m.kartlar);
      if (m.durum) {
        bildir(m.durum);
        hata = m.durum.startsWith("Motor");
      }
      if (typeof m.aktif === "boolean") {
        calis(m.aktif);
        beklet(false);
        dondur(null);
        if (m.aktif) {
          yaz([]);
          say(0);
          goster(null);
          ara("");
        }
      }
      if (m.paketler) {
        const gelen = m.paketler.reverse();
        yaz((eski) => [...gelen, ...eski].slice(0, 500));

      }
    };
    ws.onclose = () => {
      analizYaz(null);
      grafikYaz(null);
      calis(false);
      beklet(false);
      kaydet(null);
      listele([]);
      sec("");
      dondur(null);
      if (!hata) bildir("Bağlantı kapalı. Baslat.cmd ile paneli aç.");
    };
    return () => {
      ws.onmessage = ws.onclose = null;
      ws.close();
    };
  }, [grafikYaz, analizYaz]);

  useEffect(() => {
    if (!aktif && !kod) return;
    function uyar(e) {
      e.preventDefault();
      e.returnValue = true;
    }
    window.addEventListener("beforeunload", uyar);
    return () => window.removeEventListener("beforeunload", uyar);
  }, [aktif, kod]);

  function analizEt() {
    if (!kod || bekle || bag.current?.readyState !== WebSocket.OPEN) return;
    beklet(true);
    analizYaz({bekliyor:true});
    bag.current.send(JSON.stringify({komut:"analiz"}));
  }

  function sil() {
    if (bag.current?.readyState !== WebSocket.OPEN ||
        !window.confirm("Geçici kayıt silinsin mi? İndirmediğin veriler kaybolacak.")) return;
    beklet(true);
    bag.current.send(JSON.stringify({ komut: "sil" }));
  }

  function komut() {
    if (bag.current?.readyState !== WebSocket.OPEN) return;
    beklet(true);
    bildir(aktif ? "Durduruluyor…" : "Kart açılıyor…");
    bag.current.send(JSON.stringify({ komut: aktif ? "dur" : "basla", kart }));
  }

  if (!gorunur) {
    if (!aktif && !kod && !bekle) return null;
    return <div className="arac">
      <b>Yerel yakalama · {durum} · {toplam.toLocaleString("tr-TR")} paket</b>
      {aktif && <button disabled={bekle} onClick={komut}>Durdur</button>}
      {kod && <span>Kaydetmek için Ağ Paketleri Analizi’ne dön.</span>}
    </div>;
  }
  const gorunen = (donuk || satirlar).filter((p) =>
    [p.protocol, p.katman, p.katman_notu, p.info.replace("(QUIC?)", "")].join(" ")
      .toLowerCase().includes(arama.trim().toLowerCase()),
  );
  return (
    <>
      <div className="arac">
        <select
          aria-label="Ağ kartı"
          value={kart}
          disabled={aktif || bekle || !!kod}
          onChange={(e) => sec(e.target.value)}
        >
          <option value="">Ağ kartı seç</option>
          {kartlar.map((k, i) => (
            <option key={k.id} value={k.id}>
              {i + 1}. {k.label}
            </option>
          ))}
        </select>
        <button
          disabled={!kart || bekle || !!kod}
          onClick={komut}
          style={aktif ? { background: "var(--kirmizi)" } : {}}
        >
          {aktif ? "Durdur" : "Başlat"}
        </button>
        <button
          disabled={!aktif || bekle}
          onClick={() => dondur(donuk ? null : satirlar)}
        >
          {donuk ? "Görünümü sürdür" : "Görünümü dondur"}
        </button>
      </div>
      {kod && <div className="arac">
        <button disabled={bekle} onClick={analizEt}>
          {analiz?.bekliyor ? "Analiz ediliyor…" : "Analize Gönder"}
        </button>
        {!bekle && ["jsonl", "pcap", "csv"].map(tur =>
          <a key={tur} style={{color:"inherit", fontWeight:700}} download
             href={`/indir/${kod}/${tur}`}>{tur === "csv" ? "Analiz CSV’si kaydet" : tur.toUpperCase() + " kaydet"}</a>)}
        <button disabled={bekle} className="ikincil" onClick={sil}>Geçici kaydı sil</button>
      </div>}
      {kod && <p role="status">{analiz?.hata || (analiz?.bekliyor ? "Tüm kayıt yerel serviste işleniyor…" :
        analiz ? (analiz.model ? "Model ve kurallar" : "Ön analiz · yalnızca ARP kuralları") +
          " · " + analiz.oturum + " oturum · " + analiz.alarm + " alarmlı oturum · Ayrıntılar için Yapay Zeka ile Filtreleme’ye geç."
          : "Analize Gönder, tüm kaydı bu bilgisayarda işler. Harici modele veri gönderilmez.")}</p>}
      <div className="satir">
        <b>
          {durum} · {toplam.toLocaleString("tr-TR")} paket
        </b>
        <input
          type="search"
          aria-label="Paket ara"
          placeholder="IP, port, QUIC veya TLS"
          value={arama}
          onChange={(e) => ara(e.target.value)}
        />
      </div>
      <p>
        <small>
          <b>QUIC? ve TLS?</b> başlık tahminleridir. Analiz CSV’si taşıma protokolünü korur.{" "}
          {donuk ? "Görünüm sabit, yakalama sürüyor. " : ""}Tablo ve arama son 500 paketi gösterir. Bölüm değiştirince yakalama sürer.
          {" "}Loglar ve hassas içerik barındırabilen ham paketler geçici olarak diske yazılır (toplam 1 GiB).
          {" "}Durdurduktan sonra dosyaları sırayla indir. Analiz CSV’si adresler, DNS adları ve açık HTTP yolları içerebilir. Bağlantı kapanınca geçici kayıt silinir.
        </small>
      </p>
      {detay && (
        <div>
          <div className="satir">
            <b>Paket #{detay.no}</b>
            <button onClick={() => goster(null)}>Kapat</button>
          </div>
          <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
            {detay.katman && <b style={{color:"#54e4de"}}>{detay.katman} / {detay.protocol} · {detay.katman_notu}{"\n"}</b>}
            {detay.info.replace("(QUIC?)", "").split(" | ").join("\n")}
          </pre>
        </div>
      )}
      <div className="tablo">
        <table>
          <thead>
            <tr>
              {[
                "No.",
                "Süre (sn)",
                "Kaynak",
                "Hedef",
                "Protokol",
                "Bayt",
                "Bilgi",
              ].map((ad) => (
                <th key={ad}>{ad}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {gorunen.map((p) => (
              <tr
                key={p.no}
                style={{ cursor: "pointer" }}
                onClick={() => goster(p)}
              >
                <td>
                  <button style={{ padding: "2px 6px" }}>{p.no}</button>
                </td>
                <td>{p.time?.toFixed(6)}</td>
                <td>{p.src || p.src_mac}</td>
                <td>{p.dst || p.dst_mac}</td>
                <td>{p.katman ? <><b style={{color:"#54e4de"}}>{p.katman}</b> / {p.protocol}</> : p.protocol}</td>
                <td>{p.length}</td>
                <td style={{ textAlign: "left" }}>
                  {p.sport != null ? p.sport + " → " + p.dport + " " : ""}
                  {p.dns_id != null
                    ? p.dns_response
                      ? "DNS? yanıt"
                      : "DNS? sorgu"
                    : p.info.replace("(QUIC?)", "").split(" | ").at(-1)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!gorunen.length && (
        <p>
          {satirlar.length
            ? "Filtreye uygun paket yok."
            : "Paket ayrıntıları için yakalamayı başlatıp bir satır seç."}
        </p>
      )}
    </>
  );
}

export default function AgPaketleriAnalizi({
  gorunur,
  analiz,
  analizYaz,
  grafikYaz,
  liste,
  protokol,
  sec,
  arama,
  ara,
}) {
  const [canli, degistir] = useState(true);
  return (
    <>
      {gorunur && <div className="satir">
        <h2>{canli ? "Ağ kartından yakala" : "Paket trafiği"}</h2>
        <button className="ikincil" onClick={() => degistir(!canli)}>
          {canli ? "Örnek verilere dön" : "Canlı paketlere dön"}
        </button>
      </div>}
      <CanliKayit analiz={analiz} analizYaz={analizYaz} grafikYaz={grafikYaz} gorunur={gorunur && canli} />
      {gorunur && !canli && (
        <>
          <div className="arac">
            <input
              aria-label="IP adresi ara"
              type="search"
              placeholder="Kaynak veya hedef IP ara"
              value={arama}
              onChange={(e) => ara(e.target.value)}
            />
            <select
              aria-label="Protokol"
              value={protokol}
              onChange={(e) => sec(e.target.value)}
            >
              <option value="">Tüm protokoller</option>
              {protokoller.map((ad) => (
                <option key={ad}>{ad}</option>
              ))}
            </select>
            <small>
              {liste.length} / {paketler.length} paket
            </small>
          </div>
          <Tablo liste={liste} />
        </>
      )}
    </>
  );
}
