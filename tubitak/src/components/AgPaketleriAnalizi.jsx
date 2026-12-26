import { useState, useRef, useEffect } from "react";
import Tablo from "./Tablo";
import { protokoller, paketler } from "../veri";

function CanliKayit() {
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
        say(m.toplam);
      }
    };
    ws.onclose = () => {
      calis(false);
      beklet(false);
      listele([]);
      sec("");
      dondur(null);
      if (!hata) bildir("Bağlantı kapalı. Baslat.cmd ile paneli aç.");
    };
    return () => {
      ws.onmessage = ws.onclose = null;
      ws.close();
    };
  }, []);

  function komut() {
    if (bag.current?.readyState !== WebSocket.OPEN) return;
    beklet(true);
    bildir(aktif ? "Durduruluyor…" : "Kart açılıyor…");
    bag.current.send(JSON.stringify({ komut: aktif ? "dur" : "basla", kart }));
  }

  const gorunen = (donuk || satirlar).filter((p) =>
    p.info.toLowerCase().includes(arama.trim().toLowerCase()),
  );
  return (
    <>
      <div className="arac">
        <select
          aria-label="Ağ kartı"
          value={kart}
          disabled={aktif || bekle}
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
          disabled={!kart || bekle}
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
      <div className="satir">
        <b>
          {durum} · {toplam.toLocaleString("tr-TR")} paket
        </b>
        <input
          type="search"
          aria-label="Paket ara"
          placeholder="IP, MAC, port veya bayrak"
          value={arama}
          onChange={(e) => ara(e.target.value)}
        />
      </div>
      <p>
        <small>
          {donuk ? "Görünüm sabit, yakalama sürüyor. " : ""}Son 500 satır
          saklanır. Yoğun trafikte bazı satırlar atlanabilir. Bu ekrandan
          ayrılınca yakalama durur. Diğer bölümler örnek verilerle çalışır.
        </small>
      </p>
      {detay && (
        <div>
          <div className="satir">
            <b>Paket #{detay.no}</b>
            <button onClick={() => goster(null)}>Kapat</button>
          </div>
          <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
            {detay.info.split(" | ").join("\n")}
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
                <td>{p.protocol}</td>
                <td>{p.length}</td>
                <td style={{ textAlign: "left" }}>
                  {p.sport != null ? p.sport + " → " + p.dport + " " : ""}
                  {p.dns_id != null
                    ? p.dns_response
                      ? "DNS? yanıt"
                      : "DNS? sorgu"
                    : p.info.split(" | ").at(-1)}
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
  liste,
  protokol,
  sec,
  arama,
  ara,
}) {
  const [canli, degistir] = useState(true);
  return (
    <>
      <div className="satir">
        <h2>{canli ? "Ağ kartından yakala" : "Paket trafiği"}</h2>
        <button className="ikincil" onClick={() => degistir(!canli)}>
          {canli ? "Örnek verilere dön" : "Canlı paketlere dön"}
        </button>
      </div>
      {canli ? (
        <>
          <CanliKayit />
        </>
      ) : (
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
