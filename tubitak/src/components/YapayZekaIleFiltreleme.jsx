import {useState, useEffect} from 'react';


const mesaj = {
  kapali: 'Analiz servisine ulaşılamadı. AnalizTest.cmd ile test servisini açıp tekrar dene.',
  uyumsuz: 'Analiz servisi beklenen yanıtı vermedi.',
  zaman: 'Analiz servisi zamanında yanıt vermedi.',
  hata: 'Yerel panele ulaşılamadı. Kur.cmd ile güncel sürümü başlat.',
};
const modlar = {sahte:'Test modu · Kural tabanlı', yerel:'Yerel model', deepseek:'DeepSeek'};

function ServisDurumu() {
  const [sonuc, yaz] = useState(null);
  const [sira, yenile] = useState(0);
  useEffect(() => {
    const denetim = new AbortController();
    const sure = setTimeout(() => denetim.abort(), 6000);
    let gecerli = true;
    fetch('/api/analiz/saglik', {signal:denetim.signal, cache:'no-store'})
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(veri => { if (gecerli) yaz(veri); })
      .catch(() => { if (gecerli) yaz({durum:'hata'}); })
      .finally(() => clearTimeout(sure));
    return () => { gecerli = false; clearTimeout(sure); denetim.abort(); };
  }, [sira]);
  const bagli = sonuc?.durum === 'bagli';
  return <div style={{background:'var(--kart)',padding:20,borderRadius:16,marginBottom:24}}>
    <div className="satir">
      <h2>Analiz servisi</h2>
      <button disabled={!sonuc} onClick={()=>{ yaz(null); yenile(s=>s+1); }}>Bağlantıyı kontrol et</button>
    </div>
    <p role="status" style={{color:bagli?'#54e4de':'#ffcd82'}}>
      <b>{!sonuc ? 'Bağlantı kontrol ediliyor…' : bagli ? 'Bağlı · '+modlar[sonuc.mod] : mesaj[sonuc.durum] || mesaj.hata}</b>
    </p>
    {bagli && <p>LLM yapılandırması · {sonuc.model}</p>}
    <small>Bağlantı kontrolü paket göndermez. Analiz yerel çalışır ve LLM çağrısı yapmaz.</small>
  </div>;
}

const kaynaklar = {rules:"ARP kuralı", anomaly:"Isolation Forest", model:"Random Forest"};

export default function YapayZekaIleFiltreleme({analiz:a}) {
  return <>
    <ServisDurumu/>
    <h2>Yerel analiz sonuçları</h2>
    {!a ? <p>Ağ Paketleri Analizi’nde yakalamayı durdur ve Analize Gönder’e bas.</p>
      : a.bekliyor ? <p>Oturumlar ve özellikler hesaplanıyor…</p>
      : a.hata ? <p role="alert">{a.hata}</p> : <>
        <p><b>{a.model ? "Eğitilmiş model ve kurallar" : "Ön analiz · model yüklenmedi"}</b></p>
        {!a.model && <p>Yalnızca ARP kuralları alarm üretir. Sıfır alarm trafiğin güvenli olduğunu göstermez.</p>}
        <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fit,minmax(140px,1fr))",gap:12}}>
          {[["Paket",a.paket],["Oturum",a.oturum],["Özellik",a.ozellik],["Alarmlı oturum",a.alarm],["Olay",a.olay]].map(([ad,n])=>
            <div key={ad} style={{padding:16,background:"var(--kart)",borderRadius:14}}>
              <small>{ad}</small><div style={{fontSize:24,fontWeight:700}}>{n.toLocaleString("tr-TR")}</div>
            </div>)}
        </div>
        {a.olay > 0 && <>
          <h3>Olaylar {a.olay > 20 && "· ilk 20"}</h3>
          <div className="tablo"><table>
            <thead><tr><th>Olay</th><th>Başlangıç (sn)</th><th>Oturum</th><th>Alarm kaynağı</th></tr></thead>
            <tbody>{a.ornek.map(o=><tr key={o.id}><td>{o.id}</td><td>{o.sn}</td><td>{o.adet}</td>
              <td>{o.kaynak.map(k=>kaynaklar[k] || k).join(", ")}</td></tr>)}</tbody>
          </table></div>
        </>}
      </>}
  </>;
}
