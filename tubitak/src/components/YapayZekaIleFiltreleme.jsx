import {useState, useEffect} from 'react';
import Tablo from './Tablo';

const mesaj = {
  kapali: 'Analiz servisine ulaşılamadı. AnalizTest.cmd ile test servisini açıp tekrar dene.',
  uyumsuz: '8000 portundaki servis beklenen yanıtı vermedi.',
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
    {bagli && <p>Yapılandırma: {sonuc.model} · Takma ad: {sonuc.maskeleme?'Açık':'Kapalı'} · Yüklü kayıt: {sonuc.kayit}</p>}
    <small>Bu kontrol paket göndermez. Anomali modeli ve analiz sonuçları henüz doğrulanmadı.</small>
  </div>;
}

const kurallar = {
  'Büyük paketler (≥ 1.200 bayt)': p => p.boyut >= 1200,
  'DNS sorgu trafiği': p => p.protokol === 'DNS',
  'ICMP trafiği': p => p.protokol === 'ICMP'
};

export default function YapayZekaIleFiltreleme({liste}) {
  const [kural, sec] = useState(Object.keys(kurallar)[0]);
  const sonuc = liste.filter(kurallar[kural]);
  return <>
    <ServisDurumu/>
    <h2>Filtreleme önizlemesi</h2>
    <p>Aşağıdaki tablo örnek veriler ve hazır kurallar kullanır.</p>
    <div className="arac">
      <select aria-label="Filtre kuralı" value={kural} onChange={e => sec(e.target.value)}>
        {Object.keys(kurallar).map(ad => <option key={ad}>{ad}</option>)}
      </select>
      <small>{liste.length} paketten {sonuc.length} tanesi eşleşti</small>
    </div>
    <Tablo liste={sonuc}/>
  </>
}
