import {useState} from 'react';
import './Olaylar.css';

const adlar = {model:'Random Forest', anomaly:'Isolation Forest', rules:'ARP kuralı'};
const nedenler = {
  arp_mac_conflict:'Aynı IP için farklı MAC adresleri görüldü.',
  arp_unsolicited_reply:'ARP yanıtından önceki 2 saniyede eşleşen istek görülmedi.'
};
const ad = k => adlar[k] || k;
const oran = (n,t) => t ? (n/t).toLocaleString('tr-TR',{style:'percent', maximumFractionDigits:2}) : '—';
const sayi = n => n.toLocaleString('tr-TR',{maximumFractionDigits:6});

function Skor({isim, skor, esik, aktif}) {
  if (skor == null || esik == null) return null;
  const yaz = sayi(skor) === sayi(esik) && skor !== esik ? String : sayi;
  return <div className={aktif?'tetik':''}>
    <b>{isim}</b> · {aktif?'Alarm':'Eşik altında'}<br/>
    {yaz(skor)} {aktif?'≥':'<'} {yaz(esik)} (eşik)
  </div>;
}

function Oturum({s,a}) {
  return <div className="oturumKart">
    <div><b>Oturum #{s.no} · {s.kim} → {s.hedef}</b>
      <div>{s.tur} · Servis portu {s.port || 'bilinmiyor'}</div>
      <small>{sayi(s.bas)} – {sayi(s.son)} sn · {s.paket} paket · {sayi(s.bayt)} B</small>
    </div>
    <Skor isim="Random Forest" skor={s.rf} esik={a.rfEsik} aktif={s.kaynak.includes('model')}/>
    <Skor isim="Isolation Forest" skor={s.ifSkor} esik={a.ifEsik} aktif={s.kaynak.includes('anomaly')}/>
    {s.kural && <div className="tetik"><b>ARP kuralı</b> · {s.kural.split(',').map(k=>nedenler[k]||k).join(' ')}</div>}
  </div>;
}

function Olay({o,a}) {
  const [adet,goster] = useState(20);
  return <details className="olay">
    <summary><b>{o.id}</b><span>{sayi(o.sn)} sn · {o.adet} oturum</span>
      <span>{o.kaynak.map(ad).join(' · ')}</span></summary>
    <div className="olayIci">
      <p>Aynı başlatana ait, oturum sırasına göre birbirine yakın alarmlar. Uç adları yalnızca bu analizde geçerli.</p>
      {o.satirlar.slice(0,adet).map(s=><Oturum key={s.no} s={s} a={a}/>)}
      {adet<o.adet && <button onClick={()=>goster(adet+20)}>Daha fazla oturum göster ({o.adet-adet} kaldı)</button>}
    </div>
  </details>;
}

export default function Olaylar({a}) {
  const [adet,goster] = useState(20);
  if (!a.dagilim) return <p>Ayrıntılar için AnalizTest.cmd ile servisi yeniden başlat ve tekrar analiz et.</p>;
  return <div className="olayPanel">
    <h3>Alarm dağılımı · {a.alarm}/{a.oturum} oturum ({oran(a.alarm,a.oturum)})</h3>
    <div className="alarmGruplar">
      <div><b>Hangi kaynaklar tetiklendi?</b>
        {Object.entries(a.dagilim).map(([k,n])=><div key={k}>
          <span>{k.includes('+')?'':'Yalnız '}{k.split('+').map(ad).join(' + ')}</span><b>{n}</b>
        </div>)}
        <small>{a.alarm?'Her alarmlı oturum yalnızca bir satırda sayılır.':'Bu kayıtta alarm oluşmadı.'}</small>
      </div>
      <div><b>Grup içinde alarmlı / toplam</b>
        {Object.entries(a.gruplar).map(([k,[n,t]])=><div key={k}><span>{k}</span><b>{n}/{t} · {oran(n,t)}</b></div>)}
        <small>Gruplar örtüşebilir. Bu oranlar yanlış alarm oranı değildir.</small>
      </div>
    </div>
    {a.olay>0 && <>
      <h3>Olaylar · {a.olay}</h3>
      <p>Oturumları görmek için olayı aç. Tek bir kaynağın tetiklenmesi yeterli.
      {a.model && ' Turuncu skorlar karar eşiğine ulaştı. Isolation Forest skoru olasılık değildir. Eşikler kararın nasıl verildiğini gösterir, saldırıyı kanıtlamaz.'}</p>
      {a.ornek.slice(0,adet).map(o=><Olay key={o.id} o={o} a={a}/>)}
      {adet<a.olay && <button onClick={()=>goster(adet+20)}>Daha fazla olay göster ({a.olay-adet} kaldı)</button>}
    </>}
  </div>;
}
