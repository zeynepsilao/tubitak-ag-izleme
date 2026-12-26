import { useState } from 'react';

const say = n => n.toLocaleString('tr-TR', { maximumFractionDigits: 1 });
function boy(n) {
  const k = n >= 1e9 ? 3 : n >= 1e6 ? 2 : n >= 1000 ? 1 : 0;
  return say(n / 1000 ** k) + ' ' + ['B', 'kB', 'MB', 'GB'][k];
}
const renkler = ['#54e4de', '#78baff', '#ffcd82', '#dcafff', '#a0c4d3'];
const kutu = {background:'var(--kart)', borderRadius:16, padding:18, minWidth:0};
const izgara = genislik => ({display:'grid', gap:14, marginTop:14,
  gridTemplateColumns:'repeat(auto-fit,minmax(min(100%, '+genislik+'px),1fr))'});

function Siralama({baslik, veri, format, toplam}) {
  const tavan = toplam || veri[0]?.[1] || 1;
  return <div style={kutu}>
    <h3 style={{margin:'0 0 16px'}}>{baslik}</h3>
    {!veri.length && <small>Henüz uygun paket yok.</small>}
    {veri.map(([ad,n],i) => <div key={ad} style={{marginTop:14}}>
      <div className="satir" style={{gap:6, fontSize:14}}>
        <span style={{overflowWrap:'anywhere'}}>{ad}</span>
        <b>{format(n)}{toplam ? ' · %'+say(100*n/toplam) : ''}</b>
      </div>
      <div style={{height:6, marginTop:7, background:'var(--secili)', borderRadius:6}}>
        <div style={{height:'100%',width:n/tavan*100+'%', background:renkler[i%5],borderRadius:6}}/>
      </div>
    </div>)}
  </div>;
}

function Zaman({seri, olcu}) {
  const degerler = seri.map(x => x[olcu]);
  const tepe = Math.max(0,...degerler);
  const format = olcu ? boy : say;
  return <div style={{...kutu,marginTop:14}}>
    <div className="satir"><b>Son 60 saniye</b><small>En yüksek · {format(tepe)}/sn</small></div>
    <div style={{position:'relative',margin:'18px 0 8px',height:146,display:'flex',alignItems:'end',
      gap:2,background:'repeating-linear-gradient(to top, var(--cizgi) 0 1px, transparent 1px 25%)'}}>
      {!seri.length && <span style={{position:'absolute',top:'40%',left:10}}>Henüz tam bir saniye yok.</span>}
      {Array.from({length:60},(_,i)=>{
        const n = degerler[i-60+seri.length];
        return <div key={i} style={{flex:1,height:'100%',display:'flex',alignItems:'end'}}
          title={n == null ? undefined : (60-i)+' sn önce · '+format(n)+'/sn'}>
          {n != null && <div style={{width:'100%',height:n/(tepe||1)*100+'%',minHeight:n?2:0,
            background:'linear-gradient(#54e4de, var(--zemin))',borderRadius:'4px 4px 0 0'}}/>}
        </div>;
      })}
    </div>
    <div className="satir"><small>−60 sn</small><small>−30 sn</small><small>Son tam saniye</small></div>
  </div>;
}

export default function GrafikselInceleme({grafik:g}) {
  const [olcu, sec] = useState(0);
  if (!g) return <>
    <h2>Grafiksel İnceleme</h2>
    <p>Ağ Paketleri Analizi bölümünden bir kart seçip Başlat’a bas. Buraya döndüğünde canlı grafikler görünecek.</p>
  </>;
  const son = g.seri.at(-1);
  const protokoller = Object.entries(g.protokol).map(([ad,v])=>[ad,v[olcu]]).sort((a,b)=>b[1]-a[1]);
  const kartlar = [
    ['Toplam paket',say(g.toplam[0])], ['Toplam trafik',boy(g.toplam[1])],
    ['Paket / sn',son ? say(son[0]) : '—'], ['Trafik / sn',son ? boy(son[1]) : '—']
  ];
  return <>
    <div className="satir">
      <h2>{g.aktif ? 'Canlı trafik' : 'Oturum özeti'} · {say(g.sure)} sn</h2>
      <select aria-label="Grafik ölçüsü" value={olcu} onChange={e=>sec(Number(e.target.value))}>
        <option value="0">Paket sayısı</option><option value="1">Veri boyutu</option>
      </select>
    </div>
    <div style={izgara(165)}>
      {kartlar.map(([ad,n])=><div key={ad} style={kutu}>
        <small>{ad}</small><div style={{fontSize:25,fontWeight:700,marginTop:7}}>{n}</div>
      </div>)}
    </div>
    <Zaman seri={g.seri} olcu={olcu}/>
    <div style={izgara(310)}>
      <Siralama baslik="Protokol dağılımı" veri={protokoller} toplam={g.toplam[olcu]} format={olcu?boy:say}/>
      <div style={{...kutu,padding:0}}>
        <Siralama baslik="Trafik yönü" veri={['Gelen','Giden','Diğer'].map((ad,i)=>[ad,g.yon[i]])} toplam={g.toplam[1]} format={boy}/>
        <p style={{margin:'0 18px 18px'}}><small>Diğer, yerel MAC adresleriyle yönü belirlenemeyen trafiği içerir.</small></p>
      </div>
      <Siralama baslik="En yoğun 5 IP · iki yön" veri={g.ipler} format={boy}/>
      <Siralama baslik="İlk 5 hedef port" veri={g.portlar} format={n=>say(n)+' paket'}/>
    </div>
    <p><small>Toplamlar tüm oturumu kapsar. Hızlar son tamamlanan saniyeye aittir. Her IP için gönderilen ve alınan baytlar birlikte sayılır.</small></p>
  </>;
}
