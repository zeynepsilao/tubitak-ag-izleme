import {useState, useEffect} from 'react';
import Tablo from './Tablo';
import {protokoller, paketler} from '../veri';

function CanliKayit() {
  const [durum, bildir] = useState('Bağlanıyor…');
  const [kayitlar, yaz] = useState([]);
  useEffect(() => {
    let aktif = true;
    const hata = () => { if (aktif) bildir('Bağlantı kapalı. Yerel Python sunucusunu kontrol et.') };
    let socket;
    try {
      socket = new WebSocket('ws://localhost:8000');
      socket.onopen = () => { if (aktif) bildir('Bağlandı • Son 200 mesaj') };
      socket.onmessage = e => { if (aktif) yaz(eski => [String(e.data), ...eski.slice(0,199)]) };
      socket.onerror = socket.onclose = hata;
    } catch { queueMicrotask(hata) }
    return () => { aktif = false; socket?.close() };
  }, []);
  return <><p>{durum}</p><pre>{kayitlar.join('\n') || 'Henüz kayıt yok.'}</pre></>
}

export default function AgPaketleriAnalizi({liste, protokol, sec, arama, ara}) {
  const [canli, degistir] = useState(false);
  return <>
    <div className="satir"><h2>{canli ? 'Canlı kayıtlar' : 'Paket trafiği'}</h2>
      <button className="ikincil" onClick={() => degistir(!canli)}>{canli ? 'Örnek verilere dön' : 'Canlı kayıtlara bağlan'}</button>
    </div>
    {canli ? <><p>Bu bağlantı yalnızca burada görüntülenir. Diğer sekmeler örnek verileri kullanır.</p><CanliKayit/></> :
    <>
      <div className="arac">
        <input aria-label="IP adresi ara" type="search" placeholder="Kaynak veya hedef IP ara" value={arama} onChange={e => ara(e.target.value)}/>
        <select aria-label="Protokol" value={protokol} onChange={e => sec(e.target.value)}>
          <option value="">Tüm protokoller</option>
          {protokoller.map(ad => <option key={ad}>{ad}</option>)}
        </select>
        <small>{liste.length} / {paketler.length} paket</small>
      </div>
      <Tablo liste={liste}/>
    </>}
  </>
}
