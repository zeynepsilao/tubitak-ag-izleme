import {useState} from 'react';
import Tablo from './Tablo';

const kurallar = {
  'Büyük paketler (≥ 1.200 bayt)': p => p.boyut >= 1200,
  'DNS sorgu trafiği': p => p.protokol === 'DNS',
  'ICMP trafiği': p => p.protokol === 'ICMP'
};

export default function YapayZekaIleFiltreleme({liste}) {
  const [kural, sec] = useState(Object.keys(kurallar)[0]);
  const sonuc = liste.filter(kurallar[kural]);
  return <>
    <h2>Filtreleme önizlemesi</h2>
    <p>Bu demo hazır kurallar kullanır. Yapay zekâ modeli henüz bağlı değil.</p>
    <div className="arac">
      <select aria-label="Filtre kuralı" value={kural} onChange={e => sec(e.target.value)}>
        {Object.keys(kurallar).map(ad => <option key={ad}>{ad}</option>)}
      </select>
      <small>{liste.length} paketten {sonuc.length} tanesi eşleşti</small>
    </div>
    <Tablo liste={sonuc}/>
  </>
}
