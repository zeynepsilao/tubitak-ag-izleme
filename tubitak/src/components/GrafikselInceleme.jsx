import {useState} from 'react';
import {protokoller, toplam} from '../veri';

export default function GrafikselInceleme({liste}) {
  const [birim, sec] = useState('paket');
  const olc = grup => birim === 'paket' ? grup.length : toplam(grup);
  return <>
    <div className="satir"><h2>Protokol dağılımı</h2>
      <select aria-label="Grafik ölçüsü" value={birim} onChange={e => sec(e.target.value)}>
        <option value="paket">Paket sayısı</option><option value="bayt">Veri boyutu</option>
      </select>
    </div>
    {!liste.length ? <p>Paket analizi ekranındaki filtrelere uygun veri yok.</p> : <>
      <p>Paket analizi ekranında seçilen toplam {olc(liste).toLocaleString('tr-TR')} {birim}</p>
      {protokoller.map(ad => {
        const miktar = olc(liste.filter(p => p.protokol === ad));
        const oran = miktar / olc(liste) * 100;
        return <div className="grafik" key={ad}><b>{ad}</b>
          <div><div className={ad} style={{width: oran + '%'}}/></div>
          <small>{miktar.toLocaleString('tr-TR')} {birim} · %{oran.toLocaleString('tr-TR',{maximumFractionDigits:1})}</small>
        </div>
      })}
    </>}
  </>
}
