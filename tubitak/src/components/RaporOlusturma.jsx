import {useState} from 'react';
import {toplam} from '../veri';
import Tablo from './Tablo';

export default function RaporOlusturma({liste}) {
  const [hazir, goster] = useState(false);
  function indir() {
    const satirlar = liste.map(p => [p.saat,p.kaynak,p.hedef,p.protokol,p.boyut].join(';'));
    const csv = '\uFEFFSaat;Kaynak IP;Hedef IP;Protokol;Boyut (bayt)\r\n' + satirlar.join('\r\n');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([csv], {type:'text/csv;charset=utf-8'}));
    link.download = 'ornek-paket-raporu.csv';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href),1000);
  }

  return <>
    <div className="satir"><h2>{hazir ? 'Paket raporu' : 'Rapor oluşturma'}</h2>
      {hazir ? <button onClick={indir}>CSV indir</button> :
        <button disabled={!liste.length} onClick={() => goster(true)}>Rapor oluştur</button>}
    </div>
    <p>Paket analizi ekranındaki filtrelere göre {liste.length} örnek paket seçildi.</p>
    {hazir && <><h3>Toplam {toplam(liste).toLocaleString('tr-TR')} bayt • {new Set(liste.map(p => p.kaynak)).size} kaynak IP</h3>
      <Tablo liste={liste}/></>}
    {!liste.length && <p>Rapor için paket analizi ekranındaki filtreleri değiştir.</p>}
  </>
}
