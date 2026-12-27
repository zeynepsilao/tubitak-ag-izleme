import { useState } from 'react';
import './App.css';
import Login from './components/Login';

import AgPaketleriAnalizi from './components/AgPaketleriAnalizi';
import YapayZekaIleFiltreleme from './components/YapayZekaIleFiltreleme';
import RaporOlusturma from './components/RaporOlusturma';
import GrafikselInceleme from './components/GrafikselInceleme';

import { paketler } from './veri';

const bolumler = [
  ['Ağ Paketleri Analizi', AgPaketleriAnalizi, 'M2 12h5l3-9 4 18 3-9h5'],
  ['Yapay Zeka ile Filtreleme', YapayZekaIleFiltreleme, 'M3 4h18l-7 9v6l-4 2v-8Z'],
  ['Rapor Oluşturma', RaporOlusturma, 'M5 2h9l5 5v15H5ZM14 2v6h5M9 12h6M9 16h5'],
  ['Grafiksel İnceleme', GrafikselInceleme, 'M3 3v18h19M8 16v-5M13 16V5M18 16V8']
];

function Simge({ yol }) {
  return <svg aria-hidden="true" width="26" height="26" viewBox="0 0 24 24" fill="none"
    stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d={yol}/></svg>
}

export default function App() {
  const [analiz, analizYaz] = useState(null);
  const [grafik, grafikYaz] = useState(null);
  const [email, setEmail] = useState('');
  const [aktifKutu, setAktifKutu] = useState(0);
  const [protokol, sec] = useState('');
  const [arama, ara] = useState('');
  if (!email) return <Login onGirisBasarili={setEmail}/>;

  const liste = paketler.filter(p => (!protokol || p.protokol === protokol) &&
    (p.kaynak.includes(arama.trim()) || p.hedef.includes(arama.trim())));
  const Icerik = bolumler[aktifKutu]?.[1];

  function anaSayfa() {
    sec('');
    ara('');
    setAktifKutu(0);
  }

  return <>
    <header><div className="satir">
      <strong><Simge yol={bolumler[0][2]}/> Ağ İzleme</strong>
      <nav>
        <button onClick={anaSayfa}>Ana Sayfa</button>
        <button onClick={() => setAktifKutu(null)}>Profil</button>
        <button onClick={() => { anaSayfa(); analizYaz(null); grafikYaz(null); setEmail(''); }}>Çıkış Yap</button>
      </nav>
    </div></header>
    <main>
      <div className="satir"><h1>Ağ analiz paneli</h1><span className="etiket">{(aktifKutu === 0 || aktifKutu === 1 || aktifKutu === 3) ? "Yerel panel" : "Demo • Örnek veri"}</span></div>
      <div className="kutular">
        {bolumler.map(([ad, , yol], i) =>
          <button key={ad} aria-pressed={i === aktifKutu} aria-controls="panel"
            onClick={() => setAktifKutu(i)}><Simge yol={yol}/>{ad}</button>)}
      </div>
      <section id="panel" aria-live="polite">
        <AgPaketleriAnalizi analiz={analiz} analizYaz={analizYaz} grafikYaz={grafikYaz} gorunur={aktifKutu === 0} {...{liste, protokol, sec, arama, ara}}/>
        {aktifKutu === 0 ? null : Icerik ? <Icerik analiz={analiz} grafik={grafik} {...{liste, protokol, sec, arama, ara}}/> :
          <><h2>Profil</h2><p>{email}</p><p>Demo oturumu • Hesap bilgileri kaydedilmez.</p>
          <button onClick={anaSayfa}>Panele dön</button></>}
      </section>
    </main>
  </>
}
