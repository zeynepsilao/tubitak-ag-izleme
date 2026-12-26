export default function Tablo({ liste }) {
  if (!liste.length) return <p role="status">Eşleşen paket yok. IP veya protokol filtresini değiştir.</p>
  return <div className="tablo"><table>
    <thead><tr><th>Saat</th><th>Kaynak IP</th><th>Hedef IP</th><th>Protokol</th><th>Boyut (bayt)</th></tr></thead>
    <tbody>{liste.map(p => <tr key={p.saat}>
      <td>{p.saat}</td><td>{p.kaynak}</td><td>{p.hedef}</td>
      <td><span className={p.protokol}>{p.protokol}</span></td>
      <td>{p.boyut.toLocaleString('tr-TR')}</td>
    </tr>)}</tbody>
  </table></div>
}
