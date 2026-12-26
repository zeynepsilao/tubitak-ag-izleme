// Tüm sekmeler aynı örnek kayıtları kullanır.
export const paketler = [
  [12,1,'DNS',82], [24,8,'TCP',1460], [15,5,'UDP',420],
  [12,8,'TCP',760], [31,2,'ICMP',64], [24,1,'DNS',92],
  [31,5,'UDP',1380], [12,8,'TCP',1320], [15,8,'TCP',648],
  [31,1,'DNS',96], [15,5,'UDP',256], [24,8,'TCP',990]
].map(([cihaz, sunucu, protokol, boyut], i) => ({
  saat: '14:32:' + (56 - i * 4),
  kaynak: '192.168.1.' + cihaz,
  hedef: '192.0.2.' + sunucu,
  protokol, boyut
}));

export const protokoller = [...new Set(paketler.map(p => p.protokol))];
export const toplam = liste => liste.reduce((s, p) => s + p.boyut, 0);
