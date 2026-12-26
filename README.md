# TÜBİTAK • Ağ izleme

Yerel geliştirme sürümü. Windows x64 üzerinde Python 3.11–3.13, Node.js 24, GCC (MinGW x64), Npcap ve Npcap SDK gerekir. SDK için varsayılan konum C:\Npcap-SDK. Gerekirse NPCAP_SDK ortam değişkeniyle değiştirilebilir.

1. İlk derleme ve kod güncellemeleri için Kur.cmd çalıştırın. Python ortamını oluşturur, bağımlılıkları yükler, C programını ve React arayüzünü derler.
2. Normal açılışlarda Baslat.cmd çalıştırın. Yerel servis http://127.0.0.1:8100 adresinde başlar ve tarayıcı açılır. Npcap yolu yalnızca alt işlemin ortamına eklenir.
3. Demoyu aç ile panele girin. Bu ekran gerçek kimlik doğrulaması yapmaz. Gerçek parola girmeyin.
4. Ağ Paketleri Analizi ekranında yetkili olduğunuz Ethernet veya Wi-Fi kartını seçin. Başlat ile yerel yakalamayı başlatın. Satıra tıklayarak ayrıntıyı görüntüleyin.
5. Görünümü dondur yalnızca tabloyu sabitler. Panelde bölüm değiştirirken yakalama sürer. Durdur ile sonlandırın.
6. JSONL kaydet ile logları, PCAP kaydet ile ham Ethernet paketlerini indirin. İkisini de indirebilirsiniz. Yeni oturum için geçici kaydı silin. İndirmeleri proje klasörünün dışında tutun. Ham içerik ve adresler hassas olabilir.
7. Geçici dosyalar toplam 1 GiB ile sınırlıdır. Sınırda yakalama durur. Bağlantı kapanırsa (yenileme, çıkış veya ağ kesintisi dahil) geçici kayıt silinir. Servisi kapatmak için terminalde Ctrl+C kullanın.

Ekranda son 500 satır saklanır. Görünüm 250 ms aralıklarla güncellenir. Dosyalara işlenen her tam paket yazılır. Sayaç motorun işlediği paketleri sayar. Ağ kartının kaçırdığı paketleri ölçmez. Kalıcı arşiv otomatik oluşturulmaz. Adresler yerel ekranda görünür. Yapay zekâ ve rapor ekranları örnek veri kullanır.

## Grafiksel inceleme

İşlenen tüm paketler oturum toplamına eklenir. Anlık grafik son 60 tamamlanmış saniyeyi, toplamlar son kısmi saniyeyi de içerir. Boyutlar çerçeve uzunluğudur. Yön, yakalama başlarken yerel ağ kartlarının MAC adresleriyle eşleştirilir. Eşleşmeyen veya iki ucu da yerel trafik ayrı gösterilir. IP sıralamasında her uç kendi baytını alır. Hedef port sıralaması TCP ve UDP paketlerini sayar. Geçici kayıt silindiğinde grafikler temizlenir.

## C komutları

- --list kartları döndürür.
- --json KART_NO 50 paketlik testi çalıştırır.
- --live KART_KIMLIGI sürekli JSON modudur. İlk satır hazır mesajıdır.

- --record KART_KIMLIGI yalnızca yerel sunucu içindir. Hazır mesajından sonra her JSON satırını captured baytlık ham veri izler.

## Dağıtım için Windows derlemesi

Kur.cmd ile yerel testi bitirip servisi kapatın. Inno Setup 6 kurulu bir Windows x64 geliştirme bilgisayarında Paketle.cmd çalıştırın. Çıktı dist/AgIzleme_Setup.exe olur. Bu derleme henüz fiziksel Windows ortamında doğrulanmadı. Kurulum Npcap sürücüsünü içermez. Hedef bilgisayarda Npcap önceden kurulu olmalıdır. İmzalama ve son kullanıcı testleri ayrıca yapılmalıdır.
