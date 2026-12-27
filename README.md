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

## Analiz CSV’si ve ekip devri

1. Kur.cmd ile güncelleyin. Yakalamayı durdurup Ağ Paketleri Analizi bölümünde **Analiz CSV’si kaydet** seçin. Aynı oturumun dosyalarını sırayla indirin. Dönüşüm için önceden JSONL veya PCAP indirmek gerekmez.
2. UTF-8 CSV başlığı `No.,Time,Source,Destination,Protocol,Length,Info`. Time ilk paketten itibaren saniye, Length çerçevenin tel üzerindeki boyutudur. Her tam kayıt bir satır üretir. Tablo filtresi ve 500 satır sınırı uygulanmaz. Ağda kaçan paketler geri getirilemez.
3. DNS ve HTTP çözümlemesi için aynı kaydın PCAP ve JSONL verileri birlikte okunur. TCP bayrakları, portlar, ARP ve ICMP ifadeleri bankloganomaly ayrıştırıcısına göre düzenlenir. İlk standart UDP/53 DNS sorusu ve tek paketteki açık HTTP/1.x başlangıç satırı desteklenir. HTTP sorgu parametreleri ve başlıkları eklenmez. Şifreli içerik, akış birleştirme, DNS sıkıştırılmış soru adları ve tüm Wireshark protokolleri kapsam dışıdır. Doğrulanamayan uygulama katmanları taşıma protokolünde kalır.
4. Çıktı adres, alan adı ve yol içerebilir. Gerçek kayıtları GitHub'a veya harici bir modele göndermeyin. Testlerde sentetik verileri kullanın.

Eski kayıtları dönüştürmek için (isteğe bağlı, uygulamanın kendi PCAP biçimi, yeni bir hedef dosya adı):

```powershell
.\.venv\Scripts\python.exe donusturucu.py ag-abc.jsonl ag-abc.csv --pcap ag-abc.pcap
```

PCAP verilmezse yalnızca JSONL alanları kullanılır. DNS ve HTTP ayrımı yapılamaz. Backend içinde aynı dönüşüm için `csv_yaz(log, pcap, hedef, adet)` kullanılır. Log ve PCAP başa alınmış ikili dosyalar olmalı. Her analiz için benzersiz bir dosya adı kullanın.

### Makine öğrenmesi ekibi için kabul testi

Bu reponun kökünde, bankloganomaly bağımlılıkları kurulu Python ortamında çalıştırın. HAT_KLASORU yalnızca güvendiğiniz yerel kaynak koduna işaret etmelidir.

```powershell
$env:HAT_KLASORU = (Resolve-Path ..\bankloganomaly).Path
python -m unittest -v test_donusturucu
```

Dört testin de geçmesi beklenir. Yol verilmezse gerçek hat testi atlanır. Testte eğitilmiş model, API anahtarı veya ağ bağlantısı gerekmez. Sentetik 5 paket, 2 oturum ve 35 özellik kontrol edilir. Üretilen CSV'nin oturum ve özellik çıkarmaya uygunluğu, model doğruluğunu kanıtlamaz.

Sonraki aşamada ag-tehdit-llm servisi kendi ortamında HAT_KLASORU ve MODEL_PAKETI ayarlarıyla çalıştırılacak. Sentetik testte LLM_BACKEND=sahte seçin. Servisin okuyabildiği IZINLI_KLASOR altındaki benzersiz CSV yolunu POST /kayitlar gövdesinde paketler_csv olarak verin. Yeni yakalama için başka kaydın tahmin dosyasını kullanmayın. Bu sürüm servise otomatik istek göndermez.

## Analiz servisi bağlantı testi

Panel çalışırken ikinci bir PowerShell terminalini proje kökünde açın. ag-tehdit-llm bilgisayarda yoksa bir kez `git clone https://github.com/canozduzen/ag-tehdit-llm.git ..\ag-tehdit-llm` ile yan klasöre alın. Ardından `.\AnalizTest.cmd` çalıştırın. Başlatıcı Python 3.13 kullanır. Gerekirse `venv\analiz313` ortamını oluşturur ve bağlantı testi için eksik paketleri kurar. Ortamı elle etkinleştirmek gerekmez. Panelin .venv ortamı ayrı kalır. Test sunucusu sadece 127.0.0.1:8200 adresinde, sahte modda çalışır. Ctrl+C ile kapatılır.

Yapay Zeka ile Filtreleme bölümündeki Bağlantıyı kontrol et düğmesi, panelin /api/analiz/saglik adresinden diğer servisin /saglik yanıtını sorgular. Bağlı ifadesi yalnızca servis erişimini gösterir. CSV gönderimi, model puanlaması ve LLM çağrısı yapılmaz. Filtre tablosu hâlâ demodur.
