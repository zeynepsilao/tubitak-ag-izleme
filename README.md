# TÜBİTAK • Ağ izleme

Yerel geliştirme sürümü. Windows x64 üzerinde Python 3.11–3.13, Node.js 24, GCC (MinGW x64), Npcap ve Npcap SDK gerekir. SDK için varsayılan konum C:\Npcap-SDK. Gerekirse NPCAP_SDK ortam değişkeniyle değiştirilebilir.

1. İlk derleme ve kod güncellemeleri için Kur.cmd çalıştırın. Python ortamını oluşturur, bağımlılıkları yükler, C programını ve React arayüzünü derler.
2. Normal açılışlarda Baslat.cmd çalıştırın. Yerel servis http://127.0.0.1:8100 adresinde başlar ve tarayıcı açılır. Npcap yolu yalnızca alt işlemin ortamına eklenir.
3. Demoyu aç ile panele girin. Bu ekran gerçek kimlik doğrulaması yapmaz. Gerçek parola girmeyin.
4. Ağ Paketleri Analizi ekranında yetkili olduğunuz Ethernet veya Wi-Fi kartını seçin. Başlat ile yerel yakalamayı başlatın. Satıra tıklayarak ayrıntıyı görüntüleyin.
5. Görünümü dondur yalnızca tabloyu sabitler. Durdur, sekmeden ayrılmak veya bağlantıyı kapatmak yakalamayı sonlandırır. Servisi kapatmak için terminalde Ctrl+C kullanın.

Ekranda son 500 satır saklanır. 250 ms içinde en fazla 200 yeni satır gösterilir. Sayaç motorun işlediği paketleri sayar. Ağ kartının kaçırdığı paketleri ölçmez. Bu görünüm arşiv değildir. Adresler yerel ekranda görünür. Diğer analiz, rapor ve grafik ekranları örnek veri kullanır.

## C komutları

- --list kartları döndürür.
- --json KART_NO 50 paketlik testi çalıştırır.
- --live KART_KIMLIGI web sunucusunun sürekli yakalama modudur. İlk satır hazır mesajıdır.

## Dağıtım için Windows derlemesi

Kur.cmd ile yerel testi bitirip servisi kapatın. Inno Setup 6 kurulu bir Windows x64 geliştirme bilgisayarında Paketle.cmd çalıştırın. Çıktı dist/AgIzleme_Setup.exe olur. Bu derleme henüz fiziksel Windows ortamında doğrulanmadı. Kurulum Npcap sürücüsünü içermez. Hedef bilgisayarda Npcap önceden kurulu olmalıdır. İmzalama ve son kullanıcı testleri ayrıca yapılmalıdır.
