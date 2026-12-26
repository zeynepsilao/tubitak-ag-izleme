#define WPCAP
#define HAVE_REMOTE

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <pcap.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static int kayit;

// Paket sayaci
static unsigned long long paket_no = 0;

// Ilk paketin yakalandigi zaman
static int64_t ilk_zaman_us = 0;

// Byte sıralamasını (Big-Endian -> Little-Endian) düzelten fonksiyon
unsigned short byte_cevir(unsigned short deger)
{
    return (deger >> 8) | (deger << 8);
}

// --json: her paket tek satir. Normal calistirmada eski terminal ciktisi korunur.
static int json_modu;
static char bilgi[2048];
static size_t kullanilan;
static const char *json_protokol;

static void log_yaz(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    if (!json_modu)
        vprintf(fmt, args);
    else
    {
        size_t kalan = sizeof bilgi - kullanilan;
        int n = vsnprintf(bilgi + kullanilan, kalan, fmt, args);
        if (n > 0) kullanilan += (size_t)n < kalan ? (size_t)n : kalan - 1;
    }
    va_end(args);
}

static void json_metin(const char *s)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p)
    {
        if (*p == '"' || *p == '\\') putchar('\\');
        if (*p < 32) printf("\\u%04x", (unsigned)*p);
        else putchar(*p);
    }
    putchar('"');
}

static void json_adres(const char *alan, const u_char *p, unsigned boyut)
{
    if (!json_modu) return;
    printf(",\"%s\":\"", alan);
    if (boyut == 4)
        printf("%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    else if (boyut == 6)
        printf("%02X:%02X:%02X:%02X:%02X:%02X", p[0],p[1],p[2],p[3],p[4],p[5]);
    else
        for (unsigned i = 0; i < 16; i += 2)
            printf("%s%02x%02x", i ? ":" : "", p[i], p[i+1]);
    putchar('"');
}

void tcp_flags_yazdir(uint8_t flags)
{

    log_yaz("[");

    if (flags & 0x01)
        log_yaz("FIN ");
    if (flags & 0x02)
        log_yaz("SYN ");
    if (flags & 0x04)
        log_yaz("RST ");
    if (flags & 0x08)
        log_yaz("PSH ");
    if (flags & 0x10)
        log_yaz("ACK ");
    if (flags & 0x20)
        log_yaz("URG ");
    if (flags & 0x40)
        log_yaz("ECE ");
    if (flags & 0x80)
        log_yaz("CWR ");

    if (flags == 0)
        log_yaz("NONE");

    log_yaz("]");
}

// 32 bitlik sayilarin byte sirasini cevirir
uint32_t byte_cevir32(uint32_t deger)
{
    return ((deger & 0x000000FFu) << 24) |
           ((deger & 0x0000FF00u) << 8) |
           ((deger & 0x00FF0000u) >> 8) |
           ((deger & 0xFF000000u) >> 24);
}

// 1. ETHERNET BAŞLIĞI (14 Byte)
struct ethernet_header
{
    unsigned char hedef_mac[6];
    unsigned char kaynak_mac[6];
    unsigned short eth_type;
};

// 2. ARP alanlari arp_analiz icinde bayt bazinda okunur.

// 3. IPv4 BAŞLIĞI
struct ip_header
{
    unsigned char ihl_version;
    unsigned char tos;
    unsigned short tot_len;
    unsigned short id;
    unsigned short frag_off;
    unsigned char ttl;
    unsigned char protocol; // 6=TCP, 17=UDP, 1=ICMP, 2=IGMP
    unsigned short check;
    unsigned char saddr[4];
    unsigned char daddr[4];
};

// 4. IPv6 BAŞLIĞI (40 Byte)
struct ipv6_header
{
    unsigned int ver_tc_fl;
    unsigned short payload_len;
    unsigned char next_header; // 6=TCP, 17=UDP, 58=ICMPv6
    unsigned char hop_limit;
    unsigned char saddr[16];
    unsigned char daddr[16];
};

// 5. TCP BASLIGI (Minimum 20 Byte)
struct tcp_header
{
    uint16_t kaynak_port;
    uint16_t hedef_port;
    uint32_t seq_no;
    uint32_t ack_no;
    uint8_t data_offset;
    uint8_t flags;
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_pointer;
};
;

// 6. UDP BAŞLIĞI (Sabit 8 Byte)
struct udp_header
{
    uint16_t kaynak_port;
    uint16_t hedef_port;
    uint16_t uzunluk;
    uint16_t check;
};

// Yaygın portların servis isimleri
const char *servis_adi_bul(unsigned short port)
{
    switch (port)
    {
    case 53:
        return "(DNS)";
    case 80:
        return "(HTTP)";
    case 443:
        return "(HTTPS)";
    case 67:
    case 68:
        return "(DHCP)";
    case 123:
        return "(NTP)";
    case 1900:
        return "(SSDP)";
    case 5353:
        return "(mDNS)";
    default:
        return "";
    }
}

// PAYLOAD (VERİ YÜKÜ) YAZDIRMA FONKSİYONU
void payload_yazdir(const u_char *payload, int uzunluk)
{
    if (uzunluk <= 0)
        return; // İçinde veri yoksa alt satır açma

    log_yaz("   └── [Payload (%d B)]: ", uzunluk);
    int sinir = (uzunluk > 120) ? 120 : uzunluk;

    for (int i = 0; i < sinir; i++)
    {
        if (payload[i] >= 32 && payload[i] <= 126)
        {
            log_yaz("%c", payload[i]);
        }
        else
        {
            log_yaz(".");
        }
    }
    if (uzunluk > 120)
        log_yaz("...");
    log_yaz("\n");
}

// IPv4 ve IPv6 icin ortak TCP analiz fonksiyonu
void tcp_analiz(const u_char *tcp_verisi,
                uint32_t yakalanan_uzunluk,
                uint32_t tcp_toplam_uzunluk)
{

    json_protokol = "TCP";
    // Minimum TCP basligi 20 byte olmalidir
    if (yakalanan_uzunluk < 20 ||
        tcp_toplam_uzunluk < 20)
    {

        log_yaz("[TCP] Eksik TCP basligi\n");
        return;
    }

    // TCP basligini guvenli sekilde kopyala
    struct tcp_header tcp;

    memcpy(&tcp, tcp_verisi, 20);

    // Kaynak ve hedef portlar
    uint16_t kaynak_port = byte_cevir(tcp.kaynak_port);
    uint16_t hedef_port = byte_cevir(tcp.hedef_port);

    // Sequence ve Acknowledgment numaralari
    uint32_t seq = byte_cevir32(tcp.seq_no);
    uint32_t ack = byte_cevir32(tcp.ack_no);

    // TCP baslik uzunlugu
    uint32_t tcp_baslik_uzunlugu =
        ((tcp.data_offset >> 4) & 0x0F) * 4;

    // Baslik uzunlugu kontrolu
    if (tcp_baslik_uzunlugu < 20 ||
        tcp_baslik_uzunlugu > yakalanan_uzunluk ||
        tcp_baslik_uzunlugu > tcp_toplam_uzunluk)
    {

        log_yaz("[TCP] Gecersiz TCP baslik uzunlugu\n");
        return;
    }

    // Diger TCP alanlari
    uint16_t window = byte_cevir(tcp.window_size);
    uint16_t checksum = byte_cevir(tcp.checksum);
    uint16_t urgent = byte_cevir(tcp.urgent_pointer);

    // TCP veri uzunlugu
    uint32_t payload_uzunlugu =
        tcp_toplam_uzunluk - tcp_baslik_uzunlugu;

    // Port numarasina gore tahmini servis
    const char *servis = servis_adi_bul(hedef_port);

    if (servis[0] == '\0')
    {
        servis = servis_adi_bul(kaynak_port);
    }

    if (json_modu)
        printf(",\"sport\":%u,\"dport\":%u,\"seq\":%u,\"ack\":%u,\"win\":%u,\"tcp_flags\":%u,\"tcp_len\":%u",
               kaynak_port, hedef_port, seq, ack, window, tcp.flags, payload_uzunlugu);
    // TCP detaylarini yazdir
    log_yaz(" | TCP %u -> %u %s ",
           kaynak_port, hedef_port, servis);

    tcp_flags_yazdir(tcp.flags);

    log_yaz(" Seq=%u", seq);
    log_yaz(" Ack=%u", ack);
    log_yaz(" Win=%u", window);
    log_yaz(" Len=%u", payload_uzunlugu);
    log_yaz(" Header=%u B", tcp_baslik_uzunlugu);
    log_yaz(" Checksum=0x%04X", checksum);
    log_yaz(" Urgent=%u", urgent);

    if (yakalanan_uzunluk < tcp_toplam_uzunluk)
    {
        log_yaz(" [Kismi yakalama]");
    }

    log_yaz("\n");
}

// IPv6 adresinin tamamini yazdirir
void ipv6_adres_yazdir(const unsigned char *adres)
{

    for (int i = 0; i < 16; i += 2)
    {

        log_yaz("%02x%02x",
               adres[i],
               adres[i + 1]);

        if (i < 14)
        {
            log_yaz(":");
        }
    }
}

// Port numarasi tek basina uygulama protokolunu dogrulamaz.
static const char *udp_servis(uint16_t port)
{
    switch (port)
    {
    case 53: return "DNS?";
    case 67:
    case 68: return "DHCP?";
    case 123: return "NTP?";
    case 443: return "QUIC?";
    case 1900: return "SSDP?";
    case 5353: return "mDNS?";
    case 5355: return "LLMNR?";
    default: return NULL;
    }
}

// Ag bayt sirasinda 16 bitlik alan oku.
static unsigned ag_u16(const u_char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static const char *icmp_tur(int v6, unsigned tur)
{
    if (v6)
    {
        switch (tur)
        {
        case 1: return "Destination Unreachable";
        case 2: return "Packet Too Big";
        case 3: return "Time Exceeded";
        case 4: return "Parameter Problem";
        case 128: return "Echo Request";
        case 129: return "Echo Reply";
        case 133: return "Router Solicitation";
        case 134: return "Router Advertisement";
        case 135: return "Neighbor Solicitation";
        case 136: return "Neighbor Advertisement";
        case 137: return "Redirect";
        default: return "Other";
        }
    }
    switch (tur)
    {
    case 0: return "Echo Reply";
    case 3: return "Destination Unreachable";
    case 5: return "Redirect";
    case 8: return "Echo Request";
    case 11: return "Time Exceeded";
    case 12: return "Parameter Problem";
    default: return "Other";
    }
}

static void icmp_analiz(const u_char *p, uint32_t yakalanan, uint32_t boyut, int v6)
{
    json_protokol = v6 ? "ICMPv6" : "ICMP";
    if (boyut < 4 || yakalanan < 4)
    {
        log_yaz(" | Eksik ICMP basligi\n");
        return;
    }
    unsigned tur = p[0], kod = p[1];
    if (json_modu) printf(",\"type\":%u,\"code\":%u", tur, kod);
    log_yaz(" | %s Type=%u Code=%u Checksum=0x%04X",
           icmp_tur(v6, tur), tur, kod, ag_u16(p + 2));
    int echo = v6 ? (tur == 128 || tur == 129) : (tur == 0 || tur == 8);
    unsigned gereken = 8;
    if (v6 && tur == 134) gereken = 16;
    if (v6 && (tur == 135 || tur == 136)) gereken = 24;
    if (v6 && tur == 137) gereken = 40;
    if (boyut < gereken || yakalanan < gereken)
    {
        log_yaz(" | Eksik ICMP mesaji\n");
        return;
    }
    if (echo && kod == 0)
        log_yaz(" ID=%u Seq=%u Data=%u B", ag_u16(p + 4), ag_u16(p + 6), boyut - 8u);
    else if (v6 && tur == 2 && kod == 0)
        log_yaz(" MTU=%u", (ag_u16(p + 4) << 16) | ag_u16(p + 6));
    else if (!v6 && tur == 3 && kod == 4)
        log_yaz(" NextHopMTU=%u", ag_u16(p + 6));
    if (yakalanan < boyut) log_yaz(" | [Kismi yakalama]");
    log_yaz("\n");
}

// UDP 53: sadece sabit DNS basligini oku, sorgu adlarini kaydetme.
static void dns_baslik(const u_char *p, uint32_t yakalanan, uint32_t boyut)
{
    if (boyut < 12 || yakalanan < 12)
    {
        log_yaz(" | DNS? Eksik baslik");
        return;
    }
    unsigned f = ag_u16(p + 2);
    if (json_modu)
        printf(",\"dns_id\":%u,\"dns_response\":%u,\"rcode\":%u,\"questions\":%u,\"answers\":%u",
               ag_u16(p), f >> 15, f & 15u, ag_u16(p + 4), ag_u16(p + 6));
    log_yaz(" | DNS? %s ID=0x%04X Opcode=%u",
           (f & 0x8000u) ? "Response" : "Query",
           ag_u16(p), (f >> 11) & 15u);
    log_yaz(" AA=%u TC=%u RD=%u RA=%u RCODE=%u",
           (f >> 10) & 1u, (f >> 9) & 1u, (f >> 8) & 1u,
           (f >> 7) & 1u, f & 15u);
    log_yaz(" QD=%u AN=%u NS=%u AR=%u",
           ag_u16(p + 4), ag_u16(p + 6),
           ag_u16(p + 8), ag_u16(p + 10));
}

// IPv4 ve IPv6 icin ortak UDP baslik analizi.
static void udp_analiz(const u_char *veri, uint32_t yakalanan, uint32_t ip_verisi)
{
    json_protokol = "UDP";
    struct udp_header udp;
    _Static_assert(sizeof udp == 8, "UDP basligi 8 bayt olmali");
    if (yakalanan < sizeof udp || ip_verisi < sizeof udp)
    {
        log_yaz(" | [UDP] Eksik baslik\n");
        return;
    }
    memcpy(&udp, veri, sizeof udp);
    uint16_t kaynak = byte_cevir(udp.kaynak_port);
    uint16_t hedef = byte_cevir(udp.hedef_port);
    uint16_t uzunluk = byte_cevir(udp.uzunluk);
    if (uzunluk < sizeof udp || uzunluk > ip_verisi)
    {
        log_yaz(" | [UDP] Gecersiz uzunluk: %u\n", (unsigned)uzunluk);
        return;
    }

    if (json_modu)
        printf(",\"sport\":%u,\"dport\":%u,\"udp_length\":%u", kaynak, hedef, uzunluk);
    const char *servis = udp_servis(hedef);
    if (!servis) servis = udp_servis(kaynak);
    log_yaz(" | UDP %u -> %u", (unsigned)kaynak, (unsigned)hedef);
    if (servis) log_yaz(" (%s)", servis);
    log_yaz(" | Length=%u B | Header=8 B | Payload=%u B | Checksum=0x%04X",
           (unsigned)uzunluk, (unsigned)(uzunluk - sizeof udp),
           (unsigned)byte_cevir(udp.check));
    if (kaynak == 53 || hedef == 53)
        dns_baslik(veri + sizeof udp, yakalanan - sizeof udp, uzunluk - sizeof udp);
    if (yakalanan < uzunluk) log_yaz(" | [Kismi yakalama]");
    log_yaz("\n");
}

static void arp_adres(const char *etiket, const u_char *mac, const u_char *ip)
{
    log_yaz(" | %s IP=%u.%u.%u.%u MAC=%02X:%02X:%02X:%02X:%02X:%02X",
           etiket, ip[0], ip[1], ip[2], ip[3],
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void arp_analiz(const u_char *p, uint32_t n)
{
    if (n < 8)
    {
        log_yaz("[ARP] Eksik baslik (%u/8 B)\n", n);
        return;
    }

    unsigned donanim = ag_u16(p), protokol = ag_u16(p + 2);
    unsigned hlen = p[4], plen = p[5], op = ag_u16(p + 6);
    const char *tur = op == 1 ? "Request" : op == 2 ? "Reply" : "Other";
    log_yaz("[ARP] %s Opcode=%u HTYPE=%u PTYPE=0x%04X HLEN=%u PLEN=%u",
           tur, op, donanim, protokol, hlen, plen);
    if (donanim != 1 || protokol != 0x0800 || hlen != 6 || plen != 4)
    {
        log_yaz(" | Desteklenmeyen adres bicimi\n");
        return;
    }
    if (n < 28)
    {
        log_yaz(" | Eksik adresler (%u/28 B)\n", n);
        return;
    }

    // Ethernet/IPv4 ARP: SHA, SPA, THA, TPA. Ethernet hedefi THA ile ayni olmayabilir.
    json_adres("src", p + 14, 4);
    json_adres("dst", p + 24, 4);
    json_adres("sender_mac", p + 8, 6);
    json_adres("target_mac", p + 18, 6);
    arp_adres("Sender", p + 8, p + 14);
    arp_adres("Target", p + 18, p + 24);
    log_yaz("\n");
}

void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet)
{

    (void)user;

    paket_no++;
    // Ethernet basligi icin yeterli veri var mi?
    if (pkthdr->caplen < 14)
    {
        log_yaz("Eksik Ethernet basligi\n");
        return;
    }

    // Mikrosaniye cinsinden yakalama zamani
    int64_t simdiki_zaman_us =
        (int64_t)pkthdr->ts.tv_sec * 1000000LL +
        pkthdr->ts.tv_usec;

    // Ilk paketin zamanini kaydet
    if (paket_no == 1)
    {
        ilk_zaman_us = simdiki_zaman_us;
    }

    // Wireshark benzeri relatif zaman
    double gecen_zaman =
        (simdiki_zaman_us - ilk_zaman_us) / 1000000.0;

    if (json_modu) printf(",\"time\":%.6f", gecen_zaman);
    log_yaz("[No: %llu] [Time: %.6f s] [Captured: %u B] | ",
           paket_no,
           gecen_zaman,
           pkthdr->caplen);

    struct ethernet_header *eth = (struct ethernet_header *)packet;
    unsigned short etype = byte_cevir(eth->eth_type);

    // Ortak Bilgi: Paket Boyutu ve Kaynak -> Hedef MAC Adresleri (EKSİKSİZ)
    log_yaz("[%4d B] MAC: %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X | ",
           pkthdr->len,
           eth->kaynak_mac[0], eth->kaynak_mac[1], eth->kaynak_mac[2],
           eth->kaynak_mac[3], eth->kaynak_mac[4], eth->kaynak_mac[5],
           eth->hedef_mac[0], eth->hedef_mac[1], eth->hedef_mac[2],
           eth->hedef_mac[3], eth->hedef_mac[4], eth->hedef_mac[5]);

    // DURUM 1: ARP PAKETİ (0x0806)
    if (etype == 0x0806)
    {
        json_protokol = "ARP";
        arp_analiz(packet + 14, pkthdr->caplen - 14);
    }
    // DURUM 2: IPv4 PAKETI (0x0800)
    else if (etype == 0x0800)
    {

        // Ethernet + minimum IPv4 basligi kontrolu
        if (pkthdr->caplen < 34)
        {
            log_yaz("[IPv4] Eksik paket\n");
            return;
        }

        // IPv4 basligini guvenli sekilde oku
        struct ip_header ip_kopya;

        memcpy(&ip_kopya, packet + 14, 20);

        struct ip_header *ip = &ip_kopya;

        // IPv4 baslik uzunlugu
        uint32_t ip_len = (ip->ihl_version & 0x0F) * 4;

        // IPv4 toplam paket uzunlugu
        uint32_t ip_toplam = byte_cevir(ip->tot_len);

        // IPv4 baslik kontrolleri
        if ((ip->ihl_version >> 4) != 4 ||
            ip_len < 20 ||
            ip_toplam < ip_len ||
            pkthdr->caplen < 14 + ip_len)
        {

            log_yaz("[IPv4] Gecersiz IP basligi\n");
            return;
        }

        json_protokol = "IPv4";
        json_adres("src", ip->saddr, 4);
        json_adres("dst", ip->daddr, 4);
        if (json_modu) printf(",\"ip\":4,\"ttl\":%u", ip->ttl);
        // Fragment kontrolu
        uint16_t fragment = byte_cevir(ip->frag_off);

        if ((fragment & 0x3FFF) != 0)
        {
            log_yaz("[IPv4] Parcalanmis IP paketi\n");
            return;
        }

        // IPv4 -> TCP (6)
        if (ip->protocol == 6)
        {

            log_yaz("[IPv4/TCP] ");

            // Kaynak IP
            log_yaz("%u.%u.%u.%u",
                   ip->saddr[0], ip->saddr[1],
                   ip->saddr[2], ip->saddr[3]);

            log_yaz(" -> ");

            // Hedef IP
            log_yaz("%u.%u.%u.%u",
                   ip->daddr[0], ip->daddr[1],
                   ip->daddr[2], ip->daddr[3]);

            // IPv4 detaylari
            log_yaz(" | TTL=%u", ip->ttl);

            log_yaz(" | ID=%u",
                   byte_cevir(ip->id));

            log_yaz(" | IHL=%u B", ip_len);

            log_yaz(" | TotalLen=%u B", ip_toplam);

            log_yaz(" | DSCP=%u", ip->tos >> 2);

            log_yaz(" | DF=%u",
                   (fragment & 0x4000) != 0);

            // TCP baslangic noktasi
            uint32_t tcp_offset = 14 + ip_len;

            // Gercekte yakalanan TCP uzunlugu
            uint32_t yakalanan =
                pkthdr->caplen - tcp_offset;

            // IP basligina gore TCP uzunlugu
            uint32_t tcp_toplam =
                ip_toplam - ip_len;

            // Ortak TCP analiz fonksiyonumuz
            tcp_analiz(
                packet + tcp_offset,
                yakalanan,
                tcp_toplam);
        }
        // IPv4 -> UDP (17)
        else if (ip->protocol == 17)
        {
            log_yaz("[IPv4/UDP] %u.%u.%u.%u -> %u.%u.%u.%u",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3]);
            log_yaz(" | TTL=%u | ID=%u | IHL=%u B | TotalLen=%u B | DSCP=%u",
                   ip->ttl, byte_cevir(ip->id), ip_len, ip_toplam, ip->tos >> 2);
            uint32_t udp_offset = 14 + ip_len;
            udp_analiz(packet + udp_offset, pkthdr->caplen - udp_offset,
                       ip_toplam - ip_len);
        }
        // IPv4 -> ICMP (1)
        else if (ip->protocol == 1)
        {
            log_yaz("[IPv4/ICMP] %u.%u.%u.%u -> %u.%u.%u.%u | TTL=%u",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3], ip->ttl);
            uint32_t baslangic = 14 + ip_len;
            icmp_analiz(packet + baslangic, pkthdr->caplen - baslangic,
                        ip_toplam - ip_len, 0);
        }
        // IPv4 -> IGMP (2)
        else if (ip->protocol == 2)
        {
            json_protokol = "IGMP";
            log_yaz("[IPv4/IGMP]   %d.%d.%d.%d -> %d.%d.%d.%d (Multicast Grup Yonetimi)\n",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3]);
        }
        // Diğer IPv4 Protokolleri
        else
        {
            log_yaz("[IPv4/Diger]  %d.%d.%d.%d -> %d.%d.%d.%d (Protokol No: %d)\n",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3], ip->protocol);
        }
    }
    // DURUM 3: IPv6 PAKETİ (0x86DD)
    // DURUM 3: IPv6 PAKETI (0x86DD)
    else if (etype == 0x86DD)
    {

        // Ethernet + IPv6 basligi kontrolu
        if (pkthdr->caplen < 54)
        {
            log_yaz("[IPv6] Eksik paket\n");
            return;
        }

        // IPv6 basligini guvenli sekilde oku
        struct ipv6_header ip6_kopya;

        memcpy(&ip6_kopya, packet + 14, 40);

        struct ipv6_header *ip6 = &ip6_kopya;

        // IP surum kontrolu
        if ((packet[14] >> 4) != 6)
        {
            log_yaz("[IPv6] Gecersiz IP surumu\n");
            return;
        }

        json_protokol = "IPv6";
        json_adres("src", ip6->saddr, 16);
        json_adres("dst", ip6->daddr, 16);
        if (json_modu) printf(",\"ip\":6,\"hop_limit\":%u", ip6->hop_limit);
        // IPv6 veri uzunlugu
        uint32_t ipv6_payload =
            byte_cevir(ip6->payload_len);

        // Alt protokol bilgisi
        uint8_t next_header = ip6->next_header;

        // Ethernet 14 + IPv6 40
        uint32_t offset = 54;

        uint32_t kalan = ipv6_payload;

        // IPv6 ek basliklarini kontrol et
        while (next_header == 0 ||
               next_header == 43 ||
               next_header == 60 ||
               next_header == 51)
        {

            if (kalan < 2 ||
                pkthdr->caplen - offset < 2)
            {

                log_yaz("[IPv6] Eksik ek baslik\n");
                return;
            }

            uint32_t ek_baslik_uzunlugu;

            // Authentication Header
            if (next_header == 51)
            {
                ek_baslik_uzunlugu =
                    (packet[offset + 1] + 2) * 4;
            }
            else
            {
                ek_baslik_uzunlugu =
                    (packet[offset + 1] + 1) * 8;
            }

            if (ek_baslik_uzunlugu > kalan ||
                ek_baslik_uzunlugu >
                    pkthdr->caplen - offset)
            {

                log_yaz("[IPv6] Gecersiz ek baslik\n");
                return;
            }

            next_header = packet[offset];

            offset += ek_baslik_uzunlugu;
            kalan -= ek_baslik_uzunlugu;
        }

        // IPv6 fragment kontrolu
        if (next_header == 44)
        {
            log_yaz("[IPv6] Parcalanmis paket\n");
            return;
        }

        // IPv6 -> TCP (6)
        if (next_header == 6)
        {

            log_yaz("[IPv6/TCP] ");

            // Kaynak IPv6 adresi
            ipv6_adres_yazdir(ip6->saddr);

            log_yaz(" -> ");

            // Hedef IPv6 adresi
            ipv6_adres_yazdir(ip6->daddr);

            // IPv6 detaylari
            log_yaz(" | HopLimit=%u",
                   ip6->hop_limit);

            log_yaz(" | PayloadLen=%u B",
                   ipv6_payload);

            log_yaz(" | NextHeader=%u",
                   next_header);

            // Flow Label
            uint32_t flow_label =
                byte_cevir32(ip6->ver_tc_fl) & 0x000FFFFF;

            log_yaz(" | FlowLabel=%u",
                   flow_label);

            // Gercekte yakalanan TCP uzunlugu
            uint32_t yakalanan =
                pkthdr->caplen - offset;

            // Ortak TCP analiz fonksiyonumuz
            tcp_analiz(
                packet + offset,
                yakalanan,
                kalan);
        }
        else if (next_header == 17)
        {
            log_yaz("[IPv6/UDP] ");
            ipv6_adres_yazdir(ip6->saddr);
            log_yaz(" -> ");
            ipv6_adres_yazdir(ip6->daddr);
            log_yaz(" | HopLimit=%u | PayloadLen=%u B | NextHeader=%u | FlowLabel=%u",
                   ip6->hop_limit, ipv6_payload, next_header,
                   byte_cevir32(ip6->ver_tc_fl) & 0x000FFFFFu);
            udp_analiz(packet + offset, pkthdr->caplen - offset, kalan);
        }
        else if (next_header == 58)
        {
            log_yaz("[IPv6/ICMPv6] ");
            ipv6_adres_yazdir(ip6->saddr);
            log_yaz(" -> ");
            ipv6_adres_yazdir(ip6->daddr);
            log_yaz(" | HopLimit=%u", ip6->hop_limit);
            icmp_analiz(packet + offset, pkthdr->caplen - offset, kalan, 1);
        }
        else
        {
            log_yaz("[IPv6/Diger]  %02x%02x:..:%02x%02x -> %02x%02x:..:%02x%02x (Next Header: %d)\n",
                   ip6->saddr[0], ip6->saddr[1], ip6->saddr[14], ip6->saddr[15],
                   ip6->daddr[0], ip6->daddr[1], ip6->daddr[14], ip6->daddr[15], ip6->next_header);
        }
    }
    // DURUM 4: DİĞER KATMAN-2 ETHERNET PAKETLERİ
    else
    {
        log_yaz("[Katman-2]    Ham Ethernet Paketi (EtherType: 0x%04X)\n", etype);
    }
}

static void paket_ciktisi(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
    if (!json_modu)
    {
        packet_handler(user, h, p);
        return;
    }
    kullanilan = 0;
    bilgi[0] = '\0';
    json_protokol = "Ethernet";
    printf("{\"no\":%llu,\"epoch\":%lld.%06ld,\"length\":%u,\"captured\":%u",
           paket_no + 1, (long long)h->ts.tv_sec, (long)h->ts.tv_usec,
           (unsigned)h->len, (unsigned)h->caplen);
    if (h->caplen >= 14)
    {
        json_adres("src_mac", p + 6, 6);
        json_adres("dst_mac", p, 6);
    }
    packet_handler(user, h, p);
    printf(",\"protocol\":");
    json_metin(json_protokol);
    printf(",\"info\":");
    bilgi[strcspn(bilgi, "\r\n")] = '\0';
    json_metin(bilgi);
    puts("}");
    // Local binary pipe: each JSON line is followed by exactly caplen bytes.
    if (kayit && fwrite(p, 1, h->caplen, stdout) != h->caplen) exit(1);
}

int main(int argc, char *argv[])
{
    setbuf(stdout, NULL);

    pcap_if_t *alldevs, *device;
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0, secim = 0;

    if (pcap_findalldevs(&alldevs, errbuf) == -1)
    {
        fprintf(stderr, "Cihaz bulma hatasi: %s\n", errbuf);
        return 1;
    }

    // Web panelinde liste sirasi degisse bile ayni Npcap kimligini kullan.
    if (argc == 2 && strcmp(argv[1], "--list") == 0)
    {
        putchar('[');
        for (device = alldevs; device; device = device->next)
        {
            if (i++) putchar(',');
            printf("{\"id\":");
            json_metin(device->name);
            printf(",\"label\":");
            json_metin(device->description ? device->description : device->name);
            putchar('}');
        }
        puts("]");
        pcap_freealldevs(alldevs);
        return 0;
    }
    kayit = argc == 3 && strcmp(argv[1], "--record") == 0;
#ifdef _WIN32
    if (kayit && _setmode(_fileno(stdout), _O_BINARY) == -1) return 1;
#endif
    int canli = kayit || (argc == 3 && strcmp(argv[1], "--live") == 0);
    if (canli)
    {
        json_modu = 1;
        for (device = alldevs; device; device = device->next)
        {
            ++i;
            if (strcmp(device->name, argv[2]) == 0)
            {
                secim = i;
                break;
            }
        }
    }
    else if (argc > 1 && strcmp(argv[1], "--json") == 0)
    {
        json_modu = 1;
        if (argc != 3)
        {
            fprintf(stderr, "Kullanim: ag_dinleyici_test.exe --json KART_NO\n");
            pcap_freealldevs(alldevs);
            return 1;
        }
        secim = atoi(argv[2]);
    }
    else if (argc > 1)
    {
        // Eğer program 'ag_dinleyici.exe 5' gibi bir sayıyla açıldıysa direkt onu seç
        secim = atoi(argv[1]);
    }
    else
    {
        // Parametre verilmediyse senin orijinal listeleme menünü göster
        printf("Aglardaki cihazlar:\n");
        for (device = alldevs; device != NULL; device = device->next)
        {
            printf("%d. %s", ++i, device->name);
            if (device->description)
                printf(" (%s)\n", device->description);
            else
                printf(" (Aciklama yok)\n");
        }

        if (i == 0)
        {
            printf("Hicbir arayuz bulunamadi!\n");
            return 1;
        }

        printf("\nDinlemek istediginiz cihazin numarasini girin (1-%d): ", i);
        scanf("%d", &secim);
    }

    // Ekran listesi atlandığında i (toplam cihaz sayısı) sıfır kalmasın diye arka planda say
    for (device = alldevs, i = 0; device != NULL; device = device->next, i++)
        ;

    if (secim < 1 || secim > i)
    {
        fprintf(stderr, "Gecersiz secim.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    for (device = alldevs, i = 0; i < secim - 1; device = device->next, i++)
        ;

    fprintf(stderr, "\nDinlenen cihaz: %s\n", device->description ? device->description : device->name);

    handle = pcap_open_live(device->name, 65536, canli ? 0 : 1, canli ? 200 : 1000, errbuf);
    if (handle == NULL)
    {
        fprintf(stderr, "Cihaz acilamadi: %s\n", errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    }

    pcap_freealldevs(alldevs);

    if (pcap_datalink(handle) != DLT_EN10MB)
    {
        fprintf(stderr, "Bu kart Ethernet cercevesi sunmuyor. Baska bir kart secin.\n");
        pcap_close(handle);
        return 1;
    }
    if (canli) puts("{\"ready\":true}");
    else fprintf(stderr, "Paket basliklari dinleniyor (50 paket veya Ctrl+C)\n\n");
    int sonuc = pcap_loop(handle, canli ? -1 : 50, paket_ciktisi, NULL);
    if (sonuc == -1) fprintf(stderr, "%s\n", pcap_geterr(handle));

    pcap_close(handle);
    return sonuc == -1 ? 1 : 0;
}
