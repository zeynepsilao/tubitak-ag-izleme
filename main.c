#define WPCAP
#define HAVE_REMOTE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <pcap.h>
#include <string.h>

// Paket sayaci
static unsigned long long paket_no = 0;

// Ilk paketin yakalandigi zaman
static int64_t ilk_zaman_us = 0;

// Byte sıralamasını (Big-Endian -> Little-Endian) düzelten fonksiyon
unsigned short byte_cevir(unsigned short deger)
{
    return (deger >> 8) | (deger << 8);
}

// TCP bayraklarini okunabilir sekilde yazdirir
void tcp_flags_yazdir(uint8_t flags)
{

    printf("[");

    if (flags & 0x01)
        printf("FIN ");
    if (flags & 0x02)
        printf("SYN ");
    if (flags & 0x04)
        printf("RST ");
    if (flags & 0x08)
        printf("PSH ");
    if (flags & 0x10)
        printf("ACK ");
    if (flags & 0x20)
        printf("URG ");
    if (flags & 0x40)
        printf("ECE ");
    if (flags & 0x80)
        printf("CWR ");

    if (flags == 0)
        printf("NONE");

    printf("]");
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

// 2. ARP BAŞLIĞI (28 Byte)
struct arp_header
{
    unsigned short donanim_tipi;
    unsigned short protokol_tipi;
    unsigned char mac_uzunlugu;
    unsigned char ip_uzunlugu;
    unsigned short islem_kodu; // 1 = İstek, 2 = Cevap
    unsigned char gonderen_mac[6];
    unsigned char gonderen_ip[4];
    unsigned char hedef_mac[6];
    unsigned char hedef_ip[4];
};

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

    printf("   └── [Payload (%d B)]: ", uzunluk);
    int sinir = (uzunluk > 120) ? 120 : uzunluk;

    for (int i = 0; i < sinir; i++)
    {
        if (payload[i] >= 32 && payload[i] <= 126)
        {
            printf("%c", payload[i]);
        }
        else
        {
            printf(".");
        }
    }
    if (uzunluk > 120)
        printf("...");
    printf("\n");
}

// IPv4 ve IPv6 icin ortak TCP analiz fonksiyonu
void tcp_analiz(const u_char *tcp_verisi,
                uint32_t yakalanan_uzunluk,
                uint32_t tcp_toplam_uzunluk)
{

    // Minimum TCP basligi 20 byte olmalidir
    if (yakalanan_uzunluk < 20 ||
        tcp_toplam_uzunluk < 20)
    {

        printf("[TCP] Eksik TCP basligi\n");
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

        printf("[TCP] Gecersiz TCP baslik uzunlugu\n");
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

    // TCP detaylarini yazdir
    printf(" | TCP %u -> %u %s ",
           kaynak_port, hedef_port, servis);

    tcp_flags_yazdir(tcp.flags);

    printf(" Seq=%u", seq);
    printf(" Ack=%u", ack);
    printf(" Win=%u", window);
    printf(" Len=%u", payload_uzunlugu);
    printf(" Header=%u B", tcp_baslik_uzunlugu);
    printf(" Checksum=0x%04X", checksum);
    printf(" Urgent=%u", urgent);

    if (yakalanan_uzunluk < tcp_toplam_uzunluk)
    {
        printf(" [Kismi yakalama]");
    }

    printf("\n");
}

// IPv6 adresinin tamamini yazdirir
void ipv6_adres_yazdir(const unsigned char *adres)
{

    for (int i = 0; i < 16; i += 2)
    {

        printf("%02x%02x",
               adres[i],
               adres[i + 1]);

        if (i < 14)
        {
            printf(":");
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
    if (boyut < 4 || yakalanan < 4)
    {
        printf(" | Eksik ICMP basligi\n");
        return;
    }
    unsigned tur = p[0], kod = p[1];
    printf(" | %s Type=%u Code=%u Checksum=0x%04X",
           icmp_tur(v6, tur), tur, kod, ag_u16(p + 2));
    int echo = v6 ? (tur == 128 || tur == 129) : (tur == 0 || tur == 8);
    unsigned gereken = 8;
    if (v6 && tur == 134) gereken = 16;
    if (v6 && (tur == 135 || tur == 136)) gereken = 24;
    if (v6 && tur == 137) gereken = 40;
    if (boyut < gereken || yakalanan < gereken)
    {
        printf(" | Eksik ICMP mesaji\n");
        return;
    }
    if (echo && kod == 0)
        printf(" ID=%u Seq=%u Data=%u B", ag_u16(p + 4), ag_u16(p + 6), boyut - 8u);
    else if (v6 && tur == 2 && kod == 0)
        printf(" MTU=%u", (ag_u16(p + 4) << 16) | ag_u16(p + 6));
    else if (!v6 && tur == 3 && kod == 4)
        printf(" NextHopMTU=%u", ag_u16(p + 6));
    if (yakalanan < boyut) printf(" | [Kismi yakalama]");
    printf("\n");
}

// UDP 53: sadece sabit DNS basligini oku, sorgu adlarini kaydetme.
static void dns_baslik(const u_char *p, uint32_t yakalanan, uint32_t boyut)
{
    if (boyut < 12 || yakalanan < 12)
    {
        printf(" | DNS? Eksik baslik");
        return;
    }
    unsigned f = ag_u16(p + 2);
    printf(" | DNS? %s ID=0x%04X Opcode=%u",
           (f & 0x8000u) ? "Response" : "Query",
           ag_u16(p), (f >> 11) & 15u);
    printf(" AA=%u TC=%u RD=%u RA=%u RCODE=%u",
           (f >> 10) & 1u, (f >> 9) & 1u, (f >> 8) & 1u,
           (f >> 7) & 1u, f & 15u);
    printf(" QD=%u AN=%u NS=%u AR=%u",
           ag_u16(p + 4), ag_u16(p + 6),
           ag_u16(p + 8), ag_u16(p + 10));
}

// IPv4 ve IPv6 icin ortak UDP baslik analizi.
static void udp_analiz(const u_char *veri, uint32_t yakalanan, uint32_t ip_verisi)
{
    struct udp_header udp;
    _Static_assert(sizeof udp == 8, "UDP basligi 8 bayt olmali");
    if (yakalanan < sizeof udp || ip_verisi < sizeof udp)
    {
        printf(" | [UDP] Eksik baslik\n");
        return;
    }
    memcpy(&udp, veri, sizeof udp);
    uint16_t kaynak = byte_cevir(udp.kaynak_port);
    uint16_t hedef = byte_cevir(udp.hedef_port);
    uint16_t uzunluk = byte_cevir(udp.uzunluk);
    if (uzunluk < sizeof udp || uzunluk > ip_verisi)
    {
        printf(" | [UDP] Gecersiz uzunluk: %u\n", (unsigned)uzunluk);
        return;
    }

    const char *servis = udp_servis(hedef);
    if (!servis) servis = udp_servis(kaynak);
    printf(" | UDP %u -> %u", (unsigned)kaynak, (unsigned)hedef);
    if (servis) printf(" (%s)", servis);
    printf(" | Length=%u B | Header=8 B | Payload=%u B | Checksum=0x%04X",
           (unsigned)uzunluk, (unsigned)(uzunluk - sizeof udp),
           (unsigned)byte_cevir(udp.check));
    if (kaynak == 53 || hedef == 53)
        dns_baslik(veri + sizeof udp, yakalanan - sizeof udp, uzunluk - sizeof udp);
    if (yakalanan < uzunluk) printf(" | [Kismi yakalama]");
    printf("\n");
}

void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet)
{

    (void)user;

    // Ethernet basligi icin yeterli veri var mi?
    if (pkthdr->caplen < 14)
    {
        return;
    }

    // Paket numarasi
    paket_no++;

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

    printf("[No: %llu] [Time: %.6f s] [Captured: %u B] | ",
           paket_no,
           gecen_zaman,
           pkthdr->caplen);

    struct ethernet_header *eth = (struct ethernet_header *)packet;
    unsigned short etype = byte_cevir(eth->eth_type);

    // Ortak Bilgi: Paket Boyutu ve Kaynak -> Hedef MAC Adresleri (EKSİKSİZ)
    printf("[%4d B] MAC: %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X | ",
           pkthdr->len,
           eth->kaynak_mac[0], eth->kaynak_mac[1], eth->kaynak_mac[2],
           eth->kaynak_mac[3], eth->kaynak_mac[4], eth->kaynak_mac[5],
           eth->hedef_mac[0], eth->hedef_mac[1], eth->hedef_mac[2],
           eth->hedef_mac[3], eth->hedef_mac[4], eth->hedef_mac[5]);

    // DURUM 1: ARP PAKETİ (0x0806)
    if (etype == 0x0806)
    {
        struct arp_header arp_kopya;
        if (pkthdr->caplen < 14 + sizeof arp_kopya)
        {
            printf("[ARP] Eksik baslik\n");
            return;
        }
        memcpy(&arp_kopya, packet + 14, sizeof arp_kopya);
        struct arp_header *arp = &arp_kopya;
        if (byte_cevir(arp->donanim_tipi) != 1 || byte_cevir(arp->protokol_tipi) != 0x0800 ||
            arp->mac_uzunlugu != 6 || arp->ip_uzunlugu != 4)
        {
            printf("[ARP] Desteklenmeyen adres bicimi\n");
            return;
        }
        unsigned short op = byte_cevir(arp->islem_kodu);

        if (op == 1)
        {
            printf("[ARP Istegi]  Kimde %d.%d.%d.%d var? (Soran: %d.%d.%d.%d)\n",
                   arp->hedef_ip[0], arp->hedef_ip[1], arp->hedef_ip[2], arp->hedef_ip[3],
                   arp->gonderen_ip[0], arp->gonderen_ip[1], arp->gonderen_ip[2], arp->gonderen_ip[3]);
        }
        else if (op == 2)
        {
            printf("[ARP Cevabi]  %d.%d.%d.%d su MAC adresindedir: %02X:%02X:%02X:%02X:%02X:%02X\n",
                   arp->gonderen_ip[0], arp->gonderen_ip[1], arp->gonderen_ip[2], arp->gonderen_ip[3],
                   arp->gonderen_mac[0], arp->gonderen_mac[1], arp->gonderen_mac[2],
                   arp->gonderen_mac[3], arp->gonderen_mac[4], arp->gonderen_mac[5]);
        }
        else
        {
            printf("[ARP]         Islem Kodu: %d\n", op);
        }
    }
    // DURUM 2: IPv4 PAKETI (0x0800)
    else if (etype == 0x0800)
    {

        // Ethernet + minimum IPv4 basligi kontrolu
        if (pkthdr->caplen < 34)
        {
            printf("[IPv4] Eksik paket\n");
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

            printf("[IPv4] Gecersiz IP basligi\n");
            return;
        }

        // Fragment kontrolu
        uint16_t fragment = byte_cevir(ip->frag_off);

        if ((fragment & 0x3FFF) != 0)
        {
            printf("[IPv4] Parcalanmis IP paketi\n");
            return;
        }

        // IPv4 -> TCP (6)
        if (ip->protocol == 6)
        {

            printf("[IPv4/TCP] ");

            // Kaynak IP
            printf("%u.%u.%u.%u",
                   ip->saddr[0], ip->saddr[1],
                   ip->saddr[2], ip->saddr[3]);

            printf(" -> ");

            // Hedef IP
            printf("%u.%u.%u.%u",
                   ip->daddr[0], ip->daddr[1],
                   ip->daddr[2], ip->daddr[3]);

            // IPv4 detaylari
            printf(" | TTL=%u", ip->ttl);

            printf(" | ID=%u",
                   byte_cevir(ip->id));

            printf(" | IHL=%u B", ip_len);

            printf(" | TotalLen=%u B", ip_toplam);

            printf(" | DSCP=%u", ip->tos >> 2);

            printf(" | DF=%u",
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
            printf("[IPv4/UDP] %u.%u.%u.%u -> %u.%u.%u.%u",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3]);
            printf(" | TTL=%u | ID=%u | IHL=%u B | TotalLen=%u B | DSCP=%u",
                   ip->ttl, byte_cevir(ip->id), ip_len, ip_toplam, ip->tos >> 2);
            uint32_t udp_offset = 14 + ip_len;
            udp_analiz(packet + udp_offset, pkthdr->caplen - udp_offset,
                       ip_toplam - ip_len);
        }
        // IPv4 -> ICMP (1)
        else if (ip->protocol == 1)
        {
            printf("[IPv4/ICMP] %u.%u.%u.%u -> %u.%u.%u.%u | TTL=%u",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3], ip->ttl);
            uint32_t baslangic = 14 + ip_len;
            icmp_analiz(packet + baslangic, pkthdr->caplen - baslangic,
                        ip_toplam - ip_len, 0);
        }
        // IPv4 -> IGMP (2)
        else if (ip->protocol == 2)
        {
            printf("[IPv4/IGMP]   %d.%d.%d.%d -> %d.%d.%d.%d (Multicast Grup Yonetimi)\n",
                   ip->saddr[0], ip->saddr[1], ip->saddr[2], ip->saddr[3],
                   ip->daddr[0], ip->daddr[1], ip->daddr[2], ip->daddr[3]);
        }
        // Diğer IPv4 Protokolleri
        else
        {
            printf("[IPv4/Diger]  %d.%d.%d.%d -> %d.%d.%d.%d (Protokol No: %d)\n",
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
            printf("[IPv6] Eksik paket\n");
            return;
        }

        // IPv6 basligini guvenli sekilde oku
        struct ipv6_header ip6_kopya;

        memcpy(&ip6_kopya, packet + 14, 40);

        struct ipv6_header *ip6 = &ip6_kopya;

        // IP surum kontrolu
        if ((packet[14] >> 4) != 6)
        {
            printf("[IPv6] Gecersiz IP surumu\n");
            return;
        }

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

                printf("[IPv6] Eksik ek baslik\n");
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

                printf("[IPv6] Gecersiz ek baslik\n");
                return;
            }

            next_header = packet[offset];

            offset += ek_baslik_uzunlugu;
            kalan -= ek_baslik_uzunlugu;
        }

        // IPv6 fragment kontrolu
        if (next_header == 44)
        {
            printf("[IPv6] Parcalanmis paket\n");
            return;
        }

        // IPv6 -> TCP (6)
        if (next_header == 6)
        {

            printf("[IPv6/TCP] ");

            // Kaynak IPv6 adresi
            ipv6_adres_yazdir(ip6->saddr);

            printf(" -> ");

            // Hedef IPv6 adresi
            ipv6_adres_yazdir(ip6->daddr);

            // IPv6 detaylari
            printf(" | HopLimit=%u",
                   ip6->hop_limit);

            printf(" | PayloadLen=%u B",
                   ipv6_payload);

            printf(" | NextHeader=%u",
                   next_header);

            // Flow Label
            uint32_t flow_label =
                byte_cevir32(ip6->ver_tc_fl) & 0x000FFFFF;

            printf(" | FlowLabel=%u",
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
            printf("[IPv6/UDP] ");
            ipv6_adres_yazdir(ip6->saddr);
            printf(" -> ");
            ipv6_adres_yazdir(ip6->daddr);
            printf(" | HopLimit=%u | PayloadLen=%u B | NextHeader=%u | FlowLabel=%u",
                   ip6->hop_limit, ipv6_payload, next_header,
                   byte_cevir32(ip6->ver_tc_fl) & 0x000FFFFFu);
            udp_analiz(packet + offset, pkthdr->caplen - offset, kalan);
        }
        else if (next_header == 58)
        {
            printf("[IPv6/ICMPv6] ");
            ipv6_adres_yazdir(ip6->saddr);
            printf(" -> ");
            ipv6_adres_yazdir(ip6->daddr);
            printf(" | HopLimit=%u", ip6->hop_limit);
            icmp_analiz(packet + offset, pkthdr->caplen - offset, kalan, 1);
        }
        else
        {
            printf("[IPv6/Diger]  %02x%02x:..:%02x%02x -> %02x%02x:..:%02x%02x (Next Header: %d)\n",
                   ip6->saddr[0], ip6->saddr[1], ip6->saddr[14], ip6->saddr[15],
                   ip6->daddr[0], ip6->daddr[1], ip6->daddr[14], ip6->daddr[15], ip6->next_header);
        }
    }
    // DURUM 4: DİĞER KATMAN-2 ETHERNET PAKETLERİ
    else
    {
        printf("[Katman-2]    Ham Ethernet Paketi (EtherType: 0x%04X)\n", etype);
    }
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

    if (argc > 1)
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
        printf("Gecersiz secim.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    for (device = alldevs, i = 0; i < secim - 1; device = device->next, i++)
        ;

    printf("\nDinlenen cihaz: %s\n", device->description);

    handle = pcap_open_live(device->name, 65536, 1, 1000, errbuf);
    if (handle == NULL)
    {
        fprintf(stderr, "Cihaz acilamadi: %s\n", errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    }

    pcap_freealldevs(alldevs);

    printf("Tum ag trafigi ve icerikler dinleniyor... (Durdurmak icin Ctrl+C)\n\n");
    pcap_loop(handle, 50, packet_handler, NULL);

    pcap_close(handle);
    return 0;
}
