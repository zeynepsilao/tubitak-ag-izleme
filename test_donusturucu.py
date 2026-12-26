"""Sentetik örneklerle çevrimdışı test. İsteğe bağlı olarak gerçek ML kodunu da sınar."""
import csv
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from donusturucu import BASLIK, csv_yaz, csv_bloklari, bilgi


def ornek():
    log, pcap = io.BytesIO(), io.BytesIO()
    pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65536, 1))
    def ekle(no, prot, icerik=b"", ters=False, **alan):
        src, dst = "192.0.2.1", "192.0.2.2"
        if ters:
            src, dst = dst, src
        tcp = prot == "TCP"
        veri = b""
        if tcp or prot == "UDP":
            veri = struct.pack("!HH", alan["sport"], alan["dport"])
            if tcp:
                veri += bytes(8)+bytes([80,alan["tcp_flags"]])+bytes(6)
            else:
                veri += struct.pack("!HH",len(icerik)+8,0)
        ip = struct.pack("!BBHHHBBH4s4s",69,0,20+len(veri)+len(icerik),0,0,64,
                         6 if tcp else 17,0,bytes(4),bytes(4))
        ham = bytes(12)+b"\x08\x00"+ip+veri+icerik
        n = len(ham)
        log.write(json.dumps(dict(no=no,time=(no-1)/10,epoch=100+(no-1)/10,
                  length=n,captured=n,protocol=prot,src=src,dst=dst,**alan)).encode()+b"\n")
        pcap.write(struct.pack("<IIII",100,(no-1)*100000,n,n)+ham)
    ekle(1,"TCP",sport=50000,dport=80,tcp_flags=2)
    ekle(2,"TCP",ters=True,sport=80,dport=50000,tcp_flags=18)
    ekle(3,"TCP",b"GET /test?token=SECRET HTTP/1.1\r\nCookie: SECRET\r\n",sport=50000,dport=80,tcp_flags=24)
    ekle(4,"TCP",b"HTTP/1.1 404 Not Found\r\n",ters=True,sport=80,dport=50000,tcp_flags=24)
    ekle(5,"UDP",struct.pack("!6H",123,256,1,0,0,0)+b"\x03www\x07example\x04test\0\0\1\0\1",sport=50010,dport=53)
    log.seek(0)
    pcap.seek(0)
    return log, pcap


class Donusum(unittest.TestCase):
    def test_csv(self):
        metin = b"".join(csv_bloklari(*ornek())).decode()
        self.assertNotIn("SECRET", metin)
        satir = list(csv.reader(io.StringIO(metin)))
        self.assertEqual(tuple(satir[0]), BASLIK)
        self.assertEqual(len(satir),6)
        self.assertEqual([r[4] for r in satir[1:]], ["TCP","TCP","HTTP","HTTP","DNS"])
        self.assertIn("[SYN, ACK]",satir[2][-1])
        self.assertIn("www.example.test",satir[-1][-1])

    def test_eksik(self):
        log, pcap = ornek()
        pcap.truncate(32)
        with self.assertRaises(ValueError):
            list(csv_bloklari(log,pcap))
        self.assertEqual(bilgi(dict(protocol="UDP",sport=12,dport=53),b"")[0],"UDP")

    def test_diger(self):
        self.assertEqual(bilgi(dict(protocol="ICMPv6",type=128,code=0),b"")[1],"Echo (ping) request")
        p = dict(protocol="ARP",src="192.0.2.1",dst="192.0.2.2",info="[ARP] Request Opcode=1 HTYPE=1")
        self.assertEqual(bilgi(p,b"")[1],"Who has 192.0.2.2? Tell 192.0.2.1")

    @unittest.skipUnless(os.getenv("HAT_KLASORU"), "ML deposu isteğe bağlı")
    def test_gercek_hat(self):
        import importlib.util
        yol = Path(os.environ["HAT_KLASORU"]) / "anomaly_pipeline.py"
        spec = importlib.util.spec_from_file_location("anomaly_pipeline",yol)
        hat = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hat)
        with tempfile.TemporaryDirectory() as klasor:
            csv_yolu = Path(klasor)/"deneme.csv"
            csv_yaz(*ornek(), csv_yolu)
            paketler = hat.assign_sessions(hat.load_capture(csv_yolu,"mixed:deneme"),15)
            f = hat.add_rule_alerts(paketler,hat.engineer_session_features(paketler))
            self.assertEqual(f[hat.FEATURE_COLUMNS].shape,(2,35))
            self.assertFalse(f[hat.FEATURE_COLUMNS].isna().any().any())
            self.assertEqual(f["service_port"].max(),80)
            self.assertEqual(f["syn_ack_ratio"].max(),1)
            self.assertEqual(f["http_error_ratio"].max(),0.5)
            self.assertEqual(f["max_dns_name_length"].max(),len("www.example.test"))


if __name__ == "__main__":
    unittest.main()
