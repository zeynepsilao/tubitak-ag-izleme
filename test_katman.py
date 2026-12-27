import unittest
from katman import Katman, tls


class KatmanTest(unittest.TestCase):
    def setUp(self):
        self.k = Katman()
        self.p = dict(src="a", dst="b", sport=50100, dport=443, time=0)

    def test_kisa(self):
        b = b"\x40" + bytes(30)
        self.assertIsNone(self.k.quic(self.p, b))
        self.assertIsNone(self.k.quic(self.p, b))
        self.assertEqual(self.k.quic(self.p, b)[0], "QUIC?")
        self.p["time"] = 61
        self.assertIsNone(self.k.quic(self.p, b))

    def test_uzun(self):
        for surum, ad in [(1, "v1"), (0x6b3343cf, "v2")]:
            b = b"\xe0" + surum.to_bytes(4, "big") + bytes(40)
            self.assertIn(ad, self.k.quic(self.p, b)[0])
            self.assertIsNone(self.k.quic(self.p, b[:5] + b"\x15" + b[6:]))
            for i in range(1, 21):
                self.assertIsNone(self.k.quic(self.p, b[:i]))

    def test_port_yetmez(self):
        for _ in range(5):
            self.assertIsNone(self.k.quic(self.p, bytes(30)))
        self.assertIsNone(self.k.quic(self.p, b"\xc0" + bytes(49)))
        self.assertIsNone(tls(b"GET / HTTP/1.1"))
        self.assertIsNone(tls(b"\x17\x03\x03\xff\xff"))
        self.assertEqual(tls(b"\x17\x03\x03\x00\x20")[0], "TLS?")

    def test_ipv6(self):
        ham = bytearray(80)
        ham[12:15] = bytes.fromhex("86dd60")
        ham[18:21] = bytes.fromhex("001a06")
        ham[54:58] = bytes.fromhex("c3b401bb")
        ham[66] = 0x50
        ham[74:] = bytes.fromhex("170303000101")
        p = dict(self.p, protocol="TCP")
        self.k.incele(p, ham)
        self.assertEqual((p["protocol"], p["katman"]), ("TCP", "TLS?"))
        p = dict(self.p, protocol="TCP")
        self.k.incele(p, ham[:-1])
        self.assertNotIn("katman", p)
