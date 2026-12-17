"""Собирает базы KeePass 1 (.kdb) и KDBX 3.1, которые сам Arsenal не пишет. Пароль: demo. Данные вымышленные.

Запуск в контейнере arsenal-dev: python3 crates/arsenal-io/tests/fixtures/make_keepass.py
"""

import gzip
import hashlib
import pathlib
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = pathlib.Path(__file__).parent
sha = lambda *x: hashlib.sha256(b"".join(x)).digest()


def transform(key: bytes, seed: bytes, rounds: int) -> bytes:
    enc = Cipher(algorithms.AES(seed), modes.ECB()).encryptor()
    for _ in range(rounds):
        key = enc.update(key)
    return sha(key)


def cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
    pad = 16 - len(data) % 16
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data + bytes([pad]) * pad) + enc.finalize()


seed, iv, tseed = bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 64))


def field(kind: int, data: bytes) -> bytes:
    return struct.pack("<HI", kind, len(data)) + data


def text(kind: int, s: str) -> bytes:
    return field(kind, s.encode() + b"\0")


body = b""
for gid, name, level in [(1, "Internet", 0), (2, "Почта", 1)]:
    body += field(1, struct.pack("<I", gid)) + text(2, name) + field(8, struct.pack("<H", level)) + field(0xFFFF, b"")
body += (
    field(1, bytes(16)) + field(2, struct.pack("<I", 2)) + text(4, "mail") + text(5, "https://mail.example.com")
    + text(6, "ivan") + text(7, "kdb-secret") + text(8, "note") + field(0xFFFF, b"")
)
key = sha(seed, transform(sha(b"demo"), tseed, 100))
head = struct.pack("<IIII", 0x9AA2D903, 0xB54BFB65, 3, 0x00030002) + seed + iv
head += struct.pack("<II", 2, 1) + sha(body) + tseed + struct.pack("<I", 100)
(HERE / "sample.kdb").write_bytes(head + cbc(key, iv, body))

XML = """<?xml version="1.0" encoding="utf-8"?>
<KeePassFile><Meta><Generator>test</Generator></Meta><Root><Group>
<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name>
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>
<String><Key>Title</Key><Value>router</Value></String>
<String><Key>UserName</Key><Value>admin</Value></String>
<String><Key>Password</Key><Value>kdbx3-secret</Value></String>
</Entry></Group></Root></KeePassFile>""".encode()
mseed, start = bytes(range(64, 96)), bytes(range(96, 128))


def header(kind: int, data: bytes) -> bytes:
    return struct.pack("<BH", kind, len(data)) + data


outer = struct.pack("<III", 0x9AA2D903, 0xB54BFB67, 0x00030001)
outer += header(2, bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")) + header(3, struct.pack("<I", 1))
outer += header(4, mseed) + header(5, tseed) + header(6, struct.pack("<Q", 100)) + header(7, iv)
outer += header(8, bytes(32)) + header(9, start) + header(10, struct.pack("<I", 2)) + header(0, b"\r\n\r\n")
data = gzip.compress(XML, mtime=0)
plain = start + struct.pack("<I", 0) + sha(data) + struct.pack("<I", len(data)) + data
plain += struct.pack("<I", 1) + bytes(32) + struct.pack("<I", 0)
key = sha(mseed, transform(sha(sha(b"demo")), tseed, 100))
(HERE / "sample_kdbx3.bin").write_bytes(outer + cbc(key, iv, plain))
