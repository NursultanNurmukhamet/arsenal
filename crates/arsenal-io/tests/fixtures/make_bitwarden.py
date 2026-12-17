"""Независимо (openssl + стандартная библиотека Python) собирает экспорты Bitwarden, защищённые паролем.

Запуск в контейнере arsenal-dev: python3 crates/arsenal-io/tests/fixtures/make_bitwarden.py
Данные вымышленные. Пароль файла: correct horse.
"""

import base64
import hashlib
import hmac
import json
import pathlib
import subprocess

HERE = pathlib.Path(__file__).parent
PASSWORD = "correct horse"
ITEMS = {
    "encrypted": False,
    "folders": [{"id": "f1", "name": "Work/Servers"}],
    "items": [
        {
            "id": "i1", "folderId": "f1", "type": 1, "name": "Почта", "notes": "заметка", "favorite": True,
            "fields": [
                {"name": "pin", "value": "0000", "type": 1},
                {"name": "dept", "value": "ops", "type": 0},
            ],
            "login": {
                "username": "ivan", "password": "p@ss=1", "totp": "JBSWY3DPEHPK3PXP",
                "uris": [{"match": None, "uri": "https://mail.example.com"}, {"match": None, "uri": "https://b.example.com"}],
            },
            "deletedDate": None,
        },
        {"id": "i2", "type": 2, "name": "Secret note", "notes": "text", "secureNote": {"type": 0}},
        {"id": "i3", "type": 1, "name": "deleted", "login": {}, "deletedDate": "2024-01-01T00:00:00Z"},
    ],
}


def expand(prk: bytes, info: bytes) -> bytes:
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def encrypt(data: bytes, enc: bytes, mac: bytes, iv: bytes) -> str:
    ct = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-K", enc.hex(), "-iv", iv.hex()],
        input=data, capture_output=True, check=True,
    ).stdout
    tag = hmac.new(mac, iv + ct, hashlib.sha256).digest()
    return "2." + "|".join(base64.b64encode(x).decode() for x in (iv, ct, tag))


def argon2(password: bytes, salt: bytes, iterations: int, memory_kib: int, lanes: int) -> bytes:
    out = subprocess.run(
        ["openssl", "kdf", "-keylen", "32", "-binary", "-kdfopt", f"hexpass:{password.hex()}",
         "-kdfopt", f"hexsalt:{salt.hex()}", "-kdfopt", f"iter:{iterations}", "-kdfopt", f"memcost:{memory_kib}",
         "-kdfopt", f"lanes:{lanes}", "ARGON2ID"],
        capture_output=True, check=True,
    )
    return out.stdout


def write(name: str, head: dict, master: bytes) -> None:
    enc, mac = expand(master, b"enc"), expand(master, b"mac")
    doc = {
        "encrypted": True, "passwordProtected": True, **head,
        "encKeyValidation_DO_NOT_EDIT": encrypt(b"2f9a0f0e-6a8c-4b35-9a53-2f3b7f1f0c11", enc, mac, bytes(range(16))),
        "data": encrypt(json.dumps(ITEMS, ensure_ascii=False).encode(), enc, mac, bytes(range(16, 32))),
    }
    (HERE / name).write_text(json.dumps(doc, indent=1))


salt = base64.b64encode(bytes(range(16))).decode()
write(
    "bitwarden_pbkdf2.json",
    {"salt": salt, "kdfType": 0, "kdfIterations": 5000},
    hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt.encode(), 5000),
)
write(
    "bitwarden_argon2id.json",
    {"salt": salt, "kdfType": 1, "kdfIterations": 2, "kdfMemory": 16, "kdfParallelism": 4},
    argon2(PASSWORD.encode(), hashlib.sha256(salt.encode()).digest(), 2, 16 * 1024, 4),
)
