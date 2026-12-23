"""
Шифрование файлов: CBC + PKCS#7 + HMAC (Encrypt-then-MAC).

Формат контейнера:   MAGIC(4) | IV(8) | шифртекст | TAG(8)
TAG = HMAC(mac_key, MAGIC || IV || шифртекст)  - считается ПОСЛЕ шифрования.
Из мастер-ключа (16 байт) получаем два независимых ключа: для шифра и для MAC.
"""
import os
from .cipher import Nimbus
from .modes import cbc_encrypt, cbc_decrypt, new_iv
from .hashing import dm_hash, hmac_dm, tags_equal

MAGIC = b"NMB1"
TAG_SIZE = 8


class IntegrityError(Exception):
    """Шифртекст повреждён или изменён, либо указан неверный ключ."""


def keygen() -> bytes:
    return os.urandom(16)


def derive_keys(master: bytes):
    if len(master) != 16:
        raise ValueError("мастер-ключ должен быть 128 бит (16 байт)")
    enc = dm_hash(b"enc1" + master) + dm_hash(b"enc2" + master)
    mac = dm_hash(b"mac1" + master) + dm_hash(b"mac2" + master)
    return enc, mac


def encrypt_bytes(master: bytes, plaintext: bytes) -> bytes:
    enc_key, mac_key = derive_keys(master)
    iv = new_iv()
    ct = cbc_encrypt(Nimbus(enc_key), iv, plaintext)
    body = MAGIC + iv + ct
    return body + hmac_dm(mac_key, body)


def decrypt_bytes(master: bytes, blob: bytes) -> bytes:
    enc_key, mac_key = derive_keys(master)
    if len(blob) < len(MAGIC) + 8 + 8 + TAG_SIZE or blob[:4] != MAGIC:
        raise IntegrityError("неверный формат файла")
    body, tag = blob[:-TAG_SIZE], blob[-TAG_SIZE:]
    # 1) сначала проверяем MAC, 2) только потом расшифровываем
    if not tags_equal(hmac_dm(mac_key, body), tag):
        raise IntegrityError("контроль целостности не пройден: данные изменены или ключ неверен")
    iv, ct = body[4:12], body[12:]
    return cbc_decrypt(Nimbus(enc_key), iv, ct)


def encrypt_file(master: bytes, src: str, dst: str) -> None:
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(encrypt_bytes(master, data))


def decrypt_file(master: bytes, src: str, dst: str) -> None:
    with open(src, "rb") as f:
        blob = f.read()
    plain = decrypt_bytes(master, blob)           # при ошибке файл dst не создаётся
    with open(dst, "wb") as f:
        f.write(plain)
