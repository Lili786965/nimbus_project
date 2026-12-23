"""Режим CBC и дополнение PKCS#7 для 64-битного блока шифра."""
import os

BS = 8


def pkcs7_pad(data: bytes, bs: int = BS) -> bytes:
    n = bs - len(data) % bs          # от 1 до bs байт, всегда добавляется
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, bs: int = BS) -> bytes:
    if not data or len(data) % bs:
        raise ValueError("некорректная длина данных")
    n = data[-1]
    if not 1 <= n <= bs or data[-n:] != bytes([n]) * n:
        raise ValueError("некорректное дополнение PKCS#7")
    return data[:-n]


def new_iv() -> bytes:
    """Случайный вектор инициализации (os.urandom - стандартная библиотека)."""
    return os.urandom(BS)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(cipher, iv: bytes, data: bytes) -> bytes:
    data = pkcs7_pad(data)
    prev, out = iv, []
    for i in range(0, len(data), BS):
        prev = cipher.encrypt_block(_xor(data[i:i + BS], prev))
        out.append(prev)
    return b"".join(out)


def cbc_decrypt(cipher, iv: bytes, data: bytes) -> bytes:
    if len(data) % BS or not data:
        raise ValueError("длина шифртекста не кратна размеру блока")
    prev, out = iv, []
    for i in range(0, len(data), BS):
        block = data[i:i + BS]
        out.append(_xor(cipher.decrypt_block(block), prev))
        prev = block
    return pkcs7_unpad(b"".join(out))
