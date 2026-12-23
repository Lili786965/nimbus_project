"""
Хеш-функция по схеме Дэвиса - Мейера на базе Nimbus и HMAC на её основе.

  H_i = E_{m_i}(H_{i-1}) XOR H_{i-1}

Блок сообщения m_i равен размеру ключа шифра (16 байт = 128 бит),
состояние H - размеру блока шифра (8 байт = 64 бита).
Дополнение: Merkle-Damgard strengthening (0x80, нули, длина сообщения в битах, 8 байт).
"""
import secrets
from .cipher import Nimbus

MSG_BLOCK = 16                       # размер ключа Nimbus (128 бит)
HASH_SIZE = 8                        # размер блока Nimbus (64 бита)
# Фиксированный начальный вектор H0: дробная часть числа e (число "без подвоха")
H0 = bytes.fromhex("B7E151628AED2A6A")


def _pad(data: bytes) -> bytes:
    bitlen = (len(data) * 8) & ((1 << 64) - 1)
    padded = data + b"\x80"
    padded += b"\x00" * ((8 - len(padded)) % MSG_BLOCK)   # длина = 8 (mod 16)
    return padded + bitlen.to_bytes(8, "big")


def dm_hash(data: bytes) -> bytes:
    h = H0
    padded = _pad(data)
    for i in range(0, len(padded), MSG_BLOCK):
        m = padded[i:i + MSG_BLOCK]                 # сообщение играет роль КЛЮЧА
        e = Nimbus(m).encrypt_block(h)
        h = bytes(a ^ b for a, b in zip(e, h))
    return h


def hmac_dm(key: bytes, msg: bytes) -> bytes:
    """HMAC(K, m) = H((K^opad) || H((K^ipad) || m)), размер блока B = 16 байт."""
    if len(key) > MSG_BLOCK:
        key = dm_hash(key)
    key = key.ljust(MSG_BLOCK, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return dm_hash(opad + dm_hash(ipad + msg))


def tags_equal(a: bytes, b: bytes) -> bool:
    return secrets.compare_digest(a, b)
