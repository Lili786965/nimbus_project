"""
Блочный шифр Nimbus: блок 64 бита, 5 раундов, 10 подключей по 64 бита.

Раунд (i = 0..4):   y = k[i] * g(k[5+i] XOR x)  mod 2^64
  g  - реверс 64 бит (бит n <-> бит 63-n),
  k[0..4] - нечётные множители, k[5..9] - ключи для XOR.
Расшифрование:      x = g(k[i]^-1 * y mod 2^64) XOR k[5+i]  (раунды в обратном порядке)

Используются только стандартные средства Python.

ВАЖНО: порядок байтов при разборе ключа и блока в описании, по которому написан код,
не оговорён. Он вынесен в параметры key_order / block_order; правильные значения
подбираются по официальным тестовым векторам (см. tests/find_convention.py).
"""

MASK64 = (1 << 64) - 1
ROUNDS = 5

# Фиксированные подключи для E() в процедуре расширения ключа:
# шестнадцатеричная запись дробной части числа pi.
PI_SUBKEYS = [
    0x243F6A8885A308D3, 0x13198A2E03707345, 0xA4093822299F31D1,
    0x082EFA98EC4E6C89, 0x452821E638D01377, 0xBE5466CF34E90C6C,
    0xC0AC29B7C97C50DD, 0x3F84D5B5B5470917, 0x9216D5D98979FB1B,
    0xD1310BA698DFB5AC,
]

# Таблица реверса бит внутри байта: ускоряет g() (bytes.translate работает на C-скорости)
_REV_BYTE = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def g(x: int) -> int:
    """Реверс 64 бит: бит n меняется местами с битом 63-n."""
    return int.from_bytes(x.to_bytes(8, "big").translate(_REV_BYTE)[::-1], "big")


def _enc(x: int, k) -> int:
    for i in range(ROUNDS):
        x = (k[i] * g(k[5 + i] ^ x)) & MASK64
    return x


def _dec(y: int, k_inv, k) -> int:
    for i in range(ROUNDS):
        j = ROUNDS - 1 - i
        y = g((k_inv[j] * y) & MASK64) ^ k[5 + j]
    return y


# Подключи для E() фиксированы, поэтому множители PI_SUBKEYS[0..4] нужно сделать нечётными
# один раз так же, как это делается для обычного ключа.
_PI_K = list(PI_SUBKEYS)
for _j in range(5):
    _PI_K[_j] |= 1


def _E(x: int) -> int:
    """E(): шифрование Nimbus на наборе фиксированных подключей (цифры pi)."""
    return _enc(x, _PI_K)


def expand_key(key: bytes, key_order: str = "big"):
    """Развёртка ключа: ключ (кратен 64 бит, 64..576 бит) -> подключи k[0..9]."""
    if len(key) % 8 or not 8 <= len(key) <= 72:
        raise ValueError("длина ключа должна быть кратна 8 байтам (от 8 до 72)")
    k = [0] * 10
    for p in range(0, len(key), 8):
        Ki = int.from_bytes(key[p:p + 8], key_order)
        x = Ki ^ _E(Ki)
        for j in range(10):
            x = _E(x)
            k[j] = x ^ _E(x ^ k[j])
    for j in range(5):          # множители обязаны быть нечётными
        k[j] |= 1
    return k


class Nimbus:
    BLOCK_SIZE = 8

    def __init__(self, key: bytes, key_order: str = "big", block_order: str = "big"):
        self.k = expand_key(key, key_order)
        # обратные элементы по модулю 2^64 существуют, т.к. k[0..4] нечётные
        self.k_inv = [pow(self.k[j], -1, 1 << 64) for j in range(5)]
        self.block_order = block_order

    def encrypt_block(self, block: bytes) -> bytes:
        x = int.from_bytes(block, self.block_order)
        return _enc(x, self.k).to_bytes(8, self.block_order)

    def decrypt_block(self, block: bytes) -> bytes:
        y = int.from_bytes(block, self.block_order)
        return _dec(y, self.k_inv, self.k).to_bytes(8, self.block_order)
