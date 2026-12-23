"""
Лавинный эффект: изменяем 1 бит и считаем, сколько бит шифртекста изменилось.
Запуск:  python -m experiments.avalanche
"""
import random, statistics
from nimbus_tool.cipher import Nimbus
from nimbus_tool.hashing import dm_hash

random.seed(2026)
rb = lambda n: bytes(random.getrandbits(8) for _ in range(n))
diff = lambda a, b: sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def flip(data: bytes, bit: int) -> bytes:
    d = bytearray(data); d[bit // 8] ^= 1 << (7 - bit % 8); return bytes(d)


def main():
    # 1) Наглядный пример: фиксированные ключ и текст, переворот одного бита
    key, pt = bytes.fromhex("000102030405060708090A0B0C0D0E0F"), bytes.fromhex("0123456789ABCDEF")
    c0 = Nimbus(key).encrypt_block(pt)
    print("Пример (K=000102..0F, PT=0123456789ABCDEF, CT=%s)" % c0.hex().upper())
    print(f"{'Что меняем':26}{'CT после':20}{'Изм. бит':>9}{'%':>8}")
    for b in (0, 7, 31, 32, 63):
        c = Nimbus(key).encrypt_block(flip(pt, b)); n = diff(c0, c)
        print(f"{'бит ' + str(b) + ' текста':26}{c.hex().upper():20}{n:>9}{100*n/64:>7.1f}%")
    for b in (0, 7, 63, 64, 127):
        c = Nimbus(flip(key, b)).encrypt_block(pt); n = diff(c0, c)
        print(f"{'бит ' + str(b) + ' ключа':26}{c.hex().upper():20}{n:>9}{100*n/64:>7.1f}%")

    # 2) Статистика по случайным данным
    N = 300
    pt_res = []
    for _ in range(N):
        k, p = rb(16), rb(8); ci = Nimbus(k); c0 = ci.encrypt_block(p)
        for b in range(64):
            pt_res.append(diff(c0, ci.encrypt_block(flip(p, b))))
    key_res = []
    for _ in range(N // 3):
        k, p = rb(16), rb(8); c0 = Nimbus(k).encrypt_block(p)
        for b in range(128):
            key_res.append(diff(c0, Nimbus(flip(k, b)).encrypt_block(p)))
    h_res = []
    for _ in range(100):
        m = rb(32); h0 = dm_hash(m)
        for b in range(0, 256, 8):
            h_res.append(diff(h0, dm_hash(flip(m, b))))
    print(f"\nСтатистика (случайные данные): изменение 1 бита")
    print(f"{'Что меняем':22}{'Опытов':>8}{'Среднее, бит':>14}{'%':>8}{'Мин':>6}{'Макс':>6}{'σ':>7}")
    for name, res, size in (("бит текста (64)", pt_res, 64), ("бит ключа (128)", key_res, 64),
                            ("бит сообщения -> хеш", h_res, 64)):
        m = statistics.mean(res)
        print(f"{name:22}{len(res):>8}{m:>14.2f}{100*m/size:>7.2f}%{min(res):>6}{max(res):>6}{statistics.pstdev(res):>7.2f}")


if __name__ == "__main__":
    main()
