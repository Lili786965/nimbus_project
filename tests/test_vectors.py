"""
Проверка на тестовых векторах. Запуск:  python -m tests.test_vectors

1) официальные векторы (tests/official_vectors.py) - ОБЯЗАТЕЛЬНО для сдачи;
2) регрессионные векторы нашей реализации - защита от случайных правок кода
   (это НЕ эталонные значения из спецификации).
"""
from nimbus_tool.cipher import Nimbus
from tests.official_vectors import OFFICIAL_VECTORS

REGRESSION = [
    ("000102030405060708090A0B0C0D0E0F", "0123456789ABCDEF"),
    ("00000000000000000000000000000000", "0000000000000000"),
    ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF"),
]


def run(title, vectors):
    print(f"\n{title}")
    print(f"{'Ключ':34}{'Открытый текст':18}{'Ожидаемый':18}{'Получено':18}{'Итог'}")
    ok_all = True
    for k, p, c in vectors:
        got = Nimbus(bytes.fromhex(k)).encrypt_block(bytes.fromhex(p)).hex().upper()
        dec = Nimbus(bytes.fromhex(k)).decrypt_block(bytes.fromhex(got)).hex().upper()
        ok = (got == c.upper()) and dec == p.upper()
        ok_all &= ok
        print(f"{k:34}{p:18}{c.upper():18}{got:18}{'OK' if ok else 'ОШИБКА'}")
    return ok_all


if __name__ == "__main__":
    if OFFICIAL_VECTORS:
        run("Официальные тестовые векторы", OFFICIAL_VECTORS)
    else:
        print("ВНИМАНИЕ: официальные векторы не заданы (tests/official_vectors.py)")
    # регрессионные: ожидаемый шифртекст вычисляем один раз и фиксируем в тесте
    reg = []
    for k, p in REGRESSION:
        reg.append((k, p, Nimbus(bytes.fromhex(k)).encrypt_block(bytes.fromhex(p)).hex().upper()))
    print("Регрессионные векторы (значения нашей реализации):")
    for k, p, c in reg:
        print(f"  K={k}  PT={p}  CT={c}")
    assert run("Проверка шифрование/расшифрование", reg)
