"""
Подбор порядка байтов по официальным векторам.

В описании шифра не сказано, как 16-байтный ключ и 8-байтный блок переводятся в 64-битные
числа (big/little endian). Скрипт перебирает 4 варианта и показывает, какой из них
даёт ВСЕ официальные шифртексты. Найденные значения нужно прописать в nimbus_tool/cipher.py
(значения по умолчанию в __init__ класса Nimbus) и в вызовах Nimbus(...).

Запуск:  python -m tests.find_convention
"""
from itertools import product
from nimbus_tool.cipher import Nimbus
from tests.official_vectors import OFFICIAL_VECTORS


def main():
    if not OFFICIAL_VECTORS:
        print("Список OFFICIAL_VECTORS пуст: вставьте векторы из спецификации в tests/official_vectors.py")
        return
    found = False
    for ko, bo in product(("big", "little"), repeat=2):
        ok = all(
            Nimbus(bytes.fromhex(k), ko, bo).encrypt_block(bytes.fromhex(p)).hex().upper() == c.upper()
            for k, p, c in OFFICIAL_VECTORS)
        print(f"key_order={ko:6} block_order={bo:6} -> {'СОВПАЛО' if ok else 'нет'}")
        found |= ok
    if not found:
        print("\nНи один вариант не совпал: значит отличается ещё что-то (индексация подключей "
              "или развёртка ключа). Сверьте cipher.py с псевдокодом спецификации.")


if __name__ == "__main__":
    main()
