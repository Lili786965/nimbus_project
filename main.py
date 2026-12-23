"""Консольная программа: python main.py <команда> ...

  keygen                                  - создать случайный ключ 128 бит (hex)
  encrypt -k KEYHEX -i in.bin -o out.nmb  - зашифровать файл
  decrypt -k KEYHEX -i out.nmb -o in2.bin - расшифровать с проверкой целостности
  hash    -i file                         - хеш Дэвиса-Мейера (64 бита)
"""
import argparse, sys
from nimbus_tool.filecrypt import keygen, encrypt_file, decrypt_file, IntegrityError
from nimbus_tool.hashing import dm_hash


def main():
    ap = argparse.ArgumentParser(description="Nimbus: шифрование файлов + Davies-Meyer + HMAC")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name)
        p.add_argument("-k", "--key", required=True, help="ключ: 32 hex-символа (128 бит)")
        p.add_argument("-i", "--input", required=True)
        p.add_argument("-o", "--output", required=True)
    p = sub.add_parser("hash"); p.add_argument("-i", "--input", required=True)
    a = ap.parse_args()

    if a.cmd == "keygen":
        print(keygen().hex())
    elif a.cmd == "hash":
        print(dm_hash(open(a.input, "rb").read()).hex())
    else:
        key = bytes.fromhex(a.key)
        try:
            (encrypt_file if a.cmd == "encrypt" else decrypt_file)(key, a.input, a.output)
            print("Готово:", a.output)
        except IntegrityError as e:
            print("ПРЕДУПРЕЖДЕНИЕ:", e)
            sys.exit(2)


if __name__ == "__main__":
    main()
