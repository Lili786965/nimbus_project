"""
Тесты на файлах: текст, "изображение" (PNG), архив (ZIP), случайные байты, пустой файл,
файл длиной ровно кратной блоку. Сравнение SHA-256 исходного и расшифрованного файла
(hashlib здесь используется ТОЛЬКО как независимая проверка совпадения файлов, не в шифре).
Затем - проверка контроля целостности: изменение 1 байта шифртекста и неверный ключ.

Запуск:  python -m tests.test_files
"""
import hashlib, os, struct, tempfile, time, zipfile, zlib
from nimbus_tool.filecrypt import (keygen, encrypt_file, decrypt_file, IntegrityError)


def make_png(path, w=64, h=64):
    """Простейшее RGB-изображение (градиент) без внешних библиотек."""
    raw = b"".join(
        b"\x00" + b"".join(bytes((x * 4 % 256, y * 4 % 256, (x + y) * 2 % 256)) for x in range(w))
        for y in range(h))
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
           chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
    open(path, "wb").write(png)


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    key = keygen()
    d = tempfile.mkdtemp()
    files = {}
    p = os.path.join(d, "text.txt"); open(p, "w", encoding="utf-8").write("Шифр Nimbus. " * 2000); files["text.txt"] = p
    p = os.path.join(d, "image.png"); make_png(p); files["image.png"] = p
    p = os.path.join(d, "archive.zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", "hello " * 5000); z.writestr("b.bin", os.urandom(4000))
    files["archive.zip"] = p
    p = os.path.join(d, "random.bin"); open(p, "wb").write(os.urandom(50_000)); files["random.bin"] = p
    p = os.path.join(d, "empty.bin"); open(p, "wb").close(); files["empty.bin"] = p
    p = os.path.join(d, "aligned.bin"); open(p, "wb").write(os.urandom(64)); files["aligned.bin"] = p

    print(f"{'Файл':14}{'Размер, Б':>10}  {'SHA-256 исходного (нач.)':26}{'SHA-256 после (нач.)':26}{'Итог':7}{'Время, с'}")
    for name, path in files.items():
        enc, dec = path + ".nmb", path + ".dec"
        t = time.time()
        encrypt_file(key, path, enc); decrypt_file(key, enc, dec)
        dt = time.time() - t
        a, b = sha(path), sha(dec)
        assert a == b, name
        print(f"{name:14}{os.path.getsize(path):>10}  {a[:24]:26}{b[:24]:26}{'OK':7}{dt:.2f}")

    # --- контроль целостности ---
    print("\nКонтроль целостности")
    enc = files["text.txt"] + ".nmb"
    blob = bytearray(open(enc, "rb").read())
    pos = len(blob) // 2
    blob[pos] ^= 0x01                                     # меняем 1 бит в 1 байте шифртекста
    bad = os.path.join(d, "tampered.nmb"); open(bad, "wb").write(blob)
    try:
        decrypt_file(key, bad, os.path.join(d, "tampered.out")); raise SystemExit("ОШИБКА: подмена не обнаружена")
    except IntegrityError as e:
        print(f"Изменён байт №{pos}: ПРЕДУПРЕЖДЕНИЕ: {e}")
    assert not os.path.exists(os.path.join(d, "tampered.out"))   # открытый текст не выдаётся
    try:
        decrypt_file(keygen(), enc, os.path.join(d, "wrongkey.out")); raise SystemExit("ОШИБКА")
    except IntegrityError as e:
        print(f"Неверный ключ: ПРЕДУПРЕЖДЕНИЕ: {e}")
    blob2 = bytearray(open(enc, "rb").read()); blob2[-1] ^= 1       # подмена самого тега
    open(bad, "wb").write(blob2)
    try:
        decrypt_file(key, bad, os.path.join(d, "t2.out")); raise SystemExit("ОШИБКА")
    except IntegrityError as e:
        print(f"Изменён тег: ПРЕДУПРЕЖДЕНИЕ: {e}")
    print("\nВсе тесты пройдены")


if __name__ == "__main__":
    main()
