# Nimbus: шифрование файлов + хеш Дэвиса — Мейера + HMAC

Самостоятельная реализация шифра Nimbus (А. Мачадо, NESSIE, 2000) на Python 3.8+.
Внешние библиотеки не нужны (только стандартная библиотека).

## Структура
- `nimbus_tool/cipher.py`   — шифр Nimbus: развёртка ключа, шифрование/расшифрование блока
- `nimbus_tool/modes.py`    — режим CBC, PKCS#7, случайный IV
- `nimbus_tool/hashing.py`  — хеш Дэвиса — Мейера (Merkle–Damgård strengthening) и HMAC
- `nimbus_tool/filecrypt.py`— Encrypt-then-MAC для файлов
- `main.py`                 — консольная программа
- `tests/`                  — тестовые векторы, подбор порядка байтов, тесты на файлах
- `experiments/avalanche.py`— лавинный эффект

## Запуск
    python main.py keygen
    python main.py encrypt -k <32 hex> -i file.pdf -o file.nmb
    python main.py decrypt -k <32 hex> -i file.nmb -o file2.pdf
    python main.py hash -i file.pdf

    python -m tests.test_vectors        # тестовые векторы
    python -m tests.find_convention     # подбор порядка байтов по официальным векторам
    python -m tests.test_files          # файлы и контроль целостности
    python -m experiments.avalanche     # лавинный эффект

## Перед сдачей
Вставьте официальные тестовые векторы из спецификации Nimbus в `tests/official_vectors.py`,
запустите `python -m tests.find_convention` и пропишите найденный порядок байтов
по умолчанию в `Nimbus.__init__` (cipher.py).

## Ограничения
Учебный проект. Хеш 64-битный (стойкость к коллизиям ~2^32), шифр Nimbus взломан
(Фурман, 256 выбранных открытых текстов), файл читается в память целиком.
