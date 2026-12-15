"""AES-128: tek blok için anahtar genişletme, şifreleme ve çözme."""

SBOX = bytes.fromhex("""
63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0
b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15
04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75
09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84
53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf
d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8
51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2
cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73
60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db
e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79
e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08
ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a
70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e
e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df
8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16
""")
INV_SBOX = bytes(SBOX.index(i) for i in range(256))


def multiply(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x11b if a & 0x80 else 0)) & 255
        b >>= 1
    return result


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def round_keys(key):
    if len(key) != 16:
        raise ValueError("AES-128 anahtarı 16 bayt olmalı.")
    keys = [key]
    constant = 1
    for _ in range(10):
        word = bytearray((key[13:16] + key[12:13]).translate(SBOX))
        word[0] ^= constant
        expanded = bytearray()
        for offset in range(0, 16, 4):
            word = xor(word, key[offset:offset + 4])
            expanded.extend(word)
        key = bytes(expanded)
        keys.append(key)
        constant = multiply(constant, 2)
    return keys


def shift_rows(state, direction):
    return bytes(state[4 * ((col + direction * row) % 4) + row]
                 for col in range(4) for row in range(4))


def mix_columns(state, coefficients):
    mixed = bytearray()
    for start in range(0, 16, 4):
        for row in range(4):
            value = 0
            for i, coefficient in enumerate(coefficients):
                value ^= multiply(state[start + (row + i) % 4], coefficient)
            mixed.append(value)
    return bytes(mixed)


def encrypt_block(block, key):
    keys = round_keys(key)
    state = xor(block, keys[0])
    for index in range(1, 11):
        state = shift_rows(state.translate(SBOX), 1)
        if index < 10:
            state = mix_columns(state, (2, 3, 1, 1))
        state = xor(state, keys[index])
    return state


def decrypt_block(block, key):
    keys = round_keys(key)
    state = xor(block, keys[10])
    for index in reversed(range(10)):
        state = shift_rows(state, -1).translate(INV_SBOX)
        state = xor(state, keys[index])
        if index:
            state = mix_columns(state, (14, 11, 13, 9))
    return state
