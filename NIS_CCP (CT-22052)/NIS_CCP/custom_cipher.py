# custom_cipher.py
import math, itertools
from collections import Counter

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

def clean_text(s):
    return "".join([c for c in s.upper() if c.isalpha()])

def index_of(c):
    return ord(c) - 65

def char_of(i):
    return chr((i % 26) + 65)

def vigenere_encrypt(text, key):
    text = clean_text(text)
    key = clean_text(key)
    res = []
    for i, ch in enumerate(text):
        k = index_of(key[i % len(key)])
        c = (index_of(ch) + k) % 26
        res.append(char_of(c))
    return "".join(res)

def vigenere_decrypt(cipher, key):
    cipher = clean_text(cipher)
    key = clean_text(key)
    res = []
    for i, ch in enumerate(cipher):
        k = index_of(key[i % len(key)])
        p = (index_of(ch) - k) % 26
        res.append(char_of(p))
    return "".join(res)

def columnar_encrypt(text, key):
    text = clean_text(text)
    key = clean_text(key)
    cols = len(key)
    rows = math.ceil(len(text) / cols)
    pad_len = rows * cols - len(text)
    text += "X" * pad_len
    matrix = [list(text[r*cols:(r+1)*cols]) for r in range(rows)]
    key_order = sorted([(ch, i) for i, ch in enumerate(key)], key=lambda x: (x[0], x[1]))
    ciphertext = []
    for _, col_idx in key_order:
        for r in range(rows):
            ciphertext.append(matrix[r][col_idx])
    return "".join(ciphertext)

def columnar_decrypt(cipher, key):
    cipher = clean_text(cipher)
    key = clean_text(key)
    cols = len(key)
    rows = math.ceil(len(cipher) / cols)
    total = len(cipher)
    base_len = total // cols
    extra = total % cols
    key_order = sorted([(ch, i) for i, ch in enumerate(key)], key=lambda x: (x[0], x[1]))
    col_lengths = [base_len + (1 if i < extra else 0) for i in range(cols)]
    cols_data = [None] * cols
    idx = 0
    for sorted_pos, (ch, orig_idx) in enumerate(key_order):
        length = col_lengths[sorted_pos]
        piece = cipher[idx:idx+length]
        idx += length
        cols_data[orig_idx] = list(piece)
    plaintext = []
    for r in range(rows):
        for c in range(cols):
            if r < len(cols_data[c]):
                plaintext.append(cols_data[c][r])
    return "".join(plaintext).rstrip('X')

def encrypt_custom(plaintext, key1, key2):
    stage1 = vigenere_encrypt(plaintext, key1)
    return columnar_encrypt(stage1, key2)

def decrypt_custom(ciphertext, key1, key2):
    stage1 = columnar_decrypt(ciphertext, key2)
    return vigenere_decrypt(stage1, key1)

def frequency_analysis(ciphertext):
    ct = clean_text(ciphertext)
    counts = Counter(ct)
    total = len(ct)
    freq = [(ch, counts.get(ch,0), counts.get(ch,0)/total*100 if total>0 else 0) for ch in ALPHABET]
    freq_sorted = sorted(freq, key=lambda x: x[1], reverse=True)
    return freq_sorted

def known_plaintext_recover_vigenere_segment(cipher_segment, plain_segment):
    cipher_segment = clean_text(cipher_segment)
    plain_segment = clean_text(plain_segment)
    if len(cipher_segment) != len(plain_segment):
        raise ValueError("Segments must be same length")
    key = []
    for c, p in zip(cipher_segment, plain_segment):
        k = (index_of(c) - index_of(p)) % 26
        key.append(char_of(k))
    return "".join(key)

def main_demo():
    plain = "HELLO COMPUTER SECURITY PROJECT 2025"
    key1 = "COMPLEXCIPHER"
    key2 = "SECURITYKEY"
    print("Plain:", plain)
    ct = encrypt_custom(plain, key1, key2)
    print("Ciphertext:", ct)
    dec = decrypt_custom(ct, key1, key2)
    print("Decrypted:", dec)
    print("\nFrequency analysis (top 10):")
    for ch, cnt, pct in frequency_analysis(ct)[:10]:
        print(f"{ch}: {cnt} ({pct:.2f}%)")
    print("\nStage1 (after reversing transposition):", columnar_decrypt(ct, key2))
    known = "HELLOCOMPUTER"
    key_segment = known_plaintext_recover_vigenere_segment(columnar_decrypt(ct, key2)[:len(known)], known)
    print("Recovered Vigenere key segment (for known text):", key_segment)

if __name__ == "__main__":
    main_demo()
