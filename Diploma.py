"""
Програма: Безпечна передача криптографічних ключів на основі еліптичних кривих
Автор: (ваше ім'я)
Опис: Реалізація протоколу ECDH (Elliptic Curve Diffie-Hellman) з можливістю
      прихованої передачі спільного секрету у цифрових зображеннях методом LSB.
"""

import os
import hashlib
import random
from PIL import Image
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ============================================================
# БЛОК 1. КРИПТОГРАФІЯ НА ОСНОВІ ЕЛІПТИЧНИХ КРИВИХ (ECC/ECDH)
# ============================================================

def generate_ecc_keypair():
    """
    Генерація пари ключів ECC на кривій SECP384R1.
    Приватний ключ d — випадкове число з [1, n-1].
    Відкритий ключ Q = d * G, де G — базова точка кривої.
    """
    private_key = ec.generate_private_key(ec.SECP384R1())
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key(public_key):
    """Серіалізація відкритого ключа у формат PEM для передачі."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def deserialize_public_key(pem_data):
    """Завантаження відкритого ключа з PEM-формату."""
    return serialization.load_pem_public_key(pem_data)


def compute_ecdh_shared_secret(private_key, peer_public_key):
    """
    Обчислення спільного секрету ECDH.
    Аліса: K = a * B = a * (b * G) = ab * G
    Боб:   K = b * A = b * (a * G) = ab * G
    Результат однаковий для обох сторін.
    """
    raw_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    return raw_secret


def derive_session_key(shared_secret, key_length=32):
    """
    Виведення сеансового ключа зі спільного секрету за допомогою HKDF.
    Перетворює 'сирий' секрет у ключ фіксованої довжини для шифрування.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=None,
        info=b'ECDH session key'
    )
    return hkdf.derive(shared_secret)


def display_key_info(private_key, public_key, label=""):
    """Виведення інформації про ключову пару."""
    pub_pem = serialize_public_key(public_key)
    priv_num = private_key.private_numbers()

    print(f"\n{'='*55}")
    print(f"  Ключова пара {label}")
    print(f"{'='*55}")
    print(f"  Крива:         SECP384R1 (NIST P-384)")
    print(f"  Приватний ключ (hex, перші 16 байт):")
    print(f"    {priv_num.private_value.to_bytes(48, 'big').hex()[:32]}...")
    print(f"  Відкритий ключ (PEM):")
    for line in pub_pem.decode().splitlines():
        print(f"    {line}")


def ecdh_full_demo():
    """
    Повна демонстрація протоколу ECDH між двома сторонами (Аліса та Боб).
    Відповідає схемі з дипломної роботи (розділ 2.3).
    """
    print("\n" + "="*55)
    print("  ПРОТОКОЛ ECDH: ПОВНИЙ ЦИКЛ")
    print("="*55)
    print("\nКрок 1. Аліса та Боб узгоджують криву SECP384R1")
    print("        та спільну базову точку G.")

    # Генерація ключів
    print("\nКрок 2. Генерація ключових пар:")
    print("  Аліса генерує: приватний ключ a, відкритий ключ A = a*G")
    priv_alice, pub_alice = generate_ecc_keypair()

    print("  Боб генерує:   приватний ключ b, відкритий ключ B = b*G")
    priv_bob, pub_bob = generate_ecc_keypair()

    # Серіалізація та обмін
    print("\nКрок 3. Обмін відкритими ключами через відкритий канал:")
    pub_alice_pem = serialize_public_key(pub_alice)
    pub_bob_pem   = serialize_public_key(pub_bob)

    pub_alice_received = deserialize_public_key(pub_alice_pem)
    pub_bob_received   = deserialize_public_key(pub_bob_pem)
    print("  [OK] Аліса отримала відкритий ключ Боба")
    print("  [OK] Боб отримав відкритий ключ Аліси")

    # Обчислення спільного секрету
    print("\nКрок 4. Обчислення спільного секрету:")
    print("  Аліса: K_A = a * B = a*(b*G) = ab*G")
    secret_alice = compute_ecdh_shared_secret(priv_alice, pub_bob_received)

    print("  Боб:   K_B = b * A = b*(a*G) = ab*G")
    secret_bob   = compute_ecdh_shared_secret(priv_bob, pub_alice_received)

    # Перевірка
    print("\nКрок 5. Перевірка рівності K_A == K_B:")
    if secret_alice == secret_bob:
        print("  [УСПІХ] Спільні секрети збігаються!")
        print(f"  Секрет (hex): {secret_alice.hex()}")
        print(f"  Довжина:      {len(secret_alice)*8} біт")
    else:
        print("  [ПОМИЛКА] Секрети не збігаються!")
        return

    # Виведення сеансового ключа
    session_key = derive_session_key(secret_alice)
    print(f"\nКрок 6. Сеансовий ключ (HKDF-SHA256, 256 біт):")
    print(f"  {session_key.hex()}")
    print("\n  Цей ключ можна використовувати для симетричного шифрування.")

    return priv_alice, pub_alice, priv_bob, pub_bob, secret_alice


# ============================================================
# БЛОК 2. СТЕГАНОГРАФІЯ LSB (допоміжний транспорт)
# ============================================================

def _to_bin(data):
    if isinstance(data, str):
        return ''.join(format(ord(c), '08b') for c in data)
    elif isinstance(data, (bytes, bytearray)):
        return ''.join(format(b, '08b') for b in data)
    raise TypeError("Непідтримуваний тип даних.")


def _seed_from_key(key: str) -> int:
    return int(hashlib.md5(key.encode('utf-8')).hexdigest(), 16)


def lsb_embed(image_path, message, output_path, stego_key):
    """
    Вбудовування повідомлення у зображення методом LSB.
    P' = P - (P mod 2) + b
    Позиції пікселів перемішуються за стего-ключем для додаткового захисту.
    """
    if not os.path.exists(image_path):
        print(f"[ПОМИЛКА] Зображення не знайдено: {image_path}")
        return False

    image = Image.open(image_path).convert('RGB')
    pixels = list(image.getdata())

    full_message = message + "###"   # маркер кінця
    binary_msg   = _to_bin(full_message)
    total_bits   = len(binary_msg)
    capacity     = len(pixels) * 3

    if total_bits > capacity:
        print(f"[ПОМИЛКА] Повідомлення ({total_bits} біт) перевищує місткість ({capacity} біт).")
        return False

    # Коефіцієнт заповнення R = B / C
    fill_ratio = total_bits / capacity
    print(f"  Місткість контейнера: {capacity} біт")
    print(f"  Розмір даних:         {total_bits} біт")
    print(f"  Коефіцієнт R = B/C:   {fill_ratio:.4f} ({fill_ratio*100:.2f}%)")

    random.seed(_seed_from_key(stego_key))
    positions = list(range(capacity))
    random.shuffle(positions)

    for i in range(total_bits):
        bit   = int(binary_msg[i])
        pos   = positions[i]
        pi    = pos // 3
        ch    = pos % 3
        pixel = list(pixels[pi])
        pixel[ch] = (pixel[ch] & ~1) | bit
        pixels[pi] = tuple(pixel)

    out_img = Image.new('RGB', image.size)
    out_img.putdata(pixels)
    out_img.save(output_path)
    print(f"  [OK] Стегозображення збережено: {output_path}")
    return True


def lsb_extract(image_path, stego_key):
    """Вилучення прихованого повідомлення з зображення методом LSB."""
    if not os.path.exists(image_path):
        print(f"[ПОМИЛКА] Зображення не знайдено: {image_path}")
        return None

    image  = Image.open(image_path).convert('RGB')
    pixels = list(image.getdata())
    total_bits = len(pixels) * 3

    random.seed(_seed_from_key(stego_key))
    positions = list(range(total_bits))
    random.shuffle(positions)

    bits    = []
    marker  = "###"
    max_bits = 80000

    for i in range(min(total_bits, max_bits)):
        pos = positions[i]
        bits.append(str(pixels[pos // 3][pos % 3] & 1))

        if (i + 1) % 8 == 0:
            byte_str = ''.join(bits)
            try:
                text = bytearray(
                    int(byte_str[j:j+8], 2)
                    for j in range(0, len(byte_str), 8)
                ).decode('utf-8', errors='ignore')
                if text.endswith(marker):
                    return text[:-len(marker)]
            except Exception:
                pass

    print("[ПОМИЛКА] Маркер кінця не знайдено.")
    return None


# ============================================================
# БЛОК 3. ІНТЕГРАЦІЯ: ECDH + LSB
# ============================================================

def embed_shared_secret(image_path, output_path,
                        my_private_key, peer_public_key, stego_key):
    """
    Обчислення ECDH-секрету та приховування його у зображенні.
    Реалізує схему з розділу 3 дипломної роботи.
    """
    print("\n--- Обчислення спільного секрету ECDH ---")
    secret = compute_ecdh_shared_secret(my_private_key, peer_public_key)
    print(f"  Секрет (hex): {secret.hex()}")
    print(f"  Довжина:      {len(secret)*8} біт")

    print("\n--- Вбудовування секрету у зображення (LSB) ---")
    return lsb_embed(image_path, secret.hex(), output_path, stego_key)


def extract_shared_secret(image_path, stego_key):
    """Вилучення та відновлення спільного секрету зі стегозображення."""
    print("\n--- Вилучення секрету зі зображення (LSB) ---")
    hex_str = lsb_extract(image_path, stego_key)
    if not hex_str:
        return None
    try:
        secret = bytes.fromhex(hex_str)
        print(f"  [OK] Секрет відновлено: {secret.hex()}")
        print(f"  Довжина: {len(secret)*8} біт")
        session_key = derive_session_key(secret)
        print(f"  Сеансовий ключ (HKDF): {session_key.hex()}")
        return secret
    except Exception as e:
        print(f"  [ПОМИЛКА] {e}")
        return None


def lsb_statistics(image_path):
    """
    Простий стегоаналіз: розподіл молодших бітів (LSB) у каналах R, G, B.
    Відхилення від 50% може свідчити про наявність прихованих даних.
    """
    if not os.path.exists(image_path):
        print(f"[ПОМИЛКА] Зображення не знайдено: {image_path}")
        return

    image  = Image.open(image_path).convert('RGB')
    pixels = list(image.getdata())
    n = len(pixels)

    r_ones = sum((p[0] & 1) for p in pixels)
    g_ones = sum((p[1] & 1) for p in pixels)
    b_ones = sum((p[2] & 1) for p in pixels)

    print(f"\n{'='*55}")
    print(f"  СТЕГОАНАЛІЗ: розподіл LSB ({n} пікселів)")
    print(f"{'='*55}")
    print(f"  Канал R: {r_ones/n*100:.2f}% одиниць  ({r_ones}/{n})")
    print(f"  Канал G: {g_ones/n*100:.2f}% одиниць  ({g_ones}/{n})")
    print(f"  Канал B: {b_ones/n*100:.2f}% одиниць  ({b_ones}/{n})")
    print(f"\n  Природний розподіл ≈ 50%. Сильне відхилення — ознака стего.")


# ============================================================
# БЛОК 4. ЗБЕРЕЖЕННЯ / ЗАВАНТАЖЕННЯ КЛЮЧІВ
# ============================================================

def save_private_key(private_key, filepath):
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(filepath, 'wb') as f:
        f.write(pem)
    print(f"  [OK] Приватний ключ збережено: {filepath}")


def save_public_key(public_key, filepath):
    pem = serialize_public_key(public_key)
    with open(filepath, 'wb') as f:
        f.write(pem)
    print(f"  [OK] Відкритий ключ збережено: {filepath}")


def load_private_key(filepath):
    with open(filepath, 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key_from_file(filepath):
    with open(filepath, 'rb') as f:
        return deserialize_public_key(f.read())


# ============================================================
# БЛОК 5. ПОВНИЙ ТЕСТ БЕЗ СПІВРОЗМОВНИКА
# ============================================================

def full_self_test(image_path, output_path, stego_key):
    """
    Повний автоматичний тест усього протоколу без реального співрозмовника.
    Програма сама виступає і Алісою, і Бобом.

    Кроки:
      1. Генерація ключових пар обох сторін
      2. Обмін відкритими ключами
      3. Обчислення спільного секрету з обох боків
      4. Перевірка K_A == K_B
      5. Виведення сеансового ключа (HKDF)
      6. Приховування секрету у зображення (LSB)
      7. Вилучення секрету зі зображення
      8. Перевірка збігу відновленого секрету
      9. Стегоаналіз зображень (до і після)
    """
    SEP = "="*55

    print(f"\n{SEP}")
    print("  ПОВНИЙ ТЕСТ: ECDH + LSB (без співрозмовника)")
    print(SEP)

    # --- Крок 1: Генерація ключів ---
    print("\n[Крок 1] Генерація ключових пар ECC (SECP384R1)")
    priv_alice, pub_alice = generate_ecc_keypair()
    priv_bob,   pub_bob   = generate_ecc_keypair()
    print("  [OK] Аліса: приватний ключ a, відкритий ключ A = a*G")
    print("  [OK] Боб:   приватний ключ b, відкритий ключ B = b*G")

    # --- Крок 2: Обмін ключами ---
    print("\n[Крок 2] Серіалізація та обмін відкритими ключами")
    pub_alice_pem = serialize_public_key(pub_alice)
    pub_bob_pem   = serialize_public_key(pub_bob)
    pub_alice_rx  = deserialize_public_key(pub_alice_pem)
    pub_bob_rx    = deserialize_public_key(pub_bob_pem)
    print("  [OK] Ключі передано через відкритий канал (PEM)")

    # --- Крок 3: Спільний секрет ---
    print("\n[Крок 3] Обчислення спільного секрету ECDH")
    secret_alice = compute_ecdh_shared_secret(priv_alice, pub_bob_rx)
    secret_bob   = compute_ecdh_shared_secret(priv_bob,   pub_alice_rx)
    print(f"  K_A = a*(b*G) = {secret_alice.hex()[:32]}...")
    print(f"  K_B = b*(a*G) = {secret_bob.hex()[:32]}...")

    # --- Крок 4: Перевірка ---
    print("\n[Крок 4] Перевірка: K_A == K_B ?")
    if secret_alice != secret_bob:
        print("  [ПРОВАЛ] Секрети не збігаються!")
        return
    print("  [OK] Спільні секрети ідентичні!")
    print(f"  Повний секрет: {secret_alice.hex()}")
    print(f"  Довжина:       {len(secret_alice)*8} біт")

    # --- Крок 5: Сеансовий ключ ---
    print("\n[Крок 5] Виведення сеансового ключа (HKDF-SHA256)")
    session_key = derive_session_key(secret_alice)
    print(f"  Сеансовий ключ (256 біт): {session_key.hex()}")

    # --- Крок 6: Стего до ---
    print("\n[Крок 6] Стегоаналіз ВИХІДНОГО зображення")
    lsb_statistics(image_path)

    # --- Крок 7: Вбудовування ---
    print("\n[Крок 7] Приховування секрету у зображення (LSB)")
    ok = lsb_embed(image_path, secret_alice.hex(), output_path, stego_key)
    if not ok:
        print("  [ПРОВАЛ] Не вдалося вбудувати секрет.")
        return

    # --- Крок 8: Стего після ---
    print("\n[Крок 8] Стегоаналіз СТЕГОЗОБРАЖЕННЯ")
    lsb_statistics(output_path)

    # --- Крок 9: Вилучення та перевірка ---
    print("\n[Крок 9] Вилучення секрету зі стегозображення")
    hex_str = lsb_extract(output_path, stego_key)
    if hex_str is None:
        print("  [ПРОВАЛ] Не вдалося вилучити секрет.")
        return

    recovered = bytes.fromhex(hex_str)
    print(f"  Відновлений секрет: {recovered.hex()[:32]}...")

    print(f"\n{SEP}")
    if recovered == secret_alice:
        print("  РЕЗУЛЬТАТ: ТЕСТ ПРОЙДЕНО УСПІШНО ✓")
        print("  Секрет збережено, передано і відновлено без втрат.")
    else:
        print("  РЕЗУЛЬТАТ: ТЕСТ ПРОВАЛЕНО ✗")
        print("  Відновлений секрет не збігається з оригіналом.")
    print(SEP)


# ============================================================
# МЕНЮ
# ============================================================

def print_header():
    print("\n" + "="*55)
    print("  Передача ключів на основі еліптичних кривих (ECC)")
    print("  Протокол ECDH + стеганографія LSB")
    print("="*55)


def print_menu():
    print("\n  [ ECC / ECDH ]")
    print("  1. Демонстрація повного протоколу ECDH (Аліса ↔ Боб)")
    print("  2. Згенерувати мою пару ключів ECC")
    print("  3. Показати мої ключі")
    print("  4. Завантажити відкритий ключ співрозмовника (PEM)")
    print("  5. Обчислити спільний секрет ECDH")
    print()
    print("  [ LSB-СТЕГАНОГРАФІЯ ]")
    print("  6. Приховати спільний секрет у зображенні")
    print("  7. Відновити спільний секрет зі зображення")
    print("  8. Стегоаналіз зображення (розподіл LSB)")
    print()
    print("  [ ТЕСТУВАННЯ ]")
    print("  9. Повний автотест без співрозмовника (ECDH + LSB)")
    print()
    print("  0. Вихід")
    print("-"*55)


def main():
    print_header()

    my_private_key  = None
    my_public_key   = None
    peer_public_key = None
    shared_secret   = None

    while True:
        print_menu()
        choice = input("  Ваш вибір: ").strip()

        # --- 1. Повна демонстрація ECDH ---
        if choice == '1':
            ecdh_full_demo()

        # --- 2. Генерація ключів ---
        elif choice == '2':
            my_private_key, my_public_key = generate_ecc_keypair()
            print("\n  [OK] Ключову пару ECC (SECP384R1) згенеровано.")
            save = input("  Зберегти ключі у файли? (так/ні): ").strip().lower()
            if save in ('так', 'т', 'y', 'yes'):
                save_private_key(my_private_key, "my_private.pem")
                save_public_key(my_public_key,   "my_public.pem")

        # --- 3. Показати ключі ---
        elif choice == '3':
            if not my_private_key:
                print("\n  [!] Спочатку згенеруйте ключі (пункт 2).")
            else:
                display_key_info(my_private_key, my_public_key, "(мої)")
                pub_pem = serialize_public_key(my_public_key)
                print("\n  Передайте цей відкритий ключ співрозмовнику:")
                print(pub_pem.decode())

        # --- 4. Завантажити відкритий ключ співрозмовника ---
        elif choice == '4':
            path = input("  Шлях до PEM-файлу відкритого ключа: ").strip()
            try:
                peer_public_key = load_public_key_from_file(path)
                print("  [OK] Відкритий ключ співрозмовника завантажено.")
            except Exception as e:
                print(f"  [ПОМИЛКА] {e}")

        # --- 5. Обчислити спільний секрет ---
        elif choice == '5':
            if not my_private_key or not peer_public_key:
                print("\n  [!] Потрібні: мій приватний ключ (п.2) та ключ співрозмовника (п.4).")
            else:
                shared_secret = compute_ecdh_shared_secret(my_private_key, peer_public_key)
                session_key   = derive_session_key(shared_secret)
                print(f"\n  Спільний секрет ECDH:")
                print(f"    {shared_secret.hex()}")
                print(f"    Довжина: {len(shared_secret)*8} біт")
                print(f"\n  Сеансовий ключ (HKDF-SHA256, 256 біт):")
                print(f"    {session_key.hex()}")

        # --- 6. Приховати секрет у зображенні ---
        elif choice == '6':
            if not my_private_key or not peer_public_key:
                print("\n  [!] Потрібні: мій приватний ключ (п.2) та ключ співрозмовника (п.4).")
            else:
                img_in  = input("  Шлях до вхідного зображення: ").strip()
                img_out = input("  Шлях для збереження стегозображення: ").strip()
                key     = input("  Стего-ключ (пароль): ").strip()
                embed_shared_secret(img_in, img_out,
                                    my_private_key, peer_public_key, key)

        # --- 7. Відновити секрет зі зображення ---
        elif choice == '7':
            img_in = input("  Шлях до стегозображення: ").strip()
            key    = input("  Стего-ключ (пароль): ").strip()
            extract_shared_secret(img_in, key)

        # --- 8. Стегоаналіз ---
        elif choice == '8':
            img_in = input("  Шлях до зображення для аналізу: ").strip()
            lsb_statistics(img_in)

        # --- 9. Повний автотест ---
        elif choice == '9':
            img_in  = input("  Шлях до вхідного зображення: ").strip()
            img_out = input("  Шлях для збереження стегозображення: ").strip()
            key     = input("  Стего-ключ (пароль): ").strip()
            full_self_test(img_in, img_out, key)

        # --- 0. Вихід ---
        elif choice == '0':
            print("\n  До побачення!\n")
            break

        else:
            print("  [!] Невірний вибір.")


if __name__ == "__main__":
    main()