from pycryptor.aes import AES
from pycryptor.cipher import Cipher as PyCipher
from pycryptor import modes as PyModes
from cryptography.hazmat.primitives.ciphers import algorithms, modes, Cipher
from timeit import timeit

key = b"a" * 16
n = 5000
all_modes = [(modes.ECB(), PyModes.ECB()), (modes.CBC(key), PyModes.CBC(key)),
             (modes.CFB(key), PyModes.CFB(key)), (modes.OFB(key), PyModes.OFB(key))]

for crypto_mode, py_mode in all_modes:
    print(py_mode.name)
    cipher = Cipher(algorithms.AES256(key * 2), crypto_mode)
    encryptor = cipher.encryptor()
    decryptor = cipher.decryptor()

    aes = PyCipher(AES(key * 2), py_mode)
    encryptor2 = aes.encryptor()
    decryptor2 = aes.decryptor()

    ciphertext1 = encryptor.update(key) + encryptor.finalize()
    ciphertext2 = encryptor2.update(key) + encryptor2.finalize()
    print("Cryptography", ciphertext1)
    print("AES List", ciphertext2)

    print("Cryptography", decryptor.update(ciphertext1) + decryptor.finalize())
    print("AES List", decryptor2.update(ciphertext2) + decryptor2.finalize())

    for name, func in [("Cryptography", cipher.encryptor), ("AES List", aes.encryptor)]:
        s = timeit("f=a();f.update(msg)+f.finalize()", globals={"a": func, "msg": key}, number=n)
        print(f"{name} took {s} seconds to encrypt {key}")

    for name, func in [("Cryptography", cipher.decryptor), ("AES List", aes.encryptor)]:
        s = timeit("f=a();f.update(msg)+f.finalize()", globals={"a": func, "msg": ciphertext1}, number=n)
        print(f"{name} took {s} seconds to decrypt {ciphertext1}")
