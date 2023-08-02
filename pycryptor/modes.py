from pycryptor.base import Mode, Algorithm, ContextState
import typing as t


class ECB(Mode):
    name: str = "ECB"

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.decrypt(ciphertext))

    def pre_encrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        return plaintext

    def post_encrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        return ciphertext

    def pre_decrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        return ciphertext

    def post_decrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        return plaintext


class CBC(Mode):
    name: str = "CBC"

    def __init__(self, iv: bytes) -> None:
        self.iv = list(iv)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.decrypt(ciphertext))

    def pre_encrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        iv = state.iv
        for index in range(16):
            plaintext[index] ^= iv[index]
        return plaintext

    def post_encrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        state.iv = ciphertext
        return ciphertext

    def pre_decrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        return ciphertext

    def post_decrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        iv = state.iv
        for index in range(16):
            plaintext[index] ^= iv[index]
        state.iv = state.previous_ciphertext
        return plaintext


class CFB(Mode):
    name: str = "CFB"

    def __init__(self, iv: bytes) -> None:
        self.iv = list(iv)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(ciphertext))

    def pre_encrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        state.previous_plaintext = plaintext
        return state.iv

    def post_encrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        plaintext = state.previous_plaintext
        for index in range(16):
            ciphertext[index] ^= plaintext[index]
        state.iv = ciphertext.copy()
        return ciphertext

    def pre_decrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        return state.iv

    def post_decrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        ciphertext = state.previous_ciphertext
        for index in range(16):
            plaintext[index] ^= ciphertext[index]
        state.iv = ciphertext
        return plaintext


class OFB(Mode):
    name: str = "OFB"

    def __init__(self, iv: bytes) -> None:
        self.iv = list(iv)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(ciphertext))

    def pre_encrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        state.previous_plaintext = plaintext
        return state.iv

    def post_encrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        plaintext = state.previous_plaintext
        state.iv = ciphertext.copy()
        for index in range(16):
            ciphertext[index] ^= plaintext[index]
        return ciphertext

    def pre_decrypt_hook(self, ciphertext: t.List[int], state: ContextState) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        return state.iv

    def post_decrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        ciphertext = state.previous_ciphertext
        state.iv = plaintext.copy()
        for index in range(16):
            plaintext[index] ^= ciphertext[index]
        state.iv = ciphertext
        return plaintext
