from pycryptor.pycrypt.base import Mode, Algorithm, ContextState
from pycryptor.pycrypt.utils import pkcs7_pad, pkcs7_unpad
import typing as t


class ECB(Mode):
    name: str = "ECB"
    needs_padding: bool = True

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.decrypt(ciphertext))

    def pre_encrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        return plaintext

    def post_encrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        return ciphertext

    def pre_decrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        return ciphertext

    def post_decrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        return plaintext

    def pad(self, block: t.MutableSequence, algorithm: Algorithm):
        pkcs7_pad(block, algorithm)
        return block

    def unpad(
        self, block: t.MutableSequence, algorithm: Algorithm, *, last_block: bool = True
    ):
        pkcs7_unpad(block, algorithm, last_block=last_block)
        return block


class CBC(Mode):
    name: str = "CBC"
    needs_padding: bool = True

    def __init__(self, iv: bytes) -> None:
        self.iv = list(iv)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.decrypt(ciphertext))

    def pre_encrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        iv = state.iv
        for index in range(16):
            plaintext[index] ^= iv[index]
        return plaintext

    def post_encrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.iv = ciphertext
        return ciphertext

    def pre_decrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        return ciphertext

    def post_decrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        iv = state.iv
        for index in range(16):
            plaintext[index] ^= iv[index]
        state.iv = state.previous_ciphertext
        return plaintext

    def pad(self, block: t.MutableSequence, algorithm: Algorithm):
        pkcs7_pad(block, algorithm)
        return block

    def unpad(
        self, block: t.MutableSequence, algorithm: Algorithm, *, last_block: bool = True
    ):
        pkcs7_unpad(block, algorithm, last_block=last_block)
        return block


class CFB(Mode):
    name: str = "CFB"

    def __init__(self, iv: bytes) -> None:
        self.iv = list(iv)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(ciphertext))

    def pre_encrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.previous_plaintext = plaintext
        return state.iv

    def post_encrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        plaintext = state.previous_plaintext
        block_size = len(plaintext)
        for index in range(block_size):
            ciphertext[index] ^= plaintext[index]
        state.iv = ciphertext.copy()
        if block_size != len(ciphertext):
            return ciphertext[:block_size]
        else:
            return ciphertext

    def pre_decrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        return state.iv

    def post_decrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        ciphertext = state.previous_ciphertext
        block_size = len(ciphertext)
        for index in range(block_size):
            plaintext[index] ^= ciphertext[index]
        state.iv = ciphertext
        if block_size != len(plaintext):
            return plaintext[:block_size]
        else:
            return plaintext


class OFB(Mode):
    name: str = "OFB"

    def __init__(self, iv: bytes) -> None:
        self.iv = list(iv)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(ciphertext))

    def pre_encrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.previous_plaintext = plaintext
        return state.iv

    def post_encrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        plaintext = state.previous_plaintext
        state.iv = ciphertext.copy()
        text_len = len(plaintext)
        for index in range(text_len):
            ciphertext[index] ^= plaintext[index]
        if text_len != len(ciphertext):
            return ciphertext[:text_len]
        else:
            return ciphertext

    def pre_decrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        return state.iv

    def post_decrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        ciphertext = state.previous_ciphertext
        state.iv = plaintext.copy()
        text_len = len(ciphertext)
        for index in range(text_len):
            plaintext[index] ^= ciphertext[index]
        if text_len != len(plaintext):
            return plaintext[:text_len]
        else:
            return plaintext
