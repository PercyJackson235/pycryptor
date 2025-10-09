from pycryptor.pycrypt.base import Mode, Algorithm, ContextState
from pycryptor.pycrypt.utils import pkcs7_pad, pkcs7_unpad
from pycryptor.pycrypt.cryptor_errors import InvalidIVSize, InvalidMode
from sys import byteorder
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

    def validate_iv_and_nonce(self, algorithm) -> None:
        return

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
        if not isinstance(iv, bytes):
            raise TypeError("iv must be bytes-like")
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

    def validate_iv_and_nonce(self, algorithm: Algorithm) -> None:
        if len(self.iv) != algorithm.block_size:
            raise InvalidIVSize(f"IV length {len(self.iv)} invalid for {type(algorithm).__name__}!")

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
        if not isinstance(iv, bytes):
            raise TypeError("iv must be bytes-like")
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

    def validate_iv_and_nonce(self, algorithm: Algorithm) -> None:
        if len(self.iv) != algorithm.block_size:
            raise InvalidIVSize(f"IV length {len(self.iv)} invalid for {type(algorithm).__name__}!")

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
        if not isinstance(iv, bytes):
            raise TypeError("iv must be bytes-like")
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

    def validate_iv_and_nonce(self, algorithm: Algorithm) -> None:
        if len(self.iv) != algorithm.block_size:
            raise InvalidIVSize(f"IV length {len(self.iv)} invalid for {type(algorithm).__name__}!")


class CTR(Mode):
    name: str = "CTR"
    block_size: int

    def __init__(self, nonce: bytes):
        if not isinstance(nonce, bytes):
            raise TypeError("iv must be bytes-like")
        self.nonce = list(nonce)
        self.block_size = len(nonce)

    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(plaintext))

    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        return list(algorithm.encrypt(ciphertext))

    def pre_encrypt_hook(self, plaintext: t.List[int], state: ContextState) -> t.List[int]:
        state.previous_plaintext = plaintext
        nonce_value = (int.from_bytes(state.nonce, byteorder) + 1).to_bytes(self.block_size, byteorder)
        state.nonce = nonce_value
        return nonce_value

    def post_encrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        plaintext = state.previous_plaintext
        return [ciphertext[i] ^ plaintext[i] for i in range(len(plaintext))]

    def pre_decrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        state.previous_ciphertext = ciphertext
        nonce_value = (int.from_bytes(state.nonce, byteorder) + 1).to_bytes(self.block_size, byteorder)
        state.nonce = nonce_value
        return nonce_value

    def post_decrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        ciphertext = state.previous_ciphertext
        return bytes([ciphertext[i] ^ plaintext[i] for i in range(len(ciphertext))])

    def validate_iv_and_nonce(self, algorithm: Algorithm):
           if len(self.nonce) != algorithm.block_size:
            raise InvalidIVSize(f"IV length {len(self.nonce)} invalid for {type(algorithm).__name__}!")
