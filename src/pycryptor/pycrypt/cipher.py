import typing as t
from functools import cache

from pycryptor.pycrypt.base import Algorithm, CipherContext
from pycryptor.pycrypt.cryptor_errors import AlreadyFinalized, InvalidMode
from pycryptor.pycrypt.modes import Mode

# from pycryptor.pycrypt.utils import pkcs7_pad, pkcs7_unpad

ByteString = bytes | bytearray | memoryview


class EncryptionContext(CipherContext):
    def update(self, msg: ByteString) -> bytes:
        if self._finalized:
            raise AlreadyFinalized(AlreadyFinalized.__doc__)
        elif not isinstance(msg, ByteString):
            raise TypeError(
                f"data needs to (bytes, bytearray, memoryview) not {type(msg).__name__}!"
            )
        algorithm = self.algorithm
        mode = self.mode
        data = bytearray()
        for chunk in _data_chunk(self.leftover + list(msg), algorithm.block_size):
            if len(chunk) != algorithm.block_size:
                self.leftover = chunk
                break
            chunk = mode.pre_encrypt_hook(chunk, self.state)
            chunk = mode.encrypt(algorithm, chunk)
            data.extend(mode.post_encrypt_hook(chunk, self.state))
        else:
            self.leftover.clear()
        return bytes(data)

    def finalize(self) -> bytes:
        if self._finalized:
            return b""
        self._finalized = True
        data = self.leftover
        # if data:
        if self.mode.needs_padding:
            data = self.mode.pad(data, self.algorithm)
        data = self.mode.pre_encrypt_hook(data, self.state)
        data = self.mode.encrypt(self.algorithm, data)
        data = self.mode.post_encrypt_hook(data, self.state)
        return bytes(data)
        # else:
        #     return b""


class DecryptionContext(CipherContext):
    def update(self, msg: ByteString) -> bytes:
        if self._finalized:
            raise AlreadyFinalized(AlreadyFinalized.__doc__)
        elif not isinstance(msg, ByteString):
            raise TypeError(
                f"data needs to (bytes, bytearray, memoryview) not {type(msg).__name__}!"
            )
        algorithm = self.algorithm
        mode = self.mode
        data = bytearray()
        for chunk in _data_chunk(self.leftover + list(msg), algorithm.block_size):
            if len(chunk) != algorithm.block_size:
                self.leftover = chunk
                break
            chunk = mode.pre_decrypt_hook(chunk, self.state)
            chunk = mode.decrypt(algorithm, chunk)
            data.extend(mode.post_decrypt_hook(chunk, self.state))
        else:
            self.leftover.clear()
        if data and self.mode.needs_padding:
            data = self.mode.unpad(data, self.algorithm, last_block=False)
        # pkcs7_unpad(data, algorithm)
        return bytes(data)

    def finalize(self) -> bytes:
        if self._finalized:
            return b""
        self._finalized = True
        data = self.leftover
        if data:
            data = self.mode.pre_decrypt_hook(data, self.state)
            data = self.mode.decrypt(self.algorithm, data)
            data = self.mode.post_decrypt_hook(data, self.state)
            if self.mode.needs_padding:
                data = self.mode.unpad(data, self.algorithm)
            return bytes(data)
        else:
            return b""


def _data_chunk(data: bytes, chunk_size: int) -> t.Generator[list[int], None, None]:
    for offset in range(0, len(data), chunk_size):
        yield data[offset : offset + chunk_size]


class Cipher:
    algorithm: Algorithm
    mode: Mode | None
    _iv: bytes | list[int] = b""
    nonce: bytes | list[int] = b""

    def __init__(self, algorithm: Algorithm, mode: Mode | None) -> None:
        try:
            if mode.name.upper() not in algorithm._valid_modes:
                raise InvalidMode(
                    f"{type(algorithm).__name__} does work with mode {mode.name}!"
                )
        except AttributeError:
            raise InvalidMode(
                f"Invalid Mode type for {type(algorithm).__name__}!"
            ) from None
        mode.validate_iv_and_nonce(algorithm)
        self.algorithm = algorithm
        self.mode = mode
        self._iv = list(mode.iv)

    def encryptor(self) -> EncryptionContext:
        return EncryptionContext(self.algorithm, self.mode)

    def decryptor(self) -> DecryptionContext:
        return DecryptionContext(self.algorithm, self.mode)

    @property
    @cache
    def iv(self) -> bytes:
        return bytes(self._iv)
