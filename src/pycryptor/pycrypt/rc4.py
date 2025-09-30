from __future__ import annotations as _
import typing as t


RC4_Data = t.Generator[bytes, None, None]
InputData = t.Union[bytes, memoryview]


def _generate_key(key: InputData) -> t.List[int]:
    S = list(range(256))
    j = 0
    key_length = len(key)
    for i in range(256):
        j = (j + S[i] + key[i % key_length]) % 256
        S[i], S[j] = S[j], S[i]
    return S


def rc4_v1(key: bytes, plaintext: InputData) -> bytes:
    """Version 1"""
    if not isinstance(plaintext, InputData):
        raise TypeError(
            f"plaintext should be bytes or memoryview, not {type(plaintext).__name__}!"
        )
    stream_key = _generate_key(key)
    result = [0] * len(plaintext)
    i = j = 0
    for index, char in enumerate(plaintext):
        i = (i + 1) % 256
        j = (j + stream_key[i]) % 256
        stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
        char ^= stream_key[(stream_key[i] + stream_key[j]) % 256]
        result[index] = char
    return bytes(result)


def rc4(key: bytes, plaintext: InputData) -> bytes:
    """Version 2"""
    if not isinstance(plaintext, InputData):
        raise TypeError(
            f"plaintext should be bytes or memoryview, not {type(plaintext).__name__}!"
        )
    stream_key = _generate_key(key)
    msg_len = len(plaintext)
    result = [0] * msg_len
    i = j = 0
    for index in range(msg_len):
        i = (i + 1) % 256
        j = (j + stream_key[i]) % 256
        stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
        result[index] = (
            plaintext[index] ^ stream_key[(stream_key[i] + stream_key[j]) % 256]
        )
    return bytes(result)


def rc4_stream(key: bytes, plaintext: InputData, chunk_size: int = 64) -> RC4_Data:
    if not isinstance(plaintext, InputData):
        raise TypeError(
            f"plaintext should be bytes or memoryview, not {type(plaintext).__name__}!"
        )
    if not isinstance(chunk_size, int):
        raise TypeError(f"{chunk_size!r} is not an interger!")
    elif chunk_size < 1:
        raise ValueError("chunk_size should be a positive integer!")
    stream_key = _generate_key(key)
    result = bytearray()
    i = j = 0
    for char in plaintext:
        i = (i + 1) % 256
        j = (j + stream_key[i]) % 256
        stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
        char ^= stream_key[(stream_key[i] + stream_key[j]) % 256]
        result.append(char)
        if len(result) == chunk_size:
            yield bytes(result)
            result.clear()
    if result:
        yield bytes(result)


class RC4(object):
    block_size: int = 0  #  128 bits
    key_size: int = 0  #  128, 192, 256 bits - 16, 24, 32 bytes
    __key: bytes
    __expanded_keys: t.List[int]

    def __init__(self, key: t.AnyStr) -> None:
        if not isinstance(key, InputData):
            raise TypeError(
                f"key should be bytes or memoryview, not {type(key).__name__}!"
            )
        self.__key = key
        self.__expanded_keys = _generate_key(key)
        self.__i = 0
        self.__j = 0

    @property
    def key(self) -> bytes:
        return self.__key

    @property
    def key_stream(self) -> bytes:
        return bytes(self.__expanded_keys)

    def copy(self) -> RC4:
        return self.__class__(self.__key)

    def update(self, plaintext: t.AnyStr) -> bytes:
        if not isinstance(plaintext, InputData):
            raise TypeError(
                f"plaintext should be bytes or memoryview, not {type(plaintext).__name__}!"
            )
        result = [0] * len(plaintext)
        i = self.__i
        j = self.__j
        stream_key = self.__expanded_keys
        for index, char in enumerate(plaintext):
            i = (i + 1) % 256
            j = (j + stream_key[i]) % 256
            stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
            char ^= stream_key[(stream_key[i] + stream_key[j]) % 256]
            result[index] = char
        self.__i = i
        self.__j = j
        return bytes(result)
