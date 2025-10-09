import pycryptor.pycrypt.cryptor_errors as crypt_errors
from pycryptor.pycrypt.aes.aes_lookup import (
    _g_mult_by_2,
    _g_mult_by_3,
    _g_mult_by_9,
    _g_mult_by_11,
    _g_mult_by_13,
    _g_mult_by_14,
)
from pycryptor.pycrypt.base import Algorithm
from functools import cache
from types import MappingProxyType
import typing as t


class AES(Algorithm):
    block_size: int = 16  #  128 bits
    key_size: int  #  128, 192, 256 bits - 16, 24, 32 bytes
    _round_dict: MappingProxyType[int, int] = MappingProxyType({16: 10, 24: 12, 32: 14})
    keys_sizes: t.FrozenSet[int] = frozenset(_round_dict)
    _key: bytes
    _expanded_keys: t.List[int]
    _rounds: int
    _valid_modes: t.FrozenSet[str] = frozenset(["ECB", "CBC", "CFB", "OFB", "CTR"])

    def __init__(self, key: t.AnyStr) -> None:
        if isinstance(key, str):
            try:
                key = key.encode()
            except AttributeError:
                pass
        elif not isinstance(key, bytes):
            raise crypt_errors.CryptoKeyError("Key should be bytes!")
        size = len(key)
        rounds = self._round_dict.get(size)
        if rounds is None:
            msg = f"Incorrect key size {size}: should be (16, 24, or 32)"
            raise crypt_errors.CryptoKeyError(msg)
        self._key = key
        self.key_size = size * 8
        self._rounds = rounds
        self._expanded_keys = expand_key(list(key), size, rounds)

    @property
    def key(self) -> bytes:
        return self._key

    @property
    @cache
    def expanded_key(self) -> bytes:
        return bytes(self._expanded_keys)

    def encrypt(self, text: t.Union[t.AnyStr, t.List[int]]) -> bytes:
        if isinstance(text, str):
            state = list(text.encode())
        elif isinstance(text, bytes):
            state = list(text)
        elif isinstance(text, list):
            state = text
        else:
            raise TypeError(
                f"text should be str, bytes, or list[int], not {type(text).__name__}"
            )
        _add_key(state, self._expanded_keys[:16])
        sub_key_offset = 16
        for _ in range(1, self._rounds):
            _sub_bytes(state)
            _shift_rows(state)
            _mix_columns(state)
            _add_key(state, self._expanded_keys[sub_key_offset : sub_key_offset + 16])
            sub_key_offset += 16
        _sub_bytes(state)
        _shift_rows(state)
        _add_key(state, self._expanded_keys[sub_key_offset : sub_key_offset + 16])
        return bytes(state)

    def decrypt(self, text: t.Union[bytes, t.List[int]]) -> bytes:
        state = list(text)
        _add_key(state, self._expanded_keys[-16:])
        _inv_shift_rows(state)
        _inv_sub_bytes(state)
        sub_key_offset = self._rounds * 16
        for _ in range(self._rounds, 1, -1):
            _add_key(state, self._expanded_keys[sub_key_offset - 16 : sub_key_offset])
            _inv_mix_columns(state)
            _inv_shift_rows(state)
            _inv_sub_bytes(state)
            sub_key_offset -= 16
        _add_key(state, self._expanded_keys[:16])
        return bytes(state)


class AES128(AES):
    key_size: int = 16
    keys_sizes: t.FrozenSet[int] = frozenset([16])
    _rounds: int = 10

    def __init__(self, key: t.AnyStr) -> None:
        if isinstance(key, str):
            try:
                key = key.encode()
            except AttributeError:
                pass
        elif not isinstance(key, bytes):
            raise crypt_errors.CryptoKeyError("Key should be bytes!")
        size = len(key)
        if size != self.key_size:
            msg = f"Incorrect key size {size}: should be 16!"
            raise crypt_errors.CryptoKeyError(msg)
        self._key = key
        self.key_size = size * 8
        self._expanded_keys = expand_key_small(list(key), size, self._rounds)


class AES192(AES):
    key_size: int = 24
    keys_sizes: t.FrozenSet[int] = frozenset([24])
    _rounds: int = 12

    def __init__(self, key: t.AnyStr) -> None:
        if isinstance(key, str):
            try:
                key = key.encode()
            except AttributeError:
                pass
        elif not isinstance(key, bytes):
            raise crypt_errors.CryptoKeyError("Key should be bytes!")
        size = len(key)
        if size != self.key_size:
            msg = f"Incorrect key size {size}: should be 24!"
            raise crypt_errors.CryptoKeyError(msg)
        self._key = key
        self.key_size = size * 8
        self._expanded_keys = expand_key_small(list(key), size, self._rounds)


class AES256(AES):
    key_size: int = 32
    keys_sizes: t.FrozenSet[int] = frozenset([32])
    _rounds: int = 14

    def __init__(self, key: t.AnyStr) -> None:
        if isinstance(key, str):
            try:
                key = key.encode()
            except AttributeError:
                pass
        elif not isinstance(key, bytes):
            raise crypt_errors.CryptoKeyError("Key should be bytes!")
        size = len(key)
        if size != self.key_size:
            msg = f"Incorrect key size {size}: should be 32!"
            raise crypt_errors.CryptoKeyError(msg)
        self._key = key
        self.key_size = size * 8
        self._expanded_keys = expand_key_256(list(key), size, self._rounds)


def _add_key(state: t.List[int], sub_key: t.List[int]) -> bytes:
    """Bit-wise XOR current state with expanded key"""
    for index in range(16):
        state[index] ^= sub_key[index]


def _sub_bytes(state: t.List[int]) -> None:
    state[:] = [_sbox[char] for char in state]


def _inv_sub_bytes(state: t.List[int]) -> None:
    state[:] = [_inv_sbox[char] for char in state]


def _shift_rows(state: t.List[int]) -> None:
    for row in range(1, 4):
        mid = row * 5
        state[row::4] = state[mid::4] + state[row:mid:4]


def _inv_shift_rows(state: t.List[int]) -> None:
    for row in range(1, 4):
        chunk = state[row::4]
        state[row::4] = chunk[-row:] + chunk[:-row]


def _mix_columns(state: t.List[int]) -> None:
    for col in range(0, 16, 4):
        state[col : col + 4] = _calc_mix_columns(*state[col : col + 4])


def _inv_mix_columns(state: t.List[int]) -> None:
    for col in range(0, 16, 4):
        state[col : col + 4] = _calc_inv_mix_columns(*state[col : col + 4])


def _calc_mix_columns(a0: int, a1: int, a2: int, a3: int) -> list[int]:
    r0 = _g_mult_by_2[a0] ^ _g_mult_by_3[a1] ^ a2 ^ a3
    r1 = a0 ^ _g_mult_by_2[a1] ^ _g_mult_by_3[a2] ^ a3
    r2 = a0 ^ a1 ^ _g_mult_by_2[a2] ^ _g_mult_by_3[a3]
    r3 = _g_mult_by_3[a0] ^ a1 ^ a2 ^ _g_mult_by_2[a3]
    return [r0, r1, r2, r3]


def _calc_inv_mix_columns(a0: int, a1: int, a2: int, a3: int) -> list[int]:
    r0 = _g_mult_by_14[a0] ^ _g_mult_by_11[a1] ^ _g_mult_by_13[a2] ^ _g_mult_by_9[a3]
    r1 = _g_mult_by_9[a0] ^ _g_mult_by_14[a1] ^ _g_mult_by_11[a2] ^ _g_mult_by_13[a3]
    r2 = _g_mult_by_13[a0] ^ _g_mult_by_9[a1] ^ _g_mult_by_14[a2] ^ _g_mult_by_11[a3]
    r3 = _g_mult_by_11[a0] ^ _g_mult_by_13[a1] ^ _g_mult_by_9[a2] ^ _g_mult_by_14[a3]
    return [r0, r1, r2, r3]


r_con = [
    0x00,
    0x01,
    0x02,
    0x04,
    0x08,
    0x10,
    0x20,
    0x40,
    0x80,
    0x1B,
    0x36,
    0x6C,
    0xD8,
    0xAB,
    0x4D,
    0x9A,
    0x2F,
    0x5E,
    0xBC,
    0x63,
    0xC6,
    0x97,
    0x35,
    0x6A,
    0xD4,
    0xB3,
    0x7D,
    0xFA,
    0xEF,
    0xC5,
    0x91,
    0x39,
]


def expand_key(key: t.List[int], key_size: int, rounds: int) -> t.List[int]:
    expanded_size = (rounds + 1) * 16
    exp_key = [0] * expanded_size
    offset = key_size
    exp_key[:offset] = key
    iteration = 1
    while offset < expanded_size:
        word = exp_key[offset - 4 : offset]
        if (offset % key_size) == 0:
            word = [_sbox[char] for char in word[1:] + word[0:1]]
            word[0] ^= r_con[iteration]
            iteration += 1
        if key_size == 32 and ((offset % key_size) == 16):
            word = [_sbox[char] for char in word]
        for index, char in enumerate(word, start=offset):
            exp_key[index] = exp_key[index - key_size] ^ char
        offset += 4
    return exp_key


def expand_key_small(key: t.List[int], key_size: int, rounds: int) -> t.List[int]:
    expanded_size = (rounds + 1) * 16
    exp_key = [0] * expanded_size
    offset = key_size
    exp_key[:offset] = key
    iteration = 1
    while offset < expanded_size:
        word = exp_key[offset - 4 : offset]
        if (offset % key_size) == 0:
            word = [_sbox[char] for char in word[1:] + word[0:1]]
            word[0] ^= r_con[iteration]
            iteration += 1
        for index, char in enumerate(word, start=offset):
            exp_key[index] = exp_key[index - key_size] ^ char
        offset += 4
    return exp_key


def expand_key_256(key: t.List[int], key_size: int, rounds: int) -> t.List[int]:
    expanded_size = (rounds + 1) * 16
    exp_key = [0] * expanded_size
    offset = key_size
    exp_key[:offset] = key
    iteration = 1
    while offset < expanded_size:
        word = exp_key[offset - 4 : offset]
        if (offset % key_size) == 0:
            word = [_sbox[char] for char in word[1:] + word[0:1]]
            word[0] ^= r_con[iteration]
            iteration += 1
        if (offset % key_size) == 16:
            word = [_sbox[char] for char in word]
        for index, char in enumerate(word, start=offset):
            exp_key[index] = exp_key[index - key_size] ^ char
        offset += 4
    return exp_key


_sbox = [
    0x63,
    0x7C,
    0x77,
    0x7B,
    0xF2,
    0x6B,
    0x6F,
    0xC5,
    0x30,
    0x1,
    0x67,
    0x2B,
    0xFE,
    0xD7,
    0xAB,
    0x76,
    0xCA,
    0x82,
    0xC9,
    0x7D,
    0xFA,
    0x59,
    0x47,
    0xF0,
    0xAD,
    0xD4,
    0xA2,
    0xAF,
    0x9C,
    0xA4,
    0x72,
    0xC0,
    0xB7,
    0xFD,
    0x93,
    0x26,
    0x36,
    0x3F,
    0xF7,
    0xCC,
    0x34,
    0xA5,
    0xE5,
    0xF1,
    0x71,
    0xD8,
    0x31,
    0x15,
    0x4,
    0xC7,
    0x23,
    0xC3,
    0x18,
    0x96,
    0x5,
    0x9A,
    0x7,
    0x12,
    0x80,
    0xE2,
    0xEB,
    0x27,
    0xB2,
    0x75,
    0x9,
    0x83,
    0x2C,
    0x1A,
    0x1B,
    0x6E,
    0x5A,
    0xA0,
    0x52,
    0x3B,
    0xD6,
    0xB3,
    0x29,
    0xE3,
    0x2F,
    0x84,
    0x53,
    0xD1,
    0x0,
    0xED,
    0x20,
    0xFC,
    0xB1,
    0x5B,
    0x6A,
    0xCB,
    0xBE,
    0x39,
    0x4A,
    0x4C,
    0x58,
    0xCF,
    0xD0,
    0xEF,
    0xAA,
    0xFB,
    0x43,
    0x4D,
    0x33,
    0x85,
    0x45,
    0xF9,
    0x2,
    0x7F,
    0x50,
    0x3C,
    0x9F,
    0xA8,
    0x51,
    0xA3,
    0x40,
    0x8F,
    0x92,
    0x9D,
    0x38,
    0xF5,
    0xBC,
    0xB6,
    0xDA,
    0x21,
    0x10,
    0xFF,
    0xF3,
    0xD2,
    0xCD,
    0xC,
    0x13,
    0xEC,
    0x5F,
    0x97,
    0x44,
    0x17,
    0xC4,
    0xA7,
    0x7E,
    0x3D,
    0x64,
    0x5D,
    0x19,
    0x73,
    0x60,
    0x81,
    0x4F,
    0xDC,
    0x22,
    0x2A,
    0x90,
    0x88,
    0x46,
    0xEE,
    0xB8,
    0x14,
    0xDE,
    0x5E,
    0xB,
    0xDB,
    0xE0,
    0x32,
    0x3A,
    0xA,
    0x49,
    0x6,
    0x24,
    0x5C,
    0xC2,
    0xD3,
    0xAC,
    0x62,
    0x91,
    0x95,
    0xE4,
    0x79,
    0xE7,
    0xC8,
    0x37,
    0x6D,
    0x8D,
    0xD5,
    0x4E,
    0xA9,
    0x6C,
    0x56,
    0xF4,
    0xEA,
    0x65,
    0x7A,
    0xAE,
    0x8,
    0xBA,
    0x78,
    0x25,
    0x2E,
    0x1C,
    0xA6,
    0xB4,
    0xC6,
    0xE8,
    0xDD,
    0x74,
    0x1F,
    0x4B,
    0xBD,
    0x8B,
    0x8A,
    0x70,
    0x3E,
    0xB5,
    0x66,
    0x48,
    0x3,
    0xF6,
    0xE,
    0x61,
    0x35,
    0x57,
    0xB9,
    0x86,
    0xC1,
    0x1D,
    0x9E,
    0xE1,
    0xF8,
    0x98,
    0x11,
    0x69,
    0xD9,
    0x8E,
    0x94,
    0x9B,
    0x1E,
    0x87,
    0xE9,
    0xCE,
    0x55,
    0x28,
    0xDF,
    0x8C,
    0xA1,
    0x89,
    0xD,
    0xBF,
    0xE6,
    0x42,
    0x68,
    0x41,
    0x99,
    0x2D,
    0xF,
    0xB0,
    0x54,
    0xBB,
    0x16,
]


_inv_sbox = [
    0x52,
    0x9,
    0x6A,
    0xD5,
    0x30,
    0x36,
    0xA5,
    0x38,
    0xBF,
    0x40,
    0xA3,
    0x9E,
    0x81,
    0xF3,
    0xD7,
    0xFB,
    0x7C,
    0xE3,
    0x39,
    0x82,
    0x9B,
    0x2F,
    0xFF,
    0x87,
    0x34,
    0x8E,
    0x43,
    0x44,
    0xC4,
    0xDE,
    0xE9,
    0xCB,
    0x54,
    0x7B,
    0x94,
    0x32,
    0xA6,
    0xC2,
    0x23,
    0x3D,
    0xEE,
    0x4C,
    0x95,
    0xB,
    0x42,
    0xFA,
    0xC3,
    0x4E,
    0x8,
    0x2E,
    0xA1,
    0x66,
    0x28,
    0xD9,
    0x24,
    0xB2,
    0x76,
    0x5B,
    0xA2,
    0x49,
    0x6D,
    0x8B,
    0xD1,
    0x25,
    0x72,
    0xF8,
    0xF6,
    0x64,
    0x86,
    0x68,
    0x98,
    0x16,
    0xD4,
    0xA4,
    0x5C,
    0xCC,
    0x5D,
    0x65,
    0xB6,
    0x92,
    0x6C,
    0x70,
    0x48,
    0x50,
    0xFD,
    0xED,
    0xB9,
    0xDA,
    0x5E,
    0x15,
    0x46,
    0x57,
    0xA7,
    0x8D,
    0x9D,
    0x84,
    0x90,
    0xD8,
    0xAB,
    0x0,
    0x8C,
    0xBC,
    0xD3,
    0xA,
    0xF7,
    0xE4,
    0x58,
    0x5,
    0xB8,
    0xB3,
    0x45,
    0x6,
    0xD0,
    0x2C,
    0x1E,
    0x8F,
    0xCA,
    0x3F,
    0xF,
    0x2,
    0xC1,
    0xAF,
    0xBD,
    0x3,
    0x1,
    0x13,
    0x8A,
    0x6B,
    0x3A,
    0x91,
    0x11,
    0x41,
    0x4F,
    0x67,
    0xDC,
    0xEA,
    0x97,
    0xF2,
    0xCF,
    0xCE,
    0xF0,
    0xB4,
    0xE6,
    0x73,
    0x96,
    0xAC,
    0x74,
    0x22,
    0xE7,
    0xAD,
    0x35,
    0x85,
    0xE2,
    0xF9,
    0x37,
    0xE8,
    0x1C,
    0x75,
    0xDF,
    0x6E,
    0x47,
    0xF1,
    0x1A,
    0x71,
    0x1D,
    0x29,
    0xC5,
    0x89,
    0x6F,
    0xB7,
    0x62,
    0xE,
    0xAA,
    0x18,
    0xBE,
    0x1B,
    0xFC,
    0x56,
    0x3E,
    0x4B,
    0xC6,
    0xD2,
    0x79,
    0x20,
    0x9A,
    0xDB,
    0xC0,
    0xFE,
    0x78,
    0xCD,
    0x5A,
    0xF4,
    0x1F,
    0xDD,
    0xA8,
    0x33,
    0x88,
    0x7,
    0xC7,
    0x31,
    0xB1,
    0x12,
    0x10,
    0x59,
    0x27,
    0x80,
    0xEC,
    0x5F,
    0x60,
    0x51,
    0x7F,
    0xA9,
    0x19,
    0xB5,
    0x4A,
    0xD,
    0x2D,
    0xE5,
    0x7A,
    0x9F,
    0x93,
    0xC9,
    0x9C,
    0xEF,
    0xA0,
    0xE0,
    0x3B,
    0x4D,
    0xAE,
    0x2A,
    0xF5,
    0xB0,
    0xC8,
    0xEB,
    0xBB,
    0x3C,
    0x83,
    0x53,
    0x99,
    0x61,
    0x17,
    0x2B,
    0x4,
    0x7E,
    0xBA,
    0x77,
    0xD6,
    0x26,
    0xE1,
    0x69,
    0x14,
    0x63,
    0x55,
    0x21,
    0xC,
    0x7D,
]
