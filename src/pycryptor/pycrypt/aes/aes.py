import pycryptor.pycrypt.cryptor_errors as crypt_errors
from pycryptor.pycrypt.aes.aes_lookup import _g_mult_by_2, _g_mult_by_3, _g_mult_by_9, _g_mult_by_11, _g_mult_by_13, _g_mult_by_14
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
    _valid_modes: t.FrozenSet[str] = frozenset(["ECB", "CBC", "CFB", "OFB"])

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
            raise TypeError(f"text should be str, bytes, or list[int], not {type(text).__name__}")
        _add_key(state, self._expanded_keys[:16])
        sub_key_offset = 16
        for _ in range(1, self._rounds):
            _sub_bytes(state)
            _shift_rows(state)
            _mix_columns(state)
            _add_key(state, self._expanded_keys[sub_key_offset:sub_key_offset+16])
            sub_key_offset += 16
        _sub_bytes(state)
        _shift_rows(state)
        _add_key(state, self._expanded_keys[sub_key_offset:sub_key_offset+16])
        return bytes(state)

    def decrypt(self, text: t.Union[bytes, t.List[int]]) -> bytes:
        state = list(text)
        _add_key(state, self._expanded_keys[-16:])
        _inv_shift_rows(state)
        _inv_sub_bytes(state)
        sub_key_offset = self._rounds * 16
        for _ in range(self._rounds, 1, -1):
            _add_key(state, self._expanded_keys[sub_key_offset-16:sub_key_offset])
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
        state[row::4] = chunk[-row:]+chunk[:-row]


def _mix_columns(state: t.List[int]) -> None:
    for col in range(0, 16, 4):
        state[col:col+4] = _calc_mix_columns(*state[col:col+4])


def _inv_mix_columns(state: t.List[int]) -> None:
    for col in range(0, 16, 4):
        state[col:col+4] = _calc_inv_mix_columns(*state[col:col+4])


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
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A,
    0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91, 0x39,
]


def expand_key(key: t.List[int], key_size: int, rounds: int) -> t.List[int]:
    expanded_size = (rounds + 1) * 16
    exp_key = [0] * expanded_size
    offset = key_size
    exp_key[:offset] = key
    iteration = 1
    while offset < expanded_size:
        word = exp_key[offset-4:offset]
        if (offset % key_size) == 0:
            word = [_sbox[char] for char in word[1:] + word[0:1]]
            word[0] ^= r_con[iteration]
            iteration += 1
        if key_size == 32 and ((offset % key_size) == 16):
            word = [_sbox[char] for char in word]
        for index, char in enumerate(word, start=offset):
            exp_key[index] = exp_key[index-key_size] ^ char
        offset += 4
    return exp_key


def expand_key_small(key: t.List[int], key_size: int, rounds: int) -> t.List[int]:
    expanded_size = (rounds + 1) * 16
    exp_key = [0] * expanded_size
    offset = key_size
    exp_key[:offset] = key
    iteration = 1
    while offset < expanded_size:
        word = exp_key[offset-4:offset]
        if (offset % key_size) == 0:
            word = [_sbox[char] for char in word[1:] + word[0:1]]
            word[0] ^= r_con[iteration]
            iteration += 1
        for index, char in enumerate(word, start=offset):
            exp_key[index] = exp_key[index-key_size] ^ char
        offset += 4
    return exp_key


def expand_key_256(key: t.List[int], key_size: int, rounds: int) -> t.List[int]:
    expanded_size = (rounds + 1) * 16
    exp_key = [0] * expanded_size
    offset = key_size
    exp_key[:offset] = key
    iteration = 1
    while offset < expanded_size:
        word = exp_key[offset-4:offset]
        if (offset % key_size) == 0:
            word = [_sbox[char] for char in word[1:] + word[0:1]]
            word[0] ^= r_con[iteration]
            iteration += 1
        if ((offset % key_size) == 16):
            word = [_sbox[char] for char in word]
        for index, char in enumerate(word, start=offset):
            exp_key[index] = exp_key[index-key_size] ^ char
        offset += 4
    return exp_key


_sbox = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x1, 0x67, 0x2b, 0xfe, 0xd7,
         0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf,
         0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5,
         0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x4, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x5, 0x9a,
         0x7, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x9, 0x83, 0x2c, 0x1a, 0x1b, 0x6e,
         0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x0, 0xed,
         0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef,
         0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x2, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
         0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff,
         0xf3, 0xd2, 0xcd, 0xc, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d,
         0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
         0xb8, 0x14, 0xde, 0x5e, 0xb, 0xdb, 0xe0, 0x32, 0x3a, 0xa, 0x49, 0x6, 0x24, 0x5c,
         0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
         0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x8, 0xba, 0x78, 0x25, 0x2e,
         0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
         0xb5, 0x66, 0x48, 0x3, 0xf6, 0xe, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
         0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55,
         0x28, 0xdf, 0x8c, 0xa1, 0x89, 0xd, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0xf,
         0xb0, 0x54, 0xbb, 0x16]


_inv_sbox = [0x52, 0x9, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81,
             0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e,
             0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23,
             0x3d, 0xee, 0x4c, 0x95, 0xb, 0x42, 0xfa, 0xc3, 0x4e, 0x8, 0x2e, 0xa1, 0x66,
             0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 0x72,
             0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65,
             0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46,
             0x57, 0xa7, 0x8d, 0x9d, 0x84, 0x90, 0xd8, 0xab, 0x0, 0x8c, 0xbc, 0xd3, 0xa,
             0xf7, 0xe4, 0x58, 0x5, 0xb8, 0xb3, 0x45, 0x6, 0xd0, 0x2c, 0x1e, 0x8f, 0xca,
             0x3f, 0xf, 0x2, 0xc1, 0xaf, 0xbd, 0x3, 0x1, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11,
             0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
             0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c,
             0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7,
             0x62, 0xe, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79,
             0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4, 0x1f, 0xdd, 0xa8, 0x33,
             0x88, 0x7, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f, 0x60,
             0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0xd, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9,
             0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb,
             0x3c, 0x83, 0x53, 0x99, 0x61, 0x17, 0x2b, 0x4, 0x7e, 0xba, 0x77, 0xd6, 0x26,
             0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0xc, 0x7d]
