from pycryptor.pycrypt import modes as pymodes, cipher as pycipher
from pycryptor.pycrypt import aes as PyAES
from pycryptor.pycrypt.base import Algorithm
from pycryptor.pycrypt.cryptor_errors import (
    AlreadyFinalized as PyAlreadyFinalized,
    InvalidIVSize as PyInvalidIVSize,
)

try:
    from pycryptor.ccrypt import modes as cmodes, cipher as ccipher
    from pycryptor.ccrypt import aes as CAES
    from pycryptor.ccrypt.cryptor_errors import (
        AlreadyFinalized as CAlreadyFinalized,
        InvalidIVSize as CInvalidIVSize,
    )

    cython_c_version = True
except ImportError:
    CAES = None
    cmodes = None
    ccipher = None
    CAlreadyFinalized = None
    CInvalidIVSize = None
    cython_c_version = False
try:
    from pycryptor.cppcrypt import modes as cppmodes, cipher as cppcipher
    from pycryptor.cppcrypt import aes as CppAES
    from pycryptor.cppcrypt.cryptor_errors import (
        AlreadyFinalized as CppAlreadyFinalized,
        InvalidIVSize as CppInvalidIVSize,
    )

    cython_cpp_version = True
except ImportError:
    CppAES = None
    cppmodes = None
    cppcipher = None
    CppAlreadyFinalized = None
    CppInvalidIVSize = None
    cython_cpp_version = False
try:
    from pycryptor.rcrypt import modes as rmodes, cipher as rcipher
    from pycryptor.rcrypt import aes as RAES
    from pycryptor.rcrypt.cryptor_errors import (
        AlreadyFinalized as RAlreadyFinalized,
        InvalidIVSize as RInvalidIVSize,
    )

    rust_version = True
except ImportError:
    RAES = None
    rmodes = None
    rcipher = None
    RAlreadyFinalized = None
    RInvalidIVSize = None
    rust_version = False

import pytest

try:
    # from cryptography.hazmat.primitives.ciphers.algorithms import AES, AES128, AES256
    from cryptography.hazmat.primitives.ciphers import algorithms
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    from cryptography.exceptions import AlreadyFinalized
    from cryptography.hazmat.primitives.padding import PKCS7
except ImportError:
    algorithms = None
    Cipher = None
    modes = None
    AlreadyFinalized = None
from itertools import cycle, islice, product
from os import urandom
from string import printable
from types import ModuleType


if any([mod is None for mod in (algorithms, Cipher, modes, AlreadyFinalized)]):
    pytest.fail(
        "Missing cryptography AES implementation. Can not verify algorithm accuracy!"
    )


algo_param = [
    pytest.param(
        (
            b"a" * (bits // 8),
            getattr(algorithms, f"AES{bits}", algorithms.AES),
            getattr(mod, f"AES{bits}", None),
        ),
        marks=pytest.mark.skipif(not is_valid, reason=f"{extension_type} Module Unavailable"),
    )
    for (mod, is_valid, extension_type), bits in product(
        [
            (PyAES, True, "Python"),
            (CAES, cython_c_version, "C"),
            (CppAES, cython_cpp_version, "C++"),
            (RAES, rust_version, "Rust"),
        ],
        (128, 192, 256),
    )
] + [
    pytest.param(
        (b"a" * key_size, algorithms.AES, getattr(mod, "AES", None)),
        marks=pytest.mark.skipif(not is_valid, reason=f"{extension_type} Module Unavailable"),
    )
    for (mod, is_valid, extension_type) in [
            (PyAES, True, "Python"),
            (CAES, cython_c_version, "C"),
            (CppAES, cython_cpp_version, "C++"),
            (RAES, rust_version, "Rust"),
    ]
    for key_size in (16, 24, 32)
]


FinalizedErrors = tuple(
    filter(
        None,
        (PyAlreadyFinalized, CAlreadyFinalized, CppAlreadyFinalized, RAlreadyFinalized),
    )
)
InvalidIVErrors = tuple(
    filter(
        None,
        (PyInvalidIVSize, CInvalidIVSize, CppInvalidIVSize, RInvalidIVSize, ValueError),
    )
)


@pytest.fixture(params=algo_param)
def aes_algos(request):
    key, baseline_algo, test_algo = request.param
    if test_algo is None:
        pytest.skip(f"Missing {baseline_algo.name} Algorithm")
    return test_algo(key), baseline_algo(key)


@pytest.fixture
def mode_retriever():
    def get_module(algo: Algorithm) -> ModuleType:
        algo_mod_name = type(algo).__module__
        if ".pycrypt" in algo_mod_name:
            return pymodes
        elif "ccrypt" in algo_mod_name:
            return cmodes
        elif "cppcrypt" in algo_mod_name:
            return cppmodes
        else:
            return rmodes

    return get_module


@pytest.fixture
def cipher_retriever():
    def get_cipher_class(algo: Algorithm) -> pycipher.Cipher:
        algo_mod_name = type(algo).__module__
        if ".pycrypt" in algo_mod_name:
            return pycipher.Cipher
        elif "ccrypt" in algo_mod_name:
            return ccipher.Cipher
        elif "cppcrypt" in algo_mod_name:
            return cppcipher.Cipher
        else:
            return rcipher.Cipher

    return get_cipher_class


data_params = [
    pytest.param("a", marks=pytest.mark.xfail),
    b"a",
    pytest.param("fake" * 16, marks=pytest.mark.xfail),
    b"fake" * 64,
    pytest.param("".join(islice(cycle(printable), 100)), marks=pytest.mark.xfail),
    bytes(islice(cycle(printable.encode()), 100)),
]

# ["ECB", "CBC", "CFB", "OFB", "CTR", "GCM"]
BLOCK_SIZE: int = algorithms.AES.block_size // 8


@pytest.mark.parametrize("data", data_params)
def test_python_aes_class_ECB(aes_algos, data, mode_retriever, cipher_retriever):
    testing_algo, baseline_aglo = aes_algos
    baseline_cipher = Cipher(baseline_aglo, modes.ECB())
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "ECB")()
    )
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        b"".join(
            baseline_encryptor.update(padded_data[offset : offset + chunk_size])
            for offset in range(0, len(padded_data), chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    testing_encryptor = testing_cipher.encryptor()
    encryption_result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert len(encryption_result) == len(expected_encrytion_result)
    assert encryption_result == expected_encrytion_result
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = (
        unpadder.update(
            b"".join(
                baseline_decryptor.update(
                    expected_encrytion_result[offset : offset + chunk_size]
                )
                for offset in range(0, len(expected_encrytion_result), chunk_size)
            )
            + baseline_decryptor.finalize()
        )
        + unpadder.finalize()
    )
    decryption_result = (
        b"".join(
            testing_decryptor.update(encryption_result[offset : offset + chunk_size])
            for offset in range(0, len(encryption_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize(
    "iv",
    [
        urandom(BLOCK_SIZE),
        pytest.param(
            urandom(BLOCK_SIZE + 1),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),
    ],
)
def test_python_aes_class_with_CBC(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    baseline_cipher = Cipher(baseline_aglo, getattr(modes, "CBC")(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CBC")(iv)
    )
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    padded_data = padder.update(data) + padder.finalize()
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = (
        b"".join(
            baseline_encryptor.update(padded_data[offset : offset + chunk_size])
            for offset in range(0, len(padded_data), chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    unpadder = Padding.unpadder()
    expected_result = (
        unpadder.update(
            b"".join(
                baseline_decryptor.update(expected_result[offset : offset + chunk_size])
                for offset in range(0, len(expected_result), chunk_size)
            )
            + baseline_decryptor.finalize()
        )
        + unpadder.finalize()
    )
    result = (
        b"".join(
            testing_decryptor.update(result[offset : offset + chunk_size])
            for offset in range(0, len(result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("mode_name", ["CFB", "OFB"])
@pytest.mark.parametrize(
    "iv",
    [
        urandom(BLOCK_SIZE),
        pytest.param(
            urandom(BLOCK_SIZE + 1),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),
    ],
)
def test_python_aes_class_with_iv_or_nonce_modes(
    aes_algos, data, mode_retriever, mode_name, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    baseline_cipher = Cipher(baseline_aglo, getattr(modes, mode_name)(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), mode_name)(iv)
    )
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = (
        b"".join(
            baseline_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_result = (
        b"".join(
            baseline_decryptor.update(expected_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_result), chunk_size)
        )
        + baseline_decryptor.finalize()
    )
    result = (
        b"".join(
            testing_decryptor.update(result[offset : offset + chunk_size])
            for offset in range(0, len(result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


def create_nonce(inital_bytes: bytes) -> bytes:
    return inital_bytes


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize(
    "iv",
    [
        urandom(BLOCK_SIZE),
        pytest.param(
            urandom(BLOCK_SIZE + 1),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),
    ],
)
@pytest.mark.skip(reason="No CTR algorithm yet")
def test_python_aes_class_CTR(aes_algos, data, mode_retriever, cipher_retriever, iv):
    testing_algo, baseline_aglo = aes_algos
    baseline_cipher = Cipher(baseline_aglo, modes.CTR(create_nonce(iv)))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CTR")(create_nonce(iv))
    )
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = (
        b"".join(
            baseline_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_result = (
        b"".join(
            baseline_decryptor.update(expected_result[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_decryptor.finalize()
    )
    result = (
        b"".join(
            testing_decryptor.update(result[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize(
    "iv",
    [
        urandom(BLOCK_SIZE),
        pytest.param(
            urandom(BLOCK_SIZE + 1),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),
    ],
)
@pytest.mark.skip(reason="No GCM algorithm yet")
def test_python_aes_class_GCM(aes_algos, data, mode_retriever, cipher_retriever, iv):
    testing_algo, baseline_aglo = aes_algos
    tag = urandom(
        12
    )  # https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.modes.GCM
    baseline_cipher = Cipher(baseline_aglo, modes.GCM(iv, tag))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "GCM")(iv, tag)
    )
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = (
        b"".join(
            baseline_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    assert testing_encryptor.tag == baseline_encryptor.tag
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_result = (
        b"".join(
            baseline_decryptor.update(expected_result[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_decryptor.finalize()
    )
    result = (
        b"".join(
            testing_decryptor.update(result[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_result
    assert testing_decryptor.tag == baseline_decryptor.tag
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)
