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
    from cryptography.hazmat.primitives.ciphers import algorithms
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    from cryptography.exceptions import AlreadyFinalized
    from cryptography.hazmat.primitives.padding import PKCS7
    baseline_implemenation = True
except ImportError:
    algorithms = None
    Cipher = None
    modes = None
    AlreadyFinalized = None
    baseline_implemenation = False
from itertools import cycle, islice, product
from os import urandom
from types import ModuleType


if not baseline_implemenation:
    pytest.fail(
        "Missing cryptography AES implementation. Can not verify algorithm accuracy!"
    )


BLOCK_SIZE: int = algorithms.AES.block_size // 8


pytestmark = pytest.mark.AES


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
        (PyInvalidIVSize, CInvalidIVSize, CppInvalidIVSize, RInvalidIVSize, TypeError),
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
    pytest.param("b", marks=pytest.mark.xfail),
    b"a",
    pytest.param("baba" * 16, marks=pytest.mark.xfail),
    b"fake" * 16,
    pytest.param("".join(islice(cycle("ba"), 100)), marks=pytest.mark.xfail),
    bytes(islice(cycle(b"fake"), 100)),
]


@pytest.fixture
def long_data() -> bytes:
    return b"happy birthday" * 500


@pytest.fixture
def static_iv() -> bytes:
    return b"b" * BLOCK_SIZE


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
@pytest.mark.ECB
def test_python_aes_class_ECB_encryption(aes_algos, data, mode_retriever, cipher_retriever):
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
    expected_encrytion_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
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
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
@pytest.mark.ECB
def test_python_aes_class_ECB_decryption(aes_algos, data, mode_retriever, cipher_retriever):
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
    expected_encrytion_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = unpadder.update(baseline_decryptor.update(expected_encrytion_result) + baseline_decryptor.finalize()) + unpadder.finalize()
    decryption_result = (
        b"".join(
            testing_decryptor.update(expected_encrytion_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_encrytion_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.encryption
@pytest.mark.ECB
def test_python_aes_class_ECB_encryption_long(aes_algos, mode_retriever, cipher_retriever, long_data):
    data = long_data
    testing_algo, baseline_aglo = aes_algos
    baseline_cipher = Cipher(baseline_aglo, modes.ECB())
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "ECB")()
    )
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    baseline_encryptor = baseline_cipher.encryptor()
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    encryption_result = testing_encryptor.update(data) + testing_encryptor.finalize()
    assert len(encryption_result) == len(expected_encrytion_result)
    assert encryption_result == expected_encrytion_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.decryption
@pytest.mark.ECB
def test_python_aes_class_ECB_decryption_long(aes_algos, mode_retriever, cipher_retriever, long_data):
    data = long_data
    testing_algo, baseline_aglo = aes_algos
    baseline_cipher = Cipher(baseline_aglo, modes.ECB())
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "ECB")()
    )
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    baseline_encryptor = baseline_cipher.encryptor()
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = unpadder.update(baseline_decryptor.update(expected_encrytion_result) + baseline_decryptor.finalize()) + unpadder.finalize()
    decryption_result = testing_decryptor.update(expected_encrytion_result) + testing_decryptor.finalize()
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.parametrize(
    "iv",
    [
        
        bytes(range(BLOCK_SIZE)),
        pytest.param(
            bytes(range(BLOCK_SIZE + 5)),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),        pytest.param(
            bytes(range(BLOCK_SIZE)).decode(),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),
    ],
)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
@pytest.mark.CBC
def test_python_aes_class_with_CBC_encryption(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, getattr(modes, "CBC")(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CBC")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CBC(iv))
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    padded_data = padder.update(data if isinstance(data, bytes) else data.encode()) + padder.finalize()
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.parametrize(
    "iv",
    [
        
        bytes(range(BLOCK_SIZE)),
        pytest.param(
            bytes(range(BLOCK_SIZE + 5)),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),        pytest.param(
            bytes(range(BLOCK_SIZE)).decode(),
            marks=pytest.mark.xfail(raises=InvalidIVErrors),
        ),
    ],
)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
@pytest.mark.CBC
def test_python_aes_class_with_CBC_decryption(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, getattr(modes, "CBC")(iv))
    print(f"{testing_algo=} {data=} {iv=}")
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CBC")(iv)
    )
    if isinstance(data, str):
        testing_cipher_class(
            testing_algo, getattr(mode_retriever(testing_algo), "CBC")(iv)
        ).decryptor().update(data)
    baseline_cipher = Cipher(baseline_aglo, modes.CBC(iv))
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    padded_data = padder.update(data if isinstance(data, bytes) else data.encode()) + padder.finalize()
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = unpadder.update(baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()) + unpadder.finalize()
    result = (
        b"".join(
            testing_decryptor.update(expected_encryption_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_encryption_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.encryption
@pytest.mark.CBC
def test_python_aes_class_with_CBC_encryption_long(
    aes_algos, mode_retriever, cipher_retriever, long_data, static_iv
):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, getattr(modes, "CBC")(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CBC")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CBC(iv))
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    padded_data = padder.update(data if isinstance(data, bytes) else data.encode()) + padder.finalize()
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = testing_encryptor.update(data) + testing_encryptor.finalize()
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.decryption
@pytest.mark.CBC
def test_python_aes_class_with_CBC_decryption_long(
    aes_algos, mode_retriever, cipher_retriever, long_data, static_iv
):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, getattr(modes, "CBC")(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CBC")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CBC(iv))
    Padding = PKCS7(baseline_aglo.block_size)
    padder = Padding.padder()
    padded_data = padder.update(data if isinstance(data, bytes) else data.encode()) + padder.finalize()
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = unpadder.update(baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()) + unpadder.finalize()
    result = testing_decryptor.update(expected_encryption_result) + testing_decryptor.finalize()
    assert result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)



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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
@pytest.mark.CFB
def test_python_aes_class_with_CFB_encryption(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, modes.CFB(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CFB")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CFB(iv))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)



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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
@pytest.mark.CFB
def test_python_aes_class_with_CFB_decryption(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, getattr(modes, mode_name)(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CFB")(iv)
    )
    if isinstance(data, str):
        testing_cipher_class(
            testing_algo, getattr(mode_retriever(testing_algo), "CFB")(iv)
        ).decryptor().update(data)
    baseline_cipher = Cipher(baseline_aglo, modes.CFB(iv))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_decryption_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = (
        b"".join(
            testing_decryptor.update(expected_encryption_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_encryption_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.encryption
@pytest.mark.CFB
def test_python_aes_class_with_CFB_encryption_long(
    aes_algos, mode_retriever, cipher_retriever, long_data, static_iv
):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, modes.CFB(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CFB")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CFB(iv))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = testing_encryptor.update(data) + testing_encryptor.finalize()
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.decryption
@pytest.mark.CFB
def test_python_aes_class_with_CFB_decryption_long(
    aes_algos, mode_retriever, cipher_retriever, long_data, static_iv
):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    # baseline_cipher = Cipher(baseline_aglo, getattr(modes, mode_name)(iv))
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CFB")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CFB(iv))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_decryption_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = testing_decryptor.update(expected_encryption_result) + testing_decryptor.finalize()
    assert result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


# @pytest.mark.parametrize("mode_name", ["CFB", "OFB"])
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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
@pytest.mark.OFB
def test_python_aes_class_with_OFB_encryption(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "OFB")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.OFB(iv))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


# @pytest.mark.parametrize("mode_name", ["CFB", "OFB"])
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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
@pytest.mark.OFB
def test_python_aes_class_with_OFB_decryption(
    aes_algos, data, mode_retriever, cipher_retriever, iv
):
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "OFB")(iv)
    )
    if isinstance(data, str):
        testing_cipher_class(
            testing_algo, getattr(mode_retriever(testing_algo), "OFB")(iv)
        ).decryptor().update(data)
    baseline_cipher = Cipher(baseline_aglo, modes.OFB(iv))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = (
        b"".join(
            testing_decryptor.update(expected_encryption_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_encryption_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.encryption
@pytest.mark.OFB
def test_python_aes_class_with_OFB_encryption_long(
    aes_algos, mode_retriever, cipher_retriever, long_data, static_iv
):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "OFB")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.OFB(iv))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = testing_encryptor.update(data) + testing_encryptor.finalize()
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.decryption
@pytest.mark.OFB
def test_python_aes_class_with_OFB_decryption_long(
    aes_algos, mode_retriever, cipher_retriever, long_data, static_iv
):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "OFB")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.OFB(iv))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = testing_decryptor.update(expected_encryption_result) + testing_decryptor.finalize()
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.skip(reason="No CTR algorithm yet")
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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
@pytest.mark.CTR
def test_python_aes_class_CTR_encryption(aes_algos, data, mode_retriever, cipher_retriever, iv):
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CTR")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CTR(iv))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.skip(reason="No CTR algorithm yet")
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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
@pytest.mark.CTR
def test_python_aes_class_CTR_decryption(aes_algos, data, mode_retriever, cipher_retriever, iv):
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CTR")(iv)
    )
    if isinstance(data, str):
        testing_cipher_class(
            testing_algo, getattr(mode_retriever(testing_algo), "CTR")(iv)
        ).decryptor().update(data)
    baseline_cipher = Cipher(baseline_aglo, modes.CTR(iv))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_decryption_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = (
        b"".join(
            testing_decryptor.update(expected_encryption_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_encryption_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)

# @pytest.mark.parametrize(
@pytest.mark.skip(reason="No CTR algorithm yet")
@pytest.mark.encryption
@pytest.mark.CTR
def test_python_aes_class_CTR_encryption_long(aes_algos, mode_retriever, cipher_retriever, long_data, static_iv):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CTR")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CTR(iv))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = testing_encryptor.update(data) + testing_encryptor.finalize()
    assert result == expected_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.skip(reason="No CTR algorithm yet")
@pytest.mark.decryption
@pytest.mark.CTR
def test_python_aes_class_CTR_decryption_long(aes_algos, mode_retriever, cipher_retriever, long_data, static_iv):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "CTR")(iv)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.CTR(iv))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_decryption_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = testing_decryptor.update(expected_encryption_result) + testing_decryptor.finalize()
    assert result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.skip(reason="No GCM algorithm yet")
@pytest.mark.encryption
@pytest.mark.GCM
def test_python_aes_class_GCM_encryption(aes_algos, data, mode_retriever, cipher_retriever, iv):
    testing_algo, baseline_aglo = aes_algos
    tag = urandom(12)
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "GCM")(iv, tag)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.GCM(iv, tag))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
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
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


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
@pytest.mark.parametrize("data", data_params)
@pytest.mark.skip(reason="No GCM algorithm yet")
@pytest.mark.decryption
@pytest.mark.GCM
def test_python_aes_class_GCM_decryption(aes_algos, data, mode_retriever, cipher_retriever, iv):
    testing_algo, baseline_aglo = aes_algos
    tag = urandom(12)
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "GCM")(iv, tag)
    )
    if isinstance(data, str):
        testing_cipher_class(
            testing_algo, getattr(mode_retriever(testing_algo), "GCM")(iv, tag)
        ).decryptor().update(data)
    baseline_cipher = Cipher(baseline_aglo, modes.GCM(iv, tag))
    msg_len = len(data)
    chunk_size = chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_decryption_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = (
        b"".join(
            testing_decryptor.update(expected_encryption_result[offset : offset + chunk_size])
            for offset in range(0, len(expected_encryption_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert result == expected_decryption_result
    assert testing_decryptor.tag == baseline_decryptor.tag
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)


@pytest.mark.skip(reason="No GCM algorithm yet")
@pytest.mark.encryption
@pytest.mark.GCM
def test_python_aes_class_GCM_encryption_long(aes_algos, mode_retriever, cipher_retriever, long_data, static_iv):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    tag = urandom(12)
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "GCM")(iv, tag)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.GCM(iv, tag))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    testing_encryptor = testing_cipher.encryptor()
    result = testing_encryptor.update(data) + testing_encryptor.finalize()
    assert result == expected_result
    assert testing_encryptor.tag == baseline_encryptor.tag
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * testing_algo.block_size)


@pytest.mark.skip(reason="No GCM algorithm yet")
@pytest.mark.decryption
@pytest.mark.GCM
def test_python_aes_class_GCM_decryption_long(aes_algos, mode_retriever, cipher_retriever, long_data, static_iv):
    data = long_data
    iv = static_iv
    testing_algo, baseline_aglo = aes_algos
    tag = urandom(12)
    testing_cipher_class = cipher_retriever(testing_algo)
    testing_cipher = testing_cipher_class(
        testing_algo, getattr(mode_retriever(testing_algo), "GCM")(iv, tag)
    )
    baseline_cipher = Cipher(baseline_aglo, modes.GCM(iv, tag))
    baseline_encryptor = baseline_cipher.encryptor()
    expected_encryption_result = baseline_encryptor.update(data) + baseline_encryptor.finalize()
    baseline_decryptor = baseline_cipher.decryptor()
    testing_decryptor = testing_cipher.decryptor()
    expected_decryption_result = baseline_decryptor.update(expected_encryption_result) + baseline_decryptor.finalize()
    result = testing_decryptor.update(expected_encryption_result) + testing_decryptor.finalize()
    assert result == expected_decryption_result
    assert testing_decryptor.tag == baseline_decryptor.tag
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * testing_algo.block_size)

