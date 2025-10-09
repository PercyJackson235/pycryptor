from pycryptor.pycrypt import rc4 as py_rc4

try:
    from pycryptor.ccrypt import rc4 as c_rc4
except ImportError:
    c_rc4 = None
try:
    from pycryptor.cppcrypt import rc4 as cpp_rc4
except ImportError:
    cpp_rc4 = None
try:
    from pycryptor.rcrypt import rc4 as r_rc4
except ImportError:
    r_rc4 = None
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
    from cryptography.hazmat.primitives.ciphers import Cipher
    baseline_implemenation = True
except ImportError:
    ARC4 = None
    Cipher = None
    baseline_implemenation = False
import pytest
from itertools import cycle, islice
from string import printable


if not baseline_implemenation:
    pytest.fail(
        "Missing cryptography ARC4 implementation. Can not verify algorithm accuracy!"
    )


pytestmark = pytest.mark.RC4


@pytest.fixture
def key():
    return b"a" * 16


@pytest.fixture
def baseline_arc4_impl(key):
    cipher_instance = Cipher(ARC4(key), mode=None)
    return cipher_instance.encryptor(), cipher_instance.decryptor()


data_params = [
    pytest.param("a", marks=pytest.mark.xfail),
    b"a",
    pytest.param("fake" * 16, marks=pytest.mark.xfail),
    b"fake" * 16,
    pytest.param("".join(islice(cycle(printable), 100)), marks=pytest.mark.xfail),
    bytes(islice(cycle(printable.encode()), 100)),
]


module_params = [
    py_rc4,
    pytest.param(
        c_rc4,
        marks=pytest.mark.skipif(
            c_rc4 is None, reason="C Extension Module for rc4 Unavailable"
        ),
    ),
    pytest.param(
        cpp_rc4,
        marks=pytest.mark.skipif(
            cpp_rc4 is None, reason="C++ Extension Module for rc4 Unavailable"
        ),
    ),
    pytest.param(
        r_rc4,
        marks=pytest.mark.skipif(
            r_rc4 is None, reason="Rust Extension Module for rc4 Unavailable"
        ),
    ),
]


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("rc4_module", module_params)
@pytest.mark.decryption
@pytest.mark.encryption
@pytest.mark.RC4
def test_python_rc4_function(key: bytes, baseline_arc4_impl, data: str | bytes, rc4_module):
    baseline_encryptor, baseline_decryptor = baseline_arc4_impl
    expected_result = (
        baseline_encryptor.update(data if isinstance(data, bytes) else data.encode())
        + baseline_encryptor.finalize()
    )
    result = rc4_module.rc4(key, data)
    assert result == expected_result
    expected_result = (
        baseline_decryptor.update(expected_result) + baseline_decryptor.finalize()
    )
    result = rc4_module.rc4(key, result)
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("rc4_module", module_params)
@pytest.mark.decryption
@pytest.mark.encryption
@pytest.mark.RC4
def test_python_rc4_stream_iterator(key, baseline_arc4_impl, data, rc4_module):
    baseline_encryptor, baseline_decryptor = baseline_arc4_impl
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_data = data if isinstance(data, bytes) else data.encode()
    expected_result = (
        b"".join(
            baseline_encryptor.update(baseline_data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    result = b"".join(rc4_module.rc4_stream(key, data, chunk_size))
    assert result == expected_result
    expected_result = (
        b"".join(
            baseline_decryptor.update(expected_result[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_decryptor.finalize()
    )
    result = b"".join(rc4_module.rc4_stream(key, result, chunk_size))
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("rc4_module", module_params)
@pytest.mark.decryption
@pytest.mark.encryption
@pytest.mark.RC4
def test_python_rc4_class(key, baseline_arc4_impl, data, rc4_module):
    baseline_encryptor, baseline_decryptor = baseline_arc4_impl
    msg_len = len(data)
    chunk_size = 16
    baseline_data = data if isinstance(data, bytes) else data.encode()
    expected_result = (
        b"".join(
            baseline_encryptor.update(baseline_data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_encryptor.finalize()
    )
    py_algo_enc = rc4_module.RC4(key)
    result = b"".join(
        py_algo_enc.update(data[offset : offset + chunk_size])
        for offset in range(0, msg_len, chunk_size)
    )
    assert result == expected_result
    py_algo_dec = rc4_module.RC4(key)
    expected_result = (
        b"".join(
            baseline_decryptor.update(expected_result[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_decryptor.finalize()
    )
    result = b"".join(
        py_algo_dec.update(result[offset : offset + chunk_size])
        for offset in range(0, msg_len, chunk_size)
    )
    assert result == expected_result
