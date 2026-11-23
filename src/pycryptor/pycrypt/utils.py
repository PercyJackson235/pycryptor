import typing as t

from pycryptor.pycrypt.base import AlgorithmProtocol


def pkcs7_pad(block: t.MutableSequence, algorithm: AlgorithmProtocol) -> None:
    """Pad block in PKCS7"""
    pad_len = len(block) % algorithm.block_size
    if pad_len == 0:
        pad_len = algorithm.block_size
    else:
        pad_len = algorithm.block_size - pad_len
    block.extend([pad_len] * pad_len)


def pkcs7_unpad(
    block: t.MutableSequence, algorithm: AlgorithmProtocol, *, last_block: bool = True
) -> None:
    """Unpad block in PKCS7"""
    last = block[-1]
    last_n = set(block[-last:])
    if len(last_n) == 1:
        if algorithm.block_size >= last:
            block[-last:] = []
    elif last_block:
        raise ValueError("Bad padding!")
