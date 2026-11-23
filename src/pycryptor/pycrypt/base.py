import abc
import typing as t

type BinaryData = bytes | list[int]


class Algorithm(abc.ABC):
    key_sizes: frozenset[int]
    key_size: int
    block_size: int
    _valid_modes: frozenset[str]

    @abc.abstractmethod
    def encrypt(self, plaintext: t.AnyStr) -> bytes:
        raise NotImplementedError()

    @abc.abstractmethod
    def decrypt(self, ciphertext: bytes) -> bytes:
        raise NotImplementedError()


class AlgorithmProtocol(t.Protocol):
    key_sizes: t.Mapping[int, int]
    block_size: int


class ContextState:
    iv: BinaryData
    previous_plaintext: list[int] | None
    previous_ciphertext: list[int] | None
    nonce: BinaryData

    def __init__(self, iv: BinaryData = b"", nonce: BinaryData = b"") -> None:
        if isinstance(iv, bytes):
            self.iv = list(iv)
        else:
            self.iv = iv
        if isinstance(nonce, bytes):
            self.nonce = list(nonce)
        else:
            self.nonce = nonce
        self.previous_ciphertext = None
        self.previous_plaintext = None


class Mode(abc.ABC):
    name: str
    iv: BinaryData = b""
    nonce: BinaryData = b""
    needs_padding: bool = False

    @abc.abstractmethod
    def encrypt(self, algorithm: Algorithm, plaintext: list[int]) -> list[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def decrypt(self, algorithm: Algorithm, ciphertext: list[int]) -> list[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def pre_encrypt_hook(self, plaintext: list[int], state: ContextState) -> list[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def post_encrypt_hook(
        self, ciphertext: list[int], state: ContextState
    ) -> list[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def pre_decrypt_hook(self, ciphertext: list[int], state: ContextState) -> list[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def post_decrypt_hook(self, plaintext: list[int], state: ContextState) -> list[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def validate_iv_and_nonce(self, algorithm: AlgorithmProtocol) -> None:
        raise NotImplementedError()

    def pad(
        self, block: t.MutableSequence, algorithm: AlgorithmProtocol
    ) -> t.MutableSequence:
        return block

    def unpad(
        self,
        block: t.MutableSequence,
        algorithm: AlgorithmProtocol,
        *,
        last_block: bool = True,
    ) -> t.MutableSequence:
        return block


class CipherContext(abc.ABC):
    algorithm: Algorithm
    mode: Mode
    leftover: list[int]
    state: ContextState
    _finalized: bool

    def __init__(self, algorithm: Algorithm, mode: Mode | None) -> None:
        self.algorithm = algorithm
        self.mode = mode
        self.leftover = []
        self.state = ContextState(list(mode.iv), list(mode.nonce))
        self._finalized = False

    @abc.abstractmethod
    def update(self, data: bytes) -> bytes:
        raise NotImplementedError()

    @abc.abstractmethod
    def finalize(self) -> bytes:
        raise NotImplementedError()
