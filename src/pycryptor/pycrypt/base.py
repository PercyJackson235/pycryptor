import abc
import typing as t


BinaryData = t.Union[bytes, t.List[int]]


class Algorithm(abc.ABC):
    key_sizes: t.FrozenSet[int]
    key_size: int
    block_size: int
    _valid_modes: t.FrozenSet[str]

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
    previous_plaintext: t.Optional[t.List[int]]
    previous_ciphertext: t.Optional[t.List[int]]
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
    def encrypt(self, algorithm: Algorithm, plaintext: t.List[int]) -> t.List[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def decrypt(self, algorithm: Algorithm, ciphertext: t.List[int]) -> t.List[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def pre_encrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def post_encrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def pre_decrypt_hook(
        self, ciphertext: t.List[int], state: ContextState
    ) -> t.List[int]:
        raise NotImplementedError()

    @abc.abstractmethod
    def post_decrypt_hook(
        self, plaintext: t.List[int], state: ContextState
    ) -> t.List[int]:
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
    leftover: t.List[int]
    state: ContextState
    _finalized: bool

    def __init__(self, algorithm: Algorithm, mode: t.Optional[Mode]) -> None:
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
