import typing as t

type RC4_Data = t.Generator[bytes]
type InputData = bytes | memoryview

def rc4(key: bytes, plaintext: InputData) -> bytes: ...
def rc4_stream(key: bytes, plaintext: InputData, chunk_size: int = 64) -> RC4_Data: ...

class RC4:
    key: bytes
    key_stream: bytes

    def copy(self) -> RC4: ...
    def update(self, plaintext: t.AnyStr) -> bytes: ...
