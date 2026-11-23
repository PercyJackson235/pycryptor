from pycryptor.rcrypt import _rcrypt

__all__ = ["RC4", "rc4", "rc4_stream"]


rc4 = _rcrypt.rc4.rc4
RC4 = _rcrypt.rc4.RC4
rc4_stream = _rcrypt.rc4.rc4_stream
