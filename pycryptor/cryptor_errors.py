class CryptoError(Exception):
    """General Pycryptor Error"""


class CryptoKeyError(CryptoError, ValueError):
    """General Cipher Key Error"""


class InvalidMode(CryptoError):
    """Invalid Algorithm Mode of Operation"""
