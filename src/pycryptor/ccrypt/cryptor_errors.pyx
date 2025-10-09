from pycryptor.ccrypt.cryptor_errors cimport ValueError

cdef class CryptoError(ValueError):
    """General Pycryptor Error"""


cdef class CryptoKeyError(CryptoError):
    """General Cipher Key Error"""


cdef class InvalidMode(CryptoError):
    """Invalid Algorithm Mode of Operation"""


cdef class AlreadyFinalized(CryptoError):
    """Cipher Context Already Finalized"""


cdef class InvalidIVSize(InvalidMode):
    """Invalid IV size"""

# cdef class CryptoError(Exception):
#     """General Pycryptor Error"""


# cdef class CryptoKeyError(CryptoError, ValueError):
#     """General Cipher Key Error"""


# cdef class InvalidMode(CryptoError):
#     """Invalid Algorithm Mode of Operation"""


# cdef class AlreadyFinalized(CryptoError):
#     """Cipher Context Already Finalized"""


# cdef class InvalidIVSize(InvalidMode, ValueError):
#     """Invalid IV size"""
