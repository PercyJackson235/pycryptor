cdef extern from "Python.h" nogil:
    # ctypedef class __builtins__.Exception [object _PyExc_Exception]:
    #     pass

    ctypedef class __builtins__.ValueError [object PyTypeObject]:
        pass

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
