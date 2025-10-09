# cython: language_level = 3, cdivision=True, boundscheck=False
from libc.stdint cimport uint8_t
from libc.stdlib cimport lldiv_t, lldiv
from libc.string cimport memcpy
from pycryptor.ccrypt.base cimport Algorithm, CipherContext, Mode, ContextState
from pycryptor.ccrypt.cryptor_errors cimport AlreadyFinalized
from cpython.bytes cimport PyBytes_FromStringAndSize, PyBytes_AS_STRING, _PyBytes_Resize, PyObject
from cython.operator cimport postdecrement as postdec, dereference as deref


cdef class EncryptionContext(CipherContext):
    cpdef bytes update(self, const uint8_t[::1] data):
        cdef bytes presult
        cdef uint8_t* result
        cdef uint8_t* ptr
        cdef size_t block_size = self.algorithm.block_size, msg_len = data.nbytes
        cdef size_t msg_offset, total_len = msg_len + self.leftover_length
        cdef lldiv_t iterations_check = lldiv(total_len, block_size)
        cdef Py_ssize_t iterations = iterations_check.quot
        cdef size_t last_chunk_size = iterations_check.rem
        cdef ContextState* state = &self.state
        if self.is_finalized:
            raise AlreadyFinalized(AlreadyFinalized.__doc__)
        if total_len == 0:
            return b""
        ptr = <uint8_t*>(&(data[0]))
        presult = PyBytes_FromStringAndSize(NULL, iterations * block_size)
        result = <uint8_t*>PyBytes_AS_STRING(presult)
        if self.leftover_length != 0 and iterations != 0:
            msg_offset = block_size - self.leftover_length
            memcpy(self.leftover + self.leftover_length, ptr, msg_offset)
            self.mode.encrypt_chunk(self.algorithm, state, self.leftover, result)
            self.leftover_length = 0
            ptr = ptr + msg_offset
            result = result + block_size
            iterations -= 1
        while postdec(iterations) != 0:
            self.mode.encrypt_chunk(self.algorithm, state, ptr, result)
            ptr = ptr + block_size
            result = result + block_size
        if last_chunk_size != 0:
            memcpy(self.leftover + self.leftover_length, ptr, last_chunk_size)
            self.leftover_length += last_chunk_size
        return presult

    cpdef bytes finalize(self):
        cdef bytes presult
        cdef uint8_t* result
        cdef uint8_t* data
        cdef size_t block_size = self.algorithm.block_size
        if self.is_finalized:
            return b""
        presult = PyBytes_FromStringAndSize(NULL, block_size)
        result = <uint8_t*>PyBytes_AS_STRING(presult)
        self.is_finalized = True
        if self.mode.needs_padding:
            data = self.mode.pad(self.leftover, self.leftover_length, block_size)
        self.mode.encrypt_chunk(self.algorithm, &(self.state), data, result)
        return presult


cdef class DecryptionContext(CipherContext):
    cpdef bytes update(self, const uint8_t[::1] data):
        cdef bytes presult
        cdef uint8_t* result
        cdef uint8_t* ptr
        cdef size_t block_size = self.algorithm.block_size, msg_len = data.nbytes
        cdef size_t msg_offset, total_len = msg_len + self.leftover_length
        cdef lldiv_t iterations_check = lldiv(total_len, block_size)
        cdef Py_ssize_t iterations = iterations_check.quot
        cdef size_t last_n, last_chunk_size = iterations_check.rem
        cdef ContextState* state = &self.state
        cdef size_t result_length = iterations * block_size
        cdef PyObject* obj
        if self.is_finalized:
            raise AlreadyFinalized(AlreadyFinalized.__doc__)
        if total_len == 0:
            return b""
        ptr = <uint8_t*>(&(data[0]))
        presult = PyBytes_FromStringAndSize(NULL, result_length)
        result = <uint8_t*>PyBytes_AS_STRING(presult)
        obj = <PyObject*>presult
        if self.leftover_length != 0 and iterations != 0:
            msg_offset = block_size - self.leftover_length
            memcpy(self.leftover + self.leftover_length, ptr, msg_offset)
            self.mode.decrypt_chunk(self.algorithm, state, self.leftover, result)
            self.leftover_length = 0
            ptr = ptr + msg_offset
            result = result + block_size
            iterations -= 1
        while postdec(iterations) != 0:
            self.mode.decrypt_chunk(self.algorithm, state, ptr, result)
            ptr = ptr + block_size
            result = result + block_size
        if last_chunk_size != 0:
            memcpy(self.leftover + self.leftover_length, ptr, last_chunk_size)
            self.leftover_length += last_chunk_size
        if iterations_check.quot != 0 and self.mode.needs_padding:
            last_n = (result - 1)[0]
            if self.mode.unpad(result - block_size, block_size, False):
                if _PyBytes_Resize(&obj, result_length - last_n) == -1:
                    raise
            else:
                raise ValueError("Bad padding!")
            presult = <object>obj
        return presult

    cpdef bytes finalize(self):
        cdef size_t last_n, block_size = self.algorithm.block_size
        cdef bytes presult
        cdef uint8_t* result
        cdef PyObject* pobj
        cdef uint8_t* data
        if self.is_finalized or self.leftover_length == 0:
            return b""
        presult = PyBytes_FromStringAndSize(NULL, block_size)
        result = <uint8_t*>PyBytes_AS_STRING(presult)
        pobj = <PyObject*>presult
        self.is_finalized = True
        if self.mode.needs_padding:
            data = self.mode.pad(self.leftover, self.leftover_length, block_size)
        self.mode.decrypt_chunk(self.algorithm, &(self.state), data, result)
        last_n = (result + block_size - 1)[0]
        if self.mode.unpad(result - block_size, block_size, False):
            if _PyBytes_Resize(&pobj, block_size - last_n) == -1:
                raise
        else:
            raise ValueError("Bad padding!")
        presult = <object>pobj
        return presult


cdef class Cipher:
    cdef Algorithm algorithm
    cdef Mode mode
    cdef uint8_t* iv
    cdef uint8_t* nonce

    def __cinit__(self, Algorithm algo, Mode mode):
        if not algo.valid_modes(mode) or not mode.valid_iv_or_nonce(algo):
            raise ValueError(f"{type(algo).__name__} does not work with mode {mode.name}!")
        self.algorithm = algo
        self.mode = mode
        self.iv = mode.iv
        self.nonce = mode.nonce

    cpdef EncryptionContext encryptor(self):
        return EncryptionContext(self.algorithm, self.mode)

    cpdef DecryptionContext decryptor(self):
        return DecryptionContext(self.algorithm, self.mode)
