# cython: language_level = 3, cdivision=True, boundscheck=False
from libc.stdint cimport uint8_t
from libc.stdlib cimport malloc, free
from pycryptor.ccrypt.base cimport Algorithm, Mode, ContextState


cdef class Algorithm:
    cdef bint valid_modes(self, Mode mode) noexcept:
        return False

    cdef void encrypt(self, uint8_t* block) noexcept:
        return

    cdef void decrypt(self, uint8_t* block) noexcept:
        return


cdef class Mode:
    cdef uint8_t* encrypt(self, Algorithm algorithm, uint8_t* plaintext) noexcept:
        return NULL

    cdef uint8_t* decrypt(self, Algorithm algorithm, uint8_t* ciphertext) noexcept:
        return NULL

    cdef uint8_t* pre_encrypt_hook(self, uint8_t* plaintext, ContextState* state) noexcept:
        return NULL

    cdef uint8_t* post_encrypt_hook(self, uint8_t* ciphertext, ContextState* state) noexcept:
        return NULL

    cdef uint8_t* pre_decrypt_hook(self, uint8_t* ciphertext, ContextState* state) noexcept:
        return NULL

    cdef uint8_t* post_decrypt_hook(self, uint8_t* plaintext, ContextState* state) noexcept:
        return NULL

    cdef uint8_t* pad(self, uint8_t* block, size_t leftover_length, size_t block_size) noexcept:
        return block

    cdef bint unpad(self, uint8_t* block, size_t block_size, bint last_block = True) noexcept:
        return True

    cdef void encrypt_chunk(self, Algorithm algorithm, ContextState* state, uint8_t* plaintext, uint8_t* result) noexcept:
        return

    cdef void decrypt_chunk(self, Algorithm algorithm, ContextState* state, uint8_t* ciphertext, uint8_t* result) noexcept:
        return

    cdef bint valid_iv_or_nonce(self, Algorithm algorithm) noexcept:
        return False

    cdef ContextState create_context(self, Algorithm algorithm) noexcept:
        cdef ContextState state
        state.is_initialized = False
        return state

    cdef void free_context(self, ContextState* state) noexcept:
        return


cdef class CipherContext:
    def __cinit__(self, Algorithm algo, Mode mode):
        self.algorithm = algo
        self.mode = mode
        self.leftover = <uint8_t*>malloc(algo.block_size)
        self.state = mode.create_context(algo)
        if not self.state.is_initialized:
            raise MemoryError()
        self.leftover_length = 0

    def __dealloc__(self):
        free(self.leftover)
        self.leftover = NULL
        self.mode.free_context(&self.state)

    cpdef bytes update(self, const uint8_t[::1] data):
        return data

    cpdef bytes finalize(self):
        return self.leftover
