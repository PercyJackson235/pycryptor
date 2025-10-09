# cython: language_level = 3, cdivision=True, boundscheck=False
from libc.stdint cimport uint8_t
# from libc.stdlib cimport malloc, free
from libc.string cimport memcpy
from pycryptor.ccrypt.base cimport Algorithm, Mode, ContextState
from pycryptor.ccrypt.utils cimport pkcs7_pad, pkcs7_unpad
from pycryptor.ccrypt.cryptor_errors cimport InvalidIVSize, InvalidMode


cdef class ECB(Mode):
    # cdef char* name = "ECB"
    # cdef bint needs_padding = True
    def __cinit__(self):
        self.name = "ECB"
        self.needs_padding = True

    cdef uint8_t* encrypt(self, Algorithm algorithm, uint8_t* plaintext) noexcept:
        algorithm.encrypt(plaintext)
        return plaintext

    cdef uint8_t* decrypt(self, Algorithm algorithm, uint8_t* ciphertext) noexcept:
        algorithm.decrypt(ciphertext)
        return ciphertext

    cdef uint8_t* pre_encrypt_hook(self, uint8_t* plaintext, ContextState* state) noexcept:
        return plaintext

    cdef uint8_t* post_encrypt_hook(self, uint8_t* ciphertext, ContextState* state) noexcept:
        return ciphertext

    cdef uint8_t* pre_decrypt_hook(self, uint8_t* ciphertext, ContextState* state) noexcept:
        return ciphertext

    cdef uint8_t* post_decrypt_hook(self, uint8_t* plaintext, ContextState* state) noexcept:
        return plaintext

    cdef uint8_t* pad(self, uint8_t* block, size_t leftover_length, size_t block_size) noexcept:
        pkcs7_pad(block, leftover_length, block_size)
        return block

    cdef bint unpad(self, uint8_t* block, size_t block_size, bint last_block = True) noexcept:
        return pkcs7_unpad(block, block_size, last_block)

    cdef void encrypt_chunk(self, Algorithm algorithm, ContextState* state, uint8_t* plaintext, uint8_t* result) noexcept:
        memcpy(result, plaintext, algorithm.block_size)
        # self.pre_encrypt_hook(result, state)
        self.encrypt(algorithm, result)
        # self.post_encrypt_hook(result, state)

    cdef void decrypt_chunk(self, Algorithm algorithm, ContextState* state, uint8_t* ciphertext, uint8_t* result) noexcept:
        memcpy(result, ciphertext, algorithm.block_size)
        # self.pre_decrypt_hook(result, state)
        self.decrypt(algorithm, result)
        # self.post_decrypt_hook(result, state)

    cdef bint valid_iv_or_nonce(self, Algorithm algorithm) noexcept:
        return True

    cdef ContextState create_context(self, Algorithm algorithm) noexcept:
        cdef ContextState state
        state.is_initialized = True
        return state

    cdef void free_context(self, ContextState* state) noexcept:
        return
