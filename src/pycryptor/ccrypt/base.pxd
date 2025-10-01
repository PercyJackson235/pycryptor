from libc.stdint cimport uint8_t


cdef class Algorithm:
    cdef public int key_size
    cdef public int block_size
    cdef int rounds
    cdef uint8_t* key
    cdef public uint8_t* expanded_key

    cdef bint valid_modes(self, Mode mode) noexcept
    cdef void encrypt(self, uint8_t* block) noexcept
    cdef void decrypt(self, uint8_t* block) noexcept


cdef struct ContextState:
    uint8_t* iv
    uint8_t* previous_plaintext
    uint8_t* previous_ciphertext
    uint8_t* nonce
    bint is_initialized


cdef class Mode:
    cdef char* name
    cdef uint8_t* iv
    cdef uint8_t* nonce
    cdef bint needs_padding

    cdef uint8_t* encrypt(self, Algorithm algorithm, uint8_t* plaintext) noexcept
    cdef uint8_t* decrypt(self, Algorithm algorithm, uint8_t* ciphertext) noexcept
    cdef uint8_t* pre_encrypt_hook(self, uint8_t* plaintext, ContextState* state) noexcept
    cdef uint8_t* post_encrypt_hook(self, uint8_t* ciphertext, ContextState* state) noexcept
    cdef uint8_t* pre_decrypt_hook(self, uint8_t* ciphertext, ContextState* state) noexcept
    cdef uint8_t* post_decrypt_hook(self, uint8_t* plaintext, ContextState* state) noexcept
    cdef uint8_t* pad(self, uint8_t* block, size_t leftover_length, size_t block_size) noexcept
    cdef bint unpad(self, uint8_t* block, size_t block_size, bint last_block=*) noexcept
    cdef void encrypt_chunk(self, Algorithm algorithm, ContextState* state, uint8_t* plaintext, uint8_t* result) noexcept
    cdef void decrypt_chunk(self, Algorithm algorithm, ContextState* state, uint8_t* ciphertext, uint8_t* result) noexcept
    cdef bint valid_iv_or_nonce(self, Algorithm algorithm) noexcept
    cdef ContextState create_context(self, Algorithm algorithm) noexcept
    cdef void free_context(self, ContextState* state) noexcept

cdef class CipherContext:
    cdef Algorithm algorithm
    cdef Mode mode
    cdef uint8_t* leftover
    cdef size_t leftover_length
    cdef ContextState state 
    cdef bint is_finalized

    cpdef bytes update(self, const uint8_t[::1] data)
    cpdef bytes finalize(self)