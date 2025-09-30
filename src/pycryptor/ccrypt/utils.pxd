from libc.stdint cimport uint8_t

cdef void pkcs7_pad(uint8_t* block, size_t leftover_length, size_t block_size) noexcept

cdef bint pkcs7_unpad(uint8_t* block, size_t block_size, bint last_block=*) noexcept