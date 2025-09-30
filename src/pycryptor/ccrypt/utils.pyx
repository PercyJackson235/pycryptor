from libc.stdint cimport uint8_t
from libc.string cimport memset

cdef void pkcs7_pad(uint8_t* block, size_t leftover_length, size_t block_size) noexcept:
    cdef size_t pad_len = leftover_length % block_size
    if pad_len != 0:
        pad_len = block_size - pad_len
    else:
        pad_len = block_size
    memset(block + leftover_length, <int>pad_len, pad_len)


cdef bint pkcs7_unpad(uint8_t* block, size_t block_size, bint last_block = True) noexcept:
    cdef uint8_t last = block[block_size - 1]
    cdef uint8_t last_n = 0
    cdef size_t offset = block_size - last
    cdef size_t index
    for index in range(offset, block_size):
        if block[index] == last:
            last_n += 1
    if last == last_n:
        if block_size >= last:
            memset(block + offset, 0, last)
    elif last_block:
        return False
    return True
