# cython: language_level = 3, cdivision=True, boundscheck=False
# distutils: language=c++
# from libc.stdlib cimport lldiv_t, lldiv
from libc.stdint cimport uint8_t
from libcpp.algorithm cimport swap
from libcpp.numeric cimport iota
from libcpp.span cimport span
from cpython.bytes cimport PyBytes_AsStringAndSize, PyBytes_FromStringAndSize, PyBytes_AS_STRING
from cython.operator cimport preincrement as preinc, postdecrement as postdec, postincrement as postinc


ctypedef span[const uint8_t] ConstUintSpan
ctypedef span[uint8_t] UintSpan
cdef extern from * nogil:
    """
    #include <cstdint>
    #include <array>
    using StreamKeyBlock = std::array<std::uint8_t, 256>;
    """
    cdef cppclass StreamKeyBlock:
        ctypedef size_t size_type
        ctypedef uint8_t value_type
        ctypedef const value_type* const_iterator
        ctypedef value_type* iterator
        const value_type& operator[](size_t)
        value_type& operator[](size_t)
        const_iterator cbegin()
        const_iterator cend()
        iterator begin()
        iterator end()
        size_t size()


cdef inline StreamKeyBlock generate_key(ConstUintSpan key) noexcept:
    cdef int i
    cdef size_t key_length = key.size()
    cdef uint8_t j = 0
    cdef StreamKeyBlock stream_key
    iota(stream_key.begin(), stream_key.end(), <uint8_t>0)
    for i in range(0, 256):
        j += stream_key[i] + key[i % key_length]
        swap[uint8_t](stream_key[j], stream_key[i])
    return stream_key


def rc4(bytes pkey, const uint8_t[::1] plaintext):
    cdef Py_ssize_t key_length, plaintext_length
    cdef StreamKeyBlock stream_key
    cdef const uint8_t* c_key
    cdef ConstUintSpan key
    cdef UintSpan result
    cdef ConstUintSpan plaintext_buffer
    cdef bytes presult
    cdef uint8_t i = 0, j = 0, temp
    cdef size_t index
    if PyBytes_AsStringAndSize(pkey, (<char**>&c_key), &key_length) == -1:
        raise
    plaintext_length = plaintext.shape[0]
    if key_length == 0 or plaintext_length <= 0:
        raise ValueError("Invalid Key or Plaintext")
    key = ConstUintSpan(c_key, <size_t>key_length)
    presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
    result = UintSpan(<uint8_t*>PyBytes_AS_STRING(presult), <size_t>plaintext_length)
    plaintext_buffer = ConstUintSpan(&plaintext[0], <size_t>plaintext_length)
    stream_key = generate_key(key)
    for index in range(plaintext_buffer.size()):
        j += stream_key[preinc(i)]
        swap[uint8_t](stream_key[i], stream_key[j])
        temp = stream_key[i] + stream_key[j]
        result[index] = plaintext_buffer[index] ^ stream_key[temp]
    return presult


def rc4_stream(bytes pkey, const uint8_t[::1] plaintext, size_t chunk_size = 64):
    cdef Py_ssize_t key_length, plaintext_length
    cdef StreamKeyBlock stream_key
    cdef const uint8_t* c_key
    cdef ConstUintSpan key
    cdef UintSpan result
    cdef ConstUintSpan plaintext_buffer
    cdef bytes presult
    cdef uint8_t i = 0, j = 0, temp
    cdef size_t index, offset, current_chunk_size
    if PyBytes_AsStringAndSize(pkey, (<char**>&c_key), &key_length) == -1:
        raise
    plaintext_length = plaintext.shape[0]
    if key_length == 0 or plaintext_length <= 0:
        raise ValueError("Invalid Key or Plaintext")
    key = ConstUintSpan(c_key, <size_t>key_length)
    plaintext_buffer = ConstUintSpan(&plaintext[0], <size_t>plaintext_length)
    stream_key = generate_key(key)
    while offset < plaintext_length:
        current_chunk_size = min(plaintext_length - offset, chunk_size)
        presult = PyBytes_FromStringAndSize(NULL, current_chunk_size)
        result = UintSpan(<uint8_t*>PyBytes_AS_STRING(presult), <size_t>plaintext_length)
        for index in range(offset, offset + current_chunk_size):
            j += stream_key[preinc(i)]
            swap[uint8_t](stream_key[i], stream_key[j])
            temp = stream_key[i] + stream_key[j]
            result[index - offset] = plaintext_buffer[index] ^ stream_key[temp]
        offset += chunk_size
        yield presult


cdef class RC4:
    cdef readonly bytes key
    cdef uint8_t i, j
    cdef StreamKeyBlock stream_key

    def __cinit__(self, bytes pkey):
        cdef Py_ssize_t key_length
        cdef const uint8_t* c_key
        if PyBytes_AsStringAndSize(pkey, (<char**>&c_key), &key_length) == -1:
            raise
        if key_length == 0:
            raise ValueError("Key can not be length 0!")
        self.key = pkey
        self.stream_key = generate_key(ConstUintSpan(c_key, key_length))
        self.i = 0
        self.j = 0

    def update(self, const uint8_t[::1] plaintext):
        cdef bytes presult
        cdef Py_ssize_t plaintext_length
        cdef UintSpan result
        cdef ConstUintSpan plaintext_buffer
        cdef uint8_t i = self.i, j = self.j, temp
        plaintext_length = plaintext.shape[0]
        if plaintext_length < 0:
            raise ValueError("Invalid Plaintext buffer!")
        elif plaintext_length == 0:
            return b""
        presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
        result = UintSpan(<uint8_t*>PyBytes_AS_STRING(presult), <size_t>plaintext_length)
        plaintext_buffer = ConstUintSpan(&plaintext[0], <size_t>plaintext_length)
        for index in range(plaintext_buffer.size()):
            j += self.stream_key[preinc(i)]
            swap[uint8_t](self.stream_key[i], self.stream_key[j])
            temp = self.stream_key[i] + self.stream_key[j]
            result[index] = plaintext_buffer[index] ^ self.stream_key[temp]
        self.i = i
        self.j = j
        return presult
