# cython: language_level = 3, cdivision=True, boundscheck=False
# distutils: language=c++
from libc.stdlib cimport lldiv_t, lldiv
# from libcpp.algorithm cimport swap
# from libcpp.numeric cimport iota
from cpython.bytes cimport PyBytes_AsStringAndSize, PyBytes_FromStringAndSize, PyBytes_AS_STRING
from cython.operator cimport preincrement as preinc, postdecrement as postdec, postincrement as postinc


cdef extern from "rc4_impl.hpp" nogil:
    cdef struct rc4_info:
        unsigned char i, j
    cdef cppclass StreamKeyBlock:
        ctypedef size_t size_type
        ctypedef unsigned char value_type
        ctypedef const value_type* const_iterator
        ctypedef value_type* iterator
        const value_type& operator[](size_t)
        value_type& operator[](size_t)
        const_iterator cbegin()
        const_iterator cend()
        iterator begin()
        iterator end()
        size_t size()
    StreamKeyBlock generate_key "_generate_key"(const unsigned char* key, long long int key_length) noexcept
    void rc4_impl "rc4"(StreamKeyBlock& stream_key, const unsigned char* plaintext, size_t plaintext_length, unsigned char* result) noexcept
    rc4_info rc4_stream_impl "rc4_stream"(StreamKeyBlock& stream_key, const unsigned char* plaintext, size_t plaintext_length, unsigned char* result, unsigned char i, unsigned char j) noexcept


def rc4(bytes pkey, const unsigned char[::1] plaintext):
    cdef Py_ssize_t key_length, plaintext_length
    cdef StreamKeyBlock stream_key
    cdef unsigned char* key
    cdef unsigned char* result
    cdef const unsigned char* plaintext_buffer
    cdef bytes presult
    if PyBytes_AsStringAndSize(pkey, (<char**>&key), &key_length) == -1:
        raise
    plaintext_length = plaintext.nbytes
    if key_length == 0 or plaintext_length <= 0:
        raise ValueError("Invalid Key or Plaintext")
    presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
    result = <unsigned char*>PyBytes_AS_STRING(presult)
    plaintext_buffer = &plaintext[0]
    stream_key = generate_key(key, key_length)
    rc4_impl(stream_key, plaintext_buffer, <size_t>plaintext_length, result)
    return presult


cdef class rc4_stream:
    cdef public bytes key
    cdef const unsigned char[::1] plaintext
    cdef Py_ssize_t plaintext_length, rounds
    cdef size_t chunk_size, last_chunk_size
    cdef StreamKeyBlock stream_key
    cdef bint finished
    cdef unsigned char i, j
    cdef const unsigned char* plaintext_buffer

    def __cinit__(self, bytes pkey, const unsigned char[::1] plaintext, size_t chunk_size = 64):
        cdef Py_ssize_t key_length
        cdef unsigned char* key
        cdef lldiv_t div_result
        if PyBytes_AsStringAndSize(pkey, (<char**>&key), &key_length) == -1:
            raise
        self.plaintext_length = plaintext.nbytes
        if key_length <= 0:
            raise ValueError("Invalid Key length!")
        if self.plaintext_length <= 0:
            raise ValueError("Invalid Plaintext length!")
        self.plaintext = plaintext
        self.plaintext_buffer = &(plaintext[0])
        if chunk_size <= (<size_t>self.plaintext_length):
            self.chunk_size = chunk_size
        else:
            self.chunk_size = self.plaintext_length
        div_result = lldiv(self.plaintext_length, self.chunk_size)
        self.rounds = div_result.quot
        self.last_chunk_size = div_result.rem
        self.stream_key = generate_key(key, key_length)
        self.i = 0
        self.j = 0
        self.finished = False

    cdef void update(self, unsigned char* result, size_t chunk_size) noexcept:
        cdef const unsigned char* plaintext_buffer = self.plaintext_buffer
        cdef rc4_info info = rc4_stream_impl(self.stream_key, self.plaintext_buffer, chunk_size, result, self.i, self.j)
        self.i = info.i
        self.j = info.j

    def __iter__(self):
        return self

    def __next__(self):
        cdef size_t chunk_size
        cdef bytes presult
        cdef unsigned char* result
        if self.finished:
            raise StopIteration()
        if postdec(self.rounds) != 0:
            chunk_size = self.chunk_size
        else:
            chunk_size = self.last_chunk_size
            self.finished = True
        presult = PyBytes_FromStringAndSize(NULL, chunk_size)
        result = <unsigned char*>PyBytes_AS_STRING(presult)
        self.update(result, chunk_size)
        self.plaintext_buffer = self.plaintext_buffer + chunk_size
        return presult


cdef class RC4:
    cdef public bytes key
    cdef unsigned char i, j
    cdef StreamKeyBlock stream_key

    def __cinit__(self, bytes pkey):
        cdef Py_ssize_t key_length
        cdef const unsigned char* key
        if PyBytes_AsStringAndSize(pkey, (<char**>&key), &key_length) == -1:
            raise
        if key_length == 0:
            raise ValueError("Key can not be length 0!")
        self.key = pkey
        self.stream_key = generate_key(key, key_length)
        self.i = 0
        self.j = 0

    def update(self, const unsigned char[::1] plaintext):
        cdef Py_ssize_t plaintext_length
        cdef unsigned char* result
        cdef const unsigned char* plaintext_buffer
        cdef bytes presult
        cdef rc4_info info
        plaintext_length = plaintext.nbytes
        if plaintext_length < 0:
            raise ValueError("Invalid Plaintext buffer!")
        elif plaintext_length == 0:
            return b""
        presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
        result = <unsigned char*>PyBytes_AS_STRING(presult)
        plaintext_buffer = &plaintext[0]
        info = rc4_stream_impl(self.stream_key, plaintext_buffer, plaintext_length, result, self.i, self.j)
        self.i = info.i
        self.j = info.j
        return presult
