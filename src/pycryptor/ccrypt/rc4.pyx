# cython: language_level = 3, cdivision=True, boundscheck=False
from libc.stdint cimport uint8_t
from cpython.bytes cimport PyBytes_AsStringAndSize, PyBytes_FromStringAndSize, PyBytes_AS_STRING
from cython.operator cimport preincrement as preinc, postdecrement as postdec, postincrement as postinc


cdef void generate_key(const uint8_t* key, Py_ssize_t key_length, uint8_t* S) noexcept:
    cdef int i
    cdef uint8_t temp, j = 0
    for i in range(256):
        j = (j + S[i] + key[i % key_length])
        temp = S[j]
        S[j] = S[i]
        S[i] = temp


cdef void init_stream_key_buffer(uint8_t* stream_key) noexcept:
    cdef int i
    for i in range(256):
        stream_key[i] = i


def rc4(bytes pkey, const uint8_t[::1] plaintext):
    cdef Py_ssize_t key_length, plaintext_length, index
    cdef uint8_t i = 0, j = 0, temp
    cdef uint8_t[256] stream_key
    cdef uint8_t* key
    cdef uint8_t* result
    cdef const uint8_t* plaintext_buffer
    cdef bytes presult
    if PyBytes_AsStringAndSize(pkey, (<char**>&key), &key_length) == -1:
        raise
    plaintext_length = plaintext.shape[0]
    if key_length == 0 or plaintext_length <= 0:
        raise ValueError("Invalid Key or Plaintext")
    presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
    result = <uint8_t*>PyBytes_AS_STRING(presult)
    plaintext_buffer = &plaintext[0]
    init_stream_key_buffer(&stream_key[0])
    generate_key(key, key_length, &stream_key[0])
    for index in range(plaintext_length):
        j = j + stream_key[preinc(i)]
        temp = stream_key[i]
        stream_key[i] = stream_key[j]
        stream_key[j] = temp
        temp = stream_key[i] + stream_key[j]
        result[index] = plaintext_buffer[index] ^ stream_key[temp]
    return presult


def rc4_stream(bytes pkey, const uint8_t[::1] plaintext, size_t chunk_size = 64):
    cdef Py_ssize_t key_length
    cdef size_t offset = 0, length, plaintext_length, index
    cdef uint8_t i = 0, j = 0, temp
    cdef uint8_t[256] stream_key
    cdef uint8_t* key
    cdef uint8_t* result
    cdef const uint8_t* plaintext_buffer
    cdef bytes presult
    if PyBytes_AsStringAndSize(pkey, (<char**>&key), &key_length) == -1:
        raise
    plaintext_length = plaintext.shape[0]
    if key_length == 0 or plaintext_length <= 0:
        raise ValueError("Invalid Key or Plaintext")
    plaintext_buffer = &plaintext[0]
    init_stream_key_buffer(&stream_key[0])
    generate_key(key, key_length, &stream_key[0])
    while offset < plaintext_length:
        length = min(plaintext_length - offset, chunk_size)
        presult = PyBytes_FromStringAndSize(NULL, length)
        result = <uint8_t*>PyBytes_AS_STRING(presult) 
        for index in range(offset, offset + length):
            j = j + stream_key[preinc(i)]
            temp = stream_key[i]
            stream_key[i] = stream_key[j]
            stream_key[j] = temp
            temp = stream_key[i] + stream_key[j]
            result[index - offset] = plaintext_buffer[index] ^ stream_key[temp]
        offset += chunk_size
        yield presult


cdef class RC4:
    cdef public bytes key
    cdef uint8_t i, j
    cdef public uint8_t[257] stream_key

    def __cinit__(self, bytes pkey):
        cdef Py_ssize_t key_length
        cdef uint8_t* key
        if PyBytes_AsStringAndSize(pkey, (<char**>&key), &key_length) == -1:
            raise
        if key_length == 0:
            raise ValueError("Key can not be length 0!")
        self.key = pkey
        init_stream_key_buffer(&(self.stream_key[0]))
        generate_key(key, key_length, &(self.stream_key[0]))
        self.stream_key[256] = 0
        self.i = 0
        self.j = 0

    def update(self, const uint8_t[::1] plaintext):
        cdef Py_ssize_t plaintext_length, index
        cdef uint8_t temp, i = self.i, j = self.j
        cdef uint8_t* result
        cdef const uint8_t* plaintext_buffer
        cdef uint8_t* stream_key = &(self.stream_key[0])
        cdef bytes presult
        plaintext_length = plaintext.nbytes
        if plaintext_length < 0:
            raise ValueError("Invalid Plaintext buffer!")
        elif plaintext_length == 0:
            return b""
        presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
        result = <uint8_t*>PyBytes_AS_STRING(presult)
        plaintext_buffer = &plaintext[0]
        for index in range(plaintext_length):
            j = j + stream_key[preinc(i)]
            # stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
            temp = stream_key[i]
            stream_key[i] = stream_key[j]
            stream_key[j] = temp
            temp = stream_key[i] + stream_key[j]
            result[index] = plaintext_buffer[index] ^ stream_key[temp]
        self.i = i
        self.j = j
        return presult
