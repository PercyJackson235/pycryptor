# cython: language_level = 3, cdivision=True, boundscheck=False
from libc.stdlib cimport lldiv_t, lldiv
from cpython.bytes cimport PyBytes_AsStringAndSize, PyBytes_FromStringAndSize, PyBytes_AS_STRING
from cython.operator cimport preincrement as preinc, postdecrement as postdec, postincrement as postinc


cdef void generate_key(const unsigned char* key, Py_ssize_t key_length, unsigned char* S) noexcept:
    cdef int i
    cdef unsigned char temp, j = 0
    for i in range(256):
        j = (j + S[i] + key[i % key_length])
        # S[i], S[j] = S[j], S[i]
        temp = S[j]
        S[j] = S[i]
        S[i] = temp


cdef void init_stream_key_buffer(unsigned char* stream_key) noexcept:
    cdef int i
    for i in range(256):
        stream_key[i] = i


def rc4(bytes pkey, const unsigned char[::1] plaintext):
    cdef Py_ssize_t key_length, plaintext_length, index
    cdef unsigned char i = 0, j = 0, temp
    cdef unsigned char[256] stream_key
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
    init_stream_key_buffer(&stream_key[0])
    generate_key(key, key_length, &stream_key[0])
    for index in range(plaintext_length):
        j = j + stream_key[preinc(i)]
        # stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
        temp = stream_key[i]
        stream_key[i] = stream_key[j]
        stream_key[j] = temp
        temp = stream_key[i] + stream_key[j]
        result[index] = plaintext_buffer[index] ^ stream_key[temp]
    return presult


cdef class rc4_stream:
    cdef public bytes key
    cdef const unsigned char[::1] plaintext
    cdef Py_ssize_t plaintext_length, rounds
    cdef size_t chunk_size, last_chunk_size
    cdef bint finished
    cdef public unsigned char[257] stream_key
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
        init_stream_key_buffer(&(self.stream_key[0]))
        generate_key(key, key_length, &(self.stream_key[0]))
        self.stream_key[256] = 0
        self.i = 0
        self.j = 0
        self.finished = False

    cdef void update(self, unsigned char* result, size_t chunk_size) noexcept:
        cdef size_t index
        cdef unsigned char temp, i = self.i, j = self.j
        cdef const unsigned char* plaintext_buffer = self.plaintext_buffer
        cdef unsigned char* stream_key = &(self.stream_key[0])
        # presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
        # result = <unsigned char*>PyBytes_AS_STRING(presult)
        for index in range(chunk_size):
            j = j + stream_key[preinc(i)]
            # stream_key[j], stream_key[i] = stream_key[i], stream_key[j]
            temp = stream_key[i]
            stream_key[i] = stream_key[j]
            stream_key[j] = temp
            temp = stream_key[i] + stream_key[j]
            result[index] = plaintext_buffer[index] ^ stream_key[temp]
        self.i = i
        self.j = j
        # return presult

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
    cdef public unsigned char[257] stream_key

    def __cinit__(self, bytes pkey):
        cdef Py_ssize_t key_length
        cdef unsigned char* key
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

    def update(self, const unsigned char[::1] plaintext):
        cdef Py_ssize_t plaintext_length, index
        cdef unsigned char temp, i = self.i, j = self.j
        cdef unsigned char* result
        cdef const unsigned char* plaintext_buffer
        cdef unsigned char* stream_key = &(self.stream_key[0])
        cdef bytes presult
        plaintext_length = plaintext.nbytes
        if plaintext_length < 0:
            raise ValueError("Invalid Plaintext buffer!")
        elif plaintext_length == 0:
            return b""
        presult = PyBytes_FromStringAndSize(NULL, plaintext_length)
        result = <unsigned char*>PyBytes_AS_STRING(presult)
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
