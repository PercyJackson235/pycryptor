#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <cstdint>
#include <span>
#include <array>
#include <numeric>
#include <ranges>


constexpr size_t STREAM_KEY_LENGTH = 256;
using StreamKeyArray = std::array<std::uint8_t, STREAM_KEY_LENGTH>;


typedef struct RC4State {
    PyObject* RC4_Stream_Type;
} RC4State;


consteval StreamKeyArray create_default_stream_key() noexcept {
    StreamKeyArray stream_key;
    std::ranges::iota(stream_key, static_cast<std::uint8_t>(0));
    return stream_key;
}


static constexpr StreamKeyArray base_stream_key{create_default_stream_key()};


static void inline generate_key(std::span<const uint8_t> key, std::span<uint8_t> S){
    size_t key_length = key.size();
    uint8_t temp, j = 0;
    for (int i : std::views::iota(0) | std::views::take(STREAM_KEY_LENGTH)){
        j = (j + S[i] + key[i % key_length]);
        temp = S[j];
        S[j] = S[i];
        S[i] = temp;
    }
}


class CppPyBuffer {
    Py_buffer view{};
public:
    ~CppPyBuffer(){
        PyBuffer_Release(&view);
    }
    Py_buffer* get_view_ptr() noexcept {
        return &view;
    }
    std::span<uint8_t> get_writeable_buffer() noexcept{
        return std::span{static_cast<std::uint8_t*>(view.buf), static_cast<size_t>(view.len)};
    }
    std::span<const uint8_t> get_readable_buffer() const noexcept{
        return std::span{static_cast<const std::uint8_t*>(view.buf), static_cast<size_t>(view.len)};
    }
};


static PyObject* rc4_func(PyObject* module, PyObject* args){
    PyBytesObject* pkey = NULL;
    CppPyBuffer plaintext{};
    if (!PyArg_ParseTuple(args, "Sy*", &pkey, plaintext.get_view_ptr())){
        return NULL;
    }
    const uint8_t* c_key = NULL;
    Py_ssize_t len;
    if (PyBytes_AsStringAndSize(reinterpret_cast<PyObject*>(pkey), (char**)&c_key, &len) == -1){
        return NULL;
    }
    std::span<const std::uint8_t> key{c_key, static_cast<size_t>(len)};
    auto plaintext_buffer = plaintext.get_readable_buffer();
    if (key.empty()){
        PyErr_SetString(PyExc_ValueError, "Invalid Key length!");
        return NULL;
    } else if (plaintext_buffer.empty()){
        return PyBytes_FromStringAndSize(NULL, 0);
    } else {
        size_t plaintext_length = plaintext_buffer.size();
        PyObject* presult = PyBytes_FromStringAndSize(NULL, plaintext_length);
        std::span<uint8_t> result{reinterpret_cast<uint8_t*>(PyBytes_AS_STRING(presult)), plaintext_length};
        std::array<uint8_t, 256> stream_key = base_stream_key;
        generate_key(key, stream_key);
        std::uint8_t temp, j = 0, i = 0;
        for (size_t index : std::views::iota(0) | std::views::take(plaintext_length)){
            j += stream_key[++i];
            std::swap(stream_key[i], stream_key[j]);
            temp = stream_key[i] + stream_key[j];
            result[index] = plaintext_buffer[index] ^ stream_key[temp];
        }
        return presult;
    }
}


typedef struct {
    PyObject_HEAD
    PyObject* key;
    uint8_t i, j;
    uint8_t stream_key[256];
} RC4ClassObject;


static int RC4_init(RC4ClassObject* self, PyObject* args, PyObject* kwds){
    if (self->key == NULL){
        std::ranges::copy(base_stream_key, self->stream_key);
        self->i = 0;
        self->j = 0;
        PyObject* pkey = NULL;
        if (!PyArg_ParseTuple(args, "S", &pkey)){
            return -1;
        }
        const std::uint8_t* key = NULL;
        Py_ssize_t len;
        if (PyBytes_AsStringAndSize(pkey, (char**)&key, &len) == -1){
            return -1;
        }
        generate_key({key, static_cast<size_t>(len)}, {self->stream_key, STREAM_KEY_LENGTH});
        self->key = Py_NewRef(pkey);
    }
    return 0;
}


static PyObject* RC4_new(PyTypeObject *type, PyObject *args, PyObject *kwds){
    RC4ClassObject *self = reinterpret_cast<RC4ClassObject*>(type->tp_alloc(type, 0));
    if (self != NULL){
        self->key = NULL;
        RC4_init(self, args, kwds);
    }
    return reinterpret_cast<PyObject*>(self);
}



static int RC4_traverse(RC4ClassObject *self, visitproc visit, void *arg){
    Py_VISIT(self->key);
    return 0;
}


static int RC4_clear(RC4ClassObject *self){
    Py_CLEAR(self->key);
    return 0;
}


static void RC4_dealloc(RC4ClassObject *self){
    PyObject_GC_UnTrack(self);
    RC4_clear(self);
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}


static PyObject* RC4_update(RC4ClassObject* self, PyObject* args){
    CppPyBuffer plaintext{};
    if (!PyArg_ParseTuple(args, "y*", plaintext.get_view_ptr())){
        return NULL;
    }
    const auto plaintext_buffer = plaintext.get_readable_buffer();
    size_t plaintext_length = plaintext_buffer.size();
    if (plaintext_length != 0){
        PyObject* presult = PyBytes_FromStringAndSize(NULL, plaintext_length);
        std::span<std::uint8_t> result = {reinterpret_cast<uint8_t*>(PyBytes_AS_STRING(presult)), plaintext_length};
        std::uint8_t* stream_key = self->stream_key;
        std::uint8_t temp, j = self->j, i = self->i;
        for (size_t index : std::views::iota(0) | std::views::take(plaintext_length)){
            j += stream_key[++i];
            std::swap(stream_key[i], stream_key[j]);
            temp = stream_key[i] + stream_key[j];
            result[index] = plaintext_buffer[index] ^ stream_key[temp];
        }
        self->i = i;
        self->j = j;
        return presult;
    } else {
        return PyBytes_FromStringAndSize(NULL, 0);
    }
}


static PyObject* RC4_stream_key_get(RC4ClassObject* self, void* Py_UNUSED(closure)){
    return PyBytes_FromStringAndSize(reinterpret_cast<char*>(self->stream_key), STREAM_KEY_LENGTH);
}


static PyMemberDef RC4_Class_Members[] = {
    {"key", Py_T_OBJECT_EX, offsetof(RC4ClassObject, key), Py_READONLY, NULL},
};


static PyMethodDef RC4_Class_Methods[] = {
    {"update", (PyCFunction)RC4_update, METH_VARARGS, ""},
    {NULL, NULL, 0, NULL},
};


static PyGetSetDef RC4_Class_GetSet[] = {
    {"stream_key", (getter)RC4_stream_key_get, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};


static PyType_Slot RC4_Class_Slots[] = {
    {Py_tp_new, RC4_new},
    {Py_tp_init, RC4_init},
    {Py_tp_traverse, RC4_traverse},
    {Py_tp_clear, RC4_clear},
    {Py_tp_dealloc, RC4_dealloc},
    {Py_tp_methods, RC4_Class_Methods},
    {Py_tp_members, RC4_Class_Members},
    {Py_tp_getset, RC4_Class_GetSet},
    {0, NULL}
};


static PyType_Spec RC4_Class_Spec = {
    .name = "rc4.RC4",
    .basicsize = sizeof(RC4ClassObject),
    .itemsize = 0,
    .flags = Py_TPFLAGS_HEAPTYPE | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = RC4_Class_Slots,
};


typedef struct {
    PyObject_HEAD
    PyObject* key;
    Py_buffer plaintext_view;
    size_t chunk_size;
    size_t offset;
    uint8_t stream_key[256];
    uint8_t i, j;
} RC4StreamObject;


static PyObject* RC4Stream_new(PyTypeObject *type, PyObject* pkey, Py_buffer* view, std::span<const std::uint8_t> key, size_t chunk_size){
    RC4StreamObject *self = reinterpret_cast<RC4StreamObject*>(type->tp_alloc(type, 0));
    uint8_t* stream_key = self->stream_key;
    self->chunk_size = chunk_size;
    self->i = 0;
    self->j = 0;
    self->key = pkey;
    self->offset = 0;
    std::ranges::copy(base_stream_key, stream_key);
    generate_key(key, {stream_key, STREAM_KEY_LENGTH});
    self->plaintext_view = *view;
    return reinterpret_cast<PyObject*>(self);
}


static int RC4Stream_traverse(RC4StreamObject *self, visitproc visit, void *arg){
    Py_VISIT(self->key);
    return 0;
}


static int RC4Stream_clear(RC4StreamObject *self){
    Py_CLEAR(self->key);
    return 0;
}


static void RC4Stream_dealloc(RC4StreamObject *self){
    PyObject_GC_UnTrack(self);
    RC4Stream_clear(self);
    PyBuffer_Release(&self->plaintext_view);
    Py_TYPE(self)->tp_free((PyObject *)self);
}


static PyObject* RC4Stream_next(RC4StreamObject* self){
    size_t chunk_size = std::min(self->chunk_size, self->plaintext_view.len - self->offset);
    if (chunk_size){
        PyObject* presult = PyBytes_FromStringAndSize(NULL, chunk_size);
        if (presult != NULL){
            std::uint8_t* result = reinterpret_cast<std::uint8_t*>(PyBytes_AS_STRING(presult));
            const auto plaintext_buffer = std::span<const std::uint8_t>{static_cast<std::uint8_t*>(self->plaintext_view.buf) + self->offset, chunk_size};
            std::uint8_t temp, i = self->i, j = self->j;
            std::uint8_t* stream_key = self->stream_key;
            for (size_t index : std::views::iota(0) | std::views::take(chunk_size)){
                j += stream_key[++i];
                std::swap(stream_key[i], stream_key[j]);
                temp = stream_key[i] + stream_key[j];
                result[index] = plaintext_buffer[index] ^ stream_key[temp];
            }
            self->i = i;
            self->j = j;
            self->offset += chunk_size;
        }
        return presult;
    } else {
        return NULL;
    }
}


static PyType_Slot RC4Stream_Slots[] = {
    {Py_tp_traverse, RC4Stream_traverse},
    {Py_tp_clear, RC4Stream_clear},
    {Py_tp_dealloc, RC4Stream_dealloc},
    {Py_tp_iter, PyObject_SelfIter},
    {Py_tp_iternext, RC4Stream_next},
    {0, NULL}
};


static PyType_Spec RC4Stream_Spec = {
    .name = "rc4._rc4_stream",
    .basicsize = sizeof(RC4StreamObject),
    .itemsize = 0,
    .flags = Py_TPFLAGS_HEAPTYPE | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = RC4Stream_Slots,
};


static PyObject* rc4_stream(PyObject* module, PyObject* args){
    PyBytesObject* pkey = NULL;
    Py_buffer plaintext = {0};
    size_t chunk_size = 64;
    if (!PyArg_ParseTuple(args, "Sy*|K", &pkey, &plaintext, &chunk_size)){
        return NULL;
    }
    const uint8_t* key = NULL;
    Py_ssize_t len;
    if (PyBytes_AsStringAndSize(reinterpret_cast<PyObject*>(pkey), (char**)&key, &len) == -1){
        return NULL;
    }
    RC4State* state = reinterpret_cast<RC4State*>(PyModule_GetState(module));
    return RC4Stream_new(reinterpret_cast<PyTypeObject*>(state->RC4_Stream_Type), Py_NewRef(pkey), &plaintext, {key, static_cast<size_t>(len)}, chunk_size);
}


static PyMethodDef Rc4Methods[] = {
    {"rc4", rc4_func, METH_VARARGS, "rc4 algorithm implemented in C++"},
    {"rc4_stream", rc4_stream, METH_VARARGS, "rc4 algorithm stream implemented in C++"},
    {NULL, NULL, 0, NULL}
};


static int rc4_module_exec(PyObject* module){
    RC4State* mod_state = reinterpret_cast<RC4State*>(PyModule_GetState(module));
    PyObject* RC4Type = PyType_FromModuleAndSpec(module, &RC4_Class_Spec, NULL);
    if (RC4Type == NULL){
        return -1;
    }
    if (PyModule_AddType(module, (PyTypeObject*)RC4Type) < 0) {
        return -1;
    }
    Py_DECREF(RC4Type);
    mod_state->RC4_Stream_Type = PyType_FromModuleAndSpec(module, &RC4Stream_Spec, NULL);
    if (mod_state->RC4_Stream_Type == NULL){
        return -1;
    }
    return 0;
}


static int rc4_traverse(PyObject *module, visitproc visit, void *arg){
    RC4State *state = reinterpret_cast<RC4State*>(PyModule_GetState(module));
    Py_VISIT(state->RC4_Stream_Type);
    return 0;
}


static int rc4_clear(PyObject *module){
    RC4State *state = reinterpret_cast<RC4State*>(PyModule_GetState(module));
    Py_CLEAR(state->RC4_Stream_Type);
    return 0;
}


static PyModuleDef_Slot Rc4ModuleSlots[] = {
    {Py_mod_exec, rc4_module_exec},
    {Py_mod_multiple_interpreters, Py_MOD_PER_INTERPRETER_GIL_SUPPORTED},
    {0, NULL}
};


static struct PyModuleDef rc4module = {
    .m_base = PyModuleDef_HEAD_INIT,
    .m_name = "rc4",
    .m_doc = "Pure C++ implementation of RC4 algorithm",
    .m_size = sizeof(RC4State),
    .m_methods = Rc4Methods,
    .m_slots = Rc4ModuleSlots,
    .m_traverse = rc4_traverse,
    .m_clear = rc4_clear,
};


PyMODINIT_FUNC PyInit_rc4(void){
    return PyModuleDef_Init(&rc4module);
}
