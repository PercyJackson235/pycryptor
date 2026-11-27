#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>


typedef struct RC4State {
    PyObject* RC4_Stream_Type;
    uint8_t stream_key[256];
} RC4State;


static void inline generate_key(const uint8_t* key, size_t key_length, uint8_t* S){
    uint8_t temp, j = 0;
    for (int i = 0; i < 256; ++i){
        j = (j + S[i] + key[i % key_length]);
        temp = S[j];
        S[j] = S[i];
        S[i] = temp;
    }
}


static PyObject* rc4_func(PyObject* module, PyObject* args){
    PyBytesObject* pkey = NULL;
    Py_buffer plaintext = {0};
    if (!PyArg_ParseTuple(args, "Sy*", &pkey, &plaintext)){
        return NULL;
    }
    const uint8_t* key = NULL;
    Py_ssize_t len;
    if (PyBytes_AsStringAndSize(pkey, (char**)&key, &len) == -1){
        PyBuffer_Release(&plaintext);
        return NULL;
    }
    const uint8_t* plaintext_buffer = plaintext.buf;
    size_t key_length = len, plaintext_length = plaintext.len;
    if (key_length == 0){
        PyBuffer_Release(&plaintext);
        PyErr_SetString(PyExc_ValueError, "Invalid Key length!");
        return NULL;
    } else if (plaintext_length == 0){
        PyBuffer_Release(&plaintext);
        return PyBytes_FromStringAndSize(NULL, 0);
    } else {
        PyObject* presult = PyBytes_FromStringAndSize(NULL, plaintext_length);
        uint8_t* result = PyBytes_AS_STRING(presult);
        RC4State* state = (RC4State*)PyModule_GetState(module);
        uint8_t stream_key[256];
        memcpy(stream_key, state->stream_key, 256);
        generate_key(key, key_length, stream_key);
        uint8_t temp, j = 0, i = 0;
        for (size_t index = 0; index < plaintext_length; ++index){
            j = j + stream_key[++i];
            temp = stream_key[i];
            stream_key[i] = stream_key[j];
            stream_key[j] = temp;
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
        RC4State* state = PyType_GetModuleState(Py_TYPE(self));
        memcpy(self->stream_key, state->stream_key, 256);
        self->i = 0;
        self->j = 0;
        PyObject* pkey = NULL;
        if (!PyArg_ParseTuple(args, "S", &pkey)){
            return -1;
        }
        const uint8_t* key = NULL;
        Py_ssize_t len;
        if (PyBytes_AsStringAndSize(pkey, (char**)&key, &len) == -1){
            return -1;
        }
        size_t key_length = len;
        generate_key(key, key_length, self->stream_key);
        self->key = Py_NewRef(pkey);
    }
    return 0;
}


static PyObject* RC4_new(PyTypeObject *type, PyObject *args, PyObject *kwds){
    RC4ClassObject *self = type->tp_alloc(type, 0);
    if (self != NULL){
        self->key = NULL;
        RC4_init(self, args, kwds);
    }
    return self;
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
    Py_TYPE(self)->tp_free((PyObject *)self);
}


static PyObject* RC4_update(RC4ClassObject* self, PyObject* args){
    Py_buffer plaintext = {0};
    if (!PyArg_ParseTuple(args, "y*", &plaintext)){
        return NULL;
    }
    const uint8_t* plaintext_buffer = plaintext.buf;
    size_t plaintext_length = plaintext.len;
    if (plaintext_length != 0){
        PyObject* presult = PyBytes_FromStringAndSize(NULL, plaintext_length);
        uint8_t* result = PyBytes_AS_STRING(presult);
        uint8_t* stream_key = self->stream_key;
        uint8_t temp, j = self->j, i = self->i;
        for (size_t index = 0; index < plaintext_length; ++index){
            j += stream_key[++i];
            temp = stream_key[i];
            stream_key[i] = stream_key[j];
            stream_key[j] = temp;
            temp = stream_key[i] + stream_key[j];
            result[index] = plaintext_buffer[index] ^ stream_key[temp];
        }
        self->i = i;
        self->j = j;
        PyBuffer_Release(&plaintext);
        return presult;
    } else {
        PyBuffer_Release(&plaintext);
        return PyBytes_FromStringAndSize(NULL, 0);
    }
}


static PyObject* RC4_stream_key_get(RC4ClassObject* self, void* Py_UNUSED(closure)){
    return PyBytes_FromStringAndSize(self->stream_key, 256);
}


static PyMemberDef RC4_Class_Members[] = {
    {"key", Py_T_OBJECT_EX, offsetof(RC4ClassObject, key), Py_READONLY, NULL},
};


static PyMethodDef RC4_Class_Methods[] = {
    {"update", RC4_update, METH_VARARGS, ""},
    {NULL, NULL, 0, NULL},
};


static PyGetSetDef RC4_Class_GetSet[] = {
    {"stream_key", RC4_stream_key_get, NULL, NULL, NULL},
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


static PyObject* RC4Stream_new(PyTypeObject *type, const uint8_t* base_stream_key, PyObject* pkey, Py_buffer* view, const uint8_t* key, size_t key_length, size_t chunk_size){
    RC4StreamObject *self = type->tp_alloc(type, 0);
    uint8_t* stream_key = self->stream_key;
    self->chunk_size = chunk_size;
    self->i = 0;
    self->j = 0;
    self->key = pkey;
    self->offset = 0;
    memcpy(stream_key, base_stream_key, 256);
    generate_key(key, key_length, stream_key);
    self->plaintext_view = *view;
    return self;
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
    size_t chunk_size = Py_MIN(self->chunk_size, self->plaintext_view.len - self->offset);
    if (chunk_size != 0){
        PyObject* presult = PyBytes_FromStringAndSize(NULL, chunk_size);
        if (presult != NULL){
            uint8_t* result = PyBytes_AS_STRING(presult);
            const uint8_t* plaintext_buffer = ((const uint8_t*)self->plaintext_view.buf) + self->offset;
            uint8_t temp, i = self->i, j = self->j;
            uint8_t* stream_key = self->stream_key;
            for (size_t index = 0; index < chunk_size; ++index){
                j += stream_key[++i];
                temp = stream_key[i];
                stream_key[i] = stream_key[j];
                stream_key[j] = temp;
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
    if (PyBytes_AsStringAndSize(pkey, (char**)&key, &len) == -1){
        PyBuffer_Release(&plaintext);
        return NULL;
    }
    RC4State* state = PyModule_GetState(module);
    return RC4Stream_new(state->RC4_Stream_Type, state->stream_key, Py_NewRef(pkey), &plaintext, key, len, chunk_size);
}


static PyMethodDef Rc4Methods[] = {
    {"rc4", rc4_func, METH_VARARGS, "rc4 algorithm implemented in C"},
    {"rc4_stream", rc4_stream, METH_VARARGS, "rc4 algorithm stream implemented in C"},
    {NULL, NULL, 0, NULL}
};


static int rc4_module_exec(PyObject* module){
    RC4State* mod_state = PyModule_GetState(module);
    uint8_t* base_stream_key = mod_state->stream_key;
    for (int i = 0; i < 256; ++i){
        base_stream_key[i] = i;
    }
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
    RC4State *state = PyModule_GetState(module);
    Py_VISIT(state->RC4_Stream_Type);
    return 0;
}

static int rc4_clear(PyObject *module){
    RC4State *state = PyModule_GetState(module);
    Py_CLEAR(state->RC4_Stream_Type);
    return 0;
}


static PyModuleDef_Slot Rc4ModuleSlots[] = {
    {Py_mod_exec, rc4_module_exec},
    {Py_mod_multiple_interpreters, Py_MOD_PER_INTERPRETER_GIL_SUPPORTED},
    {0, NULL}
};


static struct PyModuleDef rc4module = {
    PyModuleDef_HEAD_INIT,
    .m_name = "rc4",
    .m_doc = "Pure C implementation of RC4 algorithm",
    .m_size = sizeof(RC4State),
    .m_methods = Rc4Methods,
    .m_slots = Rc4ModuleSlots,
    .m_traverse = rc4_traverse,
    .m_clear = rc4_clear,
};


PyMODINIT_FUNC PyInit_rc4(void){
    return PyModuleDef_Init(&rc4module);
}
