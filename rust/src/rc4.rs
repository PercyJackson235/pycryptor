use pyo3::prelude::*;
use pyo3::buffer::PyBuffer;
use pyo3::types::PyBytes;
use pyo3::exceptions::PyValueError;


fn generate_key<const LEN: usize>(key: &[u8]) -> [u8; LEN] {
    let mut stream_key: [u8; LEN] = std::array::from_fn(|index| index as u8);
    let mut j: u8 = 0;
    let key_length = key.len();
    for i in 0..=255u8{
        j = j.wrapping_add(stream_key[i as usize].wrapping_add(key[i as usize % key_length] as u8));
        stream_key.swap(i.into(), j.into());
    }
    return stream_key;
}

#[pyfunction]
pub fn rc4<'py>(key: Bound<'py, PyBytes>, plaintext: PyBuffer<u8>) -> PyResult<Vec<u8>> {
    if key.len()? != 0 {
        let mut stream_key: [u8; 256] = generate_key(key.as_bytes());
        let plaintext_buffer = plaintext.buf_ptr() as *const u8;
        let plaintext_length = plaintext.len_bytes();
        let mut i: u8 = 0;
        let mut j: u8 = 0;
        let mut result: Vec<u8> = vec![0; plaintext_length];
        for index in 0..plaintext_length{
            i = i.wrapping_add(1);
            j = j.wrapping_add(stream_key[i as usize]);
            stream_key.swap(j as usize, i as usize);
            result[index] = unsafe {plaintext_buffer.add(index).read()} ^ stream_key[stream_key[i as usize].wrapping_add(stream_key[j as usize]) as usize];
        };
        Ok(result)
    } else {
        Err(PyValueError::new_err("Key can not be length 0!"))
    }
}


#[pyclass(name = "rc4_stream")]
struct RC4Stream {
    #[pyo3(get)]
    key: Py<PyBytes>,
    plaintext: PyBuffer<u8>,
    offset: usize,
    rounds: usize,
    chunk_size: usize,
    last_chunk_size: usize,
    stream_key: [u8; 256],
    finished: bool,
    i: u8,
    j: u8,
}


#[pyclass]
struct RC4 {
    stream_key: [u8; 256],
    i: u8,
    j: u8,
}


/// A Rust implemenation of RC4 module.
#[pymodule(submodule, name="rc4", module="pycryptor.rcrypt._rcrypt")]
pub fn module_init(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(rc4, m)?)?;
    m.add_class::<RC4>()?;
    m.add_class::<RC4Stream>()?;
    Ok(())
}


#[pymethods]
impl RC4 {
    #[new]
    fn new<'py>(key: Bound<'py, PyBytes>) -> PyResult<Self> {
        if key.len()? != 0 {
        Ok(Self { stream_key: generate_key(key.as_bytes()), i: 0, j: 0 })
        } else {
            Err(PyValueError::new_err("Key can not be length 0!"))
        }
    }

    fn update(&mut self, plaintext: PyBuffer<u8>) -> PyResult<Vec<u8>> {
        let plaintext_buffer = plaintext.buf_ptr() as *const u8;
        let plaintext_length = plaintext.len_bytes();
        let mut result: Vec<u8> = vec![0; plaintext_length];
        let mut i = self.i;
        let mut j = self.j;
        for index in 0..plaintext_length{
            i = i.wrapping_add(1);
            j = j.wrapping_add(self.stream_key[i as usize]);
            self.stream_key.swap(j as usize, i as usize);
            result[index] = unsafe {plaintext_buffer.add(index).read()} ^ self.stream_key[self.stream_key[i as usize].wrapping_add(self.stream_key[j as usize]) as usize];
        };
        self.i = i;
        self.j = j;
        Ok(result)
    }
}

fn div_rem(a: usize, b: usize) -> (usize, usize) {
    let quotient = a / b;
    let remainder = a % b;
    (quotient, remainder)
}

// key: Py<PyBytes>,
// plaintext: PyBuffer<u8>,
// plaintext_length: usize,
// offset: usize,
// rounds: usize,
// chunk_size: usize,
// last_chunk_size: usize,
// stream_key: [u8; 256],
// finished: bool,
// i: u8,
// j: u8,

#[pymethods]
impl RC4Stream {
    #[new]
    #[pyo3(signature = (key, plaintext, chunk_size = 64))]
    fn new<'py>(key: Bound<'py, PyBytes>, plaintext: PyBuffer<u8>, chunk_size: usize) -> PyResult<Self> {
        if key.len()? != 0 {
            let py = key.py();
            let key = key.unbind();
            if chunk_size != 0 {
                let ptr = key.as_bytes(py);
                let plaintext_length = plaintext.len_bytes();
                let chunk_size = if chunk_size <= plaintext_length  { chunk_size } else { plaintext_length };
                let (rounds, last_chunk_size) = div_rem(plaintext_length, chunk_size);
                Ok(Self { key: key.clone_ref(py), plaintext, offset: 0,
                    rounds, chunk_size, last_chunk_size,
                    stream_key: generate_key(ptr), finished: false, i: 0, j: 0 })
            } else {
                Err(PyValueError::new_err("Key can not be length 0!"))
            }
        } else {
            Err(PyValueError::new_err("Key can not be length 0!"))
        }
    }

    fn __iter__(self_: PyRef<Self>) -> PyRef<Self> {
        self_
    }

    fn __next__(&mut self) -> Option<Vec<u8>> {
        if !self.finished {
            let chunk_size = if self.rounds != 0 {
                self.rounds -= 1;
                self.chunk_size
            } else {
                self.finished = true;
                self.last_chunk_size
            };
            let mut result = vec![0u8; chunk_size];
            self.update(&mut result, chunk_size);
            Some(result)
        } else {
            None
        }
        
    }
}

impl RC4Stream {
    fn update(&mut self, result: &mut [u8], chunk_size: usize) -> () {
        let plaintext_buffer = unsafe {(self.plaintext.buf_ptr() as *const u8).add(self.offset)};
        let mut i = self.i;
        let mut j = self.j;
        for index in 0..chunk_size{
            i = i.wrapping_add(1);
            j = j.wrapping_add(self.stream_key[i as usize]);
            self.stream_key.swap(j as usize, i as usize);
            result[index] = unsafe {plaintext_buffer.add(index).read()} ^ self.stream_key[self.stream_key[i as usize].wrapping_add(self.stream_key[j as usize]) as usize];
        };
        self.i = i;
        self.j = j;
        self.offset += chunk_size;
    }
}

