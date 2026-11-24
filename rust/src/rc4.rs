use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

fn generate_key<const LEN: usize>(key: &[u8]) -> [u8; LEN] {
    let mut stream_key: [u8; LEN] = std::array::from_fn(|index| index as u8);
    let mut j: u8 = 0;
    let key_length = key.len();
    for i in 0..=255u8 {
        j = j.wrapping_add(stream_key[i as usize].wrapping_add(key[i as usize % key_length] as u8));
        stream_key.swap(i.into(), j.into());
    }
    return stream_key;
}

#[pyfunction]
fn rc4<'py>(key: Bound<'py, PyBytes>, plaintext: PyBuffer<u8>) -> PyResult<Bound<'py, PyBytes>> {
    if key.len()? != 0 {
        let plaintext_length = plaintext.len_bytes();
        PyBytes::new_with(key.py(), plaintext_length, |result| {
            let mut stream_key: [u8; 256] = generate_key(key.as_bytes());
            let plaintext_buffer = plaintext.buf_ptr() as *const u8;
            let mut i: u8 = 0;
            let mut j: u8 = 0;
            for index in 0..plaintext_length {
                i = i.wrapping_add(1);
                j = j.wrapping_add(stream_key[i as usize]);
                stream_key.swap(j as usize, i as usize);
                result[index] = unsafe { plaintext_buffer.add(index).read() }
                    ^ stream_key
                        [stream_key[i as usize].wrapping_add(stream_key[j as usize]) as usize];
            }
            Ok(())
        })
    } else {
        Err(PyValueError::new_err("Key can not be length 0!"))
    }
}

#[pyclass]
struct RC4Stream {
    #[pyo3(get)]
    key: Py<PyBytes>,
    plaintext: PyBuffer<u8>,
    offset: usize,
    chunk_size: usize,
    stream_key: [u8; 256],
    i: u8,
    j: u8,
}

#[pyfunction]
#[pyo3(signature = (key, plaintext, chunk_size = 64))]
fn rc4_stream<'py>(
    key: Bound<'py, PyBytes>,
    plaintext: PyBuffer<u8>,
    chunk_size: usize,
) -> PyResult<RC4Stream> {
    if key.len()? != 0 {
        let stream_key: [u8; 256] = generate_key(key.as_bytes());
        if chunk_size != 0 {
            Ok(RC4Stream {
                key: key.unbind(),
                plaintext,
                offset: 0,
                chunk_size,
                stream_key,
                i: 0,
                j: 0,
            })
        } else {
            Err(PyValueError::new_err("Key can not be length 0!"))
        }
    } else {
        Err(PyValueError::new_err("Key can not be length 0!"))
    }
}

#[pyclass]
struct RC4 {
    #[pyo3(get)]
    key: Py<PyBytes>,
    stream_key: [u8; 256],
    i: u8,
    j: u8,
}

/// A Rust implemenation of RC4 module.
#[pymodule(submodule, name = "rc4", module = "pycryptor.rcrypt._rcrypt")]
pub mod _rc4_module {
    #[pymodule_export]
    use super::rc4;

    #[pymodule_export]
    use super::RC4;

    #[pymodule_export]
    use super::rc4_stream;
}

#[pymethods]
impl RC4 {
    #[new]
    fn new<'py>(key: Bound<'py, PyBytes>) -> PyResult<Self> {
        if key.len()? != 0 {
            let stream_key: [u8; 256] = generate_key(key.as_bytes());
            Ok(Self {
                key: key.unbind(),
                stream_key,
                i: 0,
                j: 0,
            })
        } else {
            Err(PyValueError::new_err("Key can not be length 0!"))
        }
    }

    fn update<'py>(
        &mut self,
        py: Python<'py>,
        plaintext: PyBuffer<u8>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        PyBytes::new_with(py, plaintext.len_bytes(), |result| {
            let plaintext_buffer = plaintext.buf_ptr() as *const u8;
            let plaintext_length = plaintext.len_bytes();
            let mut i = self.i;
            let mut j = self.j;
            for index in 0..plaintext_length {
                i = i.wrapping_add(1);
                j = j.wrapping_add(self.stream_key[i as usize]);
                self.stream_key.swap(j as usize, i as usize);
                result[index] = unsafe { plaintext_buffer.add(index).read() }
                    ^ self.stream_key[self.stream_key[i as usize]
                        .wrapping_add(self.stream_key[j as usize])
                        as usize];
            }
            self.i = i;
            self.j = j;
            Ok(())
        })
    }
}

#[pymethods]
impl RC4Stream {
    fn __iter__(self_: PyRef<Self>) -> PyRef<Self> {
        self_
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let chunk_size = self
            .chunk_size
            .min(self.plaintext.len_bytes() - self.offset);
        if chunk_size != 0 {
            self.update(py, chunk_size)
        } else {
            Ok(None)
        }
    }
}

impl RC4Stream {
    fn update<'py>(
        &mut self,
        py: Python<'py>,
        chunk_size: usize,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        PyBytes::new_with(py, chunk_size, |result| {
            let plaintext_buffer =
                unsafe { (self.plaintext.buf_ptr() as *const u8).add(self.offset) };
            let mut i = self.i;
            let mut j = self.j;
            for index in 0..chunk_size {
                i = i.wrapping_add(1);
                j = j.wrapping_add(self.stream_key[i as usize]);
                self.stream_key.swap(j as usize, i as usize);
                result[index] = unsafe { plaintext_buffer.add(index).read() }
                    ^ self.stream_key[self.stream_key[i as usize]
                        .wrapping_add(self.stream_key[j as usize])
                        as usize];
            }
            self.i = i;
            self.j = j;
            self.offset += chunk_size;
            Ok(())
        })
        .map(|result| Some(result))
    }
}
