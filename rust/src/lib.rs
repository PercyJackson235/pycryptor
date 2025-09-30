use pyo3::{prelude::*, wrap_pymodule};

mod rc4;
/// Formats the sum of two numbers as string.
#[pyfunction]
fn sum_as_string(a: usize, b: usize) -> PyResult<String> {
    Ok((a + b).to_string())
}

/// A Python module implemented in Rust.
#[pymodule(module="pycryptor.rcrypt")]
fn _rcrypt(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sum_as_string, m)?)?;
    // m.add_function(wrap_pyfunction!(rc4::rc4, m)?)?;
    m.add_wrapped(wrap_pymodule!(rc4::module_init))?;
    Ok(())
}
