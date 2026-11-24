// use pyo3::{prelude::*, wrap_pymodule};
use pyo3::prelude::*;
mod rc4;

/// A Python module implemented in Rust.
// #[pymodule(module="pycryptor.rcrypt")]
// fn _rcrypt(m: &Bound<'_, PyModule>) -> PyResult<()> {
//     m.add_function(wrap_pyfunction!(sum_as_string, m)?)?;
//     // m.add_function(wrap_pyfunction!(rc4::rc4, m)?)?;
//     m.add_wrapped(wrap_pymodule!(rc4::module_init))?;
//     Ok(())
// }

/// A Python module implemented in Rust.
#[pymodule(module = "pycryptor.rcrypt")]
mod _rcrypt {
    #[pymodule_export]
    use super::rc4::_rc4_module;
}
