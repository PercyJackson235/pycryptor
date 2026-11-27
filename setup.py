from Cython.Build import cythonize
from setuptools import Extension, setup, find_namespace_packages
from setuptools_rust import Binding, RustExtension
import sys
from shutil import which
from os import environ


if sys.platform.lower().startswith("win32"):
    COMPILE_ARGS = ["/Oi", "/O2", "/favor:AMD64", "/arch:AVX2"]
    C_COMPILE_ARGS = ["/std:clatest", *COMPILE_ARGS]
    CPP_COMPILE_ARGS = ["/std:c++23", *COMPILE_ARGS]
else:
    _new_gcc_path = which("gcc-15")
    if _new_gcc_path:
        environ["CC"] = _new_gcc_path
    COMPILE_ARGS = ["-O2", "-march=native", "-mtune=native", "-mavx2"]
    if _new_gcc_path:
        C_COMPILE_ARGS = ["-std=c23", *COMPILE_ARGS]
    else:
        C_COMPILE_ARGS = ["-std=c2x", *COMPILE_ARGS]
    CPP_COMPILE_ARGS = ["-std=c++23", *COMPILE_ARGS]


cython_extensions = cythonize(
    [
        # Extension(
        #     "pycryptor.ccrypt.aes",
        #     ["src/pycryptor/ccrypt/aes.pyx"],
        #     extra_compile_args=C_COMPILE_ARGS,
        # ),
        # Extension(
        #     "pycryptor.ccrypt.base",
        #     ["src/pycryptor/ccrypt/base.pyx"],
        #     extra_compile_args=C_COMPILE_ARGS,
        # ),
        # Extension(
        #     "pycryptor.ccrypt.modes",
        #     ["src/pycryptor/ccrypt/modes.pyx"],
        #     extra_compile_args=C_COMPILE_ARGS,
        # ),
        # Extension(
        #     "pycryptor.ccrypt.cipher",
        #     ["src/pycryptor/ccrypt/cipher.pyx"],
        #     extra_compile_args=C_COMPILE_ARGS,
        # ),
        # Extension(
        #     "pycryptor.ccrypt.cryptor_errors",
        #     ["src/pycryptor/ccrypt/cryptor_errors.pyx"],
        #     extra_compile_args=C_COMPILE_ARGS,
        # ),
        # Extension(
        #     "pycryptor.ccrypt.utils",
        #     ["src/pycryptor/ccrypt/utils.pyx"],
        #     extra_compile_args=C_COMPILE_ARGS,
        # ),
        Extension(
            "pycryptor.ccrypt.rc4",
            ["src/pycryptor/ccrypt/rc4.pyx"],
            extra_compile_args=C_COMPILE_ARGS,
        ),
        Extension(
            "pycryptor.cppcrypt.rc4",
            [
                "src/pycryptor/cppcrypt/rc4.pyx",
            ],
            extra_compile_args=CPP_COMPILE_ARGS,
            language="c++",
        ),
        Extension("pycryptor.pure_c_crypt.rc4", ["src/pycryptor/pure_c_crypt/rc4.c"], extra_compile_args=C_COMPILE_ARGS),
        Extension("pycryptor.pure_cpp_crypt.rc4", ["src/pycryptor/pure_cpp_crypt/rc4.cpp"], extra_compile_args=CPP_COMPILE_ARGS),
    ],
    compiler_directives={"language_level": 3, "cdivision": True, "boundscheck": False},
    nthreads=10,
    annotate=True,
)


rust_extensions = [
    RustExtension("pycryptor.rcrypt._rcrypt", "rust/Cargo.toml", binding=Binding.PyO3)
]


setup(
    name="pycryptor",
    package_dir={"": "src"},
    packages=find_namespace_packages(where="src"),
    ext_modules=cython_extensions,
    rust_extensions=rust_extensions,
)
