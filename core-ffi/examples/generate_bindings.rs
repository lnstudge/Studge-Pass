//! Generates the Kotlin UniFFI bindings from the compiled cdylib's embedded
//! metadata (Phase 13a, D-1305). UniFFI 0.29.5 ships no installable CLI
//! binary, so the generator lives here as an example: examples get
//! dev-dependencies, which keeps `uniffi_bindgen` out of the shipped cdylib.
//!
//! Usage (from the repo root, host toolchain):
//! ```text
//! cargo +stable-x86_64-pc-windows-gnu build -p studge-core-ffi --release
//! cargo +stable-x86_64-pc-windows-gnu run -p studge-core-ffi \
//!     --example generate_bindings --release -- \
//!     <path-to>/studge_core_ffi.dll <out-dir>
//! ```
//!
//! The library path must be the HOST cdylib (metadata reading uses the host
//! object format); the Android .so files are built separately with cargo-ndk.
//! No secrets are involved: this only reads public API metadata.

use std::process::ExitCode;

use camino::{Utf8Path, Utf8PathBuf};
use uniffi_bindgen::bindings::KotlinBindingGenerator;
use uniffi_bindgen::EmptyCrateConfigSupplier;

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let library = args
        .next()
        .ok_or("usage: generate_bindings <cdylib> <out-dir>")?;
    let out_dir = args
        .next()
        .ok_or("usage: generate_bindings <cdylib> <out-dir>")?;
    if args.next().is_some() {
        return Err("usage: generate_bindings <cdylib> <out-dir>".to_string());
    }

    let library_path = Utf8Path::new(&library);
    if !library_path.is_file() {
        return Err(format!("library not found: {library_path}"));
    }
    let out = Utf8PathBuf::from(&out_dir);
    std::fs::create_dir_all(&out).map_err(|e| format!("creating {out}: {e}"))?;

    // Config file sits next to this crate's Cargo.toml.
    let manifest_dir = Utf8Path::new(env!("CARGO_MANIFEST_DIR"));
    let config_file = manifest_dir.join("uniffi.toml");

    uniffi_bindgen::library_mode::generate_bindings(
        library_path,
        None, // crate name comes from the library metadata
        &KotlinBindingGenerator,
        &EmptyCrateConfigSupplier,
        Some(&config_file),
        &out,
        false, // no ktlint on the build machines; formatting is optional
    )
    .map_err(|e| format!("generating bindings: {e:#}"))?;

    println!("Kotlin bindings written to {out}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("generate_bindings: {e}");
            ExitCode::FAILURE
        }
    }
}
