//! audit-core-kernel — the optional native analysis kernel (#2053).
//!
//! This crate is the Rust spine of the kernel track (#2052). It is embedded in
//! Python via PyO3 as `audit_core._kernel` and driven through the pure-Python
//! shim `audit_core.kernel`, which falls back to the regex / `_solparse` path
//! when this extension is not built — so the framework's "degrade, never crash"
//! contract holds on a machine without the compiled wheel.
//!
//! Scaffold scope: it establishes the embedding, the build/distribution story
//! (maturin), and one seam function (`strip_noncode`) whose semantics match the
//! Python fallback exactly. The precise Solidity/Yul lexer + typed AST lands
//! with #2054; later children migrate one analysis at a time behind the shim.

use pyo3::prelude::*;

mod typestate;

/// The kernel crate version, surfaced to `audit_core.kernel.version()`.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Scrub every secret substring from `src` and return the redaction-checked text.
///
/// The result is produced through the [`typestate::Redacted`] typestate: the value
/// crossing this PyO3 seam is, by construction, one that passed the redaction
/// guard — the kernel cannot hand un-scrubbed bytes to an outward writer. The
/// `.expect` holds because `scrub` removes every secret before the guard runs; a
/// future change that broke the scrub would trip the guard here rather than leak a
/// secret into a published artifact.
#[pyfunction]
fn redact_for_output(src: &str, secrets: Vec<String>) -> String {
    typestate::scrub(src, &secrets)
        .expect("scrub removes every secret before the guard")
        .into_inner()
}

/// Blank out `//` line comments, `/* ... */` block comments and (when `strings`
/// is true) `"..."` / `'...'` string literals, replacing each non-newline byte
/// of a non-code span with a space.
///
/// Length- and newline-preserving, so every byte offset (and hence every line
/// number) is unchanged — the native counterpart of `_solparse.strip_noncode`.
/// Unterminated spans that run to end-of-input are still blanked, matching the
/// EOF-tolerant Python pass.
#[pyfunction]
fn strip_noncode(src: &str, strings: bool) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();
        if c == b'/' && next == Some(b'/') {
            // line comment: blank to end of line (keep the newline)
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == b'/' && next == Some(b'*') {
            // block comment: blank until */ or EOF, keeping newlines
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1).copied() == Some(b'/') {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
        } else if c == b'"' || c == b'\'' {
            let quote = c;
            if strings {
                out.push(' ');
            } else {
                out.push(c as char);
            }
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i];
                if ch == b'\\' && i + 1 < bytes.len() {
                    // escaped char: consume both
                    for _ in 0..2 {
                        push_span_byte(&mut out, bytes[i], strings);
                        i += 1;
                    }
                    continue;
                }
                push_span_byte(&mut out, ch, strings);
                i += 1;
                if ch == quote || ch == b'\n' {
                    break;
                }
            }
        } else {
            // ordinary code byte: copy verbatim (handles UTF-8 continuation too)
            out.push_str(&src[i..i + 1]);
            i += 1;
        }
    }
    out
}

/// Emit one byte of a string-literal span: a space when scrubbing, else verbatim.
/// Newlines are always preserved so offsets do not drift.
fn push_span_byte(out: &mut String, b: u8, strings: bool) {
    if b == b'\n' {
        out.push('\n');
    } else if strings {
        out.push(' ');
    } else {
        out.push(b as char);
    }
}

/// The `audit_core._kernel` module.
#[pymodule]
fn _kernel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(strip_noncode, m)?)?;
    m.add_function(wrap_pyfunction!(redact_for_output, m)?)?;
    Ok(())
}
