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

use pyo3::exceptions::PyValueError;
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
/// guard — the kernel cannot hand un-scrubbed bytes to an outward writer.
///
/// A tripped guard is a *value* error, not a bug: the scrub cannot remove a secret
/// that the mask itself contains (`redact_for_output("xEDx", ["ED"])`), so the guard
/// legitimately refuses to emit. It is raised as `ValueError`, byte-for-byte the
/// message the pure-Python fallback raises, so both paths honour one contract. It
/// must *not* be a `panic!`/`.expect`: PyO3 surfaces those as `PanicException`,
/// which derives from `BaseException` and so escapes both the caller's
/// `except ValueError` and the shim's own `except Exception` degrade-to-fallback.
#[pyfunction]
fn redact_for_output(src: &str, secrets: Vec<String>) -> PyResult<String> {
    typestate::scrub(src, &secrets)
        .map(typestate::Redacted::into_inner)
        .map_err(|_| PyValueError::new_err("redaction guard failed: a secret survived the scrub"))
}

/// Blank out `//` line comments, `/* ... */` block comments and (when `strings`
/// is true) `"..."` / `'...'` string literals, replacing each non-newline byte
/// of a non-code span with a space.
///
/// Newline-preserving and **character**-for-character length-preserving, so every
/// line number is unchanged — the native counterpart of `_solparse.strip_noncode`.
/// Unterminated spans that run to end-of-input are still blanked, matching the
/// EOF-tolerant Python pass.
///
/// Iterates over `char`s, not bytes. The byte-oriented version this replaces was
/// wrong twice over on any non-ASCII input, which Solidity sources routinely
/// carry (NatSpec prose, and the homoglyph/zero-width characters `unicode_scan`
/// exists to hunt):
///
/// * copying a code byte with `&src[i..i + 1]` sliced a `str` at a byte offset
///   and **panicked** the moment that offset fell inside a multi-byte character
///   (`end byte index 31 is not a char boundary`). Being a `panic!`, PyO3 raised
///   `PanicException` — a `BaseException`, so it escaped the shim's
///   `except Exception` and took the analysis down instead of degrading;
/// * inside a blanked span it emitted one space *per byte*, where the Python
///   pass emits one *per character* — so a 3-byte character silently shifted
///   every subsequent column by two.
#[pyfunction]
fn strip_noncode(src: &str, strings: bool) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            // line comment: blank to end of line (keep the newline)
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            // block comment: blank until */ or EOF, keeping newlines
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < chars.len() {
                if chars[i] == '*' && chars.get(i + 1).copied() == Some('/') {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    break;
                }
                out.push(if chars[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
        } else if c == '"' || c == '\'' {
            let quote = c;
            if strings {
                out.push(' ');
            } else {
                out.push(c);
            }
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' && i + 1 < chars.len() {
                    // escaped char: consume both
                    for _ in 0..2 {
                        push_span_char(&mut out, chars[i], strings);
                        i += 1;
                    }
                    continue;
                }
                push_span_char(&mut out, ch, strings);
                i += 1;
                if ch == quote || ch == '\n' {
                    break;
                }
            }
        } else {
            // ordinary code character: copy verbatim
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Emit one character of a string-literal span: a space when scrubbing, else
/// verbatim. Newlines are always preserved so line numbers do not drift.
fn push_span_char(out: &mut String, c: char, strings: bool) {
    if c == '\n' {
        out.push('\n');
    } else if strings {
        out.push(' ');
    } else {
        out.push(c);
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
