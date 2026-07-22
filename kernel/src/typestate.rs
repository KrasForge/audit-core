//! Typestate safety primitives — redaction & totality as compile-time guarantees (#2060).
//!
//! Two invariants are enforced elsewhere by discipline: outward-facing output is
//! redaction-checked, and analysis passes are total (degrade, never crash). The
//! Python track approximates these with a `NewType` (`Redacted`, #2048) and
//! `assert_never` (#2047), but Python's type system can't fully enforce them.
//! Rust's can — this is the "belt-and-suspenders" kernel-side encoding the epic
//! (#2052) parks as a stretch: the compiler rejects the path that forgot.
//!
//! * [`Redacted<T>`] encodes "this value has passed the redaction guard." Its
//!   inner value is private to this module and its **only** constructor runs the
//!   check, so no code elsewhere — including the PyO3 seam — can build one from an
//!   un-scrubbed value. An outward sink takes `Redacted<T>` and calls
//!   [`Redacted::into_inner`]; there is no other way to get the bytes out.
//! * [`Outcome<T>`] encodes "this pass is total over its input": a value or a
//!   recorded degradation, with **no** crash/panic variant. A pass must return
//!   one, and Rust's exhaustive `match` makes leaving the `Degraded` arm out a
//!   compile error — the kernel-side `assert_never`.

// These primitives are the typestate surface the outward writers / analysis passes
// (#2054+) migrate behind; a few accessors are currently exercised only by the unit
// tests, so silence dead-code until a consumer lands rather than trimming the API.
#![allow(dead_code)]

/// A value that has passed the redaction guard. Constructible only via
/// [`Redacted::guard`]; the wrapped value is private, so it cannot be fabricated.
pub struct Redacted<T>(T);

/// The redaction guard rejected the value (a secret survived).
#[derive(Debug, PartialEq, Eq)]
pub struct RedactionError;

impl<T> Redacted<T> {
    /// The sole constructor: wrap `value` **only if** `is_clean(&value)` holds.
    ///
    /// Because this is the only way to obtain a `Redacted<T>`, every such value in
    /// the program provably passed `is_clean` — the typestate the outward writers
    /// rely on.
    pub fn guard<F: Fn(&T) -> bool>(value: T, is_clean: F) -> Result<Self, RedactionError> {
        if is_clean(&value) {
            Ok(Redacted(value))
        } else {
            Err(RedactionError)
        }
    }

    /// Borrow the checked value (e.g. to inspect it before writing).
    pub fn as_ref(&self) -> &T {
        &self.0
    }

    /// Consume the wrapper at an outward sink, yielding the checked value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

/// A *total* analysis result: a value or a recorded degradation — never a panic.
///
/// The type has no failure/crash case, so a pass must produce one of these; the
/// exhaustiveness of `match` then enforces that every consumer handles the
/// `Degraded` arm.
pub enum Outcome<T> {
    /// The pass produced a value.
    Value(T),
    /// The pass degraded gracefully, with a reason.
    Degraded(String),
}

impl<T> Outcome<T> {
    /// Whether the pass produced a value.
    pub fn is_value(&self) -> bool {
        matches!(self, Outcome::Value(_))
    }

    /// The recorded reason when degraded, else `None`.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Outcome::Value(_) => None,
            Outcome::Degraded(r) => Some(r.as_str()),
        }
    }

    /// The value, or a fallback computed from the degradation reason. Total by
    /// construction — there is no third case to forget.
    pub fn unwrap_or_else<F: FnOnce(String) -> T>(self, f: F) -> T {
        match self {
            Outcome::Value(v) => v,
            Outcome::Degraded(r) => f(r),
        }
    }
}

/// Scrub each secret substring from `src`, then wrap the result as [`Redacted`].
///
/// The guard verifies no secret substring remains, so a bug in the scrub loop
/// cannot silently emit a secret past the seam — it would fail the guard here in
/// the kernel rather than in the published artifact. Returns the checked wrapper;
/// the caller unwraps it only at the outward boundary.
pub fn scrub(src: &str, secrets: &[String]) -> Result<Redacted<String>, RedactionError> {
    let mut out = src.to_string();
    for s in secrets {
        if !s.is_empty() {
            out = out.replace(s.as_str(), "[REDACTED]");
        }
    }
    Redacted::guard(out, |t| {
        secrets.iter().all(|s| s.is_empty() || !t.contains(s.as_str()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_rejects_dirty_value() {
        // is_clean fails → no Redacted is constructed.
        let r = Redacted::guard("secret".to_string(), |t| !t.contains("secret"));
        assert_eq!(r.err(), Some(RedactionError));
    }

    #[test]
    fn guard_accepts_clean_value() {
        let r = Redacted::guard("public".to_string(), |t| !t.contains("secret"));
        assert!(r.is_ok());
        assert_eq!(r.unwrap().into_inner(), "public");
    }

    #[test]
    fn scrub_removes_secret_and_wraps() {
        let secrets = vec!["ABC123".to_string()];
        let red = scrub("api_key=ABC123; keep this", &secrets).expect("scrub is clean");
        assert!(!red.as_ref().contains("ABC123"));
        assert!(red.as_ref().contains("keep this"));
        assert!(red.into_inner().contains("[REDACTED]"));
    }

    #[test]
    fn scrub_is_noop_without_secrets() {
        let red = scrub("nothing to hide", &[]).expect("clean");
        assert_eq!(red.into_inner(), "nothing to hide");
    }

    #[test]
    fn outcome_value_path() {
        let o: Outcome<i32> = Outcome::Value(42);
        assert!(o.is_value());
        assert_eq!(o.reason(), None);
        assert_eq!(o.unwrap_or_else(|_| -1), 42);
    }

    #[test]
    fn outcome_degraded_path() {
        let o: Outcome<i32> = Outcome::Degraded("binary absent".to_string());
        assert!(!o.is_value());
        assert_eq!(o.reason(), Some("binary absent"));
        assert_eq!(o.unwrap_or_else(|r| r.len() as i32), "binary absent".len() as i32);
    }
}
