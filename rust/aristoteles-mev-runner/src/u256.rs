//! Exact, overflow-checked `U256` and `U512` fixed-point arithmetic for Domain I v3.0 sizing.
//!
//! All arithmetic operations are total and fail-closed (`Option`/`Result`) with zero panics
//! on overflow or division by zero.

use std::cmp::Ordering;
use std::fmt;

/// 1e18 WAD scale factor.
pub const WAD_U128: u128 = 1_000_000_000_000_000_000;
/// Basis-point denominator (100% = 10_000 bps).
pub const BPS_DENOM: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArithError {
    Overflow,
    Underflow,
    DivisionByZero,
    InvalidNumber(String),
}

impl fmt::Display for ArithError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArithError::Overflow => write!(f, "arithmetic overflow"),
            ArithError::Underflow => write!(f, "arithmetic underflow"),
            ArithError::DivisionByZero => write!(f, "division by zero"),
            ArithError::InvalidNumber(s) => write!(f, "invalid unsigned integer: {s}"),
        }
    }
}

impl std::error::Error for ArithError {}

/// Little-endian 256-bit unsigned integer (`limbs[0]` is least significant).
#[derive(Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

/// Little-endian 512-bit unsigned integer (`limbs[0]` is least significant).
#[derive(Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct U512(pub [u64; 8]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);
    pub const WAD: Self = Self([WAD_U128 as u64, (WAD_U128 >> 64) as u64, 0, 0]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn to_u128_checked(&self) -> Option<u128> {
        if self.0[2] != 0 || self.0[3] != 0 {
            return None;
        }
        Some((self.0[0] as u128) | ((self.0[1] as u128) << 64))
    }

    pub fn to_f64_lossy(&self) -> f64 {
        let mut acc = 0.0_f64;
        for i in (0..4).rev() {
            acc = acc * 18446744073709551616.0_f64 + (self.0[i] as f64);
        }
        acc
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    pub fn set_bit(&mut self, idx: usize) {
        if idx < 256 {
            self.0[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn bits(&self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    pub fn shl1(&self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        (Self(out), carry != 0)
    }

    pub fn shr(&self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in word_shift..4 {
            let mut v = self.0[i] >> bit_shift;
            if bit_shift > 0 && i + 1 < 4 {
                v |= self.0[i + 1] << (64 - bit_shift);
            }
            out[i - word_shift] = v;
        }
        Self(out)
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let (s1, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            out[i] = s2;
            carry = u64::from(c1 || c2);
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(b1 || b2);
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn saturating_sub(self, rhs: Self) -> Self {
        self.checked_sub(rhs).unwrap_or(Self::ZERO)
    }

    pub fn widening_mul(self, rhs: Self) -> U512 {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (self.0[i] as u128) * (rhs.0[j] as u128)
                    + (out[i + j] as u128)
                    + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 4] = carry as u64;
        }
        U512(out)
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let wide = self.widening_mul(rhs);
        wide.to_u256_checked()
    }

    pub fn div_rem(self, rhs: Self) -> Option<(Self, Self)> {
        if rhs.is_zero() {
            return None;
        }
        if self < rhs {
            return Some((Self::ZERO, self));
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        let nbits = self.bits();
        for idx in (0..nbits).rev() {
            let (shifted, _) = r.shl1();
            r = shifted;
            if self.bit(idx) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.checked_sub(rhs).unwrap_or(Self::ZERO);
                q.set_bit(idx);
            }
        }
        Some((q, r))
    }

    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        self.div_rem(rhs).map(|(q, _)| q)
    }

    /// Overflow-safe `floor(self * mul / denom)` using full `U512` intermediate precision.
    pub fn mul_div_down(self, mul: Self, denom: Self) -> Result<Self, ArithError> {
        if denom.is_zero() {
            return Err(ArithError::DivisionByZero);
        }
        let prod = self.widening_mul(mul);
        let (q, _) = prod
            .div_rem(U512::from_u256(denom))
            .ok_or(ArithError::DivisionByZero)?;
        q.to_u256_checked().ok_or(ArithError::Overflow)
    }

    /// Overflow-safe `ceil(self * mul / denom)` using full `U512` intermediate precision.
    pub fn mul_div_up(self, mul: Self, denom: Self) -> Result<Self, ArithError> {
        if denom.is_zero() {
            return Err(ArithError::DivisionByZero);
        }
        let prod = self.widening_mul(mul);
        let (q, r) = prod
            .div_rem(U512::from_u256(denom))
            .ok_or(ArithError::DivisionByZero)?;
        let mut res = q.to_u256_checked().ok_or(ArithError::Overflow)?;
        if !r.is_zero() {
            res = res.checked_add(Self::ONE).ok_or(ArithError::Overflow)?;
        }
        Ok(res)
    }

    /// Exact integer square root `floor(sqrt(self))`.
    pub fn isqrt(self) -> Self {
        U512::from_u256(self)
            .isqrt()
            .to_u256_checked()
            .unwrap_or(Self::MAX)
    }

    pub fn from_dec_str(s: &str) -> Result<Self, ArithError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ArithError::InvalidNumber(s.to_string()));
        }
        if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
            return Self::from_hex_str(hex);
        }
        let mut acc = Self::ZERO;
        let ten = Self::from_u64(10);
        for b in trimmed.bytes() {
            if !b.is_ascii_digit() {
                return Err(ArithError::InvalidNumber(s.to_string()));
            }
            let d = Self::from_u64((b - b'0') as u64);
            acc = acc
                .checked_mul(ten)
                .and_then(|v| v.checked_add(d))
                .ok_or(ArithError::Overflow)?;
        }
        Ok(acc)
    }

    pub fn from_hex_str(hex: &str) -> Result<Self, ArithError> {
        let trimmed = hex
            .trim()
            .strip_prefix("0x")
            .or_else(|| hex.trim().strip_prefix("0X"))
            .unwrap_or(hex.trim());
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(ArithError::InvalidNumber(hex.to_string()));
        }
        let mut acc = Self::ZERO;
        let sixteen = Self::from_u64(16);
        for b in trimmed.bytes() {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'a'..=b'f' => (b - b'a' + 10) as u64,
                b'A'..=b'F' => (b - b'A' + 10) as u64,
                _ => return Err(ArithError::InvalidNumber(hex.to_string())),
            };
            acc = acc
                .checked_mul(sixteen)
                .and_then(|v| v.checked_add(Self::from_u64(nibble)))
                .ok_or(ArithError::Overflow)?;
        }
        Ok(acc)
    }

    pub fn to_dec_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut cur = *self;
        let ten = Self::from_u64(10);
        let mut digits = Vec::new();
        while !cur.is_zero() {
            let (q, r) = cur.div_rem(ten).unwrap();
            digits.push((b'0' + (r.0[0] as u8)) as char);
            cur = q;
        }
        digits.reverse();
        digits.into_iter().collect()
    }

    pub fn to_hex_string(&self) -> String {
        format!(
            "0x{:016x}{:016x}{:016x}{:016x}",
            self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256({})", self.to_dec_string())
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_dec_string())
    }
}

impl U512 {
    pub const ZERO: Self = Self([0; 8]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    #[inline]
    pub const fn from_u256(v: U256) -> Self {
        Self([v.0[0], v.0[1], v.0[2], v.0[3], 0, 0, 0, 0])
    }

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 8]
    }

    pub fn to_u256_checked(&self) -> Option<U256> {
        if self.0[4] != 0 || self.0[5] != 0 || self.0[6] != 0 || self.0[7] != 0 {
            return None;
        }
        Some(U256([self.0[0], self.0[1], self.0[2], self.0[3]]))
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 512 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    pub fn set_bit(&mut self, idx: usize) {
        if idx < 512 {
            self.0[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn bits(&self) -> usize {
        for i in (0..8).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    pub fn shl1(&self) -> (Self, bool) {
        let mut out = [0u64; 8];
        let mut carry = 0u64;
        for i in 0..8 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        (Self(out), carry != 0)
    }

    pub fn shr(&self, shift: usize) -> Self {
        if shift >= 512 {
            return Self::ZERO;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 8];
        for i in word_shift..8 {
            let mut v = self.0[i] >> bit_shift;
            if bit_shift > 0 && i + 1 < 8 {
                v |= self.0[i + 1] << (64 - bit_shift);
            }
            out[i - word_shift] = v;
        }
        Self(out)
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 8];
        let mut carry = 0u64;
        for i in 0..8 {
            let (s1, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            out[i] = s2;
            carry = u64::from(c1 || c2);
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 8];
        let mut borrow = 0u64;
        for i in 0..8 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(b1 || b2);
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 16];
        for i in 0..8 {
            let mut carry = 0u128;
            for j in 0..8 {
                let prod = (self.0[i] as u128) * (rhs.0[j] as u128)
                    + (out[i + j] as u128)
                    + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 8] = carry as u64;
        }
        for limb in out.iter().skip(8) {
            if *limb != 0 {
                return None;
            }
        }
        Some(Self([
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
        ]))
    }

    pub fn div_rem(self, rhs: Self) -> Option<(Self, Self)> {
        if rhs.is_zero() {
            return None;
        }
        if self < rhs {
            return Some((Self::ZERO, self));
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        let nbits = self.bits();
        for idx in (0..nbits).rev() {
            let (shifted, _) = r.shl1();
            r = shifted;
            if self.bit(idx) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.checked_sub(rhs).unwrap_or(Self::ZERO);
                q.set_bit(idx);
            }
        }
        Some((q, r))
    }

    /// Exact integer square root `floor(sqrt(self))` using binary restoring algorithm.
    pub fn isqrt(self) -> Self {
        if self.is_zero() {
            return Self::ZERO;
        }
        let mut res = Self::ZERO;
        let mut rem = self;
        // Start with highest power of 4 <= 2^510
        let nbits = self.bits();
        let top_even = if nbits == 0 {
            0
        } else {
            ((nbits - 1) / 2) * 2
        };
        let mut bit = Self::ZERO;
        bit.set_bit(top_even);

        while !bit.is_zero() {
            let sum = res.checked_add(bit).unwrap();
            if rem >= sum {
                rem = rem.checked_sub(sum).unwrap();
                res = res.shr(1).checked_add(bit).unwrap();
            } else {
                res = res.shr(1);
            }
            bit = bit.shr(2);
        }
        res
    }
}

impl Ord for U512 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..8).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U512 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "U512(0x{:016x}{:016x}{:016x}{:016x}{:016x}{:016x}{:016x}{:016x})",
            self.0[7], self.0[6], self.0[5], self.0[4],
            self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }
}
