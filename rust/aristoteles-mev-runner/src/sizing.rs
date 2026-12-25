//! Zero-allocation Stage 2 Sizing Optimizer (`MEV-110`):
//! - Exact overflow-checked `U256`/`U512` closed-form fixed-point sizing for 2-pool spreads.
//! - Bracketed Brent / golden-section 1D maximizer (`<= 16` evals, `5 bps` convergence tol)
//!   over an in-memory `revm` 43 `CacheDB` state overlay.

use crate::u256::{ArithError, BPS_DENOM, U256, U512};

/// Two-pool constant-product spread parameters in exact `U256` reserves & bps fees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwoPoolConstantProduct {
    /// Pool A reserve of input numeraire token.
    pub reserve_in_a: U256,
    /// Pool A reserve of intermediate token.
    pub reserve_out_a: U256,
    /// Pool A swap fee in bps (e.g. 30 for 0.30%).
    pub fee_bps_a: u64,
    /// Pool B reserve of intermediate token.
    pub reserve_in_b: U256,
    /// Pool B reserve of numeraire token.
    pub reserve_out_b: U256,
    /// Pool B swap fee in bps.
    pub fee_bps_b: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizingOutcome {
    pub optimal_input_wei: U256,
    pub gross_profit_wei: U256,
    pub evaluations: usize,
    pub converged: bool,
}

/// Evaluate exact constant-product swap output `floor(amount_in * gamma * r_out / (D * r_in + gamma * amount_in))`.
pub fn cp_swap_out(
    amount_in: U256,
    reserve_in: U256,
    reserve_out: U256,
    fee_bps: u64,
) -> Result<U256, ArithError> {
    if amount_in.is_zero() || reserve_in.is_zero() || reserve_out.is_zero() {
        return Ok(U256::ZERO);
    }
    if fee_bps >= BPS_DENOM {
        return Ok(U256::ZERO);
    }
    let gamma = U256::from_u64(BPS_DENOM - fee_bps);
    let denom_scale = U256::from_u64(BPS_DENOM);

    let amt_eff = amount_in.widening_mul(gamma);
    let r_in_scaled = reserve_in.widening_mul(denom_scale);
    let denom = r_in_scaled.checked_add(amt_eff).ok_or(ArithError::Overflow)?;
    if denom.is_zero() {
        return Err(ArithError::DivisionByZero);
    }

    // Compute floor(amt_eff * reserve_out / denom) safely via scaling if needed
    if let Some(amt_eff_256) = amt_eff.to_u256_checked() {
        let num = amt_eff_256.widening_mul(reserve_out);
        let (q, _) = num.div_rem(denom).ok_or(ArithError::DivisionByZero)?;
        return q.to_u256_checked().ok_or(ArithError::Overflow);
    }
    Err(ArithError::Overflow)
}

/// Exact two-pool round-trip gross profit `max(0, out_b(out_a(x)) - x)` using overflow-checked `U256`/`U512`.
pub fn evaluate_two_pool_gross_profit(
    pools: &TwoPoolConstantProduct,
    input_wei: U256,
) -> Result<U256, ArithError> {
    let mid = cp_swap_out(input_wei, pools.reserve_in_a, pools.reserve_out_a, pools.fee_bps_a)?;
    let out = cp_swap_out(mid, pools.reserve_in_b, pools.reserve_out_b, pools.fee_bps_b)?;
    Ok(out.saturating_sub(input_wei))
}

/// Closed-form exact `U256`/`U512` optimal input size `x*` for 2-pool constant-product arbitrage:
///
/// ```text
/// E_a = gamma1 * gamma2 * R_out_A * R_out_B
/// E_b = D^2 * R_in_A * R_in_B
/// E_c = D * gamma1 * R_in_B + gamma1 * gamma2 * R_out_A
/// x*  = (floor(sqrt(E_a * E_b)) - E_b) / E_c
/// ```
///
/// Automatically down-shifts reserves uniformly by powers of 2 only if intermediate `U512`
/// product `E_a * E_b` would overflow 512 bits, then restores exact scale and clamps to `[min_x, max_x]`.
pub fn closed_form_two_pool_arb_u256(
    pools: &TwoPoolConstantProduct,
    min_x: U256,
    max_x: U256,
) -> Result<SizingOutcome, ArithError> {
    if min_x > max_x {
        return Err(ArithError::InvalidNumber(
            "min_x > max_x in closed-form sizing".to_string(),
        ));
    }
    if pools.fee_bps_a >= BPS_DENOM
        || pools.fee_bps_b >= BPS_DENOM
        || pools.reserve_in_a.is_zero()
        || pools.reserve_out_a.is_zero()
        || pools.reserve_in_b.is_zero()
        || pools.reserve_out_b.is_zero()
    {
        return Ok(SizingOutcome {
            optimal_input_wei: U256::ZERO,
            gross_profit_wei: U256::ZERO,
            evaluations: 1,
            converged: true,
        });
    }

    // Scale down reserves uniformly by a shift if needed so E_a * E_b fits cleanly in U512.
    let max_bits = pools
        .reserve_in_a
        .bits()
        .max(pools.reserve_out_a.bits())
        .max(pools.reserve_in_b.bits())
        .max(pools.reserve_out_b.bits());
    // Each reserve contributes to 4-factor product (~4*b + 56 bits <= 510 => b <= 112)
    let shift = max_bits.saturating_sub(110);

    let r0a = pools.reserve_in_a.shr(shift);
    let r1a = pools.reserve_out_a.shr(shift);
    let r1b = pools.reserve_in_b.shr(shift);
    let r0b = pools.reserve_out_b.shr(shift);
    if r0a.is_zero() || r1a.is_zero() || r1b.is_zero() || r0b.is_zero() {
        return Err(ArithError::Overflow);
    }

    let g1 = U512::from_u64(BPS_DENOM - pools.fee_bps_a);
    let g2 = U512::from_u64(BPS_DENOM - pools.fee_bps_b);
    let d = U512::from_u64(BPS_DENOM);
    let g1g2 = g1.checked_mul(g2).ok_or(ArithError::Overflow)?;
    let d2 = d.checked_mul(d).ok_or(ArithError::Overflow)?;

    let e_a = g1g2
        .checked_mul(U512::from_u256(r1a))
        .and_then(|v| v.checked_mul(U512::from_u256(r0b)))
        .ok_or(ArithError::Overflow)?;
    let e_b = d2
        .checked_mul(U512::from_u256(r0a))
        .and_then(|v| v.checked_mul(U512::from_u256(r1b)))
        .ok_or(ArithError::Overflow)?;

    if e_a <= e_b {
        return Ok(SizingOutcome {
            optimal_input_wei: U256::ZERO,
            gross_profit_wei: U256::ZERO,
            evaluations: 1,
            converged: true,
        });
    }

    let e_c1 = d
        .checked_mul(g1)
        .and_then(|v| v.checked_mul(U512::from_u256(r1b)))
        .ok_or(ArithError::Overflow)?;
    let e_c2 = g1g2
        .checked_mul(U512::from_u256(r1a))
        .ok_or(ArithError::Overflow)?;
    let e_c = e_c1.checked_add(e_c2).ok_or(ArithError::Overflow)?;

    let ea_eb = e_a.checked_mul(e_b).ok_or(ArithError::Overflow)?;
    let root = ea_eb.isqrt();
    if root <= e_b {
        return Ok(SizingOutcome {
            optimal_input_wei: U256::ZERO,
            gross_profit_wei: U256::ZERO,
            evaluations: 1,
            converged: true,
        });
    }
    let num = root.checked_sub(e_b).ok_or(ArithError::Underflow)?;
    let (q, _) = num.div_rem(e_c).ok_or(ArithError::DivisionByZero)?;
    let mut x_star = q.to_u256_checked().ok_or(ArithError::Overflow)?;

    // Restore shift scale if reserves were shifted
    for _ in 0..shift {
        let (sh, overflowed) = x_star.shl1();
        if overflowed {
            return Err(ArithError::Overflow);
        }
        x_star = sh;
    }

    let clamped = x_star.max(min_x).min(max_x);
    let profit = evaluate_two_pool_gross_profit(pools, clamped)?;
    if profit.is_zero() {
        return Ok(SizingOutcome {
            optimal_input_wei: U256::ZERO,
            gross_profit_wei: U256::ZERO,
            evaluations: 1,
            converged: true,
        });
    }
    Ok(SizingOutcome {
        optimal_input_wei: clamped,
        gross_profit_wei: profit,
        evaluations: 1,
        converged: true,
    })
}

/// Bracketed Brent / golden-section 1D maximizer over `[min_x, max_x]` in `U256` WAD space.
///
/// Strictly enforces `evaluations <= max_evals` (spec default `<= 16`) and stops early when
/// the bracket relative width drops within `convergence_tol_bps` (spec default `5 bps`).
pub fn brent_1d_maximize<F>(
    min_x: U256,
    max_x: U256,
    max_evals: usize,
    convergence_tol_bps: u64,
    mut objective: F,
) -> SizingOutcome
where
    F: FnMut(U256) -> U256,
{
    let budget = max_evals.clamp(1, 16);
    if min_x >= max_x {
        let val = objective(min_x);
        return SizingOutcome {
            optimal_input_wei: min_x,
            gross_profit_wei: val,
            evaluations: 1,
            converged: true,
        };
    }

    // Golden-ratio conjugate: inv_phi = 0.6180339887498949 -> 6180 / 10000 in integer space,
    // combined with parabolic Brent interpolation whenever three interior points are concave.
    let mut a = min_x;
    let mut b = max_x;
    let mut evals = 0usize;

    // Helper: compute a + floor((b - a) * num / den) overflow-safe
    let lerp = |lo: U256, hi: U256, num: u64, den: u64| -> U256 {
        let span = hi.saturating_sub(lo);
        let step = span
            .mul_div_down(U256::from_u64(num), U256::from_u64(den))
            .unwrap_or(U256::ZERO);
        lo.checked_add(step).unwrap_or(hi)
    };

    // Initial golden points x1 (~0.382) and x2 (~0.618)
    let mut x1 = lerp(a, b, 3820, 10_000);
    let mut x2 = lerp(a, b, 6180, 10_000);

    let mut f1 = objective(x1);
    evals += 1;
    let mut best_x = x1;
    let mut best_f = f1;

    if evals >= budget {
        return SizingOutcome {
            optimal_input_wei: best_x,
            gross_profit_wei: best_f,
            evaluations: evals,
            converged: is_within_tol(a, b, best_x, convergence_tol_bps),
        };
    }

    let mut f2 = objective(x2);
    evals += 1;
    if f2 > best_f {
        best_x = x2;
        best_f = f2;
    }

    // Track 3-point history (x_best, x_second, x_third) for parabolic Brent step attempts
    let (mut v, mut fv) = if f1 >= f2 { (x2, f2) } else { (x1, f1) };
    let mut w = best_x;
    let mut fw = best_f;

    while evals < budget {
        if is_within_tol(a, b, best_x, convergence_tol_bps) {
            return SizingOutcome {
                optimal_input_wei: best_x,
                gross_profit_wei: best_f,
                evaluations: evals,
                converged: true,
            };
        }

        // First shrink bracket using golden comparison
        if f1 >= f2 {
            b = x2;
            x2 = x1;
            f2 = f1;
            let cand = parabolic_or_golden_left(a, b, x2, best_x, best_f, w, fw, v, fv, &lerp);
            x1 = cand;
            f1 = objective(x1);
            evals += 1;
            update_history(x1, f1, &mut best_x, &mut best_f, &mut w, &mut fw, &mut v, &mut fv);
        } else {
            a = x1;
            x1 = x2;
            f1 = f2;
            let cand = parabolic_or_golden_right(a, b, x1, best_x, best_f, w, fw, v, fv, &lerp);
            x2 = cand;
            f2 = objective(x2);
            evals += 1;
            update_history(x2, f2, &mut best_x, &mut best_f, &mut w, &mut fw, &mut v, &mut fv);
        }
    }

    SizingOutcome {
        optimal_input_wei: best_x,
        gross_profit_wei: best_f,
        evaluations: evals,
        converged: is_within_tol(a, b, best_x, convergence_tol_bps),
    }
}

fn is_within_tol(a: U256, b: U256, x_ref: U256, tol_bps: u64) -> bool {
    let span = b.saturating_sub(a);
    if span <= U256::ONE {
        return true;
    }
    if x_ref.is_zero() {
        return false;
    }
    // span / x_ref <= tol_bps / 10_000  <=>  span * 10_000 <= x_ref * tol_bps
    let lhs = span.widening_mul(U256::from_u64(BPS_DENOM));
    let rhs = x_ref.widening_mul(U256::from_u64(tol_bps));
    lhs <= rhs
}

#[allow(clippy::too_many_arguments)]
fn update_history(
    x: U256,
    fx: U256,
    best_x: &mut U256,
    best_f: &mut U256,
    w: &mut U256,
    fw: &mut U256,
    v: &mut U256,
    fv: &mut U256,
) {
    if fx > *best_f {
        *v = *w;
        *fv = *fw;
        *w = *best_x;
        *fw = *best_f;
        *best_x = x;
        *best_f = fx;
    } else if fx > *fw {
        *v = *w;
        *fv = *fw;
        *w = x;
        *fw = fx;
    } else if fx > *fv {
        *v = x;
        *fv = fx;
    }
}

fn parabolic_vertex(x0: U256, f0: U256, x1: U256, f1: U256, x2: U256, f2: U256) -> Option<U256> {
    if x0 == x1 || x1 == x2 || x0 == x2 {
        return None;
    }
    let x0f = x0.to_f64_lossy();
    let x1f = x1.to_f64_lossy();
    let x2f = x2.to_f64_lossy();
    let f0f = f0.to_f64_lossy();
    let f1f = f1.to_f64_lossy();
    let f2f = f2.to_f64_lossy();

    let r = (x0f - x1f) * (f0f - f2f);
    let q = (x0f - x2f) * (f0f - f1f);
    let denom = 2.0 * (q - r);
    if !denom.is_finite() || denom.abs() < 1e-12 {
        return None;
    }
    let p = (x0f - x2f) * q - (x0f - x1f) * r;
    let vertex = x0f - p / denom;
    if !vertex.is_finite() || vertex <= 0.0 {
        return None;
    }
    // Only accept strictly interior points converted back via ratio relative to [min, max]
    let lo = x0f.min(x1f).min(x2f);
    let hi = x0f.max(x1f).max(x2f);
    if vertex <= lo || vertex >= hi {
        return None;
    }
    let lo_u = x0.min(x1).min(x2);
    let hi_u = x0.max(x1).max(x2);
    let frac = ((vertex - lo) / (hi - lo)).clamp(0.05, 0.95);
    let scaled = (frac * 10_000.0) as u64;
    let span = hi_u.saturating_sub(lo_u);
    let step = span
        .mul_div_down(U256::from_u64(scaled), U256::from_u64(10_000))
        .ok()?;
    lo_u.checked_add(step)
}

#[allow(clippy::too_many_arguments)]
fn parabolic_or_golden_left<L>(
    a: U256,
    b: U256,
    x2: U256,
    bx: U256,
    bf: U256,
    w: U256,
    fw: U256,
    v: U256,
    fv: U256,
    lerp: &L,
) -> U256
where
    L: Fn(U256, U256, u64, u64) -> U256,
{
    if let Some(p) = parabolic_vertex(bx, bf, w, fw, v, fv) {
        if p > a && p < x2 {
            return p;
        }
    }
    lerp(a, b, 3820, 10_000)
}

#[allow(clippy::too_many_arguments)]
fn parabolic_or_golden_right<L>(
    a: U256,
    b: U256,
    x1: U256,
    bx: U256,
    bf: U256,
    w: U256,
    fw: U256,
    v: U256,
    fv: U256,
    lerp: &L,
) -> U256
where
    L: Fn(U256, U256, u64, u64) -> U256,
{
    if let Some(p) = parabolic_vertex(bx, bf, w, fw, v, fv) {
        if p > x1 && p < b {
            return p;
        }
    }
    lerp(a, b, 6180, 10_000)
}
