// SPDX-License-Identifier: MIT OR Apache-2.0
//! snarkjs-compatible R1CS-to-QAP witness map (Gate 1b `reduction.rs`).
//!
//! snarkjs does not divide by the vanishing polynomial in the prover: it
//! evaluates `A(x) * B(x) - C(x)` on the odd coset `w_2n * <w_n>`, and the zkey
//! H query absorbs `1 / Z`. `C * w = (A * w) o (B * w)` for a satisfying
//! witness, so the C matrix is not stored. Multi-threaded with `rayon` under
//! `native`, sequential otherwise (`wasm32`).

use alloc::vec::Vec;

use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{R1CSToQAP, evaluate_constraint};
use ark_poly::EvaluationDomain;
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, SynthesisError};
#[cfg(feature = "native")]
use rayon::prelude::*;

/// The snarkjs reduction.
#[derive(Debug)]
pub struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        _cs: ConstraintSystemRef<F>,
        _t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        Err(SynthesisError::AssignmentMissing)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        _num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let domain = D::new(num_constraints).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let n = domain.size();
        let zero = F::zero();
        let mut a = alloc::vec![zero; n];
        let mut b = alloc::vec![zero; n];
        let mut c = alloc::vec![zero; n];
        type Row<F> = Vec<(F, usize)>;
        let eval = |((a, b), c): ((&mut F, &mut F), &mut F), (at, bt): (&Row<F>, &Row<F>)| {
            *a = evaluate_constraint(at, full_assignment);
            *b = evaluate_constraint(bt, full_assignment);
            *c = *a * *b;
        };
        #[cfg(feature = "native")]
        a[..num_constraints]
            .par_iter_mut()
            .zip(b[..num_constraints].par_iter_mut())
            .zip(c[..num_constraints].par_iter_mut())
            .zip(matrices.a.par_iter().zip(matrices.b.par_iter()))
            .for_each(|(x, y)| eval(x, y));
        #[cfg(not(feature = "native"))]
        a[..num_constraints]
            .iter_mut()
            .zip(b[..num_constraints].iter_mut())
            .zip(c[..num_constraints].iter_mut())
            .zip(matrices.a.iter().zip(matrices.b.iter()))
            .for_each(|(x, y)| eval(x, y));

        let w2n = D::new(2 * n).ok_or(SynthesisError::PolynomialDegreeTooLarge)?.element(1);
        let to_odd_coset = |v: &mut Vec<F>| {
            domain.ifft_in_place(v);
            D::distribute_powers_and_mul_by_const(v, w2n, F::one());
            domain.fft_in_place(v);
        };
        to_odd_coset(&mut a);
        to_odd_coset(&mut b);
        to_odd_coset(&mut c);
        for ((x, y), z) in a.iter_mut().zip(b.iter()).zip(c.iter()) {
            *x *= y;
            *x -= z;
        }
        Ok(a)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        _max_power: usize,
        _t: F,
        _zt: F,
        _delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        Err(SynthesisError::AssignmentMissing)
    }
}
