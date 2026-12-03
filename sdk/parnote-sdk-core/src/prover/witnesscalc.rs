// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native `circom-witnesscalc` witness generator (Gate 1b): evaluates the
//! pre-compiled `transact.wcd` graph in pure Rust (no WASM runtime, no JIT).
//! The graph is parsed once and its SHA-256 is pinned.

use alloc::vec::Vec;

use ark_bn254::Fr;
use sha2::{Digest, Sha256};

use crate::{
    error::{Result, err},
    prover::witness::{WitnessGenerator, parse_wtns},
};

/// A pinned witness graph.
#[derive(Debug)]
pub struct CircomWitnessCalc {
    graph: Vec<u8>,
}

impl CircomWitnessCalc {
    pub fn new_pinned(graph: Vec<u8>, pin: &[u8; 32]) -> Result<Self> {
        let h: [u8; 32] = Sha256::digest(&graph).into();
        if &h != pin {
            return Err(err!(Prover, "witness graph SHA-256 does not match the pin"));
        }
        Ok(CircomWitnessCalc { graph })
    }
}

impl WitnessGenerator for CircomWitnessCalc {
    fn generate(&self, input_json: &str) -> Result<Vec<Fr>> {
        let wtns =
            circom_witnesscalc::calc_witness(input_json, &self.graph).map_err(|e| err!(Prover, "calc_witness: {e}"))?;
        parse_wtns(&wtns)
    }
}
