//! x402 V2 protocol core: wire types, header codec, validators, option
//! analysis and the option-matching oracle.
//!
//! This crate performs no I/O and has no async code, so it can be embedded in
//! any test harness.

pub mod types;

pub use types::*;
