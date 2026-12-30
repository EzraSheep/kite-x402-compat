//! x402 V2 protocol core: wire types, header codec, validators, option
//! analysis and the option-matching oracle.
//!
//! This crate performs no I/O and has no async code, so it can be embedded in
//! any test harness.

pub mod amount;
pub mod caip2;
pub mod catalog;
pub mod codec;
pub mod eip712;
pub mod finding;
pub mod kite;
pub mod matching;
pub mod options;
pub mod profile;
pub mod types;
pub mod validate;

pub use amount::{AmountError, AtomicAmount};
pub use catalog::{CheckMeta, Level, CATALOG};
pub use codec::{decode_header, decode_header_limited, encode_header, HeaderError};
pub use finding::{Finding, Outcome, Severity};
pub use profile::{NetworkProfile, Profile, ProfileError};
pub use types::*;
