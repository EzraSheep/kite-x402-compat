//! Guarded HTTP access and black-box inspectors.

pub mod client;
pub mod guard;

pub use client::{fetch, ClientConfig, FetchError, Request, Response};
