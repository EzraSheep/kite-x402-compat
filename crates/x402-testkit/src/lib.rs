//! Scriptable mock facilitator, reference resource server and active probes.

pub mod mock_facilitator;

pub use mock_facilitator::{supported_for_options, Behavior, Call, Endpoint, MockFacilitator};
