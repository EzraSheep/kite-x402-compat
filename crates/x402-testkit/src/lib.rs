//! Scriptable mock facilitator, reference resource server and active probes.

pub mod mock_facilitator;
pub mod payload;
mod probe_common;
pub mod probe_lifecycle;
pub mod probe_options;
pub mod refserver;
pub mod selftest;

pub use mock_facilitator::{supported_for_options, Behavior, Call, Endpoint, MockFacilitator};
pub use payload::{
    synthetic_header, synthetic_header_with_nonce, synthetic_payload, synthetic_payload_with_nonce,
};
pub use probe_lifecycle::{
    expected_sequence, probe_lifecycle, LifecycleOutcome, LifecycleProbe, LIFECYCLE_CHECKS,
};
pub use probe_options::{probe_options, OptionProbe, OptionProbeOutcome, OPTION_PROBE_CHECKS};
pub use refserver::{CorsMode, Fault, RefConfig, RefServer, PAID_MARKER};
pub use selftest::{run_self_test, CaseResult};
