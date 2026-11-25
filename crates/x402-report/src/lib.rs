//! Result model and renderers (JSON, text, Markdown) for compatibility runs.
//!
//! The JSON form is the stable interface (`schema_version`); text and Markdown
//! are views of it. Reports never carry payment signatures: values stored in
//! `expected` / `actual` pass through [`redact`].

mod model;
mod redact;
mod render;

pub use model::{
    exit_code, Report, ReportBuilder, Status, Summary, Target, TestResult, ToolInfo, SCHEMA_VERSION,
};
pub use redact::redact;
pub use render::{render_markdown, render_text};
