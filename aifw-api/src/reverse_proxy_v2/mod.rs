//! TrafficCop 2.0 support for the reverse-proxy control plane.
//!
//! TrafficCop 2.0 is a security release: configuration 1.x silently ignored
//! is enforced, and configuration that used to fail open fails at load —
//! much of it only at server start, which `--validate` doesn't exercise.
//!
//! - `transports`: backend TLS profiles (`http.serversTransports`)
//! - `auth`: basicAuth/digestAuth user formats, write-time middleware rules
//! - `compat`: one-time 1.x -> 2.0 migration of stored config
//! - `preflight`: startup-only checks run before a config is written
//! - `apply`: validate, write, restart and verify the proxy stayed up

mod apply;
mod auth;
mod common;
mod compat;
mod preflight;
mod transports;

pub use apply::*;
pub use auth::*;
pub use compat::*;
pub use preflight::*;
pub use transports::*;
