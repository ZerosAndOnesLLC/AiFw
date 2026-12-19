//! Outbound HTTP for plugins: the shared client from
//! [`aifw_core::outbound_http`]. Its errors convert into
//! [`PluginError`](crate::error::PluginError).

pub use aifw_core::outbound_http::{
    AUTH_KEY_PLACEHOLDER, Client, Fetched, HttpError, apply_auth, check_destination, redact,
    scrub_key, user_agent, validate_auth_header, validate_auth_key,
};

#[cfg(test)]
pub(crate) use aifw_core::outbound_http::testing;
