//! Outbound HTTP for plugins: the shared client from
//! [`aifw_core::outbound_http`]. Its errors convert into
//! [`PluginError`](crate::error::PluginError).

pub use aifw_core::outbound_http::{
    Client, Fetched, HttpError, check_destination, redact, user_agent,
};

#[cfg(test)]
pub(crate) use aifw_core::outbound_http::testing;
