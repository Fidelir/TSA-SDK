//! Fidelir Public TSA — stateless, in-memory RFC 3161 SDK (Rust, v1.0.0).
//!
//! The crate never reads or writes files, never prints, and never consults environment variables.
//! All network I/O goes through a pluggable [`Transport`]; certificate-embedded URLs are subject to a
//! strict network policy (https only, public addresses only) unless relaxed in [`VerifyOptions`].
//!
//! ```no_run
//! let doc = b"hello";
//! let s = fidelir_tsa::stamp(fidelir_tsa::StampOptions { data: Some(doc), ..Default::default() });
//! if let Some(token) = &s.token_der {
//!     let v = fidelir_tsa::verify(fidelir_tsa::VerifyOptions {
//!         token: Some(token),
//!         data: Some(doc),
//!         ..Default::default()
//!     });
//!     println!("{}", v.to_json());
//! }
//! ```
//!
//! The normative behavior is defined in `docs/sdk-contract.md`.

mod asn1;
pub mod client;
pub mod config;
pub mod models;
pub mod transport;
pub mod verifier;
mod x509;

pub use client::{stamp, StampOptions};
pub use config::{
    DEFAULT_CA_URL, DEFAULT_CRL_URL, DEFAULT_OCSP_URL, DEFAULT_POLICY_OID, DEFAULT_ROOT_SPKI_PIN, DEFAULT_TIMEOUT,
    DEFAULT_TSA_URL, VERSION,
};
pub use models::*;
pub use transport::{default_transport, HttpRequest, Transport, TransportError};
pub use verifier::{verify, VerifyOptions};

#[cfg(test)]
mod tests;
