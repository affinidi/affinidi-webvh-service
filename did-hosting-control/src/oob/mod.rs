//! Wallet sign-in started by a trigger link: this control plane as the
//! `auth/oob/*` sign-in service, through [`vti_oob_server`] — the one
//! implementation of the exchange the VTI services share.
//!
//! The console shows a trigger link as a clickable QR code. The member's
//! wallet claims the request, proves who it is (`identify`, checked against
//! the ACL and the member's `authentication` key), and the member approves a
//! `grant`. The browser, holding the starter key `K_b`, redeems the request by
//! long poll and gets an ordinary console session bound to `K_b` as its
//! session key.
//!
//! The state machine, its records, its clocks and its checks are
//! [`vti_oob_server`]'s. This module supplies what is this service's own:
//!
//! - [`host`]: the [`vti_oob_server::OobHost`] — the ACL as the eligibility
//!   rule, the service's identity as the step signer (its `operational` key
//!   at key assurance level 2 or 3, VTI-KEY-081), whether it may serve the
//!   attested exchange at all (not at level 2 or 3, VTI-KEY-087), the shared
//!   [`did_hosting_common::server::trust_tasks::TransportBoundVerifier`] for
//!   the member's carried documents, and the console session `redeem` issues.
//! - [`http`]: the family's rows of the `control_tasks` table (bound-key rows,
//!   `ProofRule::BoundKey`): their admission, the outer document's envelope,
//!   and the hand-off to [`vti_oob_server::dispatch`].
//!
//! The family is served through the same `POST /api/trust-tasks` router and
//! gate as every other Trust Task; see [`http`] for what the gate checks for
//! these rows and what is checked after it.

pub mod host;
pub mod http;

#[cfg(test)]
mod tests;

pub use http::OobRuntime;
