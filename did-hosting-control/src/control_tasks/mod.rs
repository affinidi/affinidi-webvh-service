//! The control plane's Trust Task table.
//!
//! Every task this module serves is one row of [`control_tasks!`], keyed on the
//! generated `Payload::TYPE_URI` and typed end to end: the request is narrowed
//! into the generated `Payload` (so an unknown or misspelt member is refused,
//! `deny_unknown_fields`), and the handler returns the generated `Response`, so
//! a reply cannot leave this module in a shape its schema does not allow. The
//! reply is wrapped with `respond_with`, which keeps the request's thread,
//! parent thread and ceremony.
//!
//! Errors are `trust-task-error` documents. A handler raises a [`TaskError`];
//! an [`AppError`] is mapped onto the code the task's own specification
//! declares for that failure (`notFound`, `notOwner`, `did-management:
//! unknownDomain`, …) when it declares one, and onto the closest standard code
//! when it does not. Internal failures never carry their detail onto the wire.
//!
//! What this module does not do is decide who may send a document. That is
//! the gate in `messaging::route_trust_task_doc`, which runs before any row
//! here and reads each row's [`ProofRule`]. The handlers authorise on
//! [`Cx::auth`] — the proven issuer and its ACL role — and never on anything a
//! transport reported.
//!
//! ## Bound-key rows
//!
//! The `bound_key` rows (wallet sign-in, `auth/oob/*`) are steps of an
//! exchange whose parties are fresh Ed25519 `did:key`s the exchange binds,
//! not DIDs the service knows. Their rule is [`ProofRule::BoundKey`], which
//! carries the proof purposes each row accepts; the gate admits them through
//! their family's admission ([`admit_bound`]: size, rate limits, origin),
//! verifies the proof by the issuer's own key locally, and skips the ACL
//! pre-filter and the shared replay cache, both of which the family does
//! itself against its own record. A row's handler is a state machine that
//! owns its reply documents ([`SealedReply`]): successes signed under its own
//! specification's rule, errors in its family's documented shape.

use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::warn;
use trust_tasks_rs::{
    DeclaredErrorCode, Dispatcher, ErrorPayload, ErrorResponse, ProofPolicy, ProofVerifier,
    RequestPayload, ResolvedParties, StandardCode, TransportHandler, TrustTask,
};

use did_hosting_common::did_ops::DidRecord;
use did_hosting_common::server::auth::console_session::session_token;
use did_hosting_common::server::auth::extractor::AuthState;
use did_hosting_common::server::error::{AgentNameError, ValidationKind};
use did_hosting_common::server::trust_tasks::{DispatchOutcome, ProofRule, run_pipeline};

use crate::auth::AuthClaims;
use crate::server::AppState;
use did_hosting_common::server::acl::check_acl;
use did_hosting_common::server::error::AppError;

pub(crate) mod account;
#[cfg(test)]
mod account_tests;
pub(crate) mod agent_name;
pub(crate) mod auth;
#[cfg(test)]
mod catalogue;
pub(crate) mod did;
pub(crate) mod domain;
pub(crate) mod enrol;
#[cfg(test)]
mod enrol_tests;
#[cfg(test)]
pub(crate) mod harness;
pub(crate) mod passkey;
pub(crate) mod queries;
pub(crate) mod registry;
pub(crate) mod server;
#[cfg(test)]
pub(crate) mod soft_passkey;
#[cfg(test)]
mod tests;

use did_hosting_common::tasks::{
    auth::{
        oob as tt_oob,
        passkey::{
            admin_list as tt_pk_admin_list, enroll as tt_enroll, enroll::invite as tt_invite,
            list as tt_pk_list, login as tt_login, revoke as tt_pk_revoke,
        },
        revoke_session as tt_revoke_session, step_up as tt_step_up,
    },
    did_management::{
        account as tt_account, agent_name as tt_agent_name, did as tt_did, domain as tt_domain,
        identity as tt_identity, me as tt_me, registry as tt_registry, server as tt_server,
        stats as tt_stats,
    },
    webvh::witness as tt_witness,
};

/// One row per served task: `module => proof rule, handler;`, then the
/// bound-key rows: `@bound_key(family) { module => purposes, handler; }`.
///
/// Expands to [`TASKS`] — the Type URIs and their proof rules, which the gate
/// and the tests read — and [`route`], which narrows a document into the
/// row's generated `Payload` and runs its handler, or hands a bound-key row's
/// document to its handler whole. There is no second list to keep in step: a
/// task is served exactly when it has a row.
///
/// `family` names the module of the bound-key rows' family: its `admit` runs
/// before the gate verifies a proof, and its `refuse` renders the gate's
/// refusal in the family's own error shape ([`admit_bound`], [`refuse_bound`]).
macro_rules! control_tasks {
    (
        $( $($seg:ident)::+ => $rule:ident, $handler:path; )*
        @bound_key($($fam:ident)::+) {
            $( $($bseg:ident)::+ => $purposes:expr, $bhandler:path; )*
        }
    ) => {
        /// Every Trust Task [`route`] serves, with the proof it requires.
        // The attested sign-in exchange's versions are superseded; they stay
        // served at key assurance level 1, as `vti_oob_server` serves them.
        #[allow(deprecated)]
        pub(crate) const TASKS: &[(&str, ProofRule)] = &[
            $( (<$($seg)::+::Payload as trust_tasks_rs::Payload>::TYPE_URI, ProofRule::$rule), )*
            $( (<$($bseg)::+::Payload as trust_tasks_rs::Payload>::TYPE_URI, ProofRule::BoundKey($purposes)), )*
        ];

        /// Run `doc` through its row, or hand it back when no row claims it.
        ///
        /// A bound-key row is reached only through the gate's
        /// [`ProofRule::BoundKey`] arm, which has admitted it and verified its
        /// proof; `https` is then always present.
        // One argument per thing a row may be handed; a struct would only
        // rename them.
        #[allow(clippy::too_many_arguments, deprecated)]
        pub(crate) async fn route<V>(
            state: &AppState,
            bearer: Option<&AuthClaims>,
            self_certified: Option<&crate::webs_self_register::SelfCertifiedWebs>,
            self_registered: Option<&crate::account_register::SelfRegisteredAccount>,
            https: Option<&crate::messaging::HttpsFacts<'_>>,
            transport: &(impl TransportHandler + Sync),
            policy: ProofPolicy<'_, V>,
            doc: TrustTask<Value>,
        ) -> Result<crate::messaging::RoutedReply, Box<TrustTask<Value>>>
        where
            V: ProofVerifier + ?Sized,
        {
            let type_uri = doc.type_uri.to_string();
            $(
                if type_uri == <$($seg)::+::Payload as trust_tasks_rs::Payload>::TYPE_URI {
                    // Boxed, each row: inline, `route`'s future is as large as
                    // its largest row, and every request — whatever its type —
                    // would pay for it on the stack.
                    return Ok(crate::messaging::RoutedReply::Framework(Box::new(
                        Box::pin(serve::<$($seg)::+::Payload, _>(
                            state,
                            bearer,
                            https,
                            self_certified,
                            self_registered,
                            transport,
                            policy,
                            doc,
                            $($seg)::+::ERROR_CODES,
                            $handler,
                        ))
                        .await,
                    )));
                }
            )*
            $(
                if type_uri == <$($bseg)::+::Payload as trust_tasks_rs::Payload>::TYPE_URI {
                    let Some(https) = https else {
                        // Unreachable through the gate, which refuses a
                        // bound-key document on any other transport first.
                        return Err(Box::new(doc));
                    };
                    return Ok(crate::messaging::RoutedReply::Sealed(
                        $bhandler(state, https, doc).await,
                    ));
                }
            )*
            Err(Box::new(doc))
        }

        /// A bound-key row's admission, before the gate does any proof work:
        /// its family's size, rate and origin checks.
        pub(crate) async fn admit_bound(
            state: &AppState,
            https: &crate::messaging::HttpsFacts<'_>,
            doc: &TrustTask<Value>,
        ) -> Result<(), SealedReply> {
            $($fam)::+::admit(state, https, doc).await
        }

        /// The gate's refusal of a bound-key row's proof, in its family's
        /// error shape.
        pub(crate) fn refuse_bound(
            state: &AppState,
            doc: &TrustTask<Value>,
            error: &did_hosting_common::server::trust_tasks::BoundKeyError,
        ) -> SealedReply {
            $($fam)::+::refuse(state, doc, error)
        }
    };
}

/// A reply a bound-key row produced whole (`messaging::RoutedReply::Sealed`).
#[derive(Debug)]
pub(crate) enum SealedReply {
    /// A signed success, or a `trust-task-error` the family leaves unsigned
    /// (`messaging::reply::seal_reply` signs it for a known signer), with the HTTPS
    /// status its family assigns.
    Document { status: u16, body: Value },
    /// The family is not configured on this deployment: a plain-text `503`,
    /// with no document to address.
    Unavailable(&'static str),
}

impl SealedReply {
    /// The reply document, for a transport with no status codes to carry.
    pub(crate) fn into_document(self) -> Option<Value> {
        match self {
            SealedReply::Document { body, .. } => Some(body),
            SealedReply::Unavailable(_) => None,
        }
    }
}

control_tasks! {
    // DID slots.
    tt_did::check_name::v0_1 => Authentication, did::check_name;
    tt_did::register::v0_1 => Authentication, did::register;
    tt_did::info::v0_1 => Authentication, did::info;
    tt_did::list::v0_2 => Authentication, did::list;
    tt_did::delete::v0_1 => Authentication, did::delete;
    tt_did::change_owner::v0_1 => Authentication, did::change_owner;
    tt_did::set_state::v0_1 => Authentication, did::set_state;
    tt_did::rollback::v0_1 => Authentication, did::rollback;
    tt_did::log::v0_1 => Authentication, did::log;
    tt_witness::publish::v0_1 => Authentication, did::witness_publish;
    // Agent names.
    tt_agent_name::update::v0_1 => Authentication, agent_name::update;
    tt_agent_name::remove::v0_1 => Authentication, agent_name::remove;
    tt_agent_name::list::v0_1 => Authentication, agent_name::list;
    tt_agent_name::check::v0_1 => Authentication, agent_name::check;
    tt_agent_name::resolve::v0_1 => Authentication, agent_name::resolve;
    // Self-registered accounts: a party with no account registers its own
    // DID, admitted by an invite or a voucher and authenticated by the log it
    // submits (the gate's `account_register::admit`, never the ACL); the
    // holder renews and reads its account; an administrator issues and
    // withdraws invites and sets each domain's terms at runtime.
    tt_account::register::v0_1 => Authentication, account::register;
    tt_account::renew::v0_1 => Authentication, account::renew;
    tt_account::status::v0_1 => Authentication, account::status;
    tt_account::invite::issue::v0_1 => Authentication, account::invite_issue;
    tt_account::invite::list::v0_1 => Authentication, account::invite_list;
    tt_account::invite::revoke::v0_1 => Authentication, account::invite_revoke;
    tt_account::policy::list::v0_1 => Authentication, account::policy_list_task;
    tt_account::policy::set::v0_1 => Authentication, account::policy_set_task;
    tt_account::exempt::v0_1 => Authentication, account::exempt_task;
    // Hosting domains.
    tt_me::domains::v0_1 => Authentication, domain::me_domains;
    tt_domain::list::v0_1 => Authentication, domain::list;
    tt_domain::create::v0_1 => Authentication, domain::create;
    tt_domain::update::v0_1 => Authentication, domain::update;
    tt_domain::set_state::v0_1 => Authentication, domain::set_state;
    tt_domain::set_default::v0_1 => Authentication, domain::set_default;
    tt_domain::purge::v0_1 => Authentication, domain::purge;
    tt_domain::assign::v0_1 => Authentication, domain::assign;
    tt_domain::unassign::v0_1 => Authentication, domain::unassign;
    // The fleet.
    tt_registry::list::v0_2 => Authentication, registry::list;
    tt_registry::get::v0_2 => Authentication, registry::get;
    tt_registry::check::v0_2 => Authentication, registry::check;
    tt_registry::admin_register::v0_2 => Authentication, registry::admin_register;
    tt_registry::deregister::v0_1 => Authentication, registry::deregister;
    tt_registry::purge_domain::v0_1 => Authentication, registry::purge_domain;
    // The service itself.
    tt_server::info::v0_2 => Optional, server::info;
    tt_server::config::v0_1 => Authentication, server::config;
    tt_server::metrics::v0_1 => Authentication, server::metrics;
    tt_stats::get::v0_1 => Authentication, server::stats_get;
    tt_stats::set_resolution::v0_1 => Authentication, server::stats_set_resolution;
    tt_stats::timeseries::v0_2 => Authentication, server::timeseries;
    tt_identity::list::v0_1 => Authentication, server::identity_list;
    tt_identity::retire::v0_1 => Authentication, server::identity_retire;
    // Step-up: the start is the session subject's operational request; the
    // decision is the approver's attestation.
    tt_step_up::start::v0_2 => Authentication, auth::step_up_start;
    tt_step_up::approve_response::v0_7 => AssertionMethod, auth::approve_response;
    // Logout: end one of the caller's own sessions, and any session key bound
    // to it.
    tt_revoke_session::v0_2 => Authentication, auth::revoke_session;
    // Passkey login: opening a ceremony authorises nothing; finishing one
    // mints a session for the did:key that signs it.
    tt_login::start::v0_2 => Optional, auth::login_start;
    tt_login::finish::v0_2 => SessionKey, auth::login_finish;
    // Passkey enrolment. An administrator's invite is an operational request;
    // redeeming it is not signed by anyone the service knows yet — the token
    // and the separately delivered claim code are the authorisation — so its
    // proof is optional (and verified when present). An authenticated
    // subject's own enrolment is signed as that subject.
    tt_invite::v0_3 => Authentication, enrol::invite;
    tt_enroll::redeem::start::v0_1 => Optional, enrol::redeem_start;
    tt_enroll::redeem::finish::v0_1 => Optional, enrol::redeem_finish;
    tt_enroll::start::v0_2 => Authentication, enrol::start;
    tt_enroll::finish::v0_2 => Authentication, enrol::finish;
    // Enrolment invites, addressed by inviteId.
    tt_invite::list::v0_1 => Authentication, enrol::invite_list;
    tt_invite::update::v0_1 => Authentication, enrol::invite_update;
    tt_invite::revoke::v0_1 => Authentication, enrol::invite_revoke;
    // Passkey management: a subject's own inventory, an administrator's
    // purpose-scoped read of another's, and revoking one — a re-
    // authentication ceremony like enrolment's own user-verification, not a
    // bare delete.
    tt_pk_list::v0_1 => Authentication, passkey::list;
    tt_pk_admin_list::v0_1 => Authentication, passkey::admin_list;
    tt_pk_revoke::start::v0_2 => Authentication, passkey::revoke_start;
    tt_pk_revoke::finish::v0_2 => Authentication, passkey::revoke_finish;

    // Wallet sign-in with a trigger link, through `vti_oob_server`: the
    // browser's starter key `K_b` opens and redeems a request, the wallet's
    // lock key `K_a` claims it and carries the member's `identify` and `grant`
    // (verified by `vti_oob_server` after the ACL check on their issuer, with
    // `TransportBoundVerifier`). `identify` and `grant` are not rows: they are
    // only ever carried, and one sent by itself is refused as an unsupported
    // type. A row per version `vti_oob_server::URIS` serves: the attested
    // exchange (`claim/0.2`, `prove/0.3`, `respond/0.3`, answered only at key
    // assurance level 1, VTI-KEY-087) and the operational one (`claim/0.4`,
    // `prove/0.6`, `respond/0.4`, and `respond/0.5`, whose `grant/0.5` a
    // member at key assurance level 2 signs for `authentication`,
    // VTI-KEY-089). `redeem/0.7` answers "not yet" with a 202 and a decline
    // with a 200; this service's own console still sends 0.2. Any other
    // version is refused `unsupportedType` (`messaging::proof_rule`), which is
    // what a wallet falls back on.
    @bound_key(crate::oob::http) {
        tt_oob::request::v0_2 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::claim::v0_2 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::claim::v0_4 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::prove::v0_3 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::prove::v0_6 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::respond::v0_3 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::respond::v0_4 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::respond::v0_5 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::redeem::v0_2 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::redeem::v0_7 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
        tt_oob::cancel::v0_1 => crate::oob::http::KEY_PURPOSES, crate::oob::http::exchange;
    }
}

/// The proof rule for `type_uri`, when this table serves it.
pub(crate) fn proof_rule(type_uri: &str) -> Option<ProofRule> {
    TASKS
        .iter()
        .find(|(uri, _)| *uri == type_uri)
        .map(|(_, rule)| *rule)
}

/// Every Type URI this control plane dispatches: this table's rows plus
/// the ACL family `did_hosting_common::server::trust_tasks` routes.
///
/// The single "served" list `size::check` and
/// `size::largest_max_document_bytes` take — a type raised above the
/// default in `size::DECLARED` (`did/register`) is in force only while it
/// appears here, so a type this deployment does not actually route can't
/// buy an unauthenticated caller a larger body to canonicalise before it
/// is refused as unrouted.
///
/// Computed once: `TASKS` and `ACL_TASK_URIS` are both `'static`, but they
/// live in two different const arrays of two different shapes, and `const`
/// arithmetic can't concatenate them into one array whose length isn't
/// spelled out by hand.
pub(crate) static SERVED_TRUST_TASK_URIS: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| {
        let mut uris: Vec<&'static str> = TASKS.iter().map(|(uri, _)| *uri).collect();
        uris.extend_from_slice(did_hosting_common::server::trust_tasks::ACL_TASK_URIS);
        uris
    });

/// Narrow `doc` into `P`, run the framework pipeline, and hand the typed
/// payload to `handler`.
// One argument per thing a row may be handed; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
async fn serve<P, V>(
    state: &AppState,
    bearer: Option<&AuthClaims>,
    https: Option<&crate::messaging::HttpsFacts<'_>>,
    self_certified: Option<&crate::webs_self_register::SelfCertifiedWebs>,
    self_registered: Option<&crate::account_register::SelfRegisteredAccount>,
    transport: &(impl TransportHandler + Sync),
    policy: ProofPolicy<'_, V>,
    doc: TrustTask<Value>,
    codes: &'static [DeclaredErrorCode],
    handler: impl AsyncFnOnce(&Cx<'_>, P) -> Result<P::Response, TaskError>,
) -> DispatchOutcome
where
    P: RequestPayload + Clone + Send + Sync + 'static,
    P::Response: serde::Serialize,
    V: ProofVerifier + ?Sized,
{
    let Some(my_vid) = state.config.server_did.as_deref() else {
        return DispatchOutcome::Rejected(
            doc.reject_with(
                new_id(),
                ErrorPayload::new(StandardCode::InternalError)
                    .with_message("this service has no DID configured"),
            ),
        );
    };
    // SPEC §7.2 items 1–3 for this one type: the framework shape, then the
    // payload into its generated type. A payload that does not parse is
    // `malformedRequest`, addressed back to the issuer.
    let typed: TrustTask<P> = match Dispatcher::new()
        .on::<P, _>(|d| d)
        .dispatch_or_reject(doc, new_id())
    {
        Ok(typed) => typed,
        Err(err) => return DispatchOutcome::Rejected(err),
    };
    run_pipeline(
        transport,
        policy,
        typed,
        my_vid,
        |doc: TrustTask<P>, parties: ResolvedParties| async move {
            let cx = Cx {
                state,
                // The identity: a did:scid issuer without its `src` locator.
                caller: parties.issuer.as_deref().map(did_hosting_common::scid::identity),
                bearer,
                https,
                // Only the type the gate verified it for: a self-certified
                // did:webs has no standing on any other row.
                self_certified: self_certified.filter(|_| {
                    <P as trust_tasks_rs::Payload>::TYPE_URI
                        == crate::webs_self_register::SELF_REGISTER_TYPE_URI
                }),
                // Likewise a guest registration, on `account/register` alone.
                self_registered: self_registered.filter(|_| {
                    <P as trust_tasks_rs::Payload>::TYPE_URI
                        == crate::account_register::REGISTER_TYPE_URI
                }),
                // Every member of a proof set is by the issuer's own keys, so
                // the first says whose key signed as well as any.
                proof_vm: doc.proof.iter().flatten().next().map(|p| p.verification_method.clone()),
                via: did_hosting_common::server::didcomm_profile::ObservedTransport::from_binding_uri(
                    transport.binding_uri(),
                ),
            };
            match handler(&cx, doc.payload.clone()).await {
                Ok(resp) => Ok(doc.respond_with(new_id(), resp)),
                Err(e) => Err(e.reject(&doc, codes)),
            }
        },
    )
    .await
}

/// What a handler sees of the request beyond its payload.
pub(crate) struct Cx<'a> {
    pub state: &'a AppState,
    /// The issuer the framework resolved. On every task that requires a proof
    /// this is the proven signer: the gate has refused anything else before a
    /// row runs.
    caller: Option<String>,
    /// The bearer session an HTTPS request presented, if any. Its assurance
    /// level applies only when its subject is the proven caller.
    bearer: Option<&'a AuthClaims>,
    /// What HTTPS knows of the request, for [`Cx::bearer_token_id`] and the
    /// tokens of a sign-in.
    https: Option<&'a crate::messaging::HttpsFacts<'a>>,
    /// A `did:webs` outside the ACL that the gate verified against the key
    /// event log its own `did/register/0.1` submits
    /// ([`crate::webs_self_register`]). Set on that row alone; `None` on every
    /// other request, which is authorised on the ACL through [`Cx::auth`].
    pub self_certified: Option<&'a crate::webs_self_register::SelfCertifiedWebs>,
    /// A party with no account that the gate admitted on its evidence and
    /// verified against the `did:webvh` log its own `account/register/0.1`
    /// submits ([`crate::account_register`]). Set on that row alone.
    pub self_registered: Option<&'a crate::account_register::SelfRegisteredAccount>,
    /// The request proof's `verificationMethod`, when it carried a proof.
    pub proof_vm: Option<String>,
    /// The transport the request arrived on, when it is one this service knows.
    pub via: Option<did_hosting_common::server::didcomm_profile::ObservedTransport>,
}

impl Cx<'_> {
    /// The proven caller, or `permissionDenied` when there is none.
    pub fn caller(&self) -> Result<&str, TaskError> {
        self.caller.as_deref().ok_or_else(|| {
            TaskError::Standard(
                StandardCode::PermissionDenied,
                "the request carries no verified issuer".into(),
            )
        })
    }

    /// Where a session this task issues puts its tokens
    /// ([`crate::console::delivery`]).
    pub fn console_delivery(&self) -> Result<Option<&crate::console::ConsoleExchange>, AppError> {
        crate::console::delivery(self.https)
    }

    /// The bearer session the request presented (or the console's, from its
    /// cookie), when it presented one.
    pub fn bearer_session(&self) -> Option<&AuthClaims> {
        self.bearer
    }

    /// The id (`jti`) of the access token [`Cx::bearer_session`] was presented
    /// with. A session is pinned to one such token, so this tells the sign-in
    /// it came from apart from a later one under the same session id.
    pub fn bearer_token_id(&self) -> Option<String> {
        let bearer = self.bearer?;
        let console = self.state.console_origin();
        let token = session_token(self.https?.headers, console.as_ref()).ok()??;
        let keys = self.state.jwt_keys.as_deref()?;
        let claims = keys.decode(&token).ok()?;
        (claims.session_id == bearer.session_id && !claims.jti.is_empty()).then_some(claims.jti)
    }

    /// Refuse a request that carries a bearer session below `aal2`, with the
    /// `step_up_required` refusal the console answers by stepping the session
    /// up and sending the request again.
    ///
    /// For the destructive control-plane tasks (`did/delete`,
    /// `identity/retire`, `registry/purge-domain`). A request with no bearer
    /// session is a single document its signer's own key authorises — a VTA
    /// sending signed Trust Tasks over messaging — and is not affected.
    /// `what` completes "… requires a stepped-up (aal2) session".
    pub fn require_stepped_up_session(
        &self,
        auth: &AuthClaims,
        what: &str,
    ) -> Result<(), TaskError> {
        if session_needs_step_up(self.bearer, &auth.did) {
            return Err(AppError::StepUpRequired(format!(
                "{what} requires a stepped-up (aal2) session"
            ))
            .into());
        }
        Ok(())
    }

    /// [`Cx::auth`], refused with `permissionDenied` unless the caller is an
    /// administrator.
    pub async fn admin(&self) -> Result<AuthClaims, TaskError> {
        let auth = self.auth().await?;
        if auth.role != did_hosting_common::server::acl::Role::Admin {
            return Err(TaskError::Standard(
                StandardCode::PermissionDenied,
                "this task requires administrator standing".into(),
            ));
        }
        Ok(auth)
    }

    /// Admits a counters-only `MetricsReader` (or an `Admin`), refused with
    /// `permissionDenied` for anything else. The returned claims carry the
    /// caller's role so a handler can still narrow what it exposes (the
    /// `metrics` task gives a `MetricsReader` the counters only, gauges
    /// `Admin`-only).
    ///
    /// This is the ONLY entry point that lets a `MetricsReader` through — the
    /// general task surface ([`Cx::auth`]) rejects it — so it reads the claims
    /// via the unrestricted [`Cx::authenticated_claims`] rather than `auth`.
    pub async fn metrics_read(&self) -> Result<AuthClaims, TaskError> {
        use did_hosting_common::server::acl::Role;
        let auth = self.authenticated_claims().await?;
        if !matches!(auth.role, Role::Admin | Role::MetricsReader) {
            return Err(TaskError::Standard(
                StandardCode::PermissionDenied,
                "this task requires administrator or metrics-reader standing".into(),
            ));
        }
        Ok(auth)
    }

    /// The caller's authority for the ordinary authenticated task surface,
    /// refused with `permissionDenied` for a `MetricsReader`.
    ///
    /// `MetricsReader` is a counters-only credential (see [`Cx::metrics_read`]):
    /// it must never reach a DID-management, enrolment, domain, passkey, or any
    /// other general task — several of which (`did/register`) make the caller
    /// the owner of a fresh slot — so this central boundary rejects it. The ACL
    /// read itself does not scope the role down (an offline `add-acl` stores it
    /// with `DomainScope::All`), which is exactly why the gate lives here, on
    /// every authenticated task, and not in the store.
    pub async fn auth(&self) -> Result<AuthClaims, TaskError> {
        let auth = self.authenticated_claims().await?;
        if auth.role == did_hosting_common::server::acl::Role::MetricsReader {
            return Err(TaskError::Standard(
                StandardCode::PermissionDenied,
                "a metrics-reader credential is not valid for this task".into(),
            ));
        }
        // A self-registered account's signed task keeps it alive
        // (`crate::account_lifecycle`; a no-op for any other). `account/status`
        // does not come this way, so asking when the account lapses does not
        // postpone it.
        crate::account_lifecycle::touch(self.state, &auth.did).await;
        Ok(auth)
    }

    /// [`Cx::auth`], refused with `permissionDenied` for a self-registered
    /// account.
    ///
    /// A self-registered account is an owner held to its domain's terms
    /// (`did_hosting_common::server::account`): it may not take agent names
    /// or hand a DID to someone else. `what` completes "a self-registered
    /// account may not …".
    pub async fn auth_unrestricted(&self, what: &str) -> Result<AuthClaims, TaskError> {
        let auth = self.auth().await?;
        if did_hosting_common::server::account::is_held_to_terms(&self.state.acl_ks, &auth.did)
            .await?
        {
            return Err(TaskError::Standard(
                StandardCode::PermissionDenied,
                format!("a self-registered account may not {what}"),
            ));
        }
        Ok(auth)
    }

    /// The caller's authority with NO role restriction: the proven issuer and
    /// the role its ACL entry grants now. A document is a single signed
    /// request, not a session, so its assurance level is the base one — unless
    /// it arrived with a bearer session whose subject is that same caller,
    /// whose level (and session) it then carries.
    ///
    /// Private on purpose: the role gates ([`Cx::auth`], [`Cx::admin`],
    /// [`Cx::metrics_read`]) are the authorization boundary. A new caller goes
    /// through one of them, never this directly.
    async fn authenticated_claims(&self) -> Result<AuthClaims, TaskError> {
        let did = self.caller.as_deref().ok_or_else(|| {
            TaskError::Standard(
                StandardCode::PermissionDenied,
                "the request carries no verified issuer".into(),
            )
        })?;
        let role = check_acl(&self.state.acl_ks, did).await.map_err(|e| {
            // Only an answer from the ACL is a refusal; a failed lookup is
            // reported as what it is (see `is_acl_refusal`).
            if did_hosting_common::server::acl::is_acl_refusal(&e) {
                TaskError::Standard(
                    StandardCode::PermissionDenied,
                    "caller is not present in the maintainer's ACL".into(),
                )
            } else {
                TaskError::App(e)
            }
        })?;
        if let Some(bearer) = self.bearer.filter(|b| b.did == did) {
            return Ok(AuthClaims {
                role,
                ..bearer.clone()
            });
        }
        Ok(AuthClaims {
            did: did.to_string(),
            role,
            session_id: String::new(),
            session_pubkey_b58btc: None,
            amr: vec!["did".to_string()],
            acr: "aal1".to_string(),
        })
    }
}

/// Whether a request that presented `bearer` and was proven to come from
/// `caller` is below the `aal2` a destructive task needs from a session.
///
/// No bearer session: `false` — the document's own proof is its authority.
/// A bearer session counts only for its own subject (as in
/// [`Cx::authenticated_claims`]); one for anybody else lends the request no
/// assurance, so it is held to the base level and refused.
pub(crate) fn session_needs_step_up(bearer: Option<&AuthClaims>, caller: &str) -> bool {
    match bearer {
        None => false,
        Some(b) => b.did != caller || b.acr != "aal2",
    }
}

/// A handler's failure, before it is addressed back to the requester.
#[derive(Debug)]
pub(crate) enum TaskError {
    /// A failure from the shared engine, mapped by [`TaskError::reject`].
    App(AppError),
    /// A code the task's specification declares.
    Declared(DeclaredErrorCode, String),
    /// A framework standard code.
    Standard(StandardCode, String),
    /// A complete error payload — a declared code with its `details`. Boxed:
    /// every handler returns this type, and it is rare.
    Payload(Box<ErrorPayload>),
}

impl From<AppError> for TaskError {
    fn from(e: AppError) -> Self {
        TaskError::App(e)
    }
}

impl From<serde_json::Error> for TaskError {
    fn from(e: serde_json::Error) -> Self {
        TaskError::App(AppError::Serialization(e))
    }
}

impl TaskError {
    /// This error with `details`, as its code's `detailsSchema` describes
    /// them. Only a declared or standard code carries details; a shared-engine
    /// failure is returned unchanged.
    pub(crate) fn with_details(self, details: Value) -> Self {
        match self {
            TaskError::Declared(code, message) => TaskError::Payload(Box::new(
                ErrorPayload::from(code)
                    .with_message(message)
                    .with_details(details),
            )),
            TaskError::Standard(code, message) => TaskError::Payload(Box::new(
                ErrorPayload::new(code)
                    .with_message(message)
                    .with_details(details),
            )),
            other => other,
        }
    }

    /// A declared code by its local part, when `codes` has it.
    fn declared(codes: &'static [DeclaredErrorCode], locals: &[&str]) -> Option<DeclaredErrorCode> {
        locals
            .iter()
            .find_map(|local| codes.iter().find(|c| c.local() == *local))
            .copied()
    }

    /// The error payload for this failure, preferring a code the task's own
    /// specification declares.
    pub(crate) fn payload(self, codes: &'static [DeclaredErrorCode]) -> ErrorPayload {
        let (code, message) = match self {
            TaskError::Declared(code, message) => {
                return ErrorPayload::from(code).with_message(message);
            }
            TaskError::Standard(code, message) => {
                return ErrorPayload::new(code).with_message(message);
            }
            TaskError::Payload(payload) => return *payload,
            TaskError::App(e) => (map_app_error(&e, codes), e),
        };
        match code {
            Mapped::Declared(code) => ErrorPayload::from(code).with_message(message.user_message()),
            Mapped::Standard(StandardCode::InternalError) => {
                // The operator gets the detail; the wire gets nothing a caller
                // could learn the service's internals from.
                tracing::error!(error = %message, "trust task: internal failure");
                ErrorPayload::new(StandardCode::InternalError)
                    .with_message("the maintainer encountered an internal failure")
            }
            Mapped::Standard(StandardCode::Unavailable) => {
                let retry_after = message
                    .retry_after_secs()
                    .map(did_hosting_common::server::error::retry_at);
                let p = ErrorPayload::new(StandardCode::Unavailable)
                    .with_message(message.user_message());
                match retry_after {
                    Some(at) => p.with_retry_after(at),
                    None => p,
                }
            }
            Mapped::Standard(code) => ErrorPayload::new(code).with_message(message.user_message()),
        }
    }

    /// The `trust-task-error` document for this failure, addressed to the
    /// request's issuer.
    pub(crate) fn reject<P>(
        self,
        doc: &TrustTask<P>,
        codes: &'static [DeclaredErrorCode],
    ) -> ErrorResponse {
        doc.reject_with(new_id(), self.payload(codes))
    }
}

enum Mapped {
    Declared(DeclaredErrorCode),
    Standard(StandardCode),
}

/// Map a shared-engine failure onto the task's declared codes, falling back to
/// the standard code closest in meaning.
fn map_app_error(e: &AppError, codes: &'static [DeclaredErrorCode]) -> Mapped {
    let pick = |locals: &[&str], fallback: StandardCode| match TaskError::declared(codes, locals) {
        Some(code) => Mapped::Declared(code),
        None => Mapped::Standard(fallback),
    };
    match e {
        AppError::NotFound(_) => pick(&["notFound"], StandardCode::TaskFailed),
        AppError::Forbidden(_) | AppError::Unauthorized(_) | AppError::Authentication(_) => pick(
            &["notOwner", "forbidden", "notAuthorized"],
            StandardCode::PermissionDenied,
        ),
        AppError::StepUpRequired(_) => pick(&["stepUpRequired"], StandardCode::PermissionDenied),
        AppError::Conflict(_) => pick(
            &["pathTaken", "nameTaken", "alreadyExists", "conflict"],
            StandardCode::TaskFailed,
        ),
        AppError::Validation { kind, .. } => {
            match kind {
                ValidationKind::UnknownDomain => {
                    pick(&["unknownDomain"], StandardCode::MalformedRequest)
                }
                ValidationKind::InvalidLog => pick(
                    &["invalidLog", "invalidDidData"],
                    StandardCode::MalformedRequest,
                ),
                ValidationKind::InvalidPath => {
                    pick(&["invalidPath"], StandardCode::MalformedRequest)
                }
                ValidationKind::InvalidWitness => {
                    pick(&["invalidWitness"], StandardCode::MalformedRequest)
                }
                ValidationKind::InvalidTargetVersion => {
                    pick(&["invalidTargetVersion"], StandardCode::MalformedRequest)
                }
                // An edge-side history refusal; on a publish the same check
                // is reported as an invalid log (`publication_error`).
                ValidationKind::HistoryRewrite
                | ValidationKind::Deactivated
                | ValidationKind::Other => Mapped::Standard(StandardCode::MalformedRequest),
            }
        }
        AppError::QuotaExceeded { .. } => pick(&["quotaExceeded"], StandardCode::TaskFailed),
        AppError::DomainDisabled { .. } => pick(&["domainDisabled"], StandardCode::TaskFailed),
        AppError::RateLimited { .. } => Mapped::Standard(StandardCode::Unavailable),
        AppError::AgentName(kind) => match kind {
            AgentNameError::Reserved => pick(&["nameReserved"], StandardCode::TaskFailed),
            AgentNameError::Taken => pick(&["nameTaken"], StandardCode::TaskFailed),
            AgentNameError::NotFound => pick(&["notFound"], StandardCode::TaskFailed),
            AgentNameError::AlsoKnownAsMismatch => {
                pick(&["alsoKnownAsMismatch"], StandardCode::MalformedRequest)
            }
            AgentNameError::NotDisabled | AgentNameError::AlreadyDisabled => {
                Mapped::Standard(StandardCode::TaskFailed)
            }
        },
        _ => Mapped::Standard(StandardCode::InternalError),
    }
}

pub(crate) fn new_id() -> String {
    format!("urn:uuid:{}", uuid::Uuid::new_v4())
}

/// The resolvable URL of a slot's log, from the configured hosting base.
pub(crate) fn did_url(state: &AppState, mnemonic: &str) -> String {
    let base_url = state
        .config
        .did_hosting_url
        .as_deref()
        .or(state.config.public_url.as_deref())
        .unwrap_or("http://localhost");
    format!("{}/{mnemonic}/did.jsonl", base_url.trim_end_matches('/'))
}

/// A stored record in any task's generated `DidRecord` type.
///
/// Every `did-management` task carries its own copy of the shared `DidRecord`
/// definition, so the projection is made once ([`crate::messaging::
/// spec_did_record_json`]) and read into the task's type — which, being
/// `deny_unknown_fields`, refuses the projection outright if it ever grows a
/// member the schema does not allow.
pub(crate) fn spec_record<T: DeserializeOwned>(
    state: &AppState,
    record: &DidRecord,
) -> Result<T, TaskError> {
    let value = crate::messaging::spec_did_record_json(record, &did_url(state, &record.mnemonic));
    serde_json::from_value(value).map_err(|e| {
        warn!(error = %e, mnemonic = %record.mnemonic, "DID record does not fit its schema");
        TaskError::App(AppError::Internal(format!(
            "DID record projection does not fit its schema: {e}"
        )))
    })
}

/// Read a value into a generated type, for response members built as JSON.
pub(crate) fn typed<T: DeserializeOwned>(value: Value, what: &str) -> Result<T, TaskError> {
    serde_json::from_value(value).map_err(|e| {
        TaskError::App(AppError::Internal(format!(
            "{what} does not fit its schema: {e}"
        )))
    })
}

/// RFC 3339 from the store's epoch seconds: whole seconds, UTC
/// (`2026-01-01T00:00:00Z`).
pub(crate) fn at(secs: u64) -> affinidi_time::Rfc3339Timestamp {
    did_hosting_common::server::time::timestamp_at(secs)
}
