//! The `acl` CLI subcommands every service shares: list, add, update and
//! remove ACL entries directly in the store.

use std::str::FromStr;

use super::acl::{
    AclEntry, Role, delete_acl_entry, get_acl_entry, list_acl_entries, store_acl_entry,
};
use super::auth::session::now_epoch;
use super::config::StoreConfig;
use super::store::Store;
use crate::server::store::KS_ACL;

/// Add an ACL entry to the store.
pub async fn run_add_acl(
    store_config: &StoreConfig,
    did: String,
    role_str: String,
    label: Option<String>,
    max_total_size: Option<u64>,
    max_did_count: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let role = Role::from_str(&role_str).map_err(|_| {
        format!("invalid role '{role_str}': use 'admin', 'owner', 'service', or 'metricsReader'")
    })?;

    let store = Store::open(store_config).await?;
    let acl_ks = store.keyspace(KS_ACL)?;

    if let Some(existing) = get_acl_entry(&acl_ks, &did).await? {
        eprintln!();
        eprintln!("  ACL entry already exists for this DID:");
        eprintln!("  DID:  {}", existing.did);
        eprintln!("  Role: {}", existing.role);
        eprintln!();
        return Err("ACL entry already exists — delete it first to change the role".into());
    }

    let entry = AclEntry {
        did: did.clone(),
        role: role.clone(),
        label,
        created_at: now_epoch(),
        max_total_size,
        max_did_count,

        domains: crate::server::domain::DomainScope::All,
    };

    store_acl_entry(&acl_ks, &entry).await?;
    // Make the entry durable before reporting it, as `run_remove_acl` does.
    store.persist().await?;

    eprintln!();
    eprintln!("  ACL entry created!");
    eprintln!();
    eprintln!("  DID:  {did}");
    eprintln!("  Role: {role}");
    if let Some(size) = max_total_size {
        eprintln!("  Max total size: {size} bytes");
    }
    if let Some(count) = max_did_count {
        eprintln!("  Max DID count:  {count}");
    }
    eprintln!();

    Ok(())
}

/// List all ACL entries in the store.
pub async fn run_list_acl(store_config: &StoreConfig) -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open(store_config).await?;
    let acl_ks = store.keyspace(KS_ACL)?;

    let entries = list_acl_entries(&acl_ks).await?;

    if entries.is_empty() {
        eprintln!();
        eprintln!("  No ACL entries found.");
        eprintln!();
        return Ok(());
    }

    // The table is the command's output (stdout, so it can be piped); the
    // count after it is a diagnostic (stderr).
    println!(
        "  {:<50} {:<8} {:<15} {:<15} LABEL",
        "DID", "ROLE", "MAX SIZE", "MAX DIDS"
    );
    println!("  {}", "-".repeat(100));

    for entry in &entries {
        let max_size = entry
            .max_total_size
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into());
        let max_dids = entry
            .max_did_count
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".into());
        let label = entry.label.as_deref().unwrap_or("-");
        println!(
            "  {:<50} {:<8} {:<15} {:<15} {}",
            entry.did, entry.role, max_size, max_dids, label
        );
    }

    eprintln!();
    eprintln!("  {} entries total", entries.len());
    eprintln!();

    Ok(())
}

/// Whether removing `did` would leave `entries` with no `Admin` — the same
/// rule `acl/revoke` enforces as `lastAuthorityProtected`.
fn removes_last_admin(entries: &[AclEntry], did: &str) -> bool {
    entries
        .iter()
        .any(|e| e.did == did && e.role == Role::Admin)
        && !entries
            .iter()
            .any(|e| e.did != did && e.role == Role::Admin)
}

/// Remove an ACL entry from the store.
///
/// Refuses to remove the last `Admin` unless `force` is set, as `acl/revoke`
/// refuses it outright. The operator can always recover with `invite --role
/// admin`, so this is a guard against a slip, not a lock.
pub async fn run_remove_acl(
    store_config: &StoreConfig,
    did: String,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // What it ends is logged: subcommands do not set tracing up otherwise.
    super::config::init_command_tracing();
    let store = Store::open(store_config).await?;
    let acl_ks = store.keyspace(KS_ACL)?;

    let existing = get_acl_entry(&acl_ks, &did).await?;
    if existing.is_none() {
        // No entry, but there may be an enrolment invite for the DID — the
        // operator's own (`invite`), which no ACL change otherwise withdraws.
        // Withdrawing it is how an operator takes one back.
        let sessions_ks = store.keyspace(crate::server::store::KS_SESSIONS)?;
        let withdrawn = super::acl_removal::withdraw_invites_for(&sessions_ks, &did).await?;
        if withdrawn > 0 {
            store.persist().await?;
        }
        eprintln!();
        eprintln!("  No ACL entry found for {did}");
        eprintln!("  Invites withdrawn: {withdrawn}");
        eprintln!();
        return Ok(());
    }

    let entry = existing.unwrap();
    if removes_last_admin(&list_acl_entries(&acl_ks).await?, &did) {
        if !force {
            eprintln!();
            eprintln!("  {did} is the last admin in this ACL.");
            eprintln!("  Removing it leaves no one who can administer the service until an");
            eprintln!("  operator creates a new admin (`invite --did <DID> --role admin`).");
            eprintln!();
            return Err(
                "refusing to remove the last admin — add another admin first, \
                        or pass --force"
                    .into(),
            );
        }
        eprintln!();
        eprintln!("  Warning: removing the last admin (--force).");
    }
    delete_acl_entry(&acl_ks, &did).await?;
    store.persist().await?;
    // What the entry authorised goes with it, as on `acl/revoke`: the
    // subject's sessions and the enrolment invites issued for it or by it.
    // The removal stands either way; a failure here is reported, and the
    // sessions it missed end at their own expiry. This does not take the
    // control plane's in-process removal lock: on a store a running control
    // plane shares (DynamoDB, Redis, ...), prefer `acl/revoke`.
    let sessions_ks = store.keyspace(crate::server::store::KS_SESSIONS)?;
    let cause = super::auth::session::Cause::operator("access entry removed");
    let (ended, withdrawn) =
        match super::acl_removal::withdraw_removed_member(&sessions_ks, &did, cause).await {
            Ok((settled, withdrawn)) => {
                store.persist().await?;
                (settled.ended.len(), withdrawn)
            }
            Err(e) => {
                eprintln!();
                eprintln!(
                    "  Warning: the entry was removed, but its sessions and invites could not \
                     all be withdrawn: {e}"
                );
                (0, 0)
            }
        };

    eprintln!();
    eprintln!("  ACL entry removed!");
    eprintln!();
    eprintln!("  DID:  {}", entry.did);
    eprintln!("  Role: {}", entry.role);
    eprintln!("  Sessions ended:    {ended}");
    eprintln!("  Invites withdrawn: {withdrawn}");
    eprintln!();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::domain::DomainScope;

    fn entry(did: &str, role: Role) -> AclEntry {
        AclEntry {
            did: did.into(),
            role,
            label: None,
            created_at: 0,
            max_total_size: None,
            max_did_count: None,
            domains: DomainScope::All,
        }
    }

    #[test]
    fn the_last_admin_is_protected_and_no_other_removal_is() {
        let sole = [
            entry("did:example:a", Role::Admin),
            entry("did:example:o", Role::Owner),
        ];
        assert!(removes_last_admin(&sole, "did:example:a"));
        assert!(!removes_last_admin(&sole, "did:example:o"));
        assert!(!removes_last_admin(&sole, "did:example:absent"));

        let two = [
            entry("did:example:a", Role::Admin),
            entry("did:example:b", Role::Admin),
        ];
        assert!(!removes_last_admin(&two, "did:example:a"));
        assert!(!removes_last_admin(&two, "did:example:b"));
    }
}
