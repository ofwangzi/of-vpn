use super::{SyncResult, RANDOM_FAILED};
use crate::{manual::ManualRecord, settings::Settings};
use ofvpn_core::rules::Routing;
use rand::{rngs::SysRng, TryRng};
use std::collections::{HashMap, HashSet};

pub fn new_sync_id() -> SyncResult<String> {
    let mut bytes = [0; 16];
    SysRng.try_fill_bytes(&mut bytes).map_err(|_| RANDOM_FAILED)?;
    Ok(hex::encode(bytes))
}

fn ensure<'a>(
    ids: impl Iterator<Item = &'a mut Option<String>>,
    generate: &mut dyn FnMut() -> SyncResult<String>,
) -> SyncResult<bool> {
    let mut changed = false;
    let mut seen = HashSet::new();
    for id in ids {
        if id
            .as_ref()
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()) && seen.insert(s.clone()))
        {
            continue;
        }
        let fresh = generate()?;
        seen.insert(fresh.clone());
        *id = Some(fresh);
        changed = true;
    }
    Ok(changed)
}

fn routing_ids(routing: &mut Routing, generate: &mut dyn FnMut() -> SyncResult<String>) -> SyncResult<bool> {
    let rules = ensure(routing.rules.iter_mut().map(|r| &mut r.sync_id), generate)?;
    let groups = ensure(
        routing.groups.iter_mut().filter(|g| g.source_subscription.is_none()).map(|g| &mut g.sync_id),
        generate,
    )?;
    Ok(rules || groups)
}

/// Run on a snapshot. Persist it together with the updated manual body only
/// when committing an export/apply. Preview must be side-effect free.
pub fn ensure_sync_ids(settings: &mut Settings, manual: &mut [ManualRecord]) -> SyncResult<bool> {
    assign_sync_ids(settings, manual, &mut new_sync_id)
}

pub(crate) fn assign_sync_ids(
    settings: &mut Settings,
    manual: &mut [ManualRecord],
    generate: &mut dyn FnMut() -> SyncResult<String>,
) -> SyncResult<bool> {
    let mut changed = ensure(settings.sources.iter_mut().map(|s| &mut s.sync_id), generate)?;
    changed |= ensure(settings.profiles.iter_mut().map(|p| &mut p.sync_id), generate)?;
    changed |= ensure(settings.cages.iter_mut().map(|c| &mut c.sync_id), generate)?;
    changed |= ensure(manual.iter_mut().map(|m| &mut m.sync_id), generate)?;
    changed |= routing_ids(&mut settings.routing, generate)?;
    // A profile is a snapshot. Giving its copy of an existing rule or group
    // a different identity would silently invalidate active_profile().
    let rules: HashMap<_, _> = settings.routing.rules.iter().map(|r| (&r.id, &r.sync_id)).collect();
    let groups: HashMap<_, _> = settings.routing.groups.iter().map(|g| (&g.id, &g.sync_id)).collect();
    for p in &mut settings.profiles {
        for r in &mut p.routing.rules {
            if r.sync_id.is_none() {
                if let Some(id) = rules.get(&r.id) {
                    r.sync_id.clone_from(id);
                    changed = true;
                }
            }
        }
        for g in &mut p.routing.groups {
            if g.sync_id.is_none() && g.source_subscription.is_none() {
                if let Some(id) = groups.get(&g.id) {
                    g.sync_id.clone_from(id);
                    changed = true;
                }
            }
        }
        changed |= routing_ids(&mut p.routing, generate)?;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{manual, settings::Profile};
    use serde_json::json;

    #[test]
    fn lazy_ids_survive_profile_snapshot_and_legacy_edits() {
        let routing = json!({"rules":[{"id":"r","kind":"domain","value":"example.invalid","action":"proxy"}],
            "groups":[{"id":"g","name":"Work","type":"fallback","members":["test"]}]});
        let mut s: Settings = serde_json::from_value(json!({"sources":[{"id":"s"}],"routing":routing,
            "cages":[{"id":"c","enabled":false,"egress":"ispExit"}]}))
        .unwrap();
        s.profiles.push(Profile { id: "p".into(), routing: s.routing.clone(), ..Default::default() });
        let body = format!(
            "{}{}",
            manual::MANUAL_PREFIX,
            json!([{"name":"test","server":"example.invalid","port":443,
            "kind":{"protocol":"shadowsocks","method":"aes-128-gcm","password":"test-only"}}])
        );
        let mut manual = manual::decode_records(&body).unwrap();
        assert_eq!(manual[0].sync_id, None);
        assert!(!serde_json::to_string(&s).unwrap().contains("syncId"));
        assert!(ensure_sync_ids(&mut s, &mut manual).unwrap());
        let ids = [
            &s.sources[0].sync_id,
            &s.profiles[0].sync_id,
            &s.cages[0].sync_id,
            &s.routing.rules[0].sync_id,
            &s.routing.groups[0].sync_id,
            &manual[0].sync_id,
        ];
        let unique: HashSet<_> = ids.iter().map(|v| hex::decode(v.as_ref().unwrap()).unwrap()).collect();
        assert_eq!(unique.len(), ids.len());
        assert!(unique.iter().all(|id| id.len() == 16));
        assert_eq!(s.profiles[0].routing, s.routing);
        assert_eq!(manual::decode_records(&manual::encode_records(&manual)).unwrap(), manual);
        let mut edited = s.patched(&json!({"routing":routing})).unwrap();
        assert_eq!(edited.routing, s.routing);
        assert!(!ensure_sync_ids(&mut edited, &mut manual).unwrap());
    }
}
