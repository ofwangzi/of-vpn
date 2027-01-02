use super::*;
use crate::sysproxy::ProxyBackend as _;
use ofvpn_core::secrets::FileStore;
use ofvpn_core::test_fixtures::fx;
use std::sync::atomic::{AtomicUsize, Ordering};

mod clash_groups;
mod e2e_060;
mod import_tray_regression;

#[derive(Default)]
struct Sink {
    states: AtomicUsize,
    toasts: Mutex<Vec<ToastMsg>>,
}
impl EventSink for Sink {
    fn state(&self, _: &AppState) {
        self.states.fetch_add(1, Ordering::SeqCst);
    }
    fn toast(&self, t: &ToastMsg) {
        self.toasts.lock().unwrap().push(t.clone());
    }
    fn traffic(&self, _: u64, _: u64) {}
}

/// Fake service: runs the REAL service-side validation on Start, then reports "not running"
/// via an Error so the controller takes its failure path without needing TUN/root.
struct FakeSvc {
    rules: PathBuf,
    started: Mutex<Vec<Value>>,
    /// Counts `Request::Stop`. A failed retry while `conn == down` must not increment this.
    /// That regression is left for a follow-up test; this counter is the hook.
    stops: AtomicUsize,
}
impl CoreBackend for FakeSvc {
    fn call(&self, req: &Request) -> Result<Response, String> {
        Ok(match req {
            Request::Ping => Response::Pong { service_version: "test".into() },
            Request::Start { config, allow_lan, .. } => {
                ofvpn_service::supervisor::validate_config(config, &self.rules, *allow_lan)?;
                self.started.lock().unwrap().push(config.clone());
                Response::Error { message: "fake service: validated, not started".into() }
            }
            Request::Stop => {
                self.stops.fetch_add(1, Ordering::SeqCst);
                Response::Status(CoreStatus::default())
            }
            Request::Logs { .. } => Response::Logs {
                lines: vec!["2026-11-15 10:00:00Z INFO  ofvpn_service::core: started".into()],
                path: "C:\\ProgramData\\ofVPN\\core-data\\service.log".into(),
                truncated: true,
            },
            _ => Response::Status(CoreStatus::default()),
        })
    }
    fn install(&self) -> Result<(), String> {
        Err("no install in tests".into())
    }
}

/// The log tail comes from the service (the client cannot read `core-data` itself) and is
/// available whether or not the tunnel is up — the reason it is down is what the user needs.
#[test]
fn logs_are_asked_from_the_service() {
    let d = tmp("logs");
    let (ctl, _, _) = mk(&d);
    let l = ctl.logs(200).unwrap();
    assert_eq!(l.lines.len(), 1);
    assert!(l.lines[0].contains("ofvpn_service::core"));
    assert!(l.path.ends_with("service.log"));
    assert!(l.truncated);
}

#[test]
fn queued_reapply_burst_uses_the_latest_config_once() {
    let d = tmp("queued-reapply");
    let (ctl, _, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.lock().conn = "on".into();
    let operation = ctl.connection_ops.lock().unwrap();
    for fakeip in [false, true, false] {
        ctl.set_settings(&json!({"dns": {"fakeip": fakeip}})).unwrap();
    }
    drop(operation);
    wait_for("queued reapply finished", || !ctl.lock().reapply_worker);
    let starts = svc.started.lock().unwrap();
    assert_eq!(starts.len(), 1, "one pass even when the service rejects Start");
    assert_eq!(starts[0]["experimental"]["cache_file"]["store_fakeip"], false);
}

#[test]
fn reapply_keeps_changes_made_while_start_is_in_flight() {
    use std::sync::mpsc;

    let d = tmp("reapply-in-flight");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    let (built_tx, built_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    ctl.set_tun_conflict_probe(move || {
        built_tx.send(()).unwrap();
        release_rx.lock().unwrap().recv_timeout(Duration::from_secs(15)).unwrap();
        None
    });
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    built_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    // The initial connect already snapped the old config, but is still marked connecting.
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();
    release_tx.send(()).unwrap();
    built_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    // The first reapply will advance the generation on success. Its worker must do one
    // more pass for the latest edit, even if several updates arrive before that success.
    let gen_before = ctl.lock().gen;
    for ipv6 in [false, true, false] {
        ctl.set_settings(&json!({"traffic": {"ipv6": ipv6}})).unwrap();
    }
    release_tx.send(()).unwrap();
    built_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    release_tx.send(()).unwrap();
    wait_for("last reapply finished", || !ctl.lock().reapply_worker);
    assert_eq!(ctl.lock().gen, gen_before + 2);
    let starts = svc.started.lock().unwrap();
    assert_eq!(starts.len(), 3);
    assert_eq!(starts[0]["experimental"]["cache_file"]["store_fakeip"], true);
    assert_eq!(starts[1]["experimental"]["cache_file"]["store_fakeip"], false);
    assert_eq!(starts[1]["inbounds"][0]["address"].as_array().unwrap().len(), 2);
    assert_eq!(starts[2]["inbounds"][0]["address"].as_array().unwrap().len(), 1);
    drop(starts);
    ctl.disconnect();
}

#[test]
fn disconnect_cancels_pending_reapply() {
    let d = tmp("cancel-reapply");
    let (ctl, _, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.lock().conn = "on".into();
    let operation = ctl.connection_ops.lock().unwrap();
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();
    assert!(ctl.lock().reapply_pending.is_some());
    let disconnect = {
        let ctl = ctl.clone();
        std::thread::spawn(move || ctl.disconnect())
    };
    wait_for("disconnect cancelled queued changes", || ctl.lock().conn == "off");
    assert!(ctl.lock().reapply_pending.is_none());
    drop(operation);
    disconnect.join().unwrap();
    wait_for("cancelled worker exited", || !ctl.lock().reapply_worker);
    assert!(svc.started.lock().unwrap().is_empty());
}

#[test]
fn cancelled_start_cannot_stop_the_next_connection() {
    use std::sync::{mpsc, Condvar};
    struct Gated {
        service: RunningSvc,
        first: (Mutex<bool>, Condvar),
        starts: AtomicUsize,
        next_start: mpsc::Sender<()>,
        trace: Mutex<Vec<&'static str>>,
    }
    impl CoreBackend for Gated {
        fn call(&self, req: &Request) -> Result<Response, String> {
            match req {
                Request::Start { .. } => {
                    self.trace.lock().unwrap().push("start");
                    let response = self.service.call(req)?;
                    if self.starts.fetch_add(1, Ordering::SeqCst) == 0 {
                        let (lock, cv) = &self.first;
                        let mut released = lock.lock().unwrap();
                        while !*released {
                            released = cv.wait(released).unwrap();
                        }
                    } else {
                        let _ = self.next_start.send(());
                    }
                    Ok(response)
                }
                Request::Stop => {
                    self.trace.lock().unwrap().push("stop");
                    self.service.call(req)
                }
                _ => self.service.call(req),
            }
        }
        fn is_ready(&self, clash: &ClashClient) -> bool {
            self.service.is_ready(clash)
        }
        fn install(&self) -> Result<(), String> {
            Ok(())
        }
    }
    let d = tmp("cancelled-start");
    let (next_start_tx, next_start_rx) = mpsc::channel();
    let service = Arc::new(Gated {
        service: RunningSvc {
            rules: d.join("install/rules"),
            started: Mutex::new(vec![]),
            bound: Mutex::new(vec![]),
            status: Mutex::new(CoreStatus::default()),
            install: Mutex::new(Ok(())),
            installs: AtomicUsize::new(0),
        },
        first: (Mutex::new(false), Condvar::new()),
        starts: AtomicUsize::new(0),
        next_start: next_start_tx,
        trace: Mutex::new(vec![]),
    });
    let ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install/ofvpn.exe") },
        Secrets {
            small: Box::new(FileStore::new(d.join("small.json"))),
            big: Box::new(FileStore::new(d.join("big.json"))),
        },
        service.clone(),
        Arc::new(Sink::default()),
    );
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    wait_for("first start is waiting for its response", || service.starts.load(Ordering::SeqCst) == 1);
    assert!(ctl.connection_ops.try_lock().is_err(), "cleanup must share the operation lock");
    let old_disconnect = {
        let ctl = ctl.clone();
        std::thread::spawn(move || ctl.disconnect())
    };
    wait_for("disconnect intent is visible", || ctl.state().conn == "off");
    ctl.connect();
    let started_early = next_start_rx.recv_timeout(Duration::from_secs(3)).is_ok();
    {
        let (lock, cv) = &service.first;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    old_disconnect.join().unwrap();
    assert!(!started_early, "new Start must wait until the old Start can clean up");
    wait_for("new connection is on", || ctl.state().conn == "on");
    assert!(service.service.status.lock().unwrap().running);
    assert_eq!(*service.trace.lock().unwrap(), ["start", "stop", "start"], "old cleanup must precede the new Start");
    ctl.disconnect();
}

#[test]
fn exit_ip_refresh_coalesces_requests_and_discards_the_stale_line_result() {
    use std::sync::mpsc;

    let d = tmp("exit-ip-coalesce");
    let (mut ctl, _, _) = mk(&d);
    let (probed_tx, probed_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    ctl.exit_ip_probe = Some(Arc::new(move || {
        probed_tx.send(()).unwrap();
        release_rx.lock().unwrap().recv_timeout(Duration::from_secs(8)).ok()
    }));
    let gen = {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.active = Some("old".into());
        g.gen
    };
    ctl.spawn_exit_ip(gen);
    probed_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    ctl.lock().active = Some("new".into());
    for _ in 0..20 {
        ctl.spawn_exit_ip(gen);
    }
    assert!(probed_rx.recv_timeout(Duration::from_millis(1250)).is_err(), "only one request may be in flight");
    release_tx.send(String::from("198.51.100.2")).unwrap();
    probed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(ctl.lock().exit_ip.is_none(), "the previous line's IP is stale");
    release_tx.send(String::from("198.51.100.3")).unwrap();
    wait_for("latest exit IP request finished", || !ctl.lock().exit_ip_worker);

    let g = ctl.lock();
    assert_eq!(g.exit_ip.as_deref(), Some("198.51.100.3"));
    assert_eq!(g.node_exit_ips, HashMap::from([("new".into(), "198.51.100.3".into())]));
    assert!(probed_rx.try_recv().is_err(), "the burst is covered by one follow-up request");
}

#[test]
fn failed_start_does_not_claim_off_when_firewall_cleanup_failed() {
    struct Cleanup {
        blocked: std::sync::atomic::AtomicBool,
    }
    impl CoreBackend for Cleanup {
        fn call(&self, req: &Request) -> Result<Response, String> {
            Ok(match req {
                Request::Ping => Response::Pong { service_version: "test".into() },
                Request::Start { .. } => Response::Error { message: "injected launch failure".into() },
                Request::Stop if self.blocked.load(Ordering::SeqCst) => {
                    Response::Status(CoreStatus { wanted: true, protected: true, ..Default::default() })
                }
                _ => Response::Status(CoreStatus::default()),
            })
        }
        fn install(&self) -> Result<(), String> {
            Ok(())
        }
    }
    let d = tmp("failed-start-cleanup");
    let service = Arc::new(Cleanup { blocked: std::sync::atomic::AtomicBool::new(true) });
    let ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install/ofvpn.exe") },
        Secrets {
            small: Box::new(FileStore::new(d.join("small.json"))),
            big: Box::new(FileStore::new(d.join("big.json"))),
        },
        service.clone(),
        Arc::new(Sink::default()),
    );
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    wait_for("failed cleanup remains recoverable", || ctl.state().conn == "down");
    service.blocked.store(false, Ordering::SeqCst);
    ctl.disconnect();
    assert_eq!(ctl.state().conn, "off");
}

#[test]
fn explicitly_allowed_manual_only_source_connects_without_auto() {
    let d = tmp("manual-only");
    let (ctl, _, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443?allowInsecure=1#Manual", false, None).unwrap();
    let source = ctl.state().sources[0].id.clone();
    ctl.set_source(&source, &json!({"allowInsecure":true})).unwrap();
    ctl.select_node(Some("Manual".into())).unwrap();
    let BuiltConfig { config, .. } = ctl.build_config("127.0.0.1:9090").unwrap();
    ofvpn_service::supervisor::validate_config(&config, &d.join("install/rules"), false).unwrap();
    if let Ok(dir) = std::env::var("OFVPN_DUMP_DIR") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            std::path::Path::new(&dir).join("client-manual-only.json"),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
    }
    assert!(!config["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "auto"));
    assert_eq!(ctl.select_node(None).unwrap_err().code, "NO_AUTO_LINES");
    assert_eq!(ctl.state().selected.as_deref(), Some("Manual"));
}

#[test]
fn backup_export_refuses_unrestorable_files_and_preserves_settings_only_placeholders() {
    let dir = tmp("backup-export-limits");
    let (ctl, _, _) = mk(&dir);
    let pass = "p".repeat(backup::MIN_PASSPHRASE_LEN);
    ctl.add_manual_node(None, Some(manual_fixture("one"))).unwrap();
    let key = key_body("manual");
    ctl.secrets.big.set(&key, &Secret::new("broken")).unwrap();
    assert_eq!(ctl.export_backup(true, Some(&pass)).unwrap_err().code, "BACKUP_WRITE");
    // A malformed body must not be included in a settings-only export.
    let clean = ctl.export_backup(false, None).unwrap();
    let text = std::fs::read_to_string(&clean.path).unwrap();
    assert!(backup::Backup::parse(&text).unwrap().secrets.is_empty());
    let report = ctl.import_backup(&text, None).unwrap();
    assert_eq!(report.missing_urls, 1);
    assert!(ctl.secrets.big.get(&key).unwrap().is_none());
    assert!(ctl.lock().parsed.is_empty());
    let placeholder = ctl.lock().settings.source("manual").unwrap().clone();
    assert!(!placeholder.enabled && placeholder.node_count == 0 && placeholder.tag_aliases.is_empty());
    let empty = ctl.export_backup(true, Some(&pass)).unwrap();
    assert!(empty.encrypted && !empty.with_secrets);
    ctl.add_manual_node(None, Some(manual_fixture("new"))).unwrap();
    assert!(ctl.lock().settings.source("manual").unwrap().enabled);

    ctl.lock().settings.upsert_source(SourceMeta {
        id: "second".into(),
        origin: "inline".into(),
        ..Default::default()
    });
    assert_eq!(ctl.export_backup(true, Some(&pass)).unwrap_err().code, "BACKUP_WRITE");
    ctl.secrets.big.set(&key_body("second"), &Secret::new("unreadable")).unwrap();
    assert_eq!(ctl.export_backup(true, Some(&pass)).unwrap_err().code, "BACKUP_WRITE");
    ctl.lock().settings.source_mut("second").unwrap().name = "界".repeat(backup::MAX_PLAINTEXT_BYTES / 3);
    assert_eq!(ctl.export_backup(false, None).unwrap_err().code, "BACKUP_WRITE");
    assert_eq!(std::fs::read_dir(dir.join("cfg/backups")).unwrap().count(), 2);
    std::fs::remove_dir_all(dir).unwrap();
}

// Fail a numbered operation. Mutations deliberately return an error *after*
// changing the value, as can happen on a storage flush failure.
#[derive(Default)]
struct StoreData {
    values: BTreeMap<String, Secret>,
    reads: usize,
    writes: usize,
    fail_read: usize,
    fail_write: usize,
}
#[derive(Clone, Default)]
struct FaultStore(Arc<Mutex<StoreData>>);
impl FaultStore {
    fn write(&self, key: &str, value: Option<Secret>) -> ofvpn_core::error::Result<()> {
        let mut data = self.0.lock().unwrap();
        if let Some(value) = value {
            data.values.insert(key.into(), value);
        } else {
            data.values.remove(key);
        }
        data.writes += 1;
        if data.writes == data.fail_write {
            return Err(ofvpn_core::error::Error::Secret("private diagnostic".into()));
        }
        Ok(())
    }
}
impl SecretStore for FaultStore {
    fn get(&self, key: &str) -> ofvpn_core::error::Result<Option<Secret>> {
        let mut data = self.0.lock().unwrap();
        data.reads += 1;
        if data.reads == data.fail_read {
            return Err(ofvpn_core::error::Error::Secret("private diagnostic".into()));
        }
        Ok(data.values.get(key).cloned())
    }
    fn set(&self, key: &str, value: &Secret) -> ofvpn_core::error::Result<()> {
        self.write(key, Some(value.clone()))
    }
    fn delete(&self, key: &str) -> ofvpn_core::error::Result<()> {
        self.write(key, None)
    }
}

#[test]
fn backup_store_failures_and_wrong_passphrase_are_atomic_on_a_populated_client() {
    let dir = tmp("backup-faults");
    let (mut ctl, _, _) = mk(&dir);
    let (small, big) = (FaultStore::default(), FaultStore::default());
    ctl.secrets = Arc::new(Secrets { small: Box::new(small.clone()), big: Box::new(big.clone()) });
    ctl.lock().settings.routing.cn_direct = false;
    ctl.add_manual_node(None, Some(manual_fixture("old"))).unwrap();
    small.set(keys::ISP_PASSWORD, &Secret::new("x".repeat(8))).unwrap();
    ctl.lock().isp_has_password = true;
    let settings = ctl.lock().settings.clone();
    let file = dir.join("cfg/settings.json");
    let disk = std::fs::read(&file).unwrap();
    let old_small = small.0.lock().unwrap().values.clone();
    let old_big = big.0.lock().unwrap().values.clone();
    let unchanged = || {
        assert!(small.0.lock().unwrap().values == old_small);
        assert!(big.0.lock().unwrap().values == old_big);
        assert!(std::fs::read(&file).unwrap() == disk);
        let g = ctl.lock();
        assert!(g.settings == settings && g.isp_has_password);
        assert_eq!(g.parsed["manual"][0].name, "old");
    };
    let check_error = |e: UserError| {
        assert_eq!(e.code, "BACKUP_WRITE");
        assert!(!e.detail.contains("private diagnostic") && !e.msg.contains("private diagnostic"));
        unchanged();
    };
    let new_body = crate::manual::encode_manual(&[serde_json::from_value(manual_fixture("new")).unwrap()]);
    let doc = backup::Backup::new(
        settings.clone(),
        backup::BackupSecrets { bodies: BTreeMap::from([("manual".into(), new_body)]), ..Default::default() },
    );
    let pass = "p".repeat(backup::MIN_PASSPHRASE_LEN);
    let encrypted = doc.to_encrypted_json_with_params(&pass, 1024, 1, 1).unwrap();
    let before = || {
        [small.clone(), big.clone()].map(|store| {
            let data = store.0.lock().unwrap();
            (data.reads, data.writes)
        })
    };
    let counts = before();
    assert_eq!(ctl.import_backup(&encrypted, None).unwrap_err().code, "BACKUP_PASSPHRASE_REQUIRED");
    assert_eq!(ctl.import_backup(&encrypted, Some("wrong")).unwrap_err().code, "BACKUP_WRONG_PASSPHRASE");
    assert_eq!(before(), counts);
    unchanged();

    let legacy = format!("\u{feff}{}", doc.to_json());
    big.0.lock().unwrap().fail_read = counts[1].0 + 1;
    check_error(ctl.export_backup(true, Some(&pass)).unwrap_err());
    // The last snapshot cannot be read. Neither store may have been touched.
    small.0.lock().unwrap().fail_read = counts[0].0 + 3;
    check_error(ctl.import_backup(&legacy, None).unwrap_err());
    assert_eq!(before().map(|(_, writes)| writes), counts.map(|(_, writes)| writes));

    big.0.lock().unwrap().fail_write = counts[1].1 + 1;
    check_error(ctl.import_backup(&legacy, None).unwrap_err());
    // Fail deleting the old ISP value after the manual body was replaced.
    let current = before();
    small.0.lock().unwrap().fail_write = current[0].1 + 3;
    check_error(ctl.import_backup(&legacy, None).unwrap_err());

    // Reads after the preflight snapshot are unavailable. Publication must use
    // the already validated nodes, without a second best-effort cache read.
    let current = before();
    big.0.lock().unwrap().fail_read = current[1].0 + 2;
    let report = ctl.import_backup(&legacy, None).unwrap();
    assert_eq!(report.restored_secrets, 1);
    assert_eq!(ctl.lock().parsed["manual"][0].name, "new");
    assert_eq!(before()[1].0, current[1].0 + 1);
    assert!(!ctl.lock().isp_has_password);
    check_offline_config(&ctl, &dir);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_backup_write_restores_previous_secrets_and_settings() {
    #[derive(Clone, Default)]
    struct Fallible {
        values: Arc<Mutex<BTreeMap<String, Secret>>>,
        fail: Arc<Mutex<Option<String>>>,
    }
    impl SecretStore for Fallible {
        fn get(&self, key: &str) -> ofvpn_core::error::Result<Option<Secret>> {
            Ok(self.values.lock().unwrap().get(key).cloned())
        }
        fn set(&self, key: &str, value: &Secret) -> ofvpn_core::error::Result<()> {
            let mut fail = self.fail.lock().unwrap();
            if fail.as_deref() == Some(key) {
                *fail = None;
                return Err(ofvpn_core::error::Error::Secret("injected write failure".into()));
            }
            self.values.lock().unwrap().insert(key.into(), value.clone());
            Ok(())
        }
        fn delete(&self, key: &str) -> ofvpn_core::error::Result<()> {
            self.values.lock().unwrap().remove(key);
            Ok(())
        }
    }
    let d = tmp("backup-rollback");
    let small = Fallible::default();
    small.set(&key_url(OWN), &Secret::new("https://old.example/sub")).unwrap();
    small.set(keys::UPLOAD_KEY, &Secret::new("old-key")).unwrap();
    let svc =
        Arc::new(FakeSvc { rules: d.join("install/rules"), started: Mutex::new(vec![]), stops: AtomicUsize::new(0) });
    let ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install/ofvpn.exe") },
        Secrets { small: Box::new(small.clone()), big: Box::new(FileStore::new(d.join("big.json"))) },
        svc,
        Arc::new(Sink::default()),
    );
    let original_body = "trojan://old-dummy@198.51.100.9:443#Old";
    ctl.secrets.big.set(&key_body("inline"), &Secret::new(original_body)).unwrap();
    let mut settings = Settings {
        sources: vec![
            SourceMeta { id: OWN.into(), ..Default::default() },
            SourceMeta { id: "inline".into(), origin: "inline".into(), ..Default::default() },
        ],
        ..Default::default()
    };
    settings.normalize();
    ctl.lock().settings = settings.clone();
    settings.save(&d.join("cfg/settings.json")).unwrap();
    let text = backup::Backup::new(
        settings.clone(),
        backup::BackupSecrets {
            urls: BTreeMap::from([(OWN.into(), "https://new.example/sub".into())]),
            bodies: BTreeMap::from([("inline".into(), "trojan://new-dummy@198.51.100.10:443#New".into())]),
            upload_key: Some("new-key".into()),
            ..Default::default()
        },
    )
    .to_json();
    *small.fail.lock().unwrap() = Some(keys::UPLOAD_KEY.into());
    assert_eq!(ctl.import_backup(&text, None).unwrap_err().code, "BACKUP_WRITE");
    assert_eq!(small.get(&key_url(OWN)).unwrap().unwrap().expose(), "https://old.example/sub");
    assert_eq!(small.get(keys::UPLOAD_KEY).unwrap().unwrap().expose(), "old-key");
    assert_eq!(ctl.secrets.big.get(&key_body("inline")).unwrap().unwrap().expose(), original_body);
    assert_eq!(ctl.lock().settings, settings);
    assert_eq!(Settings::load(&d.join("cfg/settings.json")), settings);

    // A settings-file replacement failure must roll back the secret stores too.
    std::fs::remove_file(d.join("cfg/settings.json")).unwrap();
    std::fs::create_dir(d.join("cfg/settings.json")).unwrap();
    assert_eq!(ctl.import_backup(&text, None).unwrap_err().code, "BACKUP_WRITE");
    assert_eq!(small.get(&key_url(OWN)).unwrap().unwrap().expose(), "https://old.example/sub");
    assert_eq!(ctl.lock().settings, settings);
}

fn mk(dir: &std::path::Path) -> (Ctl, Arc<Sink>, Arc<FakeSvc>) {
    let sink = Arc::new(Sink::default());
    let svc = Arc::new(FakeSvc {
        rules: dir.join("install").join("rules"),
        started: Mutex::new(vec![]),
        stops: AtomicUsize::new(0),
    });
    let mut ctl = Ctl::new(
        Paths {
            config_dir: dir.join("cfg"),
            install_dir: dir.join("install"),
            app_exe: dir.join("install").join("ofvpn.exe"),
        },
        Secrets {
            small: Box::new(FileStore::new(dir.join("small.json"))),
            big: Box::new(FileStore::new(dir.join("big.json"))),
        },
        svc.clone(),
        sink.clone(),
    );
    let clean_sys = crate::sysproxy::MemoryBackend(Mutex::new(crate::sysproxy::ProxyState {
        flags: crate::sysproxy::DIRECT,
        server: None,
        bypass: None,
        autoconfig_url: None,
    }));
    ctl.set_sysproxy(crate::sysproxy::SysProxy::new(Box::new(clean_sys), dir.join("cfg").join("sysproxy-backup.json")));
    ctl.set_tun_conflict_probe(|| None);
    (ctl, sink, svc)
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ofvpn-ctl-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Local authenticated Clash API; never starts a core or contacts a real node.
struct NodeTestApi {
    listen: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl NodeTestApi {
    fn new(reply: impl Fn(&str) -> (u16, String) + Send + Sync + 'static) -> Self {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, stopping, reply) = (requests.clone(), stop.clone(), Arc::new(reply));
        let thread = std::thread::spawn(move || {
            let mut workers = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let (seen, reply) = (seen.clone(), reply.clone());
                workers.push(std::thread::spawn(move || {
                    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    use std::io::Read;
                    let mut reader = BufReader::new(&stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).unwrap();
                    let mut content_len: usize = 0;
                    loop {
                        let mut header = String::new();
                        reader.read_line(&mut header).unwrap();
                        if header == "\r\n" || header.is_empty() { break; }
                        if let Some((k, v)) = header.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if content_len > 0 {
                        let mut req_body = vec![0u8; content_len.min(64 * 1024)];
                        let _ = reader.read_exact(&mut req_body);
                    }
                    let request = request.trim().to_string();
                    seen.lock().unwrap().push(request.clone());
                    let (status, body) = reply(&request);
                    let _ = write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.flush();
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self { listen, requests, stop, thread: Some(thread) }
    }

    fn attach(&self, ctl: &Ctl) {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.clash = Some(Arc::new(ClashClient::new(&self.listen, Secret::new("test-secret")).unwrap()));
    }
}
impl Drop for NodeTestApi {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(&self.listen);
        self.thread.take().unwrap().join().unwrap();
    }
}

#[test]
fn traffic_worker_reconnects_after_a_silent_controller() {
    use std::sync::mpsc;

    let d = tmp("traffic-reconnect");
    let (ctl, _, _) = mk(&d);
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    let (retried, retry) = mpsc::channel();
    let first = AtomicBool::new(true);
    let api = NodeTestApi::new(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            // No headers or samples until the test releases this connection.
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(15));
            return (200, String::new());
        }
        let _ = retried.send(());
        (200, "{\"up\":42,\"down\":3}\n".into())
    });
    api.attach(&ctl);
    let (gen, clash) = {
        let g = ctl.lock();
        (g.gen, g.clash.clone().unwrap())
    };
    ctl.spawn_traffic(gen, clash);
    let reconnected = retry.recv_timeout(Duration::from_secs(12));
    let _ = release.send(());
    reconnected.expect("silent controller blocked the traffic worker");
    wait_for("traffic after reconnect", || ctl.lock().stats.hours.last().is_some_and(|h| h.up == 42));
    ctl.lock().gen += 1;
    assert_eq!(api.requests.lock().unwrap().len(), 2);
}

#[test]
fn test_nodes_only_measures_the_requested_original_tag() {
    let d = tmp("node-test-single");
    let (ctl, sink, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One / A\ntrojan://dummy@198.51.100.10:443#Two", false, None).unwrap();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.4"}"#.into())
        } else {
            (200, r#"{"delay":42}"#.into())
        }
    });
    api.attach(&ctl);
    {
        let mut g = ctl.lock();
        g.settings.selected = Some("Two".into());
        g.active = Some("Two".into());
        g.delays.insert("Two".into(), 73);
        g.settings.cf_ips = vec![CfIp { ip: "104.16.0.1".into(), ms: 12.0, mbps: Some(9.0) }];
        g.settings.cf_tested_at = Some(123);
    }
    let before = ctl.state();
    ctl.test_nodes(Some("One / A".into())).unwrap();
    wait_for("single node result", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
    let after = ctl.state();
    assert_eq!(after.nodes.iter().find(|n| n.id == "One / A").unwrap().ms, Some(42));
    assert_eq!(after.nodes.iter().find(|n| n.id == "Two").unwrap().ms, Some(73));
    assert_eq!(after.selected, before.selected);
    assert_eq!(after.active, before.active);
    assert_eq!(after.test, before.test);
    assert_eq!(after.tested, before.tested);
    assert_eq!(after.cf_ips, before.cf_ips);
    assert_eq!(after.cf_tested_at, before.cf_tested_at);
    let requests = api.requests.lock().unwrap();
    let delays: Vec<_> = requests.iter().filter(|r| !r.starts_with("GET /version ")).map(String::as_str).collect();
    assert_eq!(delays, ["GET /proxies/One%20%2F%20A/delay?url=https%3A%2F%2Fwww%2Egstatic%2Ecom%2Fgenerate%5F204&timeout=5000 HTTP/1.1"]);
    assert!(svc.started.lock().unwrap().is_empty());
    assert_eq!(svc.stops.load(Ordering::SeqCst), 0);
}

#[test]
fn hy2_policy_skip_is_not_a_failed_delay_probe() {
    let d = tmp("hy2-policy");
    let (ctl, sink, svc) = mk(&d);
    let subscription = r#"proxies:
  - name: "[1x] HY2|香港动态家宽-01HK"
    type: hysteria2
    server: hk.example.invalid
    port: 443
    password: placeholder
    skip-cert-verify: true
  - name: "[1x] HY2|香港动态家宽-02HK"
    type: hysteria2
    server: hk.example.invalid
    port: 443
    password: placeholder
    skip-cert-verify: true
  - name: "[1x] HY2|香港动态家宽-03HK"
    type: hysteria2
    server: hk.example.invalid
    port: 443
    password: placeholder
"#;
    // Same names, same protocol, with ordinary certificate verification on all three.
    ctl.import(&subscription.replace("skip-cert-verify: true", "skip-cert-verify: false"), false, None).unwrap();
    let verified = ctl.state();
    assert_eq!(verified.nodes.len(), 3);
    assert!(verified.nodes.iter().all(|n| !n.skipped && n.skip_reason.is_none() && n.ms.is_none()));
    ctl.set_source(&verified.sources[0].id, &json!({"body": subscription})).unwrap();
    let before = ctl.state();
    assert_eq!(before.conn, "off");
    assert_eq!(before.nodes.len(), 3);
    assert!(before.nodes.iter().all(|n| n.ms.is_none() && !n.delay_test_failed && n.delay_test_reason.is_none()));
    let blocked: Vec<_> = before.nodes.iter().filter(|n| n.skipped).collect();
    assert_eq!(blocked.len(), 2);
    for line in &blocked {
        assert!(line.insecure);
        assert_eq!(line.skip_reason.as_deref(), Some(user_error::msg("LINE_INSECURE")));
        assert!(ctl.select_node(Some(line.id.clone())).is_err());
    }
    let eligible = before.nodes.iter().find(|n| n.name.ends_with("03HK")).unwrap();
    assert!(!eligible.skipped);
    ctl.select_node(Some(eligible.id.clone())).unwrap();

    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.4"}"#.into())
        } else {
            (200, r#"{"delay":42}"#.into())
        }
    });
    api.attach(&ctl);
    for line in &blocked {
        assert_eq!(ctl.test_nodes(Some(line.id.clone())).unwrap_err().code, "NODE_UNAVAILABLE");
    }
    ctl.test_nodes(None).unwrap();
    wait_for("eligible HY2 delay result", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
    let after = ctl.state();
    assert_eq!(after.nodes.iter().find(|n| n.id == eligible.id).unwrap().ms, Some(42));
    for line in &blocked {
        let skipped = after.nodes.iter().find(|n| n.id == line.id).unwrap();
        assert!(skipped.skipped && !skipped.delay_test_failed && skipped.ms.is_none());
    }
    assert_eq!(api.requests.lock().unwrap().iter().filter(|r| r.contains("/delay?")).count(), 1);
    assert!(svc.started.lock().unwrap().is_empty());
}

fn node_test_gate() -> Arc<(Mutex<bool>, Condvar)> {
    Arc::new((Mutex::new(false), Condvar::new()))
}
fn await_node_test_gate(gate: &(Mutex<bool>, Condvar)) {
    let (lock, cv) = gate;
    let _ = cv.wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(5), |released| !*released).unwrap();
}
fn release_node_test_gate(gate: &(Mutex<bool>, Condvar)) {
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
}

#[test]
fn test_nodes_all_uses_eight_workers_and_excludes_skipped_lines() {
    let d = tmp("node-test-all");
    let (ctl, sink, _) = mk(&d);
    let mut links = (0..10).map(|i| format!("trojan://dummy@198.51.100.{}:443#Line{i}", i + 1)).collect::<Vec<_>>();
    links.push("trojan://dummy@198.51.100.20:443?allowInsecure=1#Skipped".into());
    ctl.import(&links.join("\n"), false, None).unwrap();
    let gate = node_test_gate();
    let (started, received) = std::sync::mpsc::channel();
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let api = NodeTestApi::new({
        let (gate, active, peak) = (gate.clone(), active.clone(), peak.clone());
        move |request| {
            if request.starts_with("GET /version ") {
                return (200, r#"{"version":"1.14.4"}"#.into());
            }
            let n = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(n, Ordering::SeqCst);
            started.send(()).unwrap();
            await_node_test_gate(&gate);
            active.fetch_sub(1, Ordering::SeqCst);
            (200, r#"{"delay":28}"#.into())
        }
    });
    api.attach(&ctl);
    ctl.test_nodes(None).unwrap();
    let initial = serde_json::to_value(ctl.state()).unwrap();
    let mut concurrent = 0;
    for _ in 0..8 {
        if received.recv_timeout(Duration::from_millis(500)).is_ok() {
            concurrent += 1;
        } else {
            break;
        }
    }
    let before_release = api.requests.lock().unwrap().len();
    release_node_test_gate(&gate);
    assert_eq!(concurrent, 8);
    assert_eq!(before_release, 8, "no ninth delay request while the first eight are blocked");
    assert_eq!(initial["nodeTest"]["total"], 10);
    assert_eq!(initial["nodeTest"]["done"], 0);
    assert_eq!(initial["nodeTest"]["pending"].as_array().unwrap().len(), 10);
    wait_for("all nodes finish", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
    assert_eq!(peak.load(Ordering::SeqCst), 8);
    assert!(ctl.state().node_test.is_none());
    assert_eq!(ctl.state().nodes.iter().filter(|n| n.ms == Some(28)).count(), 10);
    let requests = api.requests.lock().unwrap();
    assert_eq!(requests.len(), 10);
    for i in 0..10 {
        assert_eq!(requests.iter().filter(|r| r.starts_with(&format!("GET /proxies/Line{i}/delay?"))).count(), 1);
    }
    assert!(requests.iter().all(|r| !r.contains("Skipped")));
}

#[test]
fn test_nodes_cancel_keeps_completed_results_and_leaves_pending_nodes_unchanged() {
    let d = tmp("node-test-cancel");
    let (ctl, sink, _) = mk(&d);
    let links = (0..10).map(|i| format!("trojan://dummy@198.51.100.{}:443#Line{i}", i + 1)).collect::<Vec<_>>();
    ctl.import(&links.join("\n"), false, None).unwrap();
    let gate = node_test_gate();
    let api = NodeTestApi::new({
        let gate = gate.clone();
        move |request| {
            if request.starts_with("GET /version ") {
                return (200, r#"{"version":"1.14.4"}"#.into());
            }
            if !request.starts_with("GET /proxies/Line0/delay?") {
                await_node_test_gate(&gate);
            }
            (200, r#"{"delay":28}"#.into())
        }
    });
    api.attach(&ctl);
    for i in 0..10 {
        ctl.lock().delays.insert(format!("Line{i}"), 99);
    }
    ctl.test_nodes(None).unwrap();
    wait_for("first result while seven peers are blocked", || {
        ctl.state().node_test.as_ref().is_some_and(|p| p.done == 1)
    });
    let progress = ctl.state().node_test.unwrap();
    assert_eq!(progress.total, 10);
    assert_eq!(progress.pending.len(), 9);
    assert!(!progress.pending.iter().any(|id| id == "Line0"));
    ctl.cancel_test();
    release_node_test_gate(&gate);
    wait_for("cancel clears busy state", || ctl.state().node_test.is_none());
    let state = ctl.state();
    assert_eq!(state.nodes.iter().find(|n| n.id == "Line0").unwrap().ms, Some(28));
    assert!(state.nodes.iter().filter(|n| n.id != "Line0").all(|n| n.ms == Some(99)));
    // 队列池最大 8 个 worker 并发，Line0 完成后最多补位拾取到 Line8，队尾 Line9 尚未出队
    assert!(api.requests.lock().unwrap().iter().all(|r| !r.contains("Line9/")));
    wait_for("cancellation toast", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "已取消线路测速"));
    let toasts = sink.toasts.lock().unwrap();
    let toast = toasts.iter().find(|t| t.title == "已取消线路测速").unwrap();
    assert!(toast.description.as_ref().unwrap().contains("已保留 1 条已完成结果"));
    assert!(!toasts.iter().any(|t| t.title == "线路测速完成"));
}

#[test]
fn test_nodes_failed_line_clears_old_success_including_optimized_copies() {
    for (label, status, body) in [("zero", 200, r#"{"delay":0}"#), ("timeout", 504, r#"{"message":"timeout"}"#)] {
        let d = tmp(&format!("node-test-failure-{label}"));
        let (ctl, sink, _) = mk(&d);
        ctl.import("trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Other", false, None).unwrap();
        let api = NodeTestApi::new(move |request| {
            if request.starts_with("GET /version ") {
                (200, r#"{"version":"1.14.4"}"#.into())
            } else {
                (status, body.into())
            }
        });
        api.attach(&ctl);
        {
            let mut g = ctl.lock();
            g.delays.insert("One".into(), 74);
            g.delays.insert("One-优选1".into(), 3);
            g.delays.insert("Other".into(), 91);
        }
        ctl.test_nodes(Some("One".into())).unwrap();
        wait_for("failed line finished", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
        let state = ctl.state();
        let failed = state.nodes.iter().find(|n| n.id == "One").unwrap();
        assert_eq!(failed.ms, None, "{label}");
        assert!(failed.delay_test_failed, "{label}");
        let other = state.nodes.iter().find(|n| n.id == "Other").unwrap();
        assert_eq!(other.ms, Some(91));
        assert!(!other.delay_test_failed);
        let toasts = sink.toasts.lock().unwrap();
        let toast = toasts.iter().find(|t| t.title == "线路测速完成").unwrap();
        assert_eq!(toast.tone, "warn");
        assert!(toast.description.as_ref().unwrap().contains("1 条未测通"));
    }
}

#[test]
fn test_nodes_second_target_separates_blocked_site_from_dead_line() {
    for (label, fallback_status, fallback_body, want_reason, want_fb) in [
        ("blocked-site", 200, r#"{"delay":88}"#, Some("google"), Some(88)),
        ("dead-line", 504, r#"{"message":"timeout"}"#, Some("line"), None),
    ] {
        let d = tmp(&format!("node-test-fallback-{label}"));
        let (ctl, sink, _) = mk(&d);
        ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
        let api = NodeTestApi::new(move |request| {
            if request.starts_with("GET /version ") {
                (200, r#"{"version":"1.14.4"}"#.into())
            } else if request.contains("gstatic") {
                (504, r#"{"message":"timeout"}"#.into())
            } else {
                (fallback_status, fallback_body.into())
            }
        });
        api.attach(&ctl);
        ctl.test_nodes(Some("One".into())).unwrap();
        wait_for("fallback probe finished", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
        let n = ctl.state().nodes.into_iter().find(|n| n.id == "One").unwrap();
        assert_eq!(n.ms, None, "{label}");
        assert!(n.delay_test_failed, "{label}");
        assert_eq!(n.delay_test_reason.as_deref(), want_reason, "{label}");
        assert_eq!(n.delay_fallback_ms, want_fb, "{label}");
        let requests = api.requests.lock().unwrap();
        assert!(requests.iter().filter(|r| r.contains("/delay?")).count() == 2, "{label}: primary + fallback");
    }
}

#[test]
fn disabled_fallback_reports_line_failure_without_a_second_probe() {
    let d = tmp("node-test-fallback-off");
    let (ctl, sink, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.lock().settings.node_test_fallback = String::new();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.4"}"#.into())
        } else {
            (504, r#"{"message":"timeout"}"#.into())
        }
    });
    api.attach(&ctl);
    ctl.test_nodes(Some("One".into())).unwrap();
    wait_for("line failure finished", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
    let n = ctl.state().nodes.into_iter().find(|n| n.id == "One").unwrap();
    assert_eq!(n.delay_test_reason.as_deref(), Some("line"));
    let requests = api.requests.lock().unwrap();
    assert_eq!(requests.iter().filter(|r| r.contains("/delay?")).count(), 1, "no fallback probe when disabled");
}

#[test]
fn fallback_api_error_stops_the_round_and_keeps_previous_results() {
    let d = tmp("node-test-fallback-api-error");
    let (ctl, sink, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.4"}"#.into())
        } else if request.contains("gstatic") {
            (504, r#"{"message":"timeout"}"#.into())
        } else {
            (503, r#"{"message":"unavailable"}"#.into())
        }
    });
    api.attach(&ctl);
    ctl.lock().delays.insert("One".into(), 99);
    ctl.test_nodes(Some("One".into())).unwrap();
    wait_for("fallback api failure releases busy", || ctl.state().node_test.is_none());
    let n = ctl.state().nodes.into_iter().find(|n| n.id == "One").unwrap();
    assert_eq!(n.ms, Some(99), "API failure must keep the previous reading");
    assert!(!n.delay_test_failed);
    wait_for("fallback API failure toast", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速已停止"));
}

#[test]
fn test_nodes_api_errors_stop_without_marking_all_lines_dead() {
    for (label, status, body, version_status) in [
        ("offline", 504, r#"{"message":"timeout"}"#, 503),
        ("bad-response", 200, "invalid-json", 200),
        ("service-error", 503, r#"{"message":"unavailable"}"#, 200),
    ] {
        let d = tmp(&format!("node-test-api-{label}"));
        let (ctl, sink, _) = mk(&d);
        let links = (0..10).map(|i| format!("trojan://dummy@198.51.100.{}:443#Line{i}", i + 1)).collect::<Vec<_>>();
        ctl.import(&links.join("\n"), false, None).unwrap();
        let api = NodeTestApi::new(move |request| {
            if request.starts_with("GET /version ") {
                (version_status, if version_status == 200 { r#"{"version":"1.14.4"}"#.into() } else { "{}".into() })
            } else {
                (status, body.into())
            }
        });
        api.attach(&ctl);
        for i in 0..10 {
            ctl.lock().delays.insert(format!("Line{i}"), 99);
        }
        ctl.test_nodes(None).unwrap();
        wait_for("API failure releases busy", || ctl.state().node_test.is_none());
        assert!(
            ctl.state().nodes.iter().all(|n| n.ms == Some(99) && !n.delay_test_failed),
            "{label}: API failure must keep previous results"
        );
        wait_for("API failure toast", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速已停止"));
        let toasts = sink.toasts.lock().unwrap();
        let toast = toasts.iter().find(|t| t.title == "线路测速已停止").unwrap();
        assert!(toast.description.as_ref().unwrap().contains("无法判断线路好坏"));
        assert!(!toasts.iter().any(|t| t.title == "线路测速完成"));
        assert!(api.requests.lock().unwrap().iter().all(|r| !r.contains("Line8/") && !r.contains("Line9/")));
    }
}

#[test]
fn test_nodes_discards_results_from_an_old_connection_epoch() {
    let d = tmp("node-test-epoch");
    let (ctl, sink, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let gate = node_test_gate();
    let api = NodeTestApi::new({
        let gate = gate.clone();
        move |_| {
            await_node_test_gate(&gate);
            (200, r#"{"delay":28}"#.into())
        }
    });
    api.attach(&ctl);
    ctl.lock().delays.insert("One".into(), 99);
    ctl.test_nodes(Some("One".into())).unwrap();
    wait_for("old epoch request in flight", || !api.requests.lock().unwrap().is_empty());
    ctl.disconnect();
    api.attach(&ctl); // a new connection, with the same visible node name
    release_node_test_gate(&gate);
    wait_for("stale task cleaned up", || ctl.state().node_test.is_none());
    assert_eq!(ctl.state().nodes[0].ms, Some(99));
    wait_for("stale task toast", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速已停止"));
    let toasts = sink.toasts.lock().unwrap();
    assert!(toasts.iter().any(|t| t.description.as_ref().is_some_and(|d| d.contains("连接或线路已变化"))));
    assert!(!toasts.iter().any(|t| t.title == "线路测速完成"));
}

#[test]
fn test_nodes_discards_results_when_the_subscription_node_is_no_longer_valid() {
    for change in ["removed", "changed", "disabled", "skipped"] {
        let d = tmp(&format!("node-test-source-{change}"));
        let (ctl, sink, _) = mk(&d);
        let link = if change == "skipped" {
            "trojan://dummy@198.51.100.9:443?allowInsecure=1#One"
        } else {
            "trojan://dummy@198.51.100.9:443#One"
        };
        ctl.import(link, false, None).unwrap();
        if change == "skipped" {
            let source = ctl.state().sources[0].id.clone();
            ctl.set_source(&source, &json!({"allowInsecure": true})).unwrap();
        }
        let gate = node_test_gate();
        let api = NodeTestApi::new({
            let gate = gate.clone();
            move |_| {
                await_node_test_gate(&gate);
                (200, r#"{"delay":28}"#.into())
            }
        });
        api.attach(&ctl);
        ctl.lock().delays.insert("One".into(), 99);
        ctl.test_nodes(Some("One".into())).unwrap();
        wait_for("subscription request in flight", || !api.requests.lock().unwrap().is_empty());
        // Model the atomic subscription update independently of a reconnect. Keeping the epoch
        // unchanged ensures this tests node identity/eligibility rather than just the epoch guard.
        let (parsed, sources) = {
            let mut g = ctl.lock();
            let before = (g.parsed.clone(), g.settings.sources.clone());
            match change {
                "removed" => g.parsed.clear(),
                "changed" => g.parsed.values_mut().next().unwrap()[0].server = "198.51.100.20".into(),
                "disabled" => g.settings.sources[0].enabled = false,
                "skipped" => g.settings.sources[0].allow_insecure = false,
                _ => unreachable!(),
            }
            before
        };
        release_node_test_gate(&gate);
        wait_for("changed subscription task cleaned up", || ctl.state().node_test.is_none());
        {
            let mut g = ctl.lock();
            g.parsed = parsed;
            g.settings.sources = sources;
        }
        assert_eq!(ctl.state().nodes[0].ms, Some(99), "{change}");
        wait_for("changed subscription toast", || {
            sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速已停止")
        });
    }
}

#[test]
fn test_nodes_and_legacy_speedtest_are_mutually_exclusive_with_feedback() {
    let d = tmp("node-test-busy");
    let (ctl, sink, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let gate = node_test_gate();
    let api = NodeTestApi::new({
        let gate = gate.clone();
        move |_| {
            await_node_test_gate(&gate);
            (200, r#"{"delay":28}"#.into())
        }
    });
    api.attach(&ctl);
    ctl.lock().test = "running".into();
    assert_eq!(ctl.test_nodes(None).unwrap_err().code, "TEST_BUSY");
    ctl.lock().test = "idle".into();
    ctl.test_nodes(Some("One".into())).unwrap();
    wait_for("line test in flight", || !api.requests.lock().unwrap().is_empty());
    assert_eq!(ctl.test_nodes(None).unwrap_err().code, "TEST_BUSY");
    ctl.run_test();
    let legacy_state = ctl.state().test;
    ctl.cancel_test();
    release_node_test_gate(&gate);
    assert_eq!(legacy_state, "idle", "legacy test must not start while line test owns cancellation");
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == "正在测速，请等待完成或先取消"));
    wait_for("line cancellation finishes", || ctl.state().node_test.is_none());
    assert!(api.requests.lock().unwrap().iter().all(|r| r.starts_with("GET /proxies/One/delay?")));
    ctl.lock().test = "running".into();
    let before = sink.toasts.lock().unwrap().len();
    ctl.run_test();
    assert_eq!(sink.toasts.lock().unwrap().len(), before + 1, "legacy busy also gives feedback");
}

#[test]
fn test_nodes_original_result_survives_stale_history_without_touching_similar_tags() {
    let d = tmp("node-test-history");
    let (ctl, sink, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#One-优选1", false, None).unwrap();
    let api = NodeTestApi::new(|_| (200, r#"{"delay":0}"#.into()));
    api.attach(&ctl);
    ctl.lock().delays = HashMap::from([("One".into(), 74), ("One-优选1".into(), 3)]);
    ctl.test_nodes(Some("One".into())).unwrap();
    wait_for("explicit failure completes", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
    let state = ctl.state();
    assert_eq!(
        state.nodes.iter().find(|n| n.id == "One-优选1").unwrap().ms,
        Some(3),
        "similar real outbound must stay untouched"
    );
    assert_eq!(state.nodes.iter().find(|n| n.id == "One").unwrap().ms, None);
    // The monitor can later receive pre-test history (or omit a manual outbound entirely).
    ctl.lock().delays = HashMap::from([("One".into(), 74), ("One-优选1".into(), 3)]);
    assert_eq!(ctl.state().nodes.iter().find(|n| n.id == "One").unwrap().ms, None);
    ctl.lock().delays.clear();
    assert_eq!(ctl.state().nodes.iter().find(|n| n.id == "One").unwrap().ms, None);
    // A fresh successful run replaces the explicit failure even if optimized history is faster.
    let success = NodeTestApi::new(|_| (200, r#"{"delay":42}"#.into()));
    success.attach(&ctl);
    let previous = sink.toasts.lock().unwrap().len();
    ctl.test_nodes(Some("One".into())).unwrap();
    wait_for("explicit success completes", || sink.toasts.lock().unwrap().len() > previous);
    ctl.lock().delays = HashMap::from([("One-优选1".into(), 3)]);
    assert_eq!(ctl.state().nodes.iter().find(|n| n.id == "One").unwrap().ms, Some(42));
}

#[test]
fn test_nodes_rejects_disconnected_missing_skipped_disabled_and_empty_targets() {
    let d = tmp("node-test-rejected");
    let (ctl, _, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443?allowInsecure=1#Skipped", false, None).unwrap();
    let api = NodeTestApi::new(|_| (200, r#"{"delay":42}"#.into()));
    api.attach(&ctl);
    let clash = ctl.lock().clash.clone();
    for (conn, has_api) in [("off", true), ("connecting", true), ("on", false), ("down", false)] {
        {
            let mut g = ctl.lock();
            g.conn = conn.into();
            g.clash = if has_api { clash.clone() } else { None };
        }
        assert_eq!(ctl.test_nodes(None).unwrap_err().code, "NOT_CONNECTED");
    }
    api.attach(&ctl);
    assert_eq!(ctl.test_nodes(Some("Missing".into())).unwrap_err().code, "NODE_UNAVAILABLE");
    let skipped = ctl.test_nodes(Some("Skipped".into())).unwrap_err();
    assert_eq!(skipped.code, "NODE_UNAVAILABLE");
    assert!(skipped.msg.contains("当前不可用"));
    assert_eq!(ctl.test_nodes(None).unwrap_err().code, "NO_USABLE_LINES");
    ctl.lock().settings.sources[0].enabled = false;
    assert_eq!(ctl.test_nodes(Some("Skipped".into())).unwrap_err().code, "NODE_UNAVAILABLE");
    assert_eq!(ctl.test_nodes(None).unwrap_err().code, "NO_USABLE_LINES");
    ctl.lock().parsed.clear();
    assert_eq!(ctl.test_nodes(None).unwrap_err().code, "NO_USABLE_LINES");
    assert!(ctl.state().node_test.is_none());
    assert!(ctl.lock().test_cancel.is_none());
    assert!(api.requests.lock().unwrap().is_empty());
    assert!(svc.started.lock().unwrap().is_empty());
    assert_eq!(svc.stops.load(Ordering::SeqCst), 0);
}

#[test]
fn test_nodes_down_connection_can_measure_an_allowed_manual_only_line() {
    let d = tmp("node-test-down");
    let (ctl, sink, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443?allowInsecure=1#Manual", false, None).unwrap();
    let source = ctl.state().sources[0].id.clone();
    ctl.set_source(&source, &json!({"allowInsecure": true, "auto": false})).unwrap();
    let api = NodeTestApi::new(|_| (200, r#"{"delay":47}"#.into()));
    api.attach(&ctl);
    ctl.lock().conn = "down".into();
    ctl.test_nodes(None).unwrap();
    wait_for("manual line completed while down", || {
        sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成")
    });
    let state = ctl.state();
    assert_eq!(state.nodes[0].ms, Some(47));
    assert_eq!(state.conn, "down");
    assert_eq!(api.requests.lock().unwrap().len(), 1);
    assert!(api.requests.lock().unwrap()[0].starts_with("GET /proxies/Manual/delay?"));
}

#[allow(non_snake_case)]
fn U() -> &'static str {
    ofvpn_core::test_fixtures::fx("[[fake:uuid]]")
}

fn links() -> String {
    fx("trojan://[[fake:shared]]@t.example.com:443?sni=t.example.com#东京 01\n\
         trojan://[[fake:shared]]@t2.example.com:443?allowInsecure=1#香港 02\n\
         hysteria2://[[fake:shared]]@hy.example.com:443?sni=hy.example.com#新加坡 03\n\
         wireguard://x@203.0.113.9:51820#WG")
    .to_owned()
}

#[allow(non_snake_case)]
fn YAML() -> &'static str {
    ofvpn_core::test_fixtures::fx(
        r#"
proxies:
  - { name: 首尔 01, type: tuic, server: 203.0.113.105, port: 443, uuid: [[fake:uuid]], password: p, skip-cert-verify: true }
  - { name: 洛杉矶 02, type: ss, server: 203.0.113.104, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: 伦敦 03, type: ssr, server: 203.0.113.108, port: 443, cipher: none, password: x }
rules:
  - MATCH,DIRECT
dns: { enable: true }
"#,
    )
}

#[test]
fn local_yaml_import_stays_inline_after_restart_and_both_refresh_modes() {
    let dir = tmp("subscription-local-file");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("local files must not fetch")));
    ctl.lock().settings.routing.cn_direct = false;
    let yaml = format!(
        "\u{feff}proxies:\r\n  - {{ name: Local, type: trojan, server: 192.0.2.1, port: 443, password: {} }}\r\n",
        "x".repeat(8)
    );
    assert_eq!(ctl.preview(&yaml, false).ok, 1);
    assert_eq!(ctl.import(&yaml, false, Some("My file".into())).unwrap().ok, 1);
    let id = ctl.state().sources[0].id.clone();
    ctl.set_source(&id, &json!({"auto":true})).unwrap();
    drop(ctl);

    let (mut reopened, _, _) = mk(&dir);
    reopened.set_sub_fetcher(Arc::new(|_, _| panic!("inline subscriptions are never fetched")));
    assert!(reopened.secrets.small.get(&key_url(&id)).unwrap().is_none());
    assert!(reopened.secrets.big.get(&key_body(&id)).unwrap().unwrap().expose() == yaml.trim());
    reopened.lock().settings.source_mut(&id).unwrap().updated_at = None;
    reopened.refresh_background();
    reopened.refresh(None).unwrap();
    let meta = reopened.lock().settings.source(&id).unwrap().clone();
    assert_eq!(meta.origin, "inline");
    assert_eq!(meta.name, "My file");
    assert!(meta.updated_at.is_none());
    assert_eq!(reopened.lock().parsed[&id][0].name, "Local");
    check_offline_config(&reopened, &dir);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn preview_and_import_third_party() {
    let d = tmp("import");
    let (ctl, sink, _) = mk(&d);
    let p = ctl.preview(&links(), false);
    assert_eq!(p.format, "分享链接");
    assert_eq!(p.ok, 3);
    assert_eq!(p.insecure, 1);
    assert_eq!(p.skipped, vec!["WireGuard"]);
    let p = ctl.preview(YAML(), false);
    assert_eq!(p.format, "Clash YAML");
    assert_eq!(p.skipped, vec!["SSR"]);
    assert_eq!(p.ignored, vec!["DNS", "分流规则"]);
    // own must be an https URL, and the error the UI sees is the Chinese sentence only
    let err = ctl.import(&links(), true, None).unwrap_err();
    assert_eq!(err.code, "OWN_NEEDS_URL");
    assert!(serde_json::to_value(&err).unwrap().get("detail").is_none());
    assert!(!err.msg.contains("http"));
    ctl.import(&links(), false, Some("朋友分享".into())).unwrap();
    ctl.import(YAML(), false, None).unwrap();
    let st = ctl.state();
    assert_eq!(st.sources.len(), 2);
    assert!(st.sources.iter().all(|s| !s.own && !s.auto && !s.allow_insecure && s.masked.is_none()));
    assert_eq!(st.sources[1].format, "Clash YAML");
    let ins: Vec<_> = st.nodes.iter().filter(|n| n.insecure).collect();
    assert_eq!(ins.len(), 2);
    assert!(ins.iter().all(|n| n.skipped));
    // CA-verified third-party hy2 is allowed (not skipped)
    assert!(!st.nodes.iter().find(|n| n.proto == "Hysteria2").unwrap().skipped);
    assert!(sink.states.load(Ordering::SeqCst) > 0);
    // insecure node cannot be selected until allowed
    let bad = ins[0].id.clone();
    let err = ctl.select_node(Some(bad.clone())).unwrap_err();
    assert_eq!(err.code, "LINE_INSECURE");
    assert!(!err.to_string().contains("insecure"));
    let sid = st.nodes.iter().find(|n| n.id == bad).unwrap().src.clone();
    ctl.set_source(&sid, &json!({"allowInsecure": true})).unwrap();
    ctl.select_node(Some(bad)).unwrap();
    // persisted, secrets not in settings.json
    let raw = std::fs::read_to_string(d.join("cfg/settings.json")).unwrap();
    assert!(!raw.contains(fx("[[fake:shared]]")) && !raw.contains("trojan://"));
    // reload from cache
    let (ctl2, _, _) = mk(&d);
    assert_eq!(ctl2.state().nodes.len(), st.nodes.len());
    ctl.remove_source(&sid).unwrap();
    assert_eq!(ctl.state().sources.len(), 1);
    let small = std::fs::read_to_string(d.join("big.json")).unwrap();
    assert!(!small.contains(&format!("source.{sid}.body")));
}

#[test]
fn own_source_policy_rejected_patch() {
    let d = tmp("own");
    let (ctl, _, _) = mk(&d);
    // simulate an own source from cache (no network): write body + meta directly
    let pk = ofvpn_core::test_fixtures::fx("[[fake:key-7-url]]");
    let body = format!(
        "vless://{fx_u}@cf.example.com:443?security=tls&type=ws&path=%2Fw&sni=cf.example.com#洛杉矶 WS\n\
         hysteria2://fakepw@203.0.113.2:443?pinPubSha256={pk}#东京 Hy2\n\
         hysteria2://fakepw@203.0.113.3:443#新加坡 nopin",
        fx_u = U()
    );
    ctl.secrets.big.set(&key_body(OWN), &Secret::new(body)).unwrap();
    ctl.secrets.small.set(&key_url(OWN), &Secret::new("https://sub.example.invalid/sub/FAKE_TOKEN")).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta { id: OWN.into(), name: "ofVPN 自建".into(), ..Default::default() });
    }
    ctl.load_cached();
    ctl.import(&links(), false, None).unwrap();
    let st = ctl.state();
    assert_eq!(st.sources[0].id, OWN, "own source first");
    assert_eq!(st.sources[0].masked.as_deref(), Some("https://sub.example.invalid/sub/••••••••"));
    let nopin = st.nodes.iter().find(|n| n.name == "新加坡 nopin").unwrap();
    assert!(nopin.skipped, "own hy2 without pin is skipped");
    assert!(ctl.set_source(OWN, &json!({"auto": false})).is_err());
    assert!(ctl.set_source(OWN, &json!({"allowInsecure": true})).is_err());
    assert_eq!(ctl.reveal_own().unwrap(), "https://sub.example.invalid/sub/FAKE_TOKEN");
}

#[test]
fn multiple_self_sources_are_distinct_and_reveal_is_self_only() {
    let d = tmp("multi-self-sources");
    let (ctl, _sink, _svc) = mk(&d);
    let (_, mut own_nodes) = subscription::parse_any(&links()).unwrap();
    own_nodes.nodes.iter_mut().for_each(|n| n.source = String::new());
    let (_, mut third_nodes) = subscription::parse_any(&links()).unwrap();
    third_nodes.nodes.iter_mut().for_each(|n| n.source = "t1".into());
    ctl.secrets.small.set(&key_url("sA"), &Secret::new("https://a.example/sub")).unwrap();
    ctl.secrets.small.set(&key_url("sB"), &Secret::new("https://b.example/sub")).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta {
            id: "t1".into(),
            name: "third".into(),
            kind: "third".into(),
            ..Default::default()
        });
        g.settings.upsert_source(SourceMeta {
            id: "sB".into(),
            name: "B".into(),
            kind: "self".into(),
            in_auto: true,
            ..Default::default()
        });
        g.settings.upsert_source(SourceMeta {
            id: "sA".into(),
            name: "A".into(),
            kind: "self".into(),
            in_auto: true,
            ..Default::default()
        });
        g.parsed.insert("sA".into(), own_nodes.nodes.clone());
        g.parsed.insert("sB".into(), own_nodes.nodes.clone());
        g.parsed.insert("t1".into(), third_nodes.nodes);
    }
    let st = ctl.state();
    let ids: Vec<&str> = st.sources.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["sB", "sA", "t1"], "self sources first, in insertion order");
    assert!(st.sources[0].own && st.sources[0].kind == "self");
    assert!(!st.sources[2].own && st.sources[2].kind == "third");
    assert!(st.nodes.iter().any(|n| n.src == "own"), "self nodes stay in the own group");
    assert!(st.nodes.iter().any(|n| n.src == "t1"));
    assert!(
        st.nodes.iter().any(|n| n.src == "own" && n.source_id == "sA"),
        "sA nodes retain distinct source_id for source filtering"
    );
    assert!(
        st.nodes.iter().any(|n| n.src == "own" && n.source_id == "sB"),
        "sB nodes retain distinct source_id for source filtering"
    );
    assert!(
        st.nodes.iter().any(|n| n.src == "t1" && n.source_id == "t1"),
        "third-party nodes retain source_id matching src"
    );
    assert_eq!(ctl.reveal_source("sA").unwrap(), "https://a.example/sub");
    assert_eq!(ctl.reveal_source("sB").unwrap(), "https://b.example/sub");
    assert_eq!(ctl.reveal_source("t1").unwrap_err().code, "NOT_SELF_SOURCE");
    assert!(ctl.set_source("sA", &json!({"auto": false})).is_err(), "self is always auto");
}

#[test]
fn group_pin_resume_and_cross_ip_confirmation_are_explicit() {
    let d = tmp("group-watchdog");
    let (ctl, _sink, _svc) = mk(&d);
    ctl.import(
        "trojan://dummy@198.51.100.9:443#A
trojan://dummy@198.51.100.10:443#B
trojan://dummy@198.51.100.9:8443#C",
        false,
        None,
    )
    .unwrap();
    ctl.set_settings(&json!({"routing": {"cnDirect": true, "rules": [], "groups": [
        {"id": "ai", "name": "AI 出口", "type": "fallback", "members": ["A", "B"], "manualMember": null}
    ]}}))
    .unwrap();
    ctl.select_group_member("ai", "B").unwrap();
    let st = ctl.state();
    assert_eq!(st.group_status[0].state, "manual");
    assert_eq!(st.group_status[0].current.as_deref(), Some("B"));
    assert_eq!(ctl.lock().settings.routing.groups[0].manual_member.as_deref(), Some("B"));
    ctl.resume_group_auto("ai").unwrap();
    let st = ctl.state();
    assert_eq!(st.group_status[0].state, "ok");
    assert_eq!(st.group_status[0].current.as_deref(), Some("A"));
    {
        let mut g = ctl.lock();
        g.group_pending.insert(
            "ai".into(),
            PendingGroupSwitch {
                from: "A".into(),
                to: "B".into(),
                from_ip: Some("203.0.113.1".into()),
                to_ip: Some("203.0.113.2".into()),
            },
        );
    }
    let st = ctl.state();
    assert_eq!(st.group_status[0].state, "pending");
    assert_eq!(st.group_status[0].pending_to.as_deref(), Some("B"));
    let reject_switch = NodeTestApi::new(|_| (503, "{}".into()));
    reject_switch.attach(&ctl);
    assert!(ctl.confirm_group_switch("ai", true).is_err());
    assert_eq!(ctl.state().group_status[0].pending_to.as_deref(), Some("B"));
    assert_eq!(ctl.state().group_status[0].current.as_deref(), Some("A"));
    let accept_switch = NodeTestApi::new(|_| (204, String::new()));
    accept_switch.attach(&ctl);
    ctl.confirm_group_switch("ai", true).unwrap();
    let st = ctl.state();
    assert_eq!(st.group_status[0].state, "ok");
    assert_eq!(st.group_status[0].current.as_deref(), Some("B"));
    // same server address counts as the same exit IP; different servers do not
    let (same_server, different) = {
        let g = ctl.lock();
        (Ctl::same_exit_ip(&g, "A", "C"), Ctl::same_exit_ip(&g, "A", "B"))
    };
    assert!(same_server, "same server address counts as the same exit IP");
    assert!(!different, "different servers need confirmation");
}

#[test]
fn probe_health_measures_three_targets_through_the_active_line() {
    let d = tmp("health-probe");
    let (ctl, _sink, _svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.4"}"#.into())
        } else {
            (200, r#"{"delay":123}"#.into())
        }
    });
    api.attach(&ctl);
    ctl.lock().active = Some("One".into());
    let h = ctl.probe_health().unwrap();
    assert_eq!(h.line, "One");
    assert_eq!(h.targets.len(), 3);
    assert!(h.targets.iter().all(|t| t.ms == Some(123)), "{:?}", h.targets);
    let reqs = api.requests.lock().unwrap();
    for needle in ["gstatic", "cloudflare", "github"] {
        assert!(reqs.iter().any(|r| r.contains(needle)), "{needle}");
    }
}

#[test]
fn connect_builds_service_valid_config() {
    let d = tmp("conn");
    let (ctl, sink, svc) = mk(&d);
    ctl.import(YAML(), false, None).unwrap();
    ctl.connect();
    for _ in 0..100 {
        if ctl.state().conn == "off" && !svc.started.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let started = svc.started.lock().unwrap();
    assert_eq!(started.len(), 1, "config passed the real service validation");
    let cfg = &started[0];
    // no own nodes → third-party secure nodes drive auto; insecure TUIC not generated
    let tags: Vec<&str> = cfg["outbounds"].as_array().unwrap().iter().filter_map(|o| o["tag"].as_str()).collect();
    assert!(tags.contains(&"洛杉矶 02") && !tags.contains(&"首尔 01"));
    // UI speed-test bypass rule is limited to this exe + CF ranges + 443
    let rule = cfg["route"]["rules"].as_array().unwrap().iter().find(|r| r.get("process_path").is_some()).unwrap();
    assert_eq!(rule["outbound"], "direct");
    assert_eq!(rule["port"], json!([443]));
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(svc.stops.load(Ordering::SeqCst), 1, "a failed first connect still stops the core");
    let toasts = sink.toasts.lock().unwrap();
    let fail = toasts.iter().find(|t| t.tone == "bad").expect("failure toast");
    assert_eq!(fail.title, ofvpn_core::user_error::msg("CORE_START_FAILED"));
    assert!(fail.description.is_none());
    for t in toasts.iter() {
        let blob = format!("{} {}", t.title, t.description.as_deref().unwrap_or(""));
        assert!(!blob.contains("fake service") && !blob.contains("skipped:") && !blob.contains("不会回落"), "{blob}");
    }
}

static CLIPBOARD_ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn clipboard_prompt_once_and_take() {
    let _clip_guard = CLIPBOARD_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let d = tmp("clip");
    let f = d.join("clip.txt");
    std::env::set_var("OFVPN_DEV_CLIPBOARD_FILE", &f);
    let (ctl, _, _) = mk(&d);
    std::fs::write(&f, "https://sub.other.example.invalid/api/v1/client/subscribe?token=FAKE").unwrap();
    let o = ctl.clipboard_check().unwrap();
    assert_eq!(o.kind, "url");
    assert_eq!(o.hint, "sub.other.example.invalid");
    assert!(ctl.clipboard_check().is_none(), "same content is offered only once");
    assert!(ctl.clipboard_take().unwrap().contains("token=FAKE"));
    std::fs::write(&f, "just some text").unwrap();
    assert!(ctl.clipboard_check().is_none());
    std::fs::write(&f, links()).unwrap();
    assert_eq!(ctl.clipboard_check().unwrap().kind, "links");
    std::fs::write(&f, "changed").unwrap();
    assert!(ctl.clipboard_take().is_none(), "take only returns the offered content");
    std::env::remove_var("OFVPN_DEV_CLIPBOARD_FILE");
}

#[test]
fn mask_and_settings_patch() {
    assert_eq!(mask_url("https://sub.example.invalid/sub/TOKEN?fmt=x"), "https://sub.example.invalid/sub/••••••••");
    assert_eq!(mask_url("https://h.example.invalid/?token=T"), "https://h.example.invalid/••••••••");
    let d = tmp("patch");
    let (ctl, _, _) = mk(&d);
    assert!(!ctl.state().settings["syncSub"].as_bool().unwrap());
    ctl.set_settings(&json!({"syncSub": true})).unwrap();
    assert!(ctl.state().settings["syncSub"].as_bool().unwrap());
    let err = ctl.save_upload_key(Some("short".into())).unwrap_err();
    assert_eq!(err.code, "UPLOAD_KEY_FORMAT");
    assert!(!err.msg.to_ascii_lowercase().contains("hex"));
    ctl.save_upload_key(Some("ab".repeat(32))).unwrap();
    assert!(ctl.state().has_upload_key);
}

/// Full client-side config (own source with every protocol + CF optimized IPs + ISP exit +
/// an opted-in third-party source with an allowed insecure node). Validated by the real
/// service check here; when OFVPN_DUMP_DIR is set the configs are written there so
/// scripts/check-config.sh can run `sing-box check` (pinned 1.14.4) on them.
#[test]
fn full_client_configs_validate() {
    let fixture = ofvpn_core::test_fixtures::all_protocols();
    let pk = ofvpn_core::test_fixtures::fx("[[fake:key-7-url]]");
    let cert = ofvpn_core::test_fixtures::fx("[[fake:cert-client]]")[..64].to_string();
    let own_body = format!(
        "{fixture}\nhysteria2://fakepw@203.0.113.5:443?sni=h2.example.com&pinSHA256={cert}#Hy2 certonly\n\
         hysteria2://fakepw@203.0.113.6:443?sni=h3.example.com&pinPubSha256={pk}&insecure=1#Hy2 pinned+insecure\n\
         hysteria2://fakepw@203.0.113.7:443?sni=h4.example.com&pinPubSha256={pk}&mport=20000-50000&hop_interval=30&upmbps=50&downmbps=200#Hy2 Hop+BW"
    );
    // P0-1: a table with every rule kind / action (国内直连 on), and the same in global mode
    let rules = json!([
        {"id": "r1", "kind": "domainSuffix", "value": "corp.example", "action": "direct", "note": "公司内网"},
        {"id": "r2", "kind": "domain", "value": "www.baidu.com", "action": "proxy"},
        {"id": "r3", "kind": "domainKeyword", "value": "adserver", "action": "reject"},
        {"id": "r4", "kind": "ipCidr", "value": "203.0.113.0/24", "action": "direct"},
        {"id": "r5", "kind": "ipCidr", "value": "2001:db8::/32", "action": "proxy"},
        {"id": "r6", "kind": "processName", "value": "Game.exe", "action": "direct"},
        {"id": "r7", "kind": "processPath", "value": "C:\\Program Files\\Tool\\tool.exe", "action": "proxy"},
        {"id": "r8", "kind": "domain", "value": "disabled.example", "action": "direct", "enabled": false}
    ]);
    // P0-2: one sample per takeover mode (plain = default TUN), plus the other DNS policy corner
    let variants = [
        ("plain", false, None, None),
        ("isp", true, None, None),
        ("chain-sub", false, None, None),
        ("rules", false, Some(json!({"cnDirect": true, "rules": rules.clone()})), None),
        ("global", true, Some(json!({"cnDirect": false, "rules": rules.clone()})), None),
        ("tun", false, None, Some(json!({"traffic": {"mode": "tun", "proxyPort": free_port()}}))),
        ("proxy", false, None, Some(json!({"traffic": {"mode": "proxy", "proxyPort": free_port()}}))),
        (
            "both",
            false,
            Some(json!({"cnDirect": true, "rules": rules})),
            Some(json!({"traffic": {"mode": "both", "proxyPort": free_port()}})),
        ),
        (
            "dns-alt",
            false,
            None,
            Some(json!({"dns": {"remote": "quad9", "cn": "dnspod", "fakeip": false, "hijack": false}})),
        ),
        (
            "dns-real-ip",
            false,
            Some(json!({"cnDirect": true, "rules": rules.clone()})),
            Some(json!({"dns": {"realIpDomains": ["www.baidu.com", "*.Hosts.Example.", "*.corp.example"]}})),
        ),
        (
            "split-dns-real-ip",
            false,
            Some(json!({"cnDirect": true, "rules": rules.clone()})),
            Some(json!({
                "traffic": {"splitTunnel": {
                    "interface": "Enterprise Tunnel", "cidrs": ["10.20.0.0/24"],
                    "dnsServer": "10.20.0.53", "dnsSuffixes": ["corp.example", "branch.example"]
                }},
                "dns": {"realIpDomains": ["www.baidu.com", "*.Hosts.Example.", "*.corp.example", "*.branch.example"]}
            })),
        ),
        (
            "split-tun",
            false,
            None,
            Some(json!({"traffic": {"splitTunnel": {
                "interface": "Corp Tunnel",
                "cidrs": ["10.72.1.10/24"],
                "dnsServer": "10.72.1.53",
                "dnsSuffixes": [".corp.local."]
            }}})),
        ),
        (
            "doh-hy2",
            false,
            None,
            Some(json!({"dns": {"remote": "https://dns.example/dns-query", "cn": "https://cn.example/dns-query"}})),
        ),
    ];
    for (variant, isp, routing, extra) in variants {
        let d = tmp(&format!("full-{variant}"));
        let (mut ctl, _, svc) = mk(&d);
        // plain: node names pinned through (fake) foreign DoH, except one that "fails" → bootstrap
        if variant == "plain" {
            ctl.set_pin_resolver(Arc::new(|h: &str| (!h.starts_with("hy")).then(|| "198.51.100.50".parse().unwrap())));
        }
        ctl.secrets.big.set(&key_body(OWN), &Secret::new(own_body.clone())).unwrap();
        ctl.secrets.small.set(&key_url(OWN), &Secret::new("https://sub.example.invalid/sub/FAKE")).unwrap();
        {
            let mut g = ctl.lock();
            g.settings.upsert_source(SourceMeta { id: OWN.into(), name: "ofVPN 自建".into(), ..Default::default() });
            g.settings.cf_ips = vec![
                CfIp { ip: "104.16.1.1".into(), ms: 30.0, mbps: None },
                CfIp { ip: "172.64.2.2".into(), ms: 35.0, mbps: None },
            ];
        }
        ctl.load_cached();
        ctl.import(&links(), false, Some("朋友分享".into())).unwrap();
        let sid = ctl.state().sources.iter().find(|s| !s.own).unwrap().id.clone();
        ctl.set_source(&sid, &json!({"auto": true, "allowInsecure": true})).unwrap();
        if isp {
            let cfg = IspSettings {
                enabled: true,
                protocol: "socks".into(),
                server: "203.0.113.10".into(),
                port: 1080,
                username: "demo".into(),
                ..Default::default()
            };
            ctl.save_isp(cfg, Some("fake-isp-pw".into())).unwrap();
        }
        if variant == "chain-sub" {
            let exit_tag = ctl
                .state()
                .nodes
                .iter()
                .find(|n| n.source_id == sid && !n.skipped)
                .expect("third-party usable exit node")
                .name
                .clone();
            let cfg = IspSettings {
                enabled: true,
                exit_kind: "node".into(),
                exit_node: Some(exit_tag),
                scope: "sources".into(),
                entry_sources: vec![OWN.into()],
                ..Default::default()
            };
            ctl.save_isp(cfg, None).unwrap();
        }
        if let Some(r) = &routing {
            ctl.set_settings(&json!({ "routing": r })).unwrap();
            let bad = json!({"routing": {"rules": [{"id": "x", "kind": "domainSuffix", "value": "dns.google", "action": "direct"}]}});
            assert!(ctl.set_settings(&bad).is_err(), "DoH resolver direct refused");
        }
        if let Some(x) = &extra {
            ctl.set_settings(x).unwrap();
        }
        if variant == "doh-hy2" {
            let hy2_key = ctl
                .state()
                .nodes
                .iter()
                .find_map(|n| n.hy2_bandwidth_key.clone())
                .expect("fixture has hy2 node with bandwidth key");
            ctl.set_settings(&json!({
                "hy2Bandwidth": { hy2_key: { "upMbps": 25, "downMbps": 120 } }
            }))
            .unwrap();
        }
        let st = ctl.state();
        if routing.is_some() {
            assert_eq!(st.settings["routing"]["rules"][5]["value"], "Game.exe", "stored as typed (exe case kept)");
        }
        assert!(st.nodes.iter().find(|n| n.name == "Hy2 certonly").unwrap().skipped, "pinSHA256-only skipped on 1.14");
        assert_eq!(st.settings["coreVersion"], ofvpn_core::PINNED_SING_BOX_VERSION);
        assert!(ctl.set_settings(&json!({"coreVersion": "1.15.0"})).is_err(), "core version is pinned");
        ctl.connect();
        for _ in 0..150 {
            if ctl.state().conn == "off" && !svc.started.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let started = svc.started.lock().unwrap();
        assert_eq!(started.len(), 1, "{variant}: config passed the real service validation");
        let cfg = &started[0];
        if variant == "split-tun" {
            let plan = ofvpn_service::fwplan::plan_for(cfg, &d.join("install/sing-box.exe"));
            assert!(plan.is_kill_switch());
            assert!(!ofvpn_service::fwplan::config_allows_lan(cfg));
            assert!(!plan.rules.iter().any(|rule| rule.permit && rule.name == "ofVPN permit LAN"));
            assert_eq!(cfg["inbounds"][0]["route_address"][0], "0.0.0.0/0");
            assert!(cfg["inbounds"][0]["route_address"].as_array().unwrap().contains(&json!("10.72.1.0/24")));
        }
        let s = cfg.to_string();
        assert!(!s.contains("certificate_sha256\""), "no 1.15-only field");
        assert!(s.contains("certificate_public_key_sha256"));
        let obs = cfg["outbounds"].as_array().unwrap();
        for t in ["vless", "vmess", "trojan", "shadowsocks", "tuic", "hysteria2"] {
            assert!(obs.iter().any(|o| o["type"] == t), "{variant}: {t} generated");
        }
        if variant == "doh-hy2" {
            let hy2 = obs.iter().find(|o| o["type"] == "hysteria2").unwrap();
            assert_eq!(hy2["up_mbps"], 25);
            assert_eq!(hy2["down_mbps"], 120);
            assert!(!s.contains("\"server_url\""), "sing-box 1.14.x 不支持 server_url");
            let srvs = cfg["dns"]["servers"].as_array().unwrap();
            let remote = srvs.iter().find(|d| d["tag"] == "dns-remote").unwrap();
            assert_eq!(remote["server"], "dns.example");
            assert_eq!(remote["path"], "/dns-query");
        }
        // insecure third-party node exists (allowed) but never in auto
        let auto = obs.iter().find(|o| o["tag"] == "auto").unwrap();
        assert!(!auto["outbounds"].as_array().unwrap().iter().any(|t| t == "香港 02"));
        // ISP exit (scope=own) or chain-sub (entry_sources=[own]): third-party node is excluded from entry pool
        let own_entry_only = isp || variant == "chain-sub";
        assert_eq!(obs.iter().any(|o| o["tag"] == "香港 02"), !own_entry_only, "{variant}");
        if variant == "chain-sub" {
            let chain_exit = obs.iter().find(|o| o["tag"] == "isp-exit").expect("chain-sub isp-exit outbound");
            assert_eq!(chain_exit["detour"], "proxy");
            assert_eq!(cfg["route"]["final"], "isp-exit");
        }
        let nodes: Vec<&Value> = obs.iter().filter(|o| o["server_port"].is_u64() && o["tag"] != "isp-exit").collect();
        let pinned: Vec<&&Value> = nodes.iter().filter(|o| o["server"] == "198.51.100.50").collect();
        if variant == "plain" {
            assert!(!pinned.is_empty(), "pinned nodes use the IP");
            for o in &pinned {
                assert!(o.get("domain_resolver").is_none());
                if o["tls"]["enabled"] == true {
                    assert!(
                        o["tls"]["server_name"].as_str().unwrap().parse::<std::net::IpAddr>().is_err(),
                        "SNI stays a name"
                    );
                }
            }
            // a name that could not be pinned is left out — never resolved by sing-box itself
            assert!(!nodes.iter().any(|o| o["server"].as_str().unwrap().starts_with("hy")), "unpinned node skipped");
            assert!(!s.contains("dns-bootstrap"), "no bootstrap resolver at all");
        } else {
            assert!(pinned.is_empty(), "default test resolver pins to another IP");
        }
        for o in &nodes {
            assert!(
                o["server"].as_str().unwrap().parse::<std::net::IpAddr>().is_ok(),
                "{variant}: every node server is an IP"
            );
            assert!(o.get("domain_resolver").is_none());
        }
        let final_out = if isp || variant == "chain-sub" { "isp-exit" } else { "proxy" };
        assert_eq!(cfg["route"]["final"], final_out, "{variant}: final never direct");
        let rr = cfg["route"]["rules"].as_array().unwrap();
        let cn = json!({ "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" });
        let real_ip = matches!(variant, "dns-real-ip" | "split-dns-real-ip");
        assert_eq!(rr.contains(&cn), variant != "global" && !real_ip, "{variant}: 国内直连 switch");
        if real_ip {
            assert!(rr.contains(&json!({ "rule_set": ["geosite-cn"], "outbound": "direct" })));
            // With opaque encrypted applications, keep the tunnel as the fallback rather
            // than treating a returned Chinese IP as equivalent to a Chinese domain.
            assert!(rr
                .iter()
                .all(|r| r["rule_set"].as_array().is_none_or(|sets| sets.iter().all(|s| s != "geoip-cn"))));
        }
        if routing.is_some() {
            assert!(rr.contains(&json!({ "process_name": ["Game.exe"], "outbound": "direct" })));
            assert!(rr.contains(&json!({ "domain": ["www.baidu.com"], "outbound": final_out })));
            assert!(
                rr.contains(&json!({ "process_path": ["C:\\Program Files\\Tool\\tool.exe"], "outbound": final_out }))
            );
            assert!(!s.contains("disabled.example"));
        }
        let types: Vec<&str> =
            cfg["inbounds"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap()).collect();
        let want: &[&str] = match variant {
            "proxy" => &["mixed"],
            "both" => &["tun", "mixed"],
            _ => &["tun"],
        };
        assert_eq!(types, want, "{variant}");
        if let Some(m) = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "mixed") {
            assert_eq!(m["listen"], "127.0.0.1");
        }
        if variant == "dns-alt" {
            assert!(!s.contains("dns-fakeip") && s.contains("9.9.9.9") && s.contains("1.12.12.12"));
            assert_eq!(rr[1], json!({"protocol": "dns", "outbound": "proxy"}));
        } else {
            assert_eq!(rr[1], json!({"protocol": "dns", "action": "hijack-dns"}), "{variant}: hijack on by default");
        }
        if variant == "dns-real-ip" {
            let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
            // The private/PTR protections and explicit user order stand, including when
            // a proxy matcher overlaps the wildcard exception or a built-in CN rule.
            assert_eq!(dns_rules[0]["rcode"], "NXDOMAIN");
            assert_eq!(dns_rules[1]["query_type"], json!(["PTR"]));
            assert_eq!(dns_rules[2], json!({"domain_suffix":["corp.example"], "server":"dns-cn"}));
            assert_eq!(
                dns_rules[3],
                json!({
                    "type":"logical", "mode":"and", "action":"route", "server":"dns-remote",
                    "rules":[{"domain":["www.baidu.com"]},{
                        "domain":["www.baidu.com"], "domain_suffix":[".corp.example", ".hosts.example"], "query_type":["A","AAAA"]
                    }]
                })
            );
            assert_eq!(dns_rules[4]["server"], "dns-fakeip");
            assert!(dns_rules.iter().any(|r| r["domain_keyword"] == json!(["adserver"]) && r["rcode"] == "NXDOMAIN"));
            let fallback = &dns_rules[dns_rules.len() - 2];
            assert_eq!(fallback["server"], "dns-remote");
            assert_eq!(fallback["domain_suffix"], json!([".corp.example", ".hosts.example"]));
            assert_eq!(dns_rules.last().unwrap()["server"], "dns-fakeip");
            assert_eq!(
                cfg["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == "dns-remote").unwrap()["detour"],
                "proxy"
            );
        }
        if variant == "split-dns-real-ip" {
            let dns = &cfg["dns"];
            let dns_rules = dns["rules"].as_array().unwrap();
            let namespace = json!({"domain_suffix": ["corp.example", "branch.example"]});
            assert_eq!(dns_rules[0]["query_type"], json!(["PTR"]));
            assert_eq!(
                dns_rules[1],
                json!({
                    "type":"logical","mode":"and",
                    "rules":[namespace, {"domain_suffix":["corp.example"]}],
                    "action":"route","server":"dns-local-split",
                })
            );
            assert_eq!(
                dns_rules[3],
                json!({
                    "type":"logical","mode":"and",
                    "rules":[namespace, {"domain_keyword":["adserver"]}],
                    "action":"predefined","rcode":"NXDOMAIN",
                })
            );
            assert_eq!(
                dns_rules[4],
                json!({"domain_suffix":["corp.example","branch.example"],"action":"route","server":"dns-local-split"})
            );
            assert_eq!(dns_rules[dns_rules.len() - 2]["server"], "dns-remote");
            assert_eq!(dns_rules.last().unwrap()["server"], "dns-fakeip");
        }
        if let Ok(dir) = std::env::var("OFVPN_DUMP_DIR") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(format!("{dir}/client-{variant}.json"), serde_json::to_vec_pretty(cfg).unwrap()).unwrap();
        }
    }
}

#[test]
fn service_probe_status() {
    let d = tmp("probe");
    let (ctl, _, _) = mk(&d);
    assert_eq!(ctl.state().service, "unknown");
    ctl.probe_service();
    assert_eq!(ctl.state().service, "ok", "fake service answers Ping");
}

/// Kill switch health while connected: the service must report it armed; a crashed service or
/// `wanted && !protected` shows 断网保护已失效 (state flag + toast), recovery clears it.
#[test]
fn protection_lost_is_reported() {
    struct StatusSvc(Mutex<Option<CoreStatus>>);
    impl CoreBackend for StatusSvc {
        fn call(&self, req: &Request) -> Result<Response, String> {
            let st = self.0.lock().unwrap().clone().ok_or("pipe gone")?;
            Ok(match req {
                Request::Ping => Response::Pong { service_version: "test".into() },
                _ => Response::Status(st),
            })
        }
        fn install(&self) -> Result<(), String> {
            Err("no".into())
        }
    }
    let d = tmp("protlost");
    let sink = Arc::new(Sink::default());
    let svc = Arc::new(StatusSvc(Mutex::new(Some(CoreStatus {
        wanted: true,
        protected: true,
        running: true,
        ..Default::default()
    }))));
    let ctl = Ctl::new(
        Paths {
            config_dir: d.join("cfg"),
            install_dir: d.join("install"),
            app_exe: d.join("install").join("ofvpn.exe"),
        },
        Secrets {
            small: Box::new(FileStore::new(d.join("small.json"))),
            big: Box::new(FileStore::new(d.join("big.json"))),
        },
        svc.clone(),
        sink.clone(),
    );
    // not connected: never "lost"
    *svc.0.lock().unwrap() = None;
    ctl.probe_service();
    assert!(!ctl.state().protection_lost);
    ctl.lock().conn = "on".into();
    *svc.0.lock().unwrap() = Some(CoreStatus { wanted: true, protected: true, running: true, ..Default::default() });
    ctl.probe_service();
    assert!(!ctl.state().protection_lost);
    // filters not armed although connected
    *svc.0.lock().unwrap() = Some(CoreStatus { wanted: true, protected: false, ..Default::default() });
    ctl.probe_service();
    assert!(ctl.state().protection_lost);
    // service process gone
    *svc.0.lock().unwrap() = None;
    ctl.probe_service();
    assert!(ctl.state().protection_lost && ctl.state().service == "missing");
    // restarted service re-armed
    *svc.0.lock().unwrap() = Some(CoreStatus { wanted: true, protected: true, ..Default::default() });
    ctl.probe_service();
    assert!(!ctl.state().protection_lost);
    let titles: Vec<String> = sink.toasts.lock().unwrap().iter().map(|t| t.title.clone()).collect();
    assert_eq!(titles, vec!["断网保护已失效".to_string(), "断网保护已恢复".to_string()], "one toast per transition");
    let _ = std::fs::remove_dir_all(&d);
}

/// Round 2 item 3: with the fallback set to "never", if no node name can be pinned through
/// foreign DoH, connecting is refused with a clear message — no silent CN / plain DNS fallback.
#[test]
fn unpinnable_nodes_refuse_to_connect() {
    let d = tmp("nopin");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.set_pin_resolver(Arc::new(|_: &str| None));
    ctl.import(&links(), false, Some("t".into())).unwrap();
    ctl.set_settings(&json!({"nodeDnsFallback": "never"})).unwrap();
    let sid = ctl.state().sources[0].id.clone();
    ctl.set_source(&sid, &json!({"auto": true})).unwrap();
    ctl.connect();
    for _ in 0..150 {
        if ctl.state().conn == "off" && !sink.toasts.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(svc.started.lock().unwrap().is_empty(), "nothing handed to the service");
    let t = sink.toasts.lock().unwrap();
    assert!(t.iter().any(|x| x.title == nodepin::ALL_UNRESOLVED), "{t:?}");
    assert_eq!(ofvpn_core::user_error::classify_core(nodepin::ALL_UNRESOLVED).code, "NODE_DNS_FAILED");
}

/// The "ask" default: a total foreign-DoH loss offers a one-time consent instead of refusing.
/// Declining keeps the refusal; allowing (remembered) resolves the node names through the
/// disclosed fallback, connects, and stores the choice so the dialog never repeats.
#[test]
fn dns_fallback_consent_flow() {
    let d = tmp("dnsfall");
    let sink = Arc::new(Sink::default());
    let svc = Arc::new(RunningSvc {
        rules: d.join("install").join("rules"),
        started: Mutex::new(vec![]),
        bound: Mutex::new(vec![]),
        status: Mutex::new(CoreStatus::default()),
        install: Mutex::new(Ok(())),
        installs: AtomicUsize::new(0),
    });
    let mut ctl = Ctl::new(
        Paths {
            config_dir: d.join("cfg"),
            install_dir: d.join("install"),
            app_exe: d.join("install").join("ofvpn.exe"),
        },
        Secrets {
            small: Box::new(FileStore::new(d.join("small.json"))),
            big: Box::new(FileStore::new(d.join("big.json"))),
        },
        svc.clone(),
        sink.clone(),
    );
    // foreign DoH "fails" until the test flips the switch; the domestic run then succeeds
    let domestic_phase = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let phase = domestic_phase.clone();
    ctl.set_pin_resolver(Arc::new(move |_: &str| {
        phase.load(std::sync::atomic::Ordering::SeqCst).then(|| "198.51.100.50".parse().unwrap())
    }));
    ctl.import(&links(), false, Some("t".into())).unwrap();
    let sid = ctl.state().sources[0].id.clone();
    ctl.set_source(&sid, &json!({"auto": true})).unwrap();

    // decline: offer appears, answering false refuses the connect, policy stays "ask"
    ctl.connect();
    wait_for("consent offer", || ctl.state().dns_fallback_offer.is_some());
    assert!(svc.started.lock().unwrap().is_empty());
    ctl.answer_dns_fallback(false, false);
    wait_for("refused after decline", || {
        ctl.state().conn == "off"
            && ctl.state().dns_fallback_offer.is_none()
            && sink.toasts.lock().unwrap().iter().any(|x| x.title == nodepin::ALL_UNRESOLVED)
    });
    assert_eq!(ctl.state().settings["nodeDnsFallback"], json!("ask"));

    // allow + remember: the fallback resolves, the connect goes through, choice is stored
    ctl.connect();
    wait_for("consent offer again", || ctl.state().dns_fallback_offer.is_some());
    // flip only now: the shared injected resolver stands in for the domestic run that happens
    // after consent — flipping earlier would let the foreign run succeed and skip the offer
    domestic_phase.store(true, std::sync::atomic::Ordering::SeqCst);
    ctl.answer_dns_fallback(true, true);
    wait_for("connected via fallback", || ctl.state().conn == "on");
    assert!(!svc.started.lock().unwrap().is_empty(), "config handed to the service");
    assert_eq!(ctl.state().settings["nodeDnsFallback"], json!("allow"));
    assert!(sink.toasts.lock().unwrap().iter().any(|x| x.title == "节点地址经国内加密 DNS 解析"));
    let _ = std::fs::remove_dir_all(&d);
}

// ── P0-2: takeover modes, system proxy, service repair ──

/// Fake service that "runs" the core: real validation, then a fake clash API on the configured
/// loopback address so the controller reaches "on".
struct RunningSvc {
    rules: PathBuf,
    started: Mutex<Vec<Value>>,
    /// `bound_cages` of every `Start` the client sent, in order.
    bound: Mutex<Vec<Vec<String>>>,
    status: Mutex<CoreStatus>,
    install: Mutex<Result<(), String>>,
    installs: AtomicUsize,
}
impl RunningSvc {
    fn new(dir: &std::path::Path) -> Self {
        Self {
            rules: dir.join("install/rules"),
            started: Mutex::default(),
            bound: Mutex::default(),
            status: Mutex::default(),
            install: Mutex::new(Ok(())),
            installs: AtomicUsize::new(0),
        }
    }
}
impl CoreBackend for RunningSvc {
    fn is_ready(&self, _: &ClashClient) -> bool {
        self.status.lock().unwrap().running
    }
    fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn call(&self, req: &Request) -> Result<Response, String> {
        Ok(match req {
            Request::Ping => Response::Pong { service_version: "test".into() },
            Request::Start { config, allow_lan, bound_cages, .. } => {
                ofvpn_service::supervisor::validate_config(config, &self.rules, *allow_lan)?;
                self.started.lock().unwrap().push(config.clone());
                self.bound.lock().unwrap().push(bound_cages.clone());
                let st = CoreStatus { running: true, wanted: true, ..Default::default() };
                *self.status.lock().unwrap() = st.clone();
                Response::Status(st)
            }
            Request::Stop => {
                *self.status.lock().unwrap() = CoreStatus::default();
                Response::Status(CoreStatus::default())
            }
            _ => Response::Status(self.status.lock().unwrap().clone()),
        })
    }
    fn install(&self) -> Result<(), String> {
        self.installs.fetch_add(1, Ordering::SeqCst);
        self.install.lock().unwrap().clone()
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_for(what: &str, f: impl Fn() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timeout: {what}");
}

#[test]
fn compatible_background_reload_waits_for_connections_but_revocation_and_apply_now_do_not() {
    type BeforeStartError = Box<dyn FnOnce() + Send>;
    struct ActiveCore {
        service: RunningSvc,
        active: AtomicUsize,
        next_start_error: Mutex<Option<BeforeStartError>>,
    }
    impl CoreBackend for ActiveCore {
        fn call(&self, req: &Request) -> Result<Response, String> {
            if matches!(req, Request::Start { .. }) {
                if let Some(on_error) = self.next_start_error.lock().unwrap().take() {
                    on_error();
                    return Ok(Response::Error { message: "transient restart failure".into() });
                }
            }
            let mut response = self.service.call(req)?;
            if let Response::Status(status) = &mut response {
                status.protected = status.running;
            }
            Ok(response)
        }
        fn has_active_connections(&self, _: &ClashClient) -> Result<bool, String> {
            match self.active.load(Ordering::SeqCst) {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err("connection status unavailable".into()),
            }
        }
        fn is_ready(&self, clash: &ClashClient) -> bool {
            self.service.is_ready(clash)
        }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn install(&self) -> Result<(), String> {
            Ok(())
        }
    }

    let d = tmp("idle-reload");
    let (mut ctl, _, _) = mk(&d);
    let service = Arc::new(ActiveCore {
        service: RunningSvc::new(&d),
        active: AtomicUsize::new(1),
        next_start_error: Mutex::default(),
    });
    ctl.backend = service.clone();
    ctl.set_tun_conflict_probe(|| None);
    ctl.set_ipv6_probe(|| false);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    wait_for("initial tunnel", || ctl.lock().conn == "on");

    let append_node = |tag: &str| {
        let mut g = ctl.lock();
        let nodes = g.parsed.values_mut().next().unwrap();
        let mut node = nodes[0].clone();
        node.name = tag.to_owned();
        nodes.push(node);
    };
    let run_background = || {
        ctl.sources_changed(Reload::WhenIdle);
        wait_for("reload worker completed", || !ctl.lock().reapply_worker);
    };
    let starts = || service.service.started.lock().unwrap().len();

    append_node("Two");
    run_background();
    assert!(ctl.state().pending_reload);
    assert_eq!(starts(), 1, "an open but idle connection still prevents a restart");
    append_node("Three");
    run_background();
    assert_eq!(starts(), 1, "another background update supersedes the pending update");
    service.active.store(0, Ordering::SeqCst);
    let (epoch, clash) = {
        let g = ctl.lock();
        (g.gen, g.clash.clone().unwrap())
    };
    ctl.resume_deferred_reload(epoch, &clash);
    wait_for("queued reload applied on idle", || !ctl.lock().reapply_worker);
    assert!(!ctl.state().pending_reload);
    assert_eq!(starts(), 2);
    {
        let configs = service.service.started.lock().unwrap();
        let outbounds = configs[1]["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["tag"] == "Three"));
    }

    service.active.store(2, Ordering::SeqCst);
    append_node("Four");
    run_background();
    assert!(ctl.state().pending_reload, "an unavailable snapshot is not idle");
    *service.next_start_error.lock().unwrap() = Some(Box::new(|| {}));
    assert_eq!(ctl.apply_pending_reload().unwrap_err().code, "SETTINGS_KEPT_PREVIOUS");
    assert!(ctl.state().pending_reload, "live previous core can retry the same pending change");
    assert_eq!(starts(), 2);
    ctl.apply_pending_reload().unwrap();
    assert!(!ctl.state().pending_reload);
    assert_eq!(starts(), 3, "explicit apply may interrupt current traffic");

    service.active.store(1, Ordering::SeqCst);
    append_node("Temporary");
    run_background();
    assert!(ctl.state().pending_reload);
    ctl.lock().parsed.values_mut().next().unwrap().pop();
    run_background();
    assert!(!ctl.state().pending_reload, "returning to the applied config clears the pending flag");
    assert_eq!(starts(), 3);

    ctl.lock().parsed.values_mut().next().unwrap()[0].server = "198.51.100.99".into();
    run_background();
    assert!(!ctl.state().pending_reload);
    assert_eq!(starts(), 4, "replacing an old endpoint is not a compatible addition");

    append_node("Five");
    run_background();
    assert!(ctl.state().pending_reload);
    let inner = Arc::downgrade(&ctl.inner);
    *service.next_start_error.lock().unwrap() = Some(Box::new(move || {
        // Race an in-flight config change not serialized by data_ops (wan CF measurement,
        // pin cache refresh, or manual fallback group state).
        inner.upgrade().unwrap().lock().unwrap().settings.cf_ips.push(CfIp {
            ip: "104.16.0.8".into(),
            ms: 20.0,
            mbps: None,
        });
    }));
    assert_eq!(ctl.apply_pending_reload().unwrap_err().code, "SETTINGS_KEPT_PREVIOUS");
    assert!(!ctl.state().pending_reload, "retry must not advertise a superseded pending change");
    ctl.disconnect();
}

#[test]
fn preserve_connections_is_opt_in_and_survives_partial_patches() {
    let d = tmp("preserve-connections");
    let (ctl, _, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let primary_interrupts = || {
        let built = ctl.build_config("127.0.0.1:8912").unwrap();
        built.config["outbounds"][built.primary_selector]["interrupt_exist_connections"].as_bool().unwrap()
    };
    assert!(primary_interrupts());
    ctl.set_settings(&json!({"traffic": {"preserveConnections": true}})).unwrap();
    ctl.set_settings(&json!({"traffic": {"ipv6": false}})).unwrap();
    assert!(!primary_interrupts());
    ctl.save_profile("Keep sessions", None).unwrap();
    let id = ctl.state().profiles[0].id.clone();
    ctl.set_settings(&json!({"traffic": {"preserveConnections": false}})).unwrap();
    assert!(primary_interrupts());
    ctl.apply_profile(&id).unwrap();
    assert!(!primary_interrupts());
}

#[test]
fn reapply_reuses_the_running_tun_until_its_protection_or_config_changes() {
    let d = tmp("reuse-running-tun");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.save_profile("TUN", None).unwrap();
    let profile = ctl.lock().settings.profiles[0].id.clone();
    ctl.connect();
    wait_for("TUN is running", || ctl.lock().conn == "on");
    svc.status.lock().unwrap().protected = true;
    let (epoch, listen, clash) = {
        let g = ctl.lock();
        (g.gen, g.settings.last_listen.clone().unwrap(), g.clash.clone().unwrap())
    };
    for _ in 0..2 {
        ctl.apply_profile(&profile).unwrap();
        let g = ctl.lock();
        assert_eq!(g.gen, epoch);
        assert_eq!(g.settings.last_listen.as_ref(), Some(&listen));
        assert!(Arc::ptr_eq(g.clash.as_ref().unwrap(), &clash));
        assert_eq!(svc.started.lock().unwrap().len(), 1);
    }
    svc.status.lock().unwrap().protected = false;
    ctl.apply_profile(&profile).unwrap();
    assert_eq!(svc.started.lock().unwrap().len(), 2, "missing WFP protection requires a new Start");
    assert_eq!(ctl.lock().gen, epoch + 1);

    svc.status.lock().unwrap().protected = true;
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();
    wait_for("changed config was applied", || !ctl.lock().reapply_worker);
    assert_eq!(ctl.lock().gen, epoch + 2);
    let starts = svc.started.lock().unwrap();
    assert_eq!(starts.len(), 3);
    assert_eq!(starts[2]["experimental"]["cache_file"]["store_fakeip"], false);
    drop(starts);
    ctl.disconnect();
}

#[test]
fn start_retries_fresh_readiness_errors_once_and_leaves_rollback_alone() {
    use std::collections::VecDeque;
    use std::net::TcpListener;

    struct Scripted {
        service: RunningSvc,
        errors: Mutex<VecDeque<String>>,
        attempts: Mutex<Vec<String>>,
        occupied: Mutex<Option<TcpListener>>,
    }
    impl CoreBackend for Scripted {
        fn is_ready(&self, clash: &ClashClient) -> bool {
            self.service.is_ready(clash)
        }
        fn select_primary_if_needed(&self, clash: &ClashClient, target: &str) -> Result<bool, String> {
            self.service.select_primary_if_needed(clash, target)
        }
        fn install(&self) -> Result<(), String> {
            self.service.install()
        }
        fn call(&self, req: &Request) -> Result<Response, String> {
            if let Request::Start { config, .. } = req {
                let addr = config["experimental"]["clash_api"]["external_controller"].as_str().unwrap();
                self.attempts.lock().unwrap().push(addr.to_owned());
                if let Some(message) = self.errors.lock().unwrap().pop_front() {
                    if message.starts_with(ipc::STARTUP_NOT_READY) {
                        *self.occupied.lock().unwrap() = Some(TcpListener::bind(addr).unwrap());
                    }
                    return Ok(Response::Error { message });
                }
            }
            self.service.call(req)
        }
    }
    let fresh_error = format!("{} local controller timed out", ipc::STARTUP_NOT_READY);
    let d = tmp("retry-fresh-not-ready");
    let (mut ctl, sink, _) = mk(&d);
    ctl.set_tun_conflict_probe(|| None);
    let svc = Arc::new(Scripted {
        service: RunningSvc::new(&d),
        errors: Mutex::new(VecDeque::from([fresh_error.clone()])),
        attempts: Mutex::default(),
        occupied: Mutex::default(),
    });
    ctl.backend = svc.clone();
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    wait_for("second port started", || ctl.lock().conn == "on");
    let (epoch, listen) = {
        let g = ctl.lock();
        (g.gen, g.settings.last_listen.clone().unwrap())
    };
    {
        let attempts = svc.attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_ne!(attempts[0], attempts[1]);
        assert_eq!(attempts[1], listen);
    }

    let rollback = format!("reload failed ({fresh_error}); previous configuration restored");
    svc.service.status.lock().unwrap().protected = true;
    svc.errors.lock().unwrap().push_back(rollback);
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();
    wait_for("rollback response handled", || !ctl.lock().reapply_worker);
    assert_eq!(svc.attempts.lock().unwrap().len(), 3, "a nested readiness error is final after rollback");
    assert_eq!(ctl.lock().gen, epoch);
    assert_eq!(ctl.lock().settings.last_listen.as_ref(), Some(&listen));
    assert!(svc.service.status.lock().unwrap().running);
    assert_eq!(ctl.state().conn, "on");
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("SETTINGS_KEPT_PREVIOUS")));

    ctl.set_settings(&json!({"dns": {"fakeip": true}})).unwrap();
    wait_for("restored config recognized", || !ctl.lock().reapply_worker);
    assert_eq!(svc.attempts.lock().unwrap().len(), 3);

    svc.service.status.lock().unwrap().running = false;
    svc.errors.lock().unwrap().push_back("reload failed; previous configuration unavailable".into());
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();
    wait_for("failed recovery reached the UI", || !ctl.lock().reapply_worker);
    assert_eq!(ctl.state().conn, "down");
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("SETTINGS_NOT_APPLIED")));
    ctl.disconnect();

    svc.errors.lock().unwrap().extend([fresh_error.clone(), fresh_error]);
    ctl.connect();
    wait_for("second readiness failure ended the attempt", || ctl.lock().conn == "off");
    assert_eq!(svc.attempts.lock().unwrap().len(), 6, "at most one retry");
}

#[test]
fn takeover_modes_drive_the_system_proxy() {
    use crate::sysproxy::{MemoryBackend, ProxyState, SysProxy, AUTO_DETECT, DIRECT};
    let d = tmp("takeover");
    let sink = Arc::new(Sink::default());
    let svc = Arc::new(RunningSvc {
        rules: d.join("install").join("rules"),
        started: Mutex::new(vec![]),
        bound: Mutex::new(vec![]),
        status: Mutex::new(CoreStatus::default()),
        install: Mutex::new(Ok(())),
        installs: AtomicUsize::new(0),
    });
    let mut ctl = Ctl::new(
        Paths {
            config_dir: d.join("cfg"),
            install_dir: d.join("install"),
            app_exe: d.join("install").join("ofvpn.exe"),
        },
        Secrets {
            small: Box::new(FileStore::new(d.join("small.json"))),
            big: Box::new(FileStore::new(d.join("big.json"))),
        },
        svc.clone(),
        sink.clone(),
    );
    let users = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
    let sys = Arc::new(MemoryBackend(Mutex::new(users.clone())));
    ctl.set_sysproxy(SysProxy::new(Box::new(sys.clone()), d.join("cfg").join("sysproxy-backup.json")));
    ctl.import(YAML(), false, None).unwrap();
    let inbounds = |c: &Value| {
        c["inbounds"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    let last = || svc.started.lock().unwrap().last().cloned().unwrap();

    // default TUN: no system proxy touched
    ctl.connect();
    wait_for("tun on", || ctl.state().conn == "on");
    assert_eq!(inbounds(&last()), ["tun"]);
    assert_eq!(ctl.state().applied_mode.as_deref(), Some("tun"));
    assert_eq!(sys.read().unwrap(), users);
    // TUN without the kill switch armed → protection lost
    ctl.probe_service();
    assert!(ctl.state().protection_lost);
    ctl.disconnect();

    // 仅系统代理
    let port = free_port();
    ctl.set_settings(&json!({"traffic": {"mode": "proxy", "proxyPort": port}})).unwrap();
    ctl.connect();
    wait_for("proxy on", || ctl.state().conn == "on");
    let c = last();
    assert_eq!(inbounds(&c), ["mixed"]);
    assert_eq!(c["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(c["inbounds"][0]["listen_port"], port);
    assert_eq!(sys.read().unwrap(), ProxyState::ours(port), "system proxy → loopback listener");
    let st = ctl.state();
    assert_eq!(st.applied_mode.as_deref(), Some("proxy"));
    // no kill switch by design → never reported as lost
    ctl.probe_service();
    assert!(!ctl.state().protection_lost);
    // drift guard: another program takes the system proxy → banner + toast, 恢复 re-applies
    sys.write(&ProxyState { flags: DIRECT, ..Default::default() }).unwrap();
    ctl.probe_service();
    assert!(ctl.state().proxy_drift);
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == "系统代理被其他程序改掉了"));
    ctl.reassert_system_proxy().unwrap();
    assert!(!ctl.state().proxy_drift);
    assert_eq!(sys.read().unwrap(), ProxyState::ours(port));

    // switch to TUN while connected: the user's own settings come back
    ctl.set_settings(&json!({"traffic": {"mode": "tun", "proxyPort": port}})).unwrap();
    wait_for("tun reapplied", || ctl.state().applied_mode.as_deref() == Some("tun"));
    assert_eq!(inbounds(&last()), ["tun"]);
    assert_eq!(sys.read().unwrap(), users);
    // both: TUN + proxy; disconnect restores
    ctl.set_settings(&json!({"traffic": {"mode": "both", "proxyPort": port}})).unwrap();
    wait_for("both reapplied", || ctl.state().applied_mode.as_deref() == Some("both"));
    assert_eq!(inbounds(&last()), ["tun", "mixed"]);
    assert_eq!(sys.read().unwrap(), ProxyState::ours(port));
    ctl.disconnect();
    assert_eq!(sys.read().unwrap(), users, "explicit disconnect restores the user's proxy settings");
    assert!(ctl.state().applied_mode.is_none());

    // port already taken by someone else → refused before anything starts
    let hold = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = hold.local_addr().unwrap().port();
    ctl.set_settings(&json!({"traffic": {"mode": "proxy", "proxyPort": busy}})).unwrap();
    let n = svc.started.lock().unwrap().len();
    ctl.connect();
    wait_for("refused", || ctl.state().conn == "off" && sink.toasts.lock().unwrap().iter().any(|t| t.tone == "bad"));
    assert_eq!(svc.started.lock().unwrap().len(), n);
    let t = sink.toasts.lock().unwrap();
    assert_eq!(
        t.iter().rev().find(|t| t.tone == "bad").unwrap().title,
        ofvpn_core::user_error::msg("PROXY_PORT_IN_USE")
    );
    assert_eq!(sys.read().unwrap(), users);
    drop(hold);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn dns_policy_reaches_the_config() {
    let d = tmp("dnspolicy");
    let (ctl, _, svc) = mk(&d);
    ctl.import(YAML(), false, None).unwrap();
    ctl.set_settings(&json!({"dns": {"remote": "quad9", "cn": "dnspod", "fakeip": false, "hijack": false}})).unwrap();
    ctl.connect();
    wait_for("started", || !svc.started.lock().unwrap().is_empty());
    let c = svc.started.lock().unwrap()[0].clone();
    let server = |tag: &str| c["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == tag).cloned();
    assert_eq!(server("dns-remote").unwrap()["server"], "9.9.9.9");
    assert_eq!(server("dns-cn").unwrap()["server"], "1.12.12.12");
    assert!(server("dns-fakeip").is_none());
    assert_eq!(
        c["route"]["rules"][1],
        json!({"protocol": "dns", "outbound": "proxy"}),
        "hijack off: into the tunnel, never direct"
    );
    assert!(ofvpn_core::killswitch::audit(&c).is_empty());
    // leaking / free-form choices can't even be saved
    assert!(ctl
        .set_settings(&json!({"dns": {"remote": "alidns", "cn": "alidns", "fakeip": true, "hijack": true}}))
        .is_err());
    assert!(ctl
        .set_settings(&json!({"dns": {"remote": "8.8.4.4", "cn": "alidns", "fakeip": true, "hijack": true}}))
        .is_err());
}

#[test]
fn repair_service_reports_uac_denied_and_failure() {
    let d = tmp("repair");
    let sink = Arc::new(Sink::default());
    let svc = Arc::new(RunningSvc {
        rules: d.join("install").join("rules"),
        started: Mutex::new(vec![]),
        bound: Mutex::new(vec![]),
        status: Mutex::new(CoreStatus::default()),
        install: Mutex::new(Err("需要管理员授权才能安装或修复 ofVPN 核心服务（UAC 被拒绝）".into())),
        installs: AtomicUsize::new(0),
    });
    let ctl = Ctl::new(
        Paths {
            config_dir: d.join("cfg"),
            install_dir: d.join("install"),
            app_exe: d.join("install").join("ofvpn.exe"),
        },
        Secrets {
            small: Box::new(FileStore::new(d.join("small.json"))),
            big: Box::new(FileStore::new(d.join("big.json"))),
        },
        svc.clone(),
        sink.clone(),
    );
    let e = ctl.repair_service().unwrap_err();
    assert_eq!(e.code, "SERVICE_INSTALL_DENIED");
    assert!(e.msg.contains("什么都没改"), "{}", e.msg);
    assert_eq!(ctl.state().service_repair, "idle");
    *svc.install.lock().unwrap() = Err("核心服务安装失败（退出码 5）".into());
    assert_eq!(ctl.repair_service().unwrap_err().code, "SERVICE_INSTALL_FAILED");
    *svc.install.lock().unwrap() = Ok(());
    ctl.repair_service().unwrap();
    assert_eq!(ctl.state().service, "ok");
    assert_eq!(svc.installs.load(Ordering::SeqCst), 3);
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == "核心服务已安装好"));
    let _ = std::fs::remove_dir_all(&d);
}

/// A system proxy left behind by a crash is restored at the next start (core not running).
#[test]
fn stale_system_proxy_is_restored_on_start() {
    use crate::sysproxy::{MemoryBackend, ProxyState, SysProxy, DIRECT};
    let d = tmp("staleproxy");
    let (mut ctl, _, _) = mk(&d);
    let sys = Arc::new(MemoryBackend(Mutex::new(ProxyState { flags: DIRECT, ..Default::default() })));
    let path = d.join("cfg").join("sysproxy-backup.json");
    SysProxy::new(Box::new(sys.clone()), path.clone()).apply(17890).unwrap(); // "previous run"
    ctl.set_sysproxy(SysProxy::new(Box::new(sys.clone()), path.clone()));
    ctl.spawn_scheduler();
    wait_for("restored", || !path.exists());
    assert_eq!(sys.read().unwrap(), ProxyState { flags: DIRECT, ..Default::default() });
}

/// 配置方案 restores the whole setup — which subscriptions, which line, which rules, which
/// takeover mode — and stops being "current" as soon as anything in it changes.
#[test]
fn a_profile_round_trips_the_whole_setup() {
    let d = tmp("profiles");
    let (ctl, _, _) = mk(&d);
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        g.settings.upsert_source(SourceMeta { id: "t1".into(), enabled: false, ..Default::default() });
        g.settings.routing.cn_direct = false;
        g.settings.traffic = TrafficSettings { mode: Mode::Proxy, proxy_port: 20808, ..TrafficSettings::default() };
    }
    ctl.save_profile("家里", None).unwrap();
    let id = ctl.state().profiles[0].id.clone();
    assert_eq!(ctl.state().active_profile.as_deref(), Some(id.as_str()), "a fresh snapshot is 当前");
    assert_eq!(ctl.state().profiles[0].sources, vec![OWN.to_string()], "only enabled sources");

    // change everything the profile covers
    ctl.set_settings(&json!({"routing": {"cnDirect": true}})).unwrap();
    ctl.set_settings(&json!({"traffic": {"mode": "tun", "proxyPort": 17890}})).unwrap();
    ctl.set_source("t1", &json!({"enabled": true})).unwrap();
    assert!(ctl.state().active_profile.is_none(), "已修改 must not still claim a profile");

    ctl.apply_profile(&id).unwrap();
    let st = ctl.state();
    assert_eq!(st.active_profile.as_deref(), Some(id.as_str()));
    assert!(!st.settings["routing"]["cnDirect"].as_bool().unwrap());
    assert_eq!(st.settings["traffic"]["mode"], "proxy");
    assert_eq!(st.settings["traffic"]["proxyPort"], 20808);
    assert_eq!(st.sources.iter().filter(|s| s.enabled).count(), 1, "t1 is off again");

    // 更新 snapshots the current state back into the same profile
    ctl.set_source("t1", &json!({"enabled": true})).unwrap();
    assert!(ctl.state().active_profile.is_none());
    ctl.save_profile("家里", Some(id.clone())).unwrap();
    assert_eq!(ctl.state().profiles.len(), 1, "更新 must not create a second profile");
    assert_eq!(ctl.state().active_profile.as_deref(), Some(id.as_str()));

    // a profile cannot be applied or renamed after it is gone
    ctl.delete_profile(&id).unwrap();
    assert!(ctl.state().profiles.is_empty());
    assert!(ctl.apply_profile(&id).is_err());
    assert!(ctl.delete_profile(&id).is_err());

    // names are validated, not silently cut
    assert!(ctl.save_profile("   ", None).is_err());
    assert!(ctl.save_profile(&"长".repeat(MAX_PROFILE_NAME + 1), None).is_err());
    ctl.save_profile(&"长".repeat(MAX_PROFILE_NAME), None).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// The saved line may belong to a subscription the profile does not enable: switching must fall
/// back to 自动 instead of handing the generator a tag that no longer exists.
#[test]
fn applying_a_profile_drops_a_line_it_no_longer_carries() {
    let d = tmp("profileline");
    let (ctl, _, _) = mk(&d);
    let node = |name: &str, src: &str| ofvpn_core::Node {
        name: name.into(),
        server: "127.0.0.1".into(),
        port: 1080,
        kind: ofvpn_core::NodeKind::Shadowsocks { method: "aes-128-gcm".into(), password: "x".into() },
        source: src.into(),
    };
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta { id: "t1".into(), ..Default::default() });
        g.settings.upsert_source(SourceMeta { id: "t2".into(), enabled: false, ..Default::default() });
        g.settings.selected = Some("只有 t2 才有".into());
        g.parsed.insert("t1".into(), vec![node("t1 的线路", "t1")]);
        g.parsed.insert("t2".into(), vec![node("只有 t2 才有", "t2")]);
    }
    // a profile that enables only t1
    ctl.save_profile("只用 t1", None).unwrap();
    let id = ctl.state().profiles[0].id.clone();
    {
        let mut g = ctl.lock();
        g.settings.selected = None;
        g.settings.sources.iter_mut().for_each(|m| m.enabled = true);
    }
    ctl.apply_profile(&id).unwrap();
    assert_eq!(ctl.state().selected, None, "the line is not carried by this profile");

    // nothing parsed yet (fresh install): the saved choice survives the switch
    {
        let mut g = ctl.lock();
        g.parsed.clear();
        g.settings.selected = Some("还没拉取的线路".into());
    }
    ctl.save_profile("空", None).unwrap();
    let id2 = ctl.state().profiles.last().unwrap().id.clone();
    ctl.lock().settings.selected = None;
    ctl.apply_profile(&id2).unwrap();
    assert_eq!(ctl.state().selected.as_deref(), Some("还没拉取的线路"));
    let _ = std::fs::remove_dir_all(&d);
}

/// 优选 IP 只对「自有订阅 + VLESS + TLS + WS/gRPC + 域名服务端」生效；其余线路必须说清原因，
/// 而不是从列表里消失。
#[test]
fn cf_rows_say_which_lines_优选_applies_to_and_why_not() {
    use ofvpn_core::node::{Transport, VlessSecurity};
    let d = tmp("cflines");
    let (ctl, _, _) = mk(&d);
    let vless = |name: &str, server: &str, src: &str| ofvpn_core::Node {
        name: name.into(),
        server: server.into(),
        port: 443,
        kind: ofvpn_core::NodeKind::Vless {
            uuid: "u".into(),
            flow: None,
            security: VlessSecurity::Tls { sni: None, fingerprint: None, alpn: vec![], insecure: false },
            transport: Transport::Ws { path: "/".into(), host: None, max_early_data: None },
        },
        source: src.into(),
    };
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        g.settings.upsert_source(SourceMeta { id: "t1".into(), ..Default::default() });
        g.parsed.insert(
            OWN.into(),
            vec![
                vless("好线路", "edge.example.com", ""),
                // 服务端是 IP：没有域名可换
                vless("IP 线路", "104.16.1.1", ""),
                // 协议不支持
                ofvpn_core::Node {
                    name: "hy2".into(),
                    server: "hy.example.com".into(),
                    port: 443,
                    kind: ofvpn_core::NodeKind::Hysteria2 {
                        password: "p".into(),
                        sni: None,
                        certificate_sha256: None,
                        public_key_sha256: None,
                        obfs_password: None,
                        insecure: false,
                        default_up_mbps: None,
                        default_down_mbps: None,
                        server_ports: Vec::new(),
                        hop_interval: None,
                    },
                    source: String::new(),
                },
            ],
        );
        // 第三方订阅里也有符合形状的线路，但优选从不下手
        g.parsed.insert("t1".into(), vec![vless("别人的 CF 线路", "x.example.com", "t1")]);
    }
    let rows = {
        let g = ctl.lock();
        Ctl::cf_rows(&g, &Ctl::all_nodes(&g))
    };
    assert_eq!(rows.len(), 4, "every source's lines are listed (optimization is shape-based)");
    assert!(rows[0].active && rows[0].capable, "usable line comes first");
    assert_eq!(rows[0].node, "好线路");
    assert!(rows[0].reason.is_empty());
    let by = |n: &str| rows.iter().find(|r| r.node == n).unwrap();
    assert!(!by("IP 线路").capable);
    assert!(by("IP 线路").reason.contains("服务端写的是 IP"), "{}", by("IP 线路").reason);
    assert!(!by("hy2").capable);
    assert!(by("hy2").reason.contains("VLESS"), "{}", by("hy2").reason);
    let third = by("别人的 CF 线路");
    assert!(third.capable && third.active && !third.self_hosted, "third-party shaped line is optimized too");

    // 关闭优选：能力还在，但不再生效，原因要说清楚
    ctl.set_settings(&json!({"cfMode": "none"})).unwrap();
    let rows = {
        let g = ctl.lock();
        Ctl::cf_rows(&g, &Ctl::all_nodes(&g))
    };
    let good = rows.iter().find(|r| r.node == "好线路").unwrap();
    assert!(good.capable && !good.active);
    assert_eq!(good.reason, "优选已关闭");
    let _ = std::fs::remove_dir_all(&d);
}

/// 备份 / 恢复: the whole setup travels, secrets only when asked, and a source that comes back
/// without its URL is restored disabled with the reason on it instead of failing on every refresh.
#[test]
fn a_backup_restores_the_setup_and_says_what_it_could_not() {
    let d = tmp("backup");
    let (ctl, _, _) = mk(&d);
    ctl.secrets.small.set(&key_url(OWN), &Secret::new("https://sub.example/api?token=SECRETTOKEN")).unwrap();
    ctl.secrets.big.set(&key_body("t1"), &Secret::new(links())).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta {
            id: OWN.into(),
            name: "我的订阅".into(),
            origin: "url".into(),
            ..Default::default()
        });
        g.settings.upsert_source(SourceMeta {
            id: "t1".into(),
            name: "朋友的".into(),
            origin: "inline".into(),
            ..Default::default()
        });
        g.settings.traffic = TrafficSettings { mode: Mode::Proxy, proxy_port: 20808, ..TrafficSettings::default() };
    }
    ctl.save_profile("家里", None).unwrap();

    // without secrets: no token may appear in the file
    let plain = ctl.export_backup(false, None).unwrap();
    assert!(!plain.encrypted);
    assert!(!plain.with_secrets);
    assert_eq!((plain.sources, plain.profiles), (2, 1));
    let text = std::fs::read_to_string(&plain.path).unwrap();
    assert!(!text.contains("SECRETTOKEN"), "a secret-less backup must not carry the token");
    assert!(plain.path.contains("backups"));

    // with secrets requires a passphrase (>= 8 chars) and encrypts the file
    assert_eq!(ctl.export_backup(true, None).unwrap_err().code, "BACKUP_PASSPHRASE_TOO_SHORT");
    assert_eq!(ctl.export_backup(true, Some("short")).unwrap_err().code, "BACKUP_PASSPHRASE_TOO_SHORT");
    let full = ctl.export_backup(true, Some("demo-pass-1")).unwrap();
    assert!(full.with_secrets);
    assert!(full.encrypted);
    let text = std::fs::read_to_string(&full.path).unwrap();
    assert!(backup::Backup::is_encrypted(&text));
    assert!(!text.contains("SECRETTOKEN") && !text.contains(fx("[[fake:shared]]")));

    // restore into a fresh install: missing/wrong passphrase must fail without mutating state
    let d2 = tmp("backup-restore");
    let (ctl2, _, _) = mk(&d2);
    assert_eq!(ctl2.import_backup(&text, None).unwrap_err().code, "BACKUP_PASSPHRASE_REQUIRED");
    assert_eq!(ctl2.import_backup(&text, Some("demo-pass-2")).unwrap_err().code, "BACKUP_WRONG_PASSPHRASE");
    assert!(ctl2.state().sources.is_empty(), "failed decrypt must not modify state");
    let r = ctl2.import_backup(&text, Some("demo-pass-1")).unwrap();
    assert_eq!((r.sources, r.profiles, r.restored_secrets, r.missing_urls), (2, 1, 2, 0));
    let st = ctl2.state();
    assert_eq!(st.settings["traffic"]["proxyPort"], 20808, "settings travel");
    assert_eq!(st.profiles[0].name, "家里");
    assert!(st.sources.iter().all(|s| s.enabled), "both sources are usable again");
    assert!(st.nodes.iter().any(|n| n.name.contains("东京")), "the inline list is re-parsed without a refresh");
    ctl2.import_backup(&std::fs::read_to_string(&plain.path).unwrap(), None).unwrap();
    assert!(
        ctl2.secrets.small.get(&key_url(OWN)).unwrap().is_none(),
        "old URLs must not survive a secret-less restore"
    );
    assert!(ctl2.secrets.big.get(&key_body("t1")).unwrap().is_none(), "old inline credentials must not survive");

    // the secret-less file restores the shape, disables what has no link, and says so
    let d3 = tmp("backup-nosecrets");
    let (ctl3, _, _) = mk(&d3);
    let r = ctl3.import_backup(&std::fs::read_to_string(&plain.path).unwrap(), None).unwrap();
    assert_eq!(r.missing_urls, 2);
    let st = ctl3.state();
    assert!(st.sources.iter().all(|s| !s.enabled));
    assert!(st.sources.iter().all(|s| s.last_error.as_deref().is_some_and(|e| e.contains("重新填写"))));

    // a file that is not ours is refused with a sentence, not a serde message
    assert_eq!(ctl3.import_backup("{}", None).unwrap_err().msg, "不是 ofVPN 的备份文件");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
    let _ = std::fs::remove_dir_all(&d3);
}

/// A `clash://` link comes from a web page, so it only ever becomes a prompt: the controller must
/// not add a subscription (and with it a set of servers) before the user says yes.
#[test]
fn a_deep_link_becomes_a_prompt_and_never_imports_by_itself() {
    let d = tmp("deeplink");
    let (ctl, sink, _) = mk(&d);
    assert!(!ctl.offer_link("--tray"), "an argument that is not a link is ignored");
    assert!(ctl.state().link_offer.is_none());

    assert!(ctl.offer_link(
        "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%3Ftoken%3DSECRET&name=%E5%AE%B6%E9%87%8C"
    ));
    let o = ctl.state().link_offer.clone().unwrap();
    assert_eq!(o.host, "sub.example.com");
    assert_eq!(o.name.as_deref(), Some("家里"));
    assert!(!o.own, "a link is third-party unless it says own=1");
    assert!(!o.masked.contains("SECRET"), "the token never reaches the UI: {}", o.masked);
    assert!(ctl.state().sources.is_empty(), "nothing is imported without a click");

    ctl.dismiss_link();
    assert!(ctl.state().link_offer.is_none());
    assert_eq!(ctl.accept_link().unwrap_err().code, "NO_LINK", "a consumed prompt cannot be replayed");

    // ours but broken: a toast, not silence
    assert!(ctl.offer_link("clash://install-config?url=vless%3A%2F%2Fabc%401.2.3.4%3A443"));
    assert!(ctl.state().link_offer.is_none());
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == "这个链接打不开"));

    // own=1 is carried through to the importer
    ctl.offer_link("ofvpn://import?url=https%3A%2F%2Fown.example.com%2Fapi&own=1");
    assert!(ctl.state().link_offer.unwrap().own);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn rejected_source_edits_leave_switches_and_metadata_unchanged() {
    let dir = tmp("source-patch");
    let (ctl, _, _) = mk(&dir);
    ctl.import(&links(), false, None).unwrap();
    let settings = ctl.lock().settings.clone();
    let id = &settings.sources[0].id;
    for patch in [
        json!({"allowInsecure": true, "auto": true, "unknown": true}),
        json!({"name": "renamed", "enabled": false, "body": "invalid subscription"}),
    ] {
        assert!(ctl.set_source(id, &patch).is_err());
        assert!(ctl.lock().settings == settings, "failed patch modified the live source");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn source_edit_rolls_back_both_stores_and_clash_groups_on_write_failure() {
    let dir = tmp("source-rollback");
    let (mut ctl, _, _) = mk(&dir);
    let (small, big) = (FaultStore::default(), FaultStore::default());
    ctl.secrets = Arc::new(Secrets { small: Box::new(small.clone()), big: Box::new(big.clone()) });
    ctl.set_sub_fetcher(Arc::new(|url, _| {
        let body = if url.expose().ends_with("/old") { clash_groups::clash_fixture().to_owned() } else { links() };
        Ok(subscription::Fetched { body, userinfo: None })
    }));
    ctl.import("https://example.com/old", false, None).unwrap();
    let settings = ctl.lock().settings.clone();
    let id = &settings.sources[0].id;
    let group = &settings.routing.groups[0];
    ctl.lock().group_current.insert(group.id.clone(), group.members[0].clone());
    ctl.lock().group_available.insert(group.id.clone(), group.members.clone());
    let nodes = ctl.lock().parsed.clone();
    let masked = ctl.lock().masked.clone();
    let old_small = small.0.lock().unwrap().values.clone();
    let old_big = big.0.lock().unwrap().values.clone();
    let patch = json!({"url": "https://example.com/new", "name": "changed", "allowInsecure": true});
    let check_failure = || {
        let error = ctl.set_source(id, &patch).unwrap_err();
        assert!(small.0.lock().unwrap().values == old_small, "URL changed after failed edit");
        assert!(big.0.lock().unwrap().values == old_big, "cached body changed after failed edit");
        assert!(!error.detail.contains("private diagnostic"));
        let g = ctl.lock();
        assert!(g.settings == settings && g.parsed == nodes && g.masked == masked);
        assert_eq!(g.group_current[&group.id], group.members[0]);
        assert_eq!(g.group_available[&group.id], group.members);
    };
    for store in [&small, &big] {
        let mut data = store.0.lock().unwrap();
        data.fail_read = data.reads + 1;
        drop(data);
        check_failure();
    }
    for store in [&big, &small] {
        let mut data = store.0.lock().unwrap();
        data.fail_write = data.writes + 1;
        drop(data);
        check_failure();
    }
    let file = dir.join("cfg/settings.json");
    std::fs::rename(&file, dir.join("previous.json")).unwrap();
    std::fs::create_dir(&file).unwrap();
    check_failure();
    std::fs::remove_dir(&file).unwrap();
    ctl.set_source(id, &patch).unwrap();
    let g = ctl.lock();
    assert!(g.settings.routing.groups.is_empty());
    assert_eq!(g.settings.sources[0].name, "changed");
    assert!(g.settings.sources[0].allow_insecure);
    assert!(g.parsed != nodes);
    drop(g);
    std::fs::remove_dir_all(dir).unwrap();
}

/// 编辑订阅: replacing the pasted list keeps the source's id and switches, and a broken
/// replacement leaves the working one untouched (the user must not lose a working subscription
/// because of a typo).
#[test]
fn editing_a_source_replaces_its_content_in_place() {
    let d = tmp("edit-source");
    let (ctl, _, _) = mk(&d);
    ctl.secrets.big.set(&key_body("t1"), &Secret::new("trojan://p@a.example.com:443#只有一条\n")).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta {
            id: "t1".into(),
            name: "朋友的".into(),
            origin: "inline".into(),
            in_auto: true,
            ..Default::default()
        });
    }
    ctl.load_cached();
    assert_eq!(ctl.state().nodes.len(), 1, "the first body is in effect");

    // replace with a 3-node list: same id, same name, same switches
    ctl.set_source("t1", &json!({ "body": links() })).unwrap();
    let st = ctl.state();
    assert_eq!(st.nodes.len(), 3, "only the usable lines");
    let m = &st.sources[0];
    assert_eq!((m.id.as_str(), m.name.as_str()), ("t1", "朋友的"));
    assert!(m.auto, "参与自动选择 must survive an edit");
    assert_eq!(m.count, 3);
    assert!(m.skipped_labels.contains(&"WireGuard".to_string()), "skipped labels are refreshed");

    // a body that does not parse must not touch the working subscription
    let e = ctl.set_source("t1", &json!({ "body": "not a subscription" })).unwrap_err();
    assert!(e.msg.contains("没认出") || e.code.starts_with("SUB_"), "{e:?}");
    assert_eq!(ctl.state().nodes.len(), 3, "the old content is still there");

    // an empty body is refused before anything happens
    assert_eq!(ctl.set_source("t1", &json!({ "body": "   " })).unwrap_err().code, "EMPTY_INPUT");

    // url sources: http and body edits are refused, and the check happens before any fetch
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta { id: "u1".into(), origin: "url".into(), ..Default::default() });
    }
    assert_eq!(
        ctl.set_source("u1", &json!({ "url": "http://sub.example/api" })).unwrap_err().code,
        "SUB_URL_NOT_HTTPS"
    );
    assert_eq!(ctl.set_source("u1", &json!({ "body": "vless://x" })).unwrap_err().code, "CANNOT_CHANGE");
    // an inline source cannot take a url either
    assert_eq!(ctl.set_source("t1", &json!({ "url": "https://a.example/api" })).unwrap_err().code, "CANNOT_CHANGE");
    let _ = std::fs::remove_dir_all(&d);
}

/// 使用 IPv6 on a machine with no IPv6 route: the config must be IPv4-only (no v6 address on the
/// TUN, AAAA answered empty, v6 destinations rejected). Otherwise the CN split sends mainland IPv6
/// destinations `direct` out the physical NIC, where every dial fails with "unreachable network"
/// (field log 2026-11-16) — benign for browsers, but a wall of errors and a ~1 s stall per host.
#[test]
fn a_machine_without_ipv6_gets_an_ipv4_only_config() {
    let d = tmp("ipv6-route");
    let (mut ctl, _, _) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#A", false, None).unwrap();
    ctl.select_node(Some("A".into())).unwrap();
    assert_eq!(ctl.state().settings["traffic"]["ipv6"], serde_json::json!(true), "使用 IPv6 is on by default");

    let has_v6 = |c: &serde_json::Value| {
        c["inbounds"][0]["address"].as_array().unwrap().iter().any(|a| a.as_str().unwrap().contains(':'))
    };
    let rejects_v6 = |c: &serde_json::Value| {
        c["route"]["rules"].as_array().unwrap().iter().any(|r| r["ip_version"] == 6 && r["action"] == "reject")
    };

    // the machine has an IPv6 route: the tunnel carries IPv6
    let BuiltConfig { config: v6, traffic: t6, .. } = ctl.build_config("127.0.0.1:9090").unwrap();
    assert!(has_v6(&v6) && !rejects_v6(&v6), "IPv6 must be in the tunnel when the host has it");
    assert!(t6.ipv6);

    // no route: IPv4 only, and the effective takeover settings say so
    ctl.set_ipv6_probe(|| false);
    let BuiltConfig { config: v4, traffic: t4, .. } = ctl.build_config("127.0.0.1:9090").unwrap();
    assert!(!has_v6(&v4), "no IPv6 address on the adapter when the host cannot route it");
    assert!(rejects_v6(&v4), "IPv6 destinations are rejected instead of dialled direct");
    assert!(!t4.ipv6);
    // the service still accepts it (the audit requires a sane TUN address either way)
    ofvpn_service::supervisor::validate_config(&v4, &d.join("install/rules"), false).unwrap();
    // and the user's setting is left alone: the network may get IPv6 later
    assert_eq!(ctl.state().settings["traffic"]["ipv6"], serde_json::json!(true));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn failed_subscription_import_keeps_no_partial_source_or_routing() {
    for failure in ["settings", "url", "body"] {
        let dir = tmp("subscription-import");
        let (mut ctl, _, _) = mk(&dir);
        let (small, big) = (FaultStore::default(), FaultStore::default());
        ctl.secrets = Arc::new(Secrets { small: Box::new(small.clone()), big: Box::new(big.clone()) });
        ctl.set_sub_fetcher(Arc::new(|_, _| {
            Ok(subscription::Fetched { body: clash_groups::clash_fixture().into(), userinfo: None })
        }));
        let before = ctl.lock().settings.clone();
        let file = dir.join("cfg/settings.json");
        match failure {
            "settings" => {
                ctl.save_settings();
                std::fs::remove_file(&file).unwrap();
                std::fs::create_dir(&file).unwrap();
            }
            "url" => small.0.lock().unwrap().fail_write = 1,
            "body" => big.0.lock().unwrap().fail_write = 1,
            _ => unreachable!(),
        }
        let result = ctl.import_with_options("https://example.com/list", false, None, true);
        assert_eq!(result.unwrap_err().code, "SECRET_STORE", "{failure}");
        assert!(ctl.lock().settings == before);
        assert!(ctl.lock().parsed.is_empty());
        assert!(ctl.lock().masked.is_empty());
        assert!(small.0.lock().unwrap().values.is_empty());
        assert!(big.0.lock().unwrap().values.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn failed_subscription_removals_keep_data_and_routing() {
    for failure in ["read", "delete", "batch", "settings"] {
        let dir = tmp("subscription-removal");
        let (mut ctl, _, _) = mk(&dir);
        let (small, big) = (FaultStore::default(), FaultStore::default());
        ctl.secrets = Arc::new(Secrets { small: Box::new(small.clone()), big: Box::new(big.clone()) });
        let ids = ["first", "second"];
        for id in ids {
            small.set(&key_url(id), &Secret::new("https://example.com/list")).unwrap();
            big.set(&key_body(id), &Secret::new(clash_groups::clash_fixture())).unwrap();
            let mut g = ctl.lock();
            g.settings.upsert_source(SourceMeta {
                id: id.into(),
                kind: "self".into(),
                origin: "url".into(),
                enabled: true,
                ..Default::default()
            });
            g.masked.insert(id.into(), "hidden".into());
            g.install_subscription(id, subscription::parse_any(clash_groups::clash_fixture()).unwrap().1);
        }
        let first = ctl.lock().parsed[ids[0]][0].name.clone();
        ctl.lock().settings.favorite_nodes.push(first);
        ctl.save_profile("Home", None).unwrap();
        let before = ctl.lock().settings.clone();
        let file = dir.join("cfg/settings.json");
        match failure {
            "read" => small.0.lock().unwrap().fail_read = 1,
            "delete" => big.0.lock().unwrap().fail_write = 3,
            "batch" => big.0.lock().unwrap().fail_write = 4,
            "settings" => {
                std::fs::remove_file(&file).unwrap();
                std::fs::create_dir(&file).unwrap();
            }
            _ => unreachable!(),
        }
        let result = if failure == "batch" { ctl.clear_subscription() } else { ctl.remove_source(ids[0]) };
        assert_eq!(result.unwrap_err().code, "SECRET_STORE", "{failure}");
        assert!(ctl.lock().settings == before, "settings changed on {failure} failure");
        for id in ids {
            assert!(small.get(&key_url(id)).unwrap().unwrap().expose() == "https://example.com/list");
            assert!(big.get(&key_body(id)).unwrap().unwrap().expose() == clash_groups::clash_fixture());
            assert_eq!(ctl.lock().parsed[id].len(), 3);
            assert_eq!(ctl.lock().masked[id], "hidden");
        }

        if failure == "settings" {
            std::fs::remove_dir(file).unwrap();
        }
        ctl.clear_subscription().unwrap();
        assert!(ctl.lock().settings.sources.is_empty());
        for id in ids {
            assert!(small.get(&key_url(id)).unwrap().is_none());
            assert!(big.get(&key_body(id)).unwrap().is_none());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn self_hosted_source_edits_preserve_own_identity_and_clear_all() {
    let d = tmp("multi-own-edit");
    let (ctl, _, _) = mk(&d);
    let node_a = ofvpn_core::test_fixtures::fx("vless://[[fake:uuid-one]]@v1.example:443?security=tls&type=ws#SelfA");
    let node_b = ofvpn_core::test_fixtures::fx("vless://[[fake:uuid-two]]@v2.example:443?security=tls&type=ws#SelfB");
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta {
            id: "s1".into(),
            kind: "self".into(),
            name: "自建 A".into(),
            origin: "inline".into(),
            in_auto: true,
            ..Default::default()
        });
        g.settings.upsert_source(SourceMeta {
            id: "s2".into(),
            kind: "self".into(),
            name: "自建 B".into(),
            origin: "inline".into(),
            in_auto: true,
            ..Default::default()
        });
    }
    ctl.set_source("s1", &json!({ "name": "自建 A+", "body": format!("{node_a}\n{node_b}") })).unwrap();
    let st = ctl.state();
    let m1 = st.sources.iter().find(|s| s.id == "s1").unwrap();
    assert!(m1.own, "编辑非 own id 的自建源必须保持 own=true");
    assert_eq!(m1.name, "自建 A+");
    assert_eq!(m1.count, 2);
    // 重新从磁盘读取 settings.json，确认 replace_source_content 的元数据未被旧快照覆盖
    let reloaded = Settings::load(&d.join("cfg/settings.json"));
    let rm1 = reloaded.source("s1").unwrap();
    assert_eq!(rm1.node_count, 2);
    assert!(rm1.updated_at.is_some());
    assert!(ctl.lock().parsed.get("s1").unwrap().iter().all(Node::is_own));

    ctl.clear_subscription().unwrap();
    assert!(ctl.state().sources.iter().all(|s| !s.own), "clear_subscription 应清理所有自建源");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cf_copy_selection_and_resolve_prefer_selected_and_node_delays() {
    let d = tmp("cf-copy-resolve");
    let (ctl, _, _) = mk(&d);
    let link = ofvpn_core::test_fixtures::fx(
        "vless://[[fake:uuid-one]]@cf.example:443?security=tls&type=ws&sni=cf.example#CFLine",
    );
    ctl.import(link, false, None).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.cf_mode = "all".into();
        g.settings.cf_ips = vec![
            CfIp { ip: "104.16.1.1".into(), ms: 40.0, mbps: None },
            CfIp { ip: "172.64.2.2".into(), ms: 20.0, mbps: None },
        ];
        g.gen = 7;
        let nodes = Ctl::expanded_nodes(&g);
        let find_node = |name: &str| nodes.iter().find(|n| n.name == name).unwrap().clone();
        g.node_delays.insert("CFLine".into(), (7, find_node("CFLine"), DelayProbe::Ok(90)));
        g.node_delays.insert("CFLine-优选1".into(), (7, find_node("CFLine-优选1"), DelayProbe::Ok(55)));
        g.node_delays.insert("CFLine-优选2".into(), (7, find_node("CFLine-优选2"), DelayProbe::Ok(25)));
    }
    // 直接点选特定优选副本不应报 NO_SUCH_LINE，且 resolve 必须保留所选副本本身
    ctl.select_node(Some("CFLine-优选1".into())).unwrap();
    {
        let g = ctl.lock();
        assert_eq!(Ctl::resolve(&g, "CFLine-优选1"), "CFLine-优选1");
        assert_eq!(Ctl::resolve(&g, "CFLine"), "CFLine-优选2");
    }
    let state = ctl.state();
    let base = &state.nodes[0];
    assert_eq!((base.name.as_str(), base.ms, base.optimized_index), ("CFLine", Some(90), None));
    let copy = &state.nodes[1];
    assert_eq!(
        (copy.optimized_base.as_deref(), copy.optimized_index, copy.optimized_ip.as_deref()),
        (Some("CFLine"), Some(1), Some("104.16.1.1"))
    );
    assert_eq!(copy.source_id, base.source_id);
    assert_eq!(copy.ms, Some(55));
    ctl.disconnect();
    assert!(ctl.lock().node_delays.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn spawn_monitor_zero_delay_and_two_failures_threshold() {
    let d = tmp("monitor-zero-delay");
    let (ctl, _, _) = mk(&d);
    // 监控线程每轮先请求一次 `/proxies`，此时上一轮的判定已经写入 conn。
    // 在这里按轮次记录 conn，断言就不依赖任何固定等待时间。
    let rounds: Arc<Mutex<Vec<String>>> = Arc::default();
    let api = NodeTestApi::new({
        let (ctl, rounds) = (ctl.clone(), rounds.clone());
        move |request| {
            if request.starts_with("GET /version ") {
                (200, r#"{"version":"1.14.4"}"#.into())
            } else if request.contains("/delay?") {
                // 第 1 轮探活正常，之后每轮都超时
                if rounds.lock().unwrap().len() <= 1 {
                    (200, r#"{"delay":42}"#.into())
                } else {
                    (504, r#"{"message":"timeout"}"#.into())
                }
            } else if request.starts_with("GET /proxies/proxy ") {
                (200, r#"{"name":"proxy","now":"LineA"}"#.into())
            } else if request.starts_with("GET /proxies ") {
                let conn = ctl.lock().conn.clone();
                rounds.lock().unwrap().push(conn);
                // LineA 历史 delay 为 0（尚未通过 urltest 测过）
                (200, r#"{"proxies":{"LineA":{"name":"LineA","history":[{"delay":0}]}}}"#.into())
            } else {
                (200, "{}".into())
            }
        }
    });
    api.attach(&ctl);
    let clash = {
        let mut g = ctl.lock();
        g.gen = 1;
        g.active = Some("LineA".into());
        g.clash.clone().unwrap()
    };
    ctl.spawn_monitor(1, clash);

    // 第 4 轮开始时前 3 轮都已判定完；上限只用于防止测试挂死
    let deadline = Instant::now() + Duration::from_secs(60);
    while rounds.lock().unwrap().len() < 4 {
        assert!(Instant::now() < deadline, "监控线程未在限时内跑完 3 轮: {:?}", rounds.lock().unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
    let seen = rounds.lock().unwrap().clone();
    assert_eq!(seen[1], "on", "历史延迟为 0 但实时探活正常时不应误判为 down");
    assert_eq!(seen[2], "on", "单次探活超时应防抖，不立刻置为 down");
    assert_eq!(seen[3], "down", "连续 2 次探活失败后应置为 down");

    ctl.lock().gen = 2;
    drop(api);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn offline_test_never_populates_delays_and_cf_rows_ignores_stale_delays() {
    let d = tmp("offline-no-leak");
    let (ctl, _, _) = mk(&d);
    let link = ofvpn_core::test_fixtures::fx(
        "vless://[[fake:uuid-one]]@198.51.100.88:443?security=tls&type=ws&sni=cf.example#CFDirect",
    );
    ctl.import(link, false, None).unwrap();
    // 只有未连接态的非 CF 节点或仅运行节点延迟段时，不应往 g.delays 写离线 TCPing 结果
    let link_plain = "trojan://pw@203.0.113.10:443#PlainNode";
    ctl.import(link_plain, false, None).unwrap();
    ctl.lock().settings.cf_mode = "none".into();
    let msg = ctl.test_inner(SpeedtestOrigin::Manual).unwrap().unwrap();
    assert!(msg.contains("未连接"), "unexpected msg: {msg}");
    assert!(ctl.lock().delays.is_empty(), "未连接时不应写直连 TCPing 到 delays");

    // 写入历史 delays 但未在 node_delays 实测，cf_rows 的 base_ms 不应被旧 delays 混淆
    ctl.lock().settings.cf_mode = "all".into();
    ctl.lock().delays.insert("CFDirect".into(), 123);
    let rows = ctl.state().cf_lines;
    assert_eq!(rows.iter().find(|r| r.node == "CFDirect").unwrap().base_ms, None);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn scheduled_cf_defers_direct_probes_but_keeps_the_proxy_delays_and_retries_when_off() {
    let d = tmp("scheduled-cf-deferred");
    let (mut ctl, sink, _) = mk(&d);
    let service = Arc::new(RunningSvc::new(&d));
    ctl.backend = service.clone();
    let probes = Arc::new(AtomicUsize::new(0));
    ctl.cf_speedtest = Some(Arc::new({
        let probes = probes.clone();
        move |_, _| {
            probes.fetch_add(1, Ordering::SeqCst);
            vec![cfip::IpResult { ip: [192, 0, 2, 1].into(), latency_us: 25_000, download_bps: None }]
        }
    }));
    // Non-443 port keeps per-line gain measurements out of this local test.
    ctl.import(
        ofvpn_core::test_fixtures::fx("vless://[[fake:uuid-one]]@cf.example:8443?security=tls&type=ws#Sample"),
        false,
        None,
    )
    .unwrap();
    let api = NodeTestApi::new(|_| (200, r#"{"Sample":42}"#.into()));
    api.attach(&ctl);
    {
        let mut g = ctl.lock();
        g.settings.schedule = "daily".into();
        g.applied = Some(TrafficSettings::default());
    }
    // The local applied TUN is enough to defer, even if the WFP status is unavailable.
    ctl.run_scheduled_test();
    wait_for("scheduled direct test deferred", || ctl.lock().scheduled_cf_deferred);
    assert_eq!(ctl.state().nodes[0].ms, Some(42));
    assert_eq!(api.requests.lock().unwrap().len(), 1);
    assert_eq!(probes.load(Ordering::SeqCst), 0);
    assert!(ctl.lock().settings.cf_tested_at.is_none());
    assert!(sink.toasts.lock().unwrap().is_empty(), "deferral is silent");

    ctl.run_scheduled_test();
    assert_eq!(api.requests.lock().unwrap().len(), 1, "skip repeat proxy delay while the direct test is pending");
    assert_eq!(ctl.lock().test, "idle");

    // The UI may be off while previously installed filters still protect traffic.
    ctl.lock().conn = "off".into();
    service.status.lock().unwrap().protected = true;
    ctl.run_scheduled_test();
    assert_eq!(ctl.lock().test, "idle");
    assert_eq!(probes.load(Ordering::SeqCst), 0);

    ctl.disconnect();
    ctl.run_scheduled_test();
    wait_for("eligible scheduler tick completed", || ctl.lock().test == "done");
    assert_eq!(probes.load(Ordering::SeqCst), 1);
    assert!(ctl.lock().settings.cf_tested_at.is_some());
    assert!(!ctl.lock().scheduled_cf_deferred);
    ctl.run_scheduled_test();
    assert_eq!(ctl.lock().test, "done", "success consumes the pending schedule");
}

#[test]
fn manual_cf_still_runs_with_tun_and_a_deferred_schedule() {
    let d = tmp("manual-cf-with-tun");
    let (mut ctl, _, _) = mk(&d);
    let probes = Arc::new(AtomicUsize::new(0));
    ctl.cf_speedtest = Some(Arc::new({
        let probes = probes.clone();
        move |_, _| {
            probes.fetch_add(1, Ordering::SeqCst);
            vec![]
        }
    }));
    ctl.import(
        ofvpn_core::test_fixtures::fx("vless://[[fake:uuid-one]]@cf.example:8443?security=tls&type=ws#Sample"),
        false,
        None,
    )
    .unwrap();
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.applied = Some(TrafficSettings::default());
        g.scheduled_cf_deferred = true;
    }
    ctl.run_test();
    wait_for("manual direct test consumed the mock", || ctl.lock().test == "error");
    assert_eq!(probes.load(Ordering::SeqCst), 1);
}

#[test]
fn scheduled_cf_does_not_publish_results_if_protection_changes_during_the_probe() {
    let d = tmp("scheduled-cf-path-change");
    let (mut ctl, _, _) = mk(&d);
    let service = Arc::new(RunningSvc::new(&d));
    ctl.backend = service.clone();
    ctl.cf_speedtest = Some(Arc::new(move |_, _| {
        service.status.lock().unwrap().protected = true;
        vec![cfip::IpResult { ip: [192, 0, 2, 1].into(), latency_us: 25_000, download_bps: None }]
    }));
    ctl.import(
        ofvpn_core::test_fixtures::fx("vless://[[fake:uuid-one]]@cf.example:8443?security=tls&type=ws#Sample"),
        false,
        None,
    )
    .unwrap();
    ctl.lock().settings.schedule = "weekly".into();
    ctl.run_scheduled_test();
    wait_for("results from changed path discarded", || ctl.lock().scheduled_cf_deferred);
    let g = ctl.lock();
    assert!(g.settings.cf_ips.is_empty());
    assert!(g.settings.cf_tested_at.is_none());
    assert_eq!(g.test, "idle");
}

#[test]
fn on_network_or_power_resume_debounces_and_reapplies_on_ipv6_change() {
    let d = tmp("net-resume-v6");
    let (mut ctl, _, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#A", false, None).unwrap();
    ctl.select_node(Some("A".into())).unwrap();
    let v6 = Arc::new(AtomicBool::new(false));
    let v6_probe = v6.clone();
    ctl.set_ipv6_probe(move || v6_probe.load(Ordering::Relaxed));
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.gen = 1;
        g.applied = Some(TrafficSettings { ipv6: false, ..TrafficSettings::default() });
    }
    // IPv6 可用性未变（仍 false），不触发 reapply
    ctl.on_network_or_power_resume("network");
    assert_eq!(svc.started.lock().unwrap().len(), 0);

    // 3 秒内被防抖拦截：即便 IPv6 变可用也不立刻重复触发
    v6.store(true, Ordering::Relaxed);
    ctl.on_network_or_power_resume("power");
    assert_eq!(svc.started.lock().unwrap().len(), 0);

    // 清除防抖窗口后再次唤醒：IPv6 变成 true，触发 reapply 重新启动服务配置
    ctl.lock().last_net_resume = None;
    ctl.on_network_or_power_resume("power");
    wait_for("reapply restarts core with ipv6 enabled", || svc.started.lock().unwrap().len() == 1);
    let started = svc.started.lock().unwrap();
    let tun_addrs = started[0]["inbounds"][0]["address"].as_array().unwrap();
    assert!(tun_addrs.iter().any(|a| a.as_str().unwrap_or("").contains(':')));
    drop(started);

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn http_import_checks_opt_in_before_consuming_a_matching_preview() {
    let dir = tmp("preview-http-opt-in");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("disabled HTTP must not fetch")));
    let url = "http://feed.example.org/sub";
    let epoch = {
        let mut g = ctl.lock();
        let fetched = subscription::Fetched { body: selection_link("Line", false), userinfo: None };
        g.preview_cache = Some((url.into(), false, Instant::now(), fetched));
        g.preview_cache_epoch
    };
    assert_eq!(ctl.import(url, false, None).unwrap_err().code, "SUB_URL_NOT_HTTPS");
    assert!(ctl.lock().preview_cache.is_some());
    assert_eq!(ctl.lock().preview_cache_epoch, epoch);
    ctl.set_settings(&json!({"allowHttpSubscriptions": true})).unwrap();
    assert!(ctl.lock().preview_cache.is_none());
    assert_ne!(ctl.lock().preview_cache_epoch, epoch);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn preview_cache_is_reused_by_matching_import() {
    let d = tmp("preview-cache");
    let (ctl, _, _) = mk(&d);
    {
        let mut g = ctl.lock();
        g.preview_cache = Some((
            "https://sub.example.invalid/feed".into(),
            false,
            std::time::Instant::now(),
            ofvpn_core::subscription::Fetched {
                body: "trojan://pw@203.0.113.10:443#CachedLine".into(),
                userinfo: None,
            },
        ));
    }
    // 命中的 import 会直接消费缓存，不尝试联网请求无效域名 `.invalid`
    let p = ctl.import("https://sub.example.invalid/feed", false, Some("缓存测试".into())).unwrap();
    assert_eq!(p.ok, 1);
    assert!(ctl.lock().preview_cache.is_none());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn diagnostics_and_app_logs_redact_sensitive_tokens() {
    let sample = ofvpn_core::test_fixtures::fx(
        "fetch https://user:pw@sub.example.com/s/secret_tok?k=1 failed \
                  vless://[[fake:uuid-redact]]@example.com:443#N \
                  Bearer mySecretBearer99 uuid=[[fake:uuid-redact]] \
                  upload_key=[[fake:upload-hex]] \
                  {\"password\": \"hunter2\", \"empty\": {\"password\": \"\"}} \
                  password = foo_bar password is baz123 token: \"tok_abc\" \
                  upload_key = secret001 tokenizer=keepme author: alice",
    );
    let r = redact_diagnostic_text(sample);
    assert!(!r.contains("secret_tok"), "{r}");
    assert!(!r.contains(ofvpn_core::test_fixtures::fx("[[fake:uuid-redact]]")), "{r}");
    assert!(!r.contains("mySecretBearer99"), "{r}");
    assert!(!r.contains(ofvpn_core::test_fixtures::fx("[[fake:upload-hex]]")), "{r}");
    assert!(!r.contains("hunter2"), "{r}");
    assert!(!r.contains("foo_bar"), "{r}");
    assert!(!r.contains("baz123"), "{r}");
    assert!(!r.contains("tok_abc"), "{r}");
    assert!(!r.contains("secret001"), "{r}");
    assert!(r.contains("\"password\": \"[REDACTED]\""), "{r}");
    assert!(r.contains("\"password\": \"\""), "{r}");
    assert!(r.contains("tokenizer=keepme"), "{r}");
    assert!(r.contains("author: alice"), "{r}");
    assert!(r.contains("https://[REDACTED]@sub.example.com/[REDACTED]"), "{r}");
    assert!(r.contains("vless://[REDACTED]"), "{r}");

    let d = tmp("diag-export");
    let (ctl, _, _) = mk(&d);
    std::fs::create_dir_all(&ctl.paths.config_dir).unwrap();
    std::fs::write(
        ctl.paths.config_dir.join(crate::applog::LOG_FILE),
        "2026-12-03 01:02:03Z WARN  ctl: https://sub.example.com/api/super_secret_token failed\n",
    )
    .unwrap();
    let app_log = ctl.app_logs(10).unwrap();
    assert_eq!(app_log.lines.len(), 1);
    assert!(!app_log.lines[0].contains("super_secret_token"));

    let out_path = ctl.export_diagnostics().unwrap();
    let report = std::fs::read_to_string(&out_path).unwrap();
    assert!(report.contains("ofVPN Diagnostic Report"));
    assert!(!report.contains("super_secret_token"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn proxy_sub_fetch_never_falls_back_to_direct_on_real_tcp_socket() {
    let d = tmp("sub-proxy-no-fallback-socket");
    let (ctl, sink, svc) = mk(&d);

    let direct_srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let direct_port = direct_srv.local_addr().unwrap().port();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_srv = direct_hits.clone();
    let stop_srv = stop.clone();
    let srv_thread = std::thread::spawn(move || {
        for stream in direct_srv.incoming() {
            if stop_srv.load(Ordering::SeqCst) {
                break;
            }
            if stream.is_ok() {
                hits_srv.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    // 绑定后立即释放一个空闲端口，用作必定不可达的本地代理端口。
    let dead_proxy_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let sub_url = format!("https://127.0.0.1:{direct_port}/sub");
    let old_body = "trojan://oldpw@198.51.100.12:443#OldProxyNode";
    let expected_msg = "代理连接不可用，未直连更新。请恢复代理后重试，或主动断开后手动更新。";

    ctl.import(old_body, false, Some("旧订阅".into())).unwrap();
    let sid = ctl.state().sources[0].id.clone();
    ctl.secrets.small.set(&key_url(&sid), &Secret::new(sub_url.clone())).unwrap();
    {
        let mut g = ctl.lock();
        if let Some(m) = g.settings.source_mut(&sid) {
            m.origin = "url".into();
            m.updated_at = None; // Exercise the scheduled fetch even just after import.
        }
        g.settings.selected = Some("OldProxyNode".into());
    }
    let cache_sentinel = (
        "https://cached.example/sentinel".into(),
        false,
        std::time::Instant::now(),
        ofvpn_core::subscription::Fetched {
            body: "trojan://keep@198.51.100.13:443#CachedSentinel".into(),
            userinfo: None,
        },
    );

    for conn_state in ["on", "down"] {
        {
            let mut g = ctl.lock();
            g.conn = conn_state.into();
            g.applied =
                Some(TrafficSettings { mode: Mode::Proxy, proxy_port: dead_proxy_port, ..TrafficSettings::default() });
            if let Some(m) = g.settings.source_mut(&sid) {
                m.last_error = None;
            }
            g.preview_cache = Some(cache_sentinel.clone());
        }
        sink.toasts.lock().unwrap().clear();

        // 1. 后台静默刷新：不发出直连、不弹窗、不写 last_error、不改 preview_cache，保留旧订阅
        ctl.refresh_background();
        assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "conn={conn_state} background refresh hit direct");
        assert!(sink.toasts.lock().unwrap().is_empty());
        assert_eq!(ctl.state().sources[0].last_error, None);
        assert!(ctl.lock().preview_cache.as_ref().is_some_and(|(u, ..)| u == "https://cached.example/sentinel"));
        assert_eq!(ctl.secrets.big.get(&key_body(&sid)).unwrap().unwrap().expose(), old_body);

        // 2. 手动预览、导入、刷新、编辑：全部拒绝直连并返回可读错误
        let pv = ctl.preview(&sub_url, false);
        assert_eq!(pv.error.as_deref(), Some(expected_msg));
        assert!(ctl.lock().preview_cache.as_ref().is_some_and(|(u, ..)| u == "https://cached.example/sentinel"));

        let imp_err = ctl.import(&sub_url, false, None).unwrap_err();
        assert_eq!(imp_err.code, "SUB_PROXY_UNAVAILABLE");
        assert_eq!(imp_err.msg, expected_msg);

        let ref_err = ctl.refresh(None).unwrap_err();
        assert_eq!(ref_err.code, "SUB_PROXY_UNAVAILABLE");
        assert_eq!(ref_err.msg, expected_msg);
        assert_eq!(ctl.state().sources[0].last_error.as_deref(), Some(expected_msg));

        let edit_err =
            ctl.set_source(&sid, &json!({ "url": format!("https://127.0.0.1:{direct_port}/new") })).unwrap_err();
        assert_eq!(edit_err.code, "SUB_PROXY_UNAVAILABLE");
        assert_eq!(edit_err.msg, expected_msg);
        assert_eq!(ctl.secrets.small.get(&key_url(&sid)).unwrap().unwrap().expose(), sub_url);

        assert_eq!(direct_hits.load(Ordering::SeqCst), 0, "conn={conn_state} leaked direct request");
        assert_eq!(svc.started.lock().unwrap().len(), 0, "failed refresh must not trigger reapply");
        assert!(ctl.state().nodes.iter().any(|n| n.name == "OldProxyNode"));
        let BuiltConfig { config: cfg, .. } = ctl.build_config("127.0.0.1:9090").unwrap();
        assert!(cfg["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "OldProxyNode"));
    }

    // 3. 主动断开（conn == off）后手动刷新允许直连请求抵达本地 socket
    {
        let mut g = ctl.lock();
        g.conn = "off".into();
        g.applied = None;
    }
    let _ = ctl.refresh(None);
    assert!(direct_hits.load(Ordering::SeqCst) >= 1, "disconnected refresh should attempt direct");

    stop.store(true, Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(("127.0.0.1", direct_port));
    srv_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn subscription_refresh_reports_unreadable_and_missing_urls() {
    let dir = tmp("refresh-read");
    let (mut ctl, _, _) = mk(&dir);
    let small = FaultStore::default();
    ctl.secrets = Arc::new(Secrets { small: Box::new(small.clone()), big: Box::new(FaultStore::default()) });
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("no readable URL")));
    let id = "example";
    ctl.lock().settings.upsert_source(SourceMeta { id: id.into(), origin: "url".into(), ..Default::default() });
    small.0.lock().unwrap().fail_read = 1;
    let err = ctl.refresh(Some(id.into())).unwrap_err();
    assert_eq!(err.code, "SECRET_STORE");
    assert!(!err.detail.contains("private diagnostic"));
    assert_eq!(ctl.lock().settings.source(id).unwrap().last_error.as_deref(), Some(err.msg.as_str()));
    ctl.lock().settings.source_mut(id).unwrap().last_error = Some(RESTORED_WITHOUT_CONTENT.into());
    assert_eq!(ctl.refresh(Some(id.into())).unwrap_err().code, "NO_SUB_URL");
    assert_eq!(ctl.lock().settings.source(id).unwrap().last_error.as_deref(), Some(RESTORED_WITHOUT_CONTENT));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn subscription_refresh_rolls_back_body_and_nodes_on_storage_failure() {
    for settings_failure in [false, true] {
        let dir = tmp("refresh-write");
        let (mut ctl, _, _) = mk(&dir);
        let big = FaultStore::default();
        ctl.secrets = Arc::new(Secrets { small: Box::new(FaultStore::default()), big: Box::new(big.clone()) });
        ctl.set_sub_fetcher(Arc::new(|_, _| {
            Ok(subscription::Fetched {
                body: "proxies:\n  - {name: New, type: trojan, server: example.com, port: 443, password: placeholder}"
                    .into(),
                userinfo: None,
            })
        }));
        let id = "example";
        ctl.lock().settings.upsert_source(SourceMeta {
            id: id.into(),
            origin: "url".into(),
            updated_at: Some(1),
            ..Default::default()
        });
        ctl.secrets.small.set(&key_url(id), &Secret::new("https://example.com/list")).unwrap();
        let old = "proxies:\n  - {name: Old, type: trojan, server: example.com, port: 443, password: placeholder}";
        big.set(&key_body(id), &Secret::new(old)).unwrap();
        ctl.lock().install_subscription(id, subscription::parse_any(old).unwrap().1);
        ctl.save_settings();
        if settings_failure {
            let file = dir.join("cfg/settings.json");
            std::fs::remove_file(&file).unwrap();
            std::fs::create_dir(file).unwrap();
        } else {
            big.0.lock().unwrap().fail_write = 2;
        }

        let result = ctl.refresh(Some(id.into()));
        assert!(big.get(&key_body(id)).unwrap().unwrap().expose() == old, "cached body must survive a failed refresh");
        assert_eq!(ctl.lock().parsed[id][0].name, "Old");
        assert_eq!(ctl.lock().settings.source(id).unwrap().updated_at, Some(1));
        assert_eq!(result.unwrap_err().code, "SECRET_STORE");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn subscription_refresh_selects_due_sources_individually_and_keeps_manual_refresh_explicit() {
    let dir = tmp("subscription-schedule");
    let (mut ctl, sink, _) = mk(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let observed = calls.clone();
    ctl.set_sub_fetcher(Arc::new(move |url, _| {
        let id = url.expose().rsplit('/').next().unwrap();
        observed.lock().unwrap().push(id.to_string());
        if id == "failed" {
            return Err(ofvpn_core::error::Error::Http("test failure".into()));
        }
        Ok(subscription::Fetched {
            body: format!(
                "proxies:\n  - {{name: {id}, type: trojan, server: 192.0.2.1, port: 443, password: {}}}",
                "x".repeat(8)
            ),
            userinfo: None,
        })
    }));
    let now = now_s();
    let old = Some(now - 4 * 3600);
    ctl.lock().settings.sub_refresh_interval = "3h".into();
    for (id, updated_at) in [
        ("failed", old),
        ("stale", old),
        ("fresh", Some(now)),
        ("disabled", old),
        ("inline", None),
        ("never", None),
        ("future", Some(u64::MAX)),
        ("missing", None),
    ] {
        ctl.lock().settings.upsert_source(SourceMeta {
            id: id.into(),
            enabled: id != "disabled",
            origin: if id == "inline" { "inline" } else { "url" }.into(),
            updated_at,
            ..SourceMeta::default()
        });
        // Even a leftover URL must not make a static source refreshable.
        if id != "missing" {
            ctl.secrets.small.set(&key_url(id), &Secret::new(format!("https://example.invalid/{id}"))).unwrap();
        }
    }
    let take_calls = || std::mem::take(&mut *calls.lock().unwrap());
    ctl.refresh_background();
    assert_eq!(take_calls(), ["failed", "stale", "never", "future"]);
    {
        let g = ctl.lock();
        let failed = g.settings.source("failed").unwrap();
        assert!(failed.last_error.is_none());
        assert_eq!(failed.updated_at, old);
        assert_eq!(g.settings.source("disabled").unwrap().updated_at, old);
        assert_eq!(g.settings.source("fresh").unwrap().updated_at, Some(now));
        for id in ["stale", "never", "future"] {
            assert!(g.settings.source(id).unwrap().updated_at.is_some_and(|t| t >= now && t <= now_s()));
            assert_eq!(g.parsed[id].len(), 1);
        }
    }
    ctl.refresh_background();
    assert_eq!(take_calls(), ["failed"], "retry only the failing source");
    assert!(sink.toasts.lock().unwrap().is_empty());
    ctl.lock().settings.sub_refresh_interval = "off".into();
    ctl.refresh_background();
    assert!(take_calls().is_empty());

    ctl.refresh(Some("disabled".into())).unwrap();
    assert_eq!(take_calls(), ["disabled"]);
    assert!(!ctl.lock().settings.source("disabled").unwrap().enabled);
    assert!(ctl.refresh(None).is_err());
    assert_eq!(take_calls(), ["failed", "stale", "fresh", "disabled", "never", "future"]);
    assert!(ctl.lock().settings.source("failed").unwrap().last_error.is_some());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn subscription_refresh_and_export_handle_placeholders_reenabled_by_profile_or_switch() {
    let dir = tmp("subscription-no-content");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("no URL was supplied")));
    assert!(ctl.lock().settings.sources.is_empty());
    let mut settings = Settings::default();
    settings.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
    settings.upsert_source(SourceMeta { id: "file".into(), origin: "inline".into(), ..Default::default() });
    settings.profiles.push(Profile {
        id: "home".into(),
        name: "Home".into(),
        sources: vec![OWN.into()],
        ..Default::default()
    });
    let legacy = backup::Backup::new(settings, Default::default()).to_json();
    assert_eq!(ctl.import_backup(&legacy, None).unwrap().missing_urls, 2);
    ctl.apply_profile("home").unwrap();
    ctl.set_source("file", &json!({"enabled":true})).unwrap();
    assert!(ctl.lock().settings.sources.iter().all(|m| m.enabled));
    ctl.refresh_background();
    let pass = "p".repeat(backup::MIN_PASSPHRASE_LEN);
    let report = ctl.export_backup(true, Some(&pass)).unwrap();
    assert!(report.encrypted && !report.with_secrets);
    let text = std::fs::read_to_string(report.path).unwrap();
    assert_eq!(ctl.import_backup(&text, Some(&pass)).unwrap().missing_urls, 2);
    assert!(ctl.lock().settings.sources.iter().all(|m| !m.enabled));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn proxy_sub_fetch_strategy_and_disconnected_direct_refresh() {
    let d = tmp("sub-proxy-strategy");
    let (mut ctl, sink, svc) = mk(&d);
    let calls: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let mode_flag = Arc::new(Mutex::new(String::from("proxy_fail")));

    let calls_cb = calls.clone();
    let flag_cb = mode_flag.clone();
    ctl.set_sub_fetcher(Arc::new(move |_url, proxy| {
        calls_cb.lock().unwrap().push(proxy.map(str::to_string));
        match flag_cb.lock().unwrap().as_str() {
            "proxy_fail" => Err(ofvpn_core::error::Error::Http("transport error (ConnectionFailed)".into())),
            "http_401" => Err(ofvpn_core::error::Error::Http("server returned HTTP 401".into())),
            "direct_ok" => Ok(ofvpn_core::subscription::Fetched {
                body: "trojan://newpw@198.51.100.22:443#NewDirectNode".into(),
                userinfo: None,
            }),
            _ => unreachable!(),
        }
    }));

    ctl.import("trojan://oldpw@198.51.100.21:443#KeepOldNode", false, Some("策略测试".into())).unwrap();
    let sid = ctl.state().sources[0].id.clone();
    ctl.secrets.small.set(&key_url(&sid), &Secret::new("https://sub.example.test/feed")).unwrap();
    {
        let mut g = ctl.lock();
        if let Some(m) = g.settings.source_mut(&sid) {
            m.origin = "url".into();
            m.updated_at = None; // Exercise the scheduled fetch even just after import.
        }
        g.conn = "on".into();
        g.applied = Some(TrafficSettings { mode: Mode::Proxy, proxy_port: 17890, ..TrafficSettings::default() });
    }

    // 1. 代理失败：只通过代理调用一次，绝无 None 直连尝试
    let err = ctl.refresh(None).unwrap_err();
    assert_eq!(err.code, "SUB_PROXY_UNAVAILABLE");
    assert_eq!(*calls.lock().unwrap(), vec![Some("http://127.0.0.1:17890".to_string())]);
    assert!(ctl.state().nodes.iter().any(|n| n.name == "KeepOldNode"));
    assert_eq!(svc.started.lock().unwrap().len(), 0);

    // 2. 代理连通但订阅服务器返回 401：保持 SUB_TOKEN_INVALID 语义而非误报代理不可用
    calls.lock().unwrap().clear();
    *mode_flag.lock().unwrap() = "http_401".into();
    let err = ctl.refresh(None).unwrap_err();
    assert_eq!(err.code, "SUB_TOKEN_INVALID");
    assert_eq!(*calls.lock().unwrap(), vec![Some("http://127.0.0.1:17890".to_string())]);

    // 3. 后台刷新在代理不可用时不修改 last_error 且不发 toast
    {
        let mut g = ctl.lock();
        g.conn = "down".into();
        g.applied = Some(TrafficSettings { mode: Mode::Both, proxy_port: 17890, ..TrafficSettings::default() });
        if let Some(m) = g.settings.source_mut(&sid) {
            m.last_error = None;
        }
    }
    sink.toasts.lock().unwrap().clear();
    calls.lock().unwrap().clear();
    *mode_flag.lock().unwrap() = "proxy_fail".into();
    ctl.refresh_background();
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(*calls.lock().unwrap(), vec![Some("http://127.0.0.1:17890".to_string())]);
    assert_eq!(ctl.state().sources[0].last_error, None);
    assert!(sink.toasts.lock().unwrap().is_empty());

    // 4. 断开后手动刷新走直连（None）并更新节点列表
    {
        let mut g = ctl.lock();
        g.conn = "off".into();
        g.applied = None;
    }
    calls.lock().unwrap().clear();
    *mode_flag.lock().unwrap() = "direct_ok".into();
    ctl.refresh(None).unwrap();
    assert_eq!(*calls.lock().unwrap(), vec![None]);
    assert!(ctl.state().nodes.iter().any(|n| n.name == "NewDirectNode"));
    assert!(!ctl.state().nodes.iter().any(|n| n.name == "KeepOldNode"));

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn connect_preflight_blocks_conflicting_tun_and_external_sysproxy() {
    let d = tmp("preflight-conflicts");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.import("trojan://pw@198.51.100.31:443#PreflightNode", false, None).unwrap();

    // 1. 活跃第三方 TUN 网卡：TUN 模式连接被拦截，核心未启动，提示 CONFLICT_TUN_ADAPTER
    ctl.set_tun_conflict_probe(|| Some("Mihomo".into()));
    ctl.connect();
    // The connect worker sets conn to off before it emits the conflict toast.
    wait_for("tun conflict returns conn to off and reports CONFLICT_TUN_ADAPTER", || {
        ctl.state().conn == "off"
            && sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("CONFLICT_TUN_ADAPTER"))
    });
    assert_eq!(svc.started.lock().unwrap().len(), 0);

    // 2. 清除 TUN 冲突，但存在残留外部死代理：纯 TUN 模式被拦截并提示 CONFLICT_EXTERNAL_PROXY
    ctl.set_tun_conflict_probe(|| None);
    let dead_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let backend = Arc::new(crate::sysproxy::MemoryBackend(Mutex::new(crate::sysproxy::ProxyState {
        flags: crate::sysproxy::DIRECT | crate::sysproxy::PROXY,
        server: Some(format!("127.0.0.1:{dead_port}")),
        bypass: Some("<local>".into()),
        autoconfig_url: None,
    })));
    ctl.set_sysproxy(SysProxy::new(Box::new(backend), d.join("cfg/sysproxy-backup.json")));
    sink.toasts.lock().unwrap().clear();
    ctl.connect();
    wait_for("external proxy conflict returns conn to off and reports CONFLICT_EXTERNAL_PROXY", || {
        ctl.state().conn == "off"
            && sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("CONFLICT_EXTERNAL_PROXY"))
    });
    assert_eq!(svc.started.lock().unwrap().len(), 0);

    // 3. 切为系统代理模式（Mode::Proxy）时不受纯 TUN 的外部代理预检拦截，可正常推进到服务校验
    let proxy_port = free_port();
    ctl.set_settings(&json!({ "traffic": { "mode": "proxy", "proxyPort": proxy_port } })).unwrap();
    sink.toasts.lock().unwrap().clear();
    ctl.connect();
    wait_for("proxy mode reaches fake service validation", || !svc.started.lock().unwrap().is_empty());
    assert!(!sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("CONFLICT_EXTERNAL_PROXY")));

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn check_groups_skips_unavailable_members_and_ignores_failed_select() {
    let d = tmp("check-groups-avail-select");
    let (ctl, sink, _) = mk(&d);
    // A 与 B 使用同一服务器地址（同出口 IP 自动切换），X 未进入本轮内核（如未解析/跳过）
    ctl.import(
        "trojan://dummy@198.51.100.9:443#A\n\
         trojan://dummy@198.51.100.55:443#X\n\
         trojan://dummy@198.51.100.9:8443#B",
        false,
        None,
    )
    .unwrap();
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": true,
            "rules": [],
            "groups": [{"id": "ai", "name": "AI 出口", "type": "fallback", "members": ["A", "X", "B"], "manualMember": null}]
        }
    }))
    .unwrap();

    // 场景 A：clash.select 成功时，group_available 中的 ["A", "B"] 会跳过不存在的 X 直接切到 B
    let select_ok = Arc::new(AtomicBool::new(false));
    let select_ok_flag = select_ok.clone();
    let api = NodeTestApi::new(move |req| {
        if req.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.4"}"#.into())
        } else if req.starts_with("GET /proxies/group-ai ") || req.starts_with("GET /proxies/group%2Dai ") {
            (200, r#"{"now":"A","all":["A","B"]}"#.into())
        } else if req.starts_with("PUT /proxies/group-ai ") || req.starts_with("PUT /proxies/group%2Dai ") {
            if select_ok_flag.load(Ordering::Relaxed) {
                (204, String::new())
            } else {
                (500, r#"{"message":"not found"}"#.into())
            }
        } else {
            // 探测 A 持续返回 504（线路不可用）
            (504, "{}".into())
        }
    });
    api.attach(&ctl);
    let clash = ctl.lock().clash.clone().unwrap();
    let epoch = {
        let mut g = ctl.lock();
        g.gen = 1;
        g.gen
    };

    // 连续两次探测失败，但此时 clash.select 返回 500：绝不能记录 failover 或改写 group_current
    sink.toasts.lock().unwrap().clear();
    ctl.check_groups(epoch, &clash);
    ctl.check_groups(epoch, &clash);
    {
        let g = ctl.lock();
        assert_eq!(g.group_current.get("ai").map(String::as_str), Some("A"));
        assert_eq!(g.stats.failover.len(), 0);
    }
    assert!(sink.toasts.lock().unwrap().is_empty(), "unexpected toasts: {:?}", *sink.toasts.lock().unwrap());

    // 允许 clash.select 返回 204 后再次触发：自动跳过 X 切到 B
    select_ok.store(true, Ordering::Relaxed);
    ctl.check_groups(epoch, &clash);
    {
        let g = ctl.lock();
        assert_eq!(g.group_current.get("ai").map(String::as_str), Some("B"));
        assert_eq!(g.group_available.get("ai").cloned(), Some(vec!["A".into(), "B".into()]));
        assert_eq!(g.stats.failover.len(), 1);
        assert_eq!(g.stats.failover[0].to, "B");
    }
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.description.as_deref() == Some("切换到 B")));

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn group_pending_invalidates_on_edit_and_decline_never_writes_invalid_manual_member() {
    let d = tmp("group-pending-validation");
    let (ctl, _, _) = mk(&d);
    ctl.import(
        "trojan://dummy@198.51.100.9:443#A\n\
         trojan://dummy@198.51.100.10:443#B\n\
         trojan://dummy@198.51.100.11:443#C",
        false,
        None,
    )
    .unwrap();
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": true,
            "rules": [],
            "groups": [{"id": "ai", "name": "AI 出口", "type": "fallback", "members": ["A", "B"], "manualMember": null}]
        }
    }))
    .unwrap();

    // 1. 编辑 routing 组时应立即清除尚未确认的 group_pending
    {
        let mut g = ctl.lock();
        g.group_pending
            .insert("ai".into(), PendingGroupSwitch { from: "A".into(), to: "B".into(), from_ip: None, to_ip: None });
    }
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": true,
            "rules": [],
            "groups": [{"id": "ai", "name": "AI 出口", "type": "fallback", "members": ["B", "C"], "manualMember": null}]
        }
    }))
    .unwrap();
    assert!(ctl.lock().group_pending.is_empty());

    // 2. 若 pending 的 from ("A") 已不在组 ["B", "C"] 内，decline 不得写入非法 manual_member
    {
        let mut g = ctl.lock();
        g.group_pending
            .insert("ai".into(), PendingGroupSwitch { from: "A".into(), to: "B".into(), from_ip: None, to_ip: None });
    }
    ctl.confirm_group_switch("ai", false).unwrap();
    assert!(ctl.lock().group_pending.is_empty());
    assert_eq!(ctl.lock().settings.routing.groups[0].manual_member, None);
    // 确保路由依然合法，后续无关 set_settings 不会因为非法 manual_member 被 rules::validate 拒绝
    assert!(ofvpn_core::rules::validate(&ctl.lock().settings.routing).is_ok());
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();

    // 3. 若 pending 的 to ("A") 已不在组内，accept 必须拒绝并清除过期 pending
    let api = NodeTestApi::new(|_| (204, String::new()));
    api.attach(&ctl);
    {
        let mut g = ctl.lock();
        g.group_pending
            .insert("ai".into(), PendingGroupSwitch { from: "B".into(), to: "A".into(), from_ip: None, to_ip: None });
    }
    let err = ctl.confirm_group_switch("ai", true).unwrap_err();
    assert_eq!(err.code, "CANNOT_CHANGE");
    assert!(ctl.lock().group_pending.is_empty());

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn on_network_or_power_resume_runs_trailing_check_after_debounce_window() {
    let d = tmp("net-resume-trailing");
    let (mut ctl, _, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#A", false, None).unwrap();
    ctl.select_node(Some("A".into())).unwrap();
    ctl.set_net_resume_debounce(Duration::from_millis(60));
    let v6 = Arc::new(AtomicBool::new(false));
    let v6_probe = v6.clone();
    ctl.set_ipv6_probe(move || v6_probe.load(Ordering::Relaxed));
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.gen = 1;
        g.applied = Some(TrafficSettings { ipv6: false, ..TrafficSettings::default() });
    }

    // 首次通知：v6=false 未变化，不触发 reapply，但开启 60ms 防抖窗口
    ctl.on_network_or_power_resume("network");
    assert_eq!(svc.started.lock().unwrap().len(), 0);

    // 窗口内 IPv6 RA 收敛并再次收到恢复事件：立刻断言尚未触发，随后窗口到期自动补查并触发 reapply
    v6.store(true, Ordering::Relaxed);
    ctl.on_network_or_power_resume("network-ra");
    assert_eq!(svc.started.lock().unwrap().len(), 0);
    wait_for("trailing resume check reapplies with ipv6", || svc.started.lock().unwrap().len() == 1);
    let started = svc.started.lock().unwrap();
    let tun_addrs = started[0]["inbounds"][0]["address"].as_array().unwrap();
    assert!(tun_addrs.iter().any(|a| a.as_str().unwrap_or("").contains(':')));
    drop(started);

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn update_checks_downloads_badges_and_disconnects_before_install() {
    use std::io::{Read as _, Write as _};

    let payload = b"MZ-fake-ofvpn-setup-0.4.99-binary-content".to_vec();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let filename = crate::updater::installer_filename("9.9.9");
    let (manifest_json, pub_hex) =
        crate::updater::tests::test_release([17u8; 32], "9.9.9", &payload, &format!("http://{addr}"));

    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv2 = stop_srv.clone();
    let payload2 = payload.clone();
    let srv = std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_srv2.load(Ordering::Relaxed) {
                break;
            }
            let Ok(mut s) = stream else { break };
            let mut req_buf = [0u8; 1024];
            let n = s.read(&mut req_buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let line = req.lines().next().unwrap_or("");
            if line.starts_with("GET /latest.json ") {
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    manifest_json.len()
                );
                let _ = s.write_all(&manifest_json);
            } else if line.starts_with(&format!("GET /{filename} ")) {
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload2.len()
                );
                let _ = s.write_all(&payload2);
            } else {
                let _ = write!(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        }
    });

    let d = tmp("update-flow");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.set_update_config(
        vec![format!("http://{addr}/broken.json"), format!("http://{addr}/latest.json")],
        pub_hex.clone(),
        true,
    );
    let launched: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let launched2 = launched.clone();
    ctl.set_update_installer_launcher(move |p| {
        launched2.lock().unwrap().push(p.to_path_buf());
        Ok(())
    });

    // 1. 静默检查发现新版本并亮起红点，同时自动后台下载完成至 ready
    let st = ctl.check_update(false).unwrap();
    assert_eq!(st.latest_version.as_deref(), Some("9.9.9"));
    assert!(st.has_badge);
    wait_for("background update download completes and verifies", || ctl.state().update.status == "ready");
    let ready_st = ctl.state().update;
    assert!(ready_st.has_badge);
    let installer_path = PathBuf::from(ready_st.downloaded_path.as_ref().unwrap());
    assert!(installer_path.is_file());
    assert!(installer_path.ends_with(crate::updater::installer_filename("9.9.9")));
    assert_eq!(ready_st.total_bytes, payload.len() as u64);
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == "发现新版本并已就绪"));

    // 2. 跳过当前版本可消除红点，清除跳过标志恢复红点
    ctl.set_settings(&json!({"skippedUpdateVersion": "9.9.9"})).unwrap();
    assert!(!ctl.state().update.has_badge);
    ctl.set_settings(&json!({"skippedUpdateVersion": null})).unwrap();
    assert!(ctl.state().update.has_badge);

    // 3. 已连接状态下安装：必须先同步断开连接，确认 conn == "off" 后再拉起安装程序
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.applied = Some(TrafficSettings::default());
    }
    assert!(ctl.install_update().unwrap());
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(svc.stops.load(Ordering::SeqCst), 1);
    assert_eq!(launched.lock().unwrap().as_slice(), std::slice::from_ref(&installer_path));

    // 4. 若本地安装包在落盘后被篡改，执行前二次校验必须拒绝安装
    std::fs::write(&installer_path, b"tampered-installer-payload").unwrap();
    let err = ctl.install_update().unwrap_err();
    assert_eq!(err.code, "UPDATE_SIG_INVALID");
    assert_eq!(launched.lock().unwrap().len(), 1);

    // 5. 若断开连接时服务未确认停止导致 conn != "off"，拒绝启动安装程序
    struct StubbornSvc;
    impl CoreBackend for StubbornSvc {
        fn call(&self, req: &Request) -> Result<Response, String> {
            match req {
                Request::Stop => Ok(Response::Status(CoreStatus {
                    running: true,
                    wanted: true,
                    protected: true,
                    ..CoreStatus::default()
                })),
                _ => Ok(Response::Status(CoreStatus::default())),
            }
        }
        fn install(&self) -> Result<(), String> {
            Ok(())
        }
    }
    let d2 = tmp("update-disconnect-fail");
    let sink2 = Arc::new(Sink::default());
    let mut ctl2 = Ctl::new(
        Paths { config_dir: d2.join("cfg"), install_dir: d2.join("install"), app_exe: d2.join("install/ofVPN.exe") },
        Secrets {
            small: Box::new(FileStore::new(d2.join("small.json"))),
            big: Box::new(FileStore::new(d2.join("big.json"))),
        },
        Arc::new(StubbornSvc),
        sink2,
    );
    ctl2.set_update_config(vec![format!("http://{addr}/latest.json")], pub_hex, true);
    let launched_never = Arc::new(AtomicBool::new(false));
    let launched_never2 = launched_never.clone();
    ctl2.set_update_installer_launcher(move |_| {
        launched_never2.store(true, Ordering::SeqCst);
        Ok(())
    });
    ctl2.check_update(false).unwrap();
    wait_for("ctl2 ready", || ctl2.state().update.status == "ready");
    {
        let mut g = ctl2.lock();
        g.conn = "on".into();
        g.applied = Some(TrafficSettings::default());
    }
    let err2 = ctl2.install_update().unwrap_err();
    assert_eq!(err2.code, "UPDATE_DISCONNECT_FAILED");
    assert!(!launched_never.load(Ordering::SeqCst));

    stop_srv.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(addr);
    let _ = srv.join();
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn feedback_issue_url_excludes_sensitive_data_and_validates_category() {
    let d = tmp("feedback-url");
    let (mut ctl, _, _) = mk(&d);
    ctl.set_sub_fetcher(Arc::new(|_, _| {
        Ok(ofvpn_core::subscription::Fetched {
            body: "trojan://super_secret_pw@203.0.113.88:443#SecretNode-123".into(),
            userinfo: None,
        })
    }));
    ctl.import("https://secret-user:secret-pass@sub.example.com/api/sub_token_999", true, Some("保密订阅".into()))
        .unwrap();

    let opened: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let opened2 = opened.clone();
    ctl.set_external_url_opener(move |u| {
        *opened2.lock().unwrap() = Some(u.to_string());
        Ok(())
    });

    let url = ctl.open_feedback_issue(Some("bug"), Some("开启 TUN 后无法握手")).unwrap();
    assert_eq!(opened.lock().unwrap().as_deref(), Some(url.as_str()));
    assert!(url.starts_with("https://github.com/ofwangzi/of-vpn/issues/new?"));
    let parsed = url::Url::parse(&url).unwrap();
    let qp: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(qp.get("labels").map(String::as_str), Some("bug"));
    assert!(qp["title"].starts_with("[Bug] "));
    assert!(qp["body"].contains(env!("CARGO_PKG_VERSION")));
    assert!(qp["body"].contains("1 个订阅 / 1 条节点"));
    for secret_piece in [
        "secret-user",
        "secret-pass",
        "sub.example.com",
        "sub_token_999",
        "SecretNode-123",
        "203.0.113.88",
        "super_secret_pw",
    ] {
        assert!(!url.contains(secret_piece), "issue URL leaked secret piece {secret_piece}: {url}");
    }

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn isp_custom_scope_and_cross_subscription_chain_validate() {
    let d = tmp("isp-cross-sub");
    let (ctl, _, _) = mk(&d);
    // 仅有第三方订阅 A 与 B（无自建 VPS）
    ctl.import("trojan://pw@198.51.100.11:443#SubA-Entry", false, Some("订阅 A".into())).unwrap();
    ctl.import("trojan://pw@198.51.100.22:443#SubB-Exit", false, Some("订阅 B".into())).unwrap();
    let st = ctl.state();
    let src_a = st.sources.iter().find(|s| s.name == "订阅 A").unwrap().id.clone();

    // 作用范围 = own 但没有自建源 -> 拒绝
    assert!(ctl
        .save_isp(
            IspSettings {
                enabled: true,
                scope: "own".into(),
                server: "203.0.113.10".into(),
                port: 1080,
                ..Default::default()
            },
            None,
        )
        .is_err());

    // 纯第三方订阅可选择 scope = all 开启固定出口服务器
    ctl.save_isp(
        IspSettings {
            enabled: true,
            scope: "all".into(),
            server: "203.0.113.10".into(),
            port: 1080,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let built_all = ctl.build_config("127.0.0.1:19090").unwrap();
    assert_eq!(built_all.config["route"]["final"], "isp-exit");

    // 跨订阅链式代理：订阅 A 入口 -> 订阅 B 线路作为出口
    ctl.save_isp(
        IspSettings {
            enabled: true,
            exit_kind: "node".into(),
            exit_node: Some("SubB-Exit".into()),
            scope: "sources".into(),
            entry_sources: vec![src_a.clone()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let built_chain = ctl.build_config("127.0.0.1:19091").unwrap();
    let outbounds = built_chain.config["outbounds"].as_array().unwrap();
    let exit_ob = outbounds.iter().find(|o| o["tag"] == "isp-exit").unwrap();
    assert_eq!(exit_ob["type"], "trojan");
    assert_eq!(exit_ob["server"], "198.51.100.22");
    assert_eq!(exit_ob["detour"], "proxy");
    let proxy_ob = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
    let proxy_members: Vec<&str> =
        proxy_ob["outbounds"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(proxy_members.contains(&"SubA-Entry"));
    assert!(!proxy_members.contains(&"SubB-Exit"), "出口节点绝不进入前置入口防环路");

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn autostart_history_reconnect_obeys_safety_boundaries() {
    let d = tmp("autostart-history");
    let (ctl, sink, svc) = mk(&d);
    ctl.import(
        "trojan://pw@198.51.100.31:443#Line-One\ntrojan://pw@198.51.100.32:443#Line-Two",
        false,
        Some("订阅".into()),
    )
    .unwrap();

    // 默认关闭：即便开启开机启动，也不会自动建连
    assert!(!ctl.lock().settings.auto_connect_on_start);
    ctl.auto_connect_on_startup().unwrap();
    assert!(svc.started.lock().unwrap().is_empty());

    // 显式开启但尚无成功连接历史：不盲目建连
    {
        let mut g = ctl.lock();
        g.settings.autostart = true;
        g.settings.auto_connect_on_start = true;
    }
    ctl.auto_connect_on_startup().unwrap();
    assert!(svc.started.lock().unwrap().is_empty());

    // 历史记录指向不存在的线路：严格中止，绝不静默切换到 Line-One / Line-Two
    {
        let mut g = ctl.lock();
        g.settings.last_connected_line = Some("Deleted-Line".into());
    }
    assert!(ctl.auto_connect_on_startup().is_err());
    assert!(svc.started.lock().unwrap().is_empty());

    // 历史记录指向存在的 Line-Two：锁定只连回 Line-Two 并发起单次连接
    {
        let mut g = ctl.lock();
        g.settings.last_connected_line = Some("Line-Two".into());
        g.settings.selected = Some("Line-One".into());
    }
    ctl.auto_connect_on_startup().unwrap();
    for _ in 0..100 {
        if !svc.started.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let started = svc.started.lock().unwrap();
    assert_eq!(started.len(), 1);
    let proxy_default = started[0]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "proxy")
        .and_then(|o| o["default"].as_str());
    assert_eq!(proxy_default, Some("Line-Two"));
    drop(started);
    wait_for("non-blocking startup failure notice", || {
        sink.toasts.lock().unwrap().iter().any(|toast| toast.title == "开机自动连接失败")
    });
    assert_eq!(ctl.lock().settings.selected.as_deref(), Some("Line-One"));
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn save_isp_falls_back_selected_node_excluded_by_entry_scope() {
    let d = tmp("isp-selected-fallback");
    let (ctl, _, _) = mk(&d);
    ctl.import("trojan://pw@198.51.100.11:443#SubA-Entry", false, Some("订阅 A".into())).unwrap();
    ctl.import("trojan://pw@198.51.100.22:443#SubB-Exit", false, Some("订阅 B".into())).unwrap();
    let st = ctl.state();
    let src_a = st.sources.iter().find(|s| s.name == "订阅 A").unwrap().id.clone();

    // 用户先手动选中订阅 B 的节点，再启用仅允许订阅 A 作为入口且订阅 B 节点作为出口的链式代理
    ctl.select_node(Some("SubB-Exit".into())).unwrap();
    assert_eq!(ctl.lock().settings.selected.as_deref(), Some("SubB-Exit"));

    ctl.save_isp(
        IspSettings {
            enabled: true,
            exit_kind: "node".into(),
            exit_node: Some("SubB-Exit".into()),
            scope: "sources".into(),
            entry_sources: vec![src_a],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_ne!(
        ctl.lock().settings.selected.as_deref(),
        Some("SubB-Exit"),
        "被入口范围排除或作为出口的选中项应自动回退"
    );
    let built = ctl.build_config("127.0.0.1:19092").unwrap();
    assert_eq!(built.config["route"]["final"], "isp-exit");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn autostart_history_reconnect_rejects_isp_conflict_and_restores_selection_on_fail() {
    let d = tmp("autostart-isp-conflict");
    let (ctl, _, svc) = mk(&d);
    ctl.import("trojan://pw@198.51.100.41:443#Entry-Line", false, Some("订阅 A".into())).unwrap();
    ctl.import("trojan://pw@198.51.100.42:443#Exit-Line", false, Some("订阅 B".into())).unwrap();
    let src_a = ctl.state().sources.iter().find(|s| s.name == "订阅 A").unwrap().id.clone();

    // 开启链式出口：Exit-Line 被设为第二跳出口，此时若 last_connected_line 仍指向 Exit-Line，严禁擅自回退到 Entry-Line
    ctl.save_isp(
        IspSettings {
            enabled: true,
            exit_kind: "node".into(),
            exit_node: Some("Exit-Line".into()),
            scope: "sources".into(),
            entry_sources: vec![src_a],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    {
        let mut g = ctl.lock();
        g.settings.autostart = true;
        g.settings.auto_connect_on_start = true;
        g.settings.selected = None;
        g.settings.last_connected_line = Some("Exit-Line".into());
    }
    assert!(ctl.auto_connect_on_startup().is_err(), "历史线路已作为链式出口时必须跳过开机自动连接");
    assert!(svc.started.lock().unwrap().is_empty());
    assert_eq!(ctl.lock().settings.selected, None, "跳过开机连接时不得篡改原有自动选线偏好");

    // FakeSvc 验证配置后会返回启动失败：结束后应无痕恢复原 selected = None，不永久锁死单节点
    {
        let mut g = ctl.lock();
        g.settings.last_connected_line = Some("Entry-Line".into());
    }
    ctl.auto_connect_on_startup().unwrap();
    for _ in 0..100 {
        if ctl.lock().conn == "off" && !svc.started.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert_eq!(ctl.lock().conn, "off");
    assert_eq!(ctl.lock().settings.selected, None, "开机自动连接失败后必须恢复原有选线偏好");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn profile_selected_during_initial_start_reaches_the_running_core() {
    use std::sync::mpsc;

    let d = tmp("profile-during-initial-start");
    let (mut ctl, _, _) = mk(&d);
    let service = Arc::new(RunningSvc::new(&d));
    ctl.backend = service.clone();
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.set_settings(&json!({"dns": {"fakeip": false}})).unwrap();
    ctl.save_profile("Real DNS", None).unwrap();
    let profile = ctl.lock().settings.profiles[0].id.clone();
    ctl.set_settings(&json!({"dns": {"fakeip": true}})).unwrap();

    // The first Start has built the FakeIP config but has yet to publish it as running.
    let (built, observed) = mpsc::channel();
    let (resume, gate) = mpsc::channel();
    let first = Mutex::new(Some(gate));
    ctl.set_tun_conflict_probe(move || {
        if let Some(gate) = first.lock().unwrap().take() {
            built.send(()).unwrap();
            gate.recv_timeout(Duration::from_secs(15)).unwrap();
        }
        None
    });
    ctl.connect();
    observed.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(ctl.lock().conn, "connecting");
    let applying = {
        let ctl = ctl.clone();
        let profile = profile.clone();
        std::thread::spawn(move || ctl.apply_profile(&profile))
    };
    wait_for("new profile saved during startup", || !ctl.lock().settings.dns.fakeip);
    resume.send(()).unwrap();
    applying.join().unwrap().unwrap();
    wait_for("new profile applied", || ctl.lock().running_profile.as_ref() == Some(&profile));

    let starts = service.started.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0]["experimental"]["cache_file"]["store_fakeip"], true);
    assert_eq!(starts[1]["experimental"]["cache_file"]["store_fakeip"], false);
    drop(starts);
    ctl.disconnect();
}

#[test]
fn line_only_profile_switch_uses_clash_and_publishes_only_success() {
    struct ProtectedService {
        starts: AtomicUsize,
    }
    impl CoreBackend for ProtectedService {
        fn call(&self, request: &Request) -> Result<Response, String> {
            Ok(match request {
                Request::Status => {
                    Response::Status(CoreStatus { wanted: true, running: true, protected: true, ..Default::default() })
                }
                Request::Ping => Response::Pong { service_version: "test".into() },
                Request::Stop => Response::Status(CoreStatus::default()),
                Request::Start { .. } => {
                    self.starts.fetch_add(1, Ordering::SeqCst);
                    Response::Error { message: "unexpected cold Start".into() }
                }
                _ => unreachable!("unexpected request"),
            })
        }

        fn install(&self) -> Result<(), String> {
            Err("test service does not install".into())
        }
    }

    let dir = tmp("line-only-profile");
    let (mut ctl, _, _) = mk(&dir);
    let svc = Arc::new(ProtectedService { starts: AtomicUsize::new(0) });
    ctl.backend = svc.clone();
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.1".into())));
    ctl.set_tun_conflict_probe(|| None);
    ctl.import("trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Two", false, None).unwrap();
    let first_profile = {
        let mut g = ctl.lock();
        let p = Profile {
            id: "one".into(),
            name: "First line".into(),
            sources: g.settings.enabled_source_ids(),
            selected: Some("One".into()),
            routing: g.settings.routing.clone(),
            traffic: g.settings.traffic.clone(),
            dns: g.settings.dns.clone(),
            ..Default::default()
        };
        g.settings.selected.clone_from(&p.selected);
        g.settings.profiles = vec![
            p.clone(),
            Profile { id: "two".into(), name: "Second line".into(), selected: Some("Two".into()), ..p.clone() },
        ];
        p
    };
    let switch_count = Arc::new(AtomicUsize::new(0));
    let count = switch_count.clone();
    let api = NodeTestApi::new(move |request| {
        if request.starts_with("GET /version ") {
            return (200, json!({ "version": "1.14.7" }).to_string());
        }
        if request.starts_with("GET /proxies/proxy ") {
            let now = if count.load(Ordering::SeqCst) == 0 { "One" } else { "Two" };
            return (200, json!({ "now": now, "all": ["auto", "One", "Two"] }).to_string());
        }
        if request.starts_with("PUT /proxies/proxy ") {
            return if count.fetch_add(1, Ordering::SeqCst) == 0 {
                (204, String::new())
            } else {
                (400, json!({ "message": "Selector update error: not found" }).to_string())
            };
        }
        (404, "{}".into())
    });
    let built = ctl.build_config(&api.listen).unwrap();
    api.attach(&ctl);
    let epoch = {
        let mut g = ctl.lock();
        g.applied = Some(built.traffic);
        g.applied_fingerprint = Some(built.fingerprint);
        g.running_profile = Some(first_profile.id.clone());
        g.settings.last_listen = Some(api.listen.clone());
        g.gen
    };

    ctl.apply_profile("two").unwrap();
    assert_eq!(ctl.state().active_profile.as_deref(), Some("two"));
    assert_eq!(ctl.lock().gen, epoch);
    assert_eq!(ctl.lock().settings.last_listen.as_deref(), Some(api.listen.as_str()));
    assert_eq!(ctl.lock().settings.last_connected_line.as_deref(), Some("Two"));
    assert_eq!(switch_count.load(Ordering::SeqCst), 1);
    assert_eq!(svc.starts.load(Ordering::SeqCst), 0);

    ctl.apply_profile("two").unwrap();
    assert_eq!(switch_count.load(Ordering::SeqCst), 1, "the live target is already selected");
    assert!(ctl.apply_profile(&first_profile.id).is_err());
    assert_eq!(switch_count.load(Ordering::SeqCst), 2);
    assert_eq!(ctl.state().active_profile.as_deref(), Some("two"));
    assert_eq!(ctl.lock().settings.last_connected_line.as_deref(), Some("Two"));
    assert_eq!(ctl.lock().gen, epoch);
    assert_eq!(svc.starts.load(Ordering::SeqCst), 0);
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn select_node_hot_switch_syncs_running_profile_and_active_without_polluting_old_exit_ip() {
    let dir = tmp("select-node-sync-profile-exit-ip");
    let (mut ctl, _, _) = mk(&dir);
    ctl.exit_ip_probe = Some(Arc::new(|| Some("203.0.113.2".into())));
    ctl.import("trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Two", false, None).unwrap();
    {
        let mut g = ctl.lock();
        let p = Profile {
            id: "one".into(),
            name: "First".into(),
            sources: g.settings.enabled_source_ids(),
            selected: Some("One".into()),
            routing: g.settings.routing.clone(),
            traffic: g.settings.traffic.clone(),
            dns: g.settings.dns.clone(),
            ..Default::default()
        };
        g.settings.selected = Some("One".into());
        g.settings.profiles =
            vec![p.clone(), Profile { id: "two".into(), name: "Second".into(), selected: Some("Two".into()), ..p }];
    }
    let switched = Arc::new(AtomicUsize::new(0));
    let sw = switched.clone();
    let api = NodeTestApi::new(move |request| {
        if request.starts_with("GET /proxies/proxy ") {
            let now = if sw.load(Ordering::SeqCst) == 0 { "One" } else { "Two" };
            return (200, json!({ "now": now, "all": ["auto", "One", "Two"] }).to_string());
        }
        if request.starts_with("PUT /proxies/proxy ") {
            sw.fetch_add(1, Ordering::SeqCst);
            return (204, String::new());
        }
        (404, "{}".into())
    });
    api.attach(&ctl);
    {
        let mut g = ctl.lock();
        g.active = Some("One".into());
        g.running_profile = Some("one".into());
        g.node_exit_ips.insert("One".into(), "198.51.100.1".into());
    }

    ctl.select_node(Some("Two".into())).unwrap();
    wait_for("hot switch updates active, running_profile and exit ip", || {
        let g = ctl.lock();
        g.active.as_deref() == Some("Two")
            && g.running_profile.as_deref() == Some("two")
            && g.exit_ip.as_deref() == Some("203.0.113.2")
    });
    assert_eq!(ctl.state().active_profile.as_deref(), Some("two"));
    let g = ctl.lock();
    assert_eq!(g.node_exit_ips.get("One").map(String::as_str), Some("198.51.100.1"));
    assert_eq!(g.node_exit_ips.get("Two").map(String::as_str), Some("203.0.113.2"));
    drop(g);
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn apply_profile_and_apply_pending_reload_do_not_hold_data_ops_during_connection_ops() {
    let dir = tmp("no-data-ops-while-reloading");
    let (ctl, _, _) = mk(&dir);
    ctl.import("trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Two", false, None).unwrap();
    {
        let mut g = ctl.lock();
        let p = Profile {
            id: "one".into(),
            name: "First".into(),
            sources: g.settings.enabled_source_ids(),
            selected: Some("One".into()),
            routing: g.settings.routing.clone(),
            traffic: g.settings.traffic.clone(),
            dns: g.settings.dns.clone(),
            ..Default::default()
        };
        g.settings.selected = Some("One".into());
        g.settings.profiles =
            vec![p.clone(), Profile { id: "two".into(), name: "Second".into(), selected: Some("Two".into()), ..p }];
        g.conn = "on".into();
        g.gen = 1;
    }

    // 1. apply_profile 在等待 connection_ops 期间必须已释放 data_ops
    let conn_guard = ctl.connection_ops.lock().unwrap();
    let ctl_bg = ctl.clone();
    let t1 = std::thread::spawn(move || ctl_bg.apply_profile("two"));
    wait_for("apply_profile persisted new selection", || ctl.lock().settings.selected.as_deref() == Some("Two"));
    // 带超时断言 rename_profile（需 data_ops），避免退化时永久挂死测试套件
    let (r1_tx, r1_rx) = std::sync::mpsc::channel();
    let ctl_r1 = ctl.clone();
    std::thread::spawn(move || {
        let _ = r1_tx.send(ctl_r1.rename_profile("one", "First-Renamed"));
    });
    r1_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("apply_profile must not hold data_ops while waiting on connection_ops")
        .unwrap();
    drop(conn_guard);
    // FakeSvc 无运行内核时 apply_profile 应完整走完并返回 Err（而非 panic）
    assert!(t1.join().unwrap().is_err());

    // 2. apply_pending_reload 在等待 connection_ops 期间也不应持有 data_ops
    let safety = ctl.build_config("127.0.0.1:19090").unwrap().reload_safety;
    assert!(safety.is_some());
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.pending_reload = true;
        g.applied_reload_safety = safety;
    }
    let conn_guard = ctl.connection_ops.lock().unwrap();
    let ctl_bg = ctl.clone();
    let t2 = std::thread::spawn(move || ctl_bg.apply_pending_reload());
    let (r2_tx, r2_rx) = std::sync::mpsc::channel();
    let ctl_r2 = ctl.clone();
    std::thread::spawn(move || {
        let _ = r2_tx.send(ctl_r2.rename_profile("one", "First-Renamed-2"));
    });
    r2_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("apply_pending_reload must not hold data_ops while waiting on connection_ops")
        .unwrap();
    drop(conn_guard);
    assert!(t2.join().unwrap().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defer_busy_reload_never_defers_without_clash_and_bounds_probe_errors() {
    let dir = tmp("defer-reload-probe-bounds");
    let (mut ctl, _, _) = mk(&dir);
    let svc = Arc::new(RunningSvc::new(&dir));
    ctl.backend = svc.clone();
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let built = ctl.build_config("127.0.0.1:19090").unwrap();
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.gen = 1;
        g.applied = Some(built.traffic.clone());
        g.applied_reload_safety = built.reload_safety;
        g.clash = None;
    }
    // 1. g.clash 为 None 时绝不能推迟重载（否则 monitor 永远无法唤醒它）
    let next = ctl.build_config("127.0.0.1:19091").unwrap();
    assert!(!ctl.defer_busy_reload(1, &next));
    assert!(!ctl.lock().pending_reload);

    // 2. /connections 连续返回 500 时，最多容忍有限次失败后必须强制触发 Reload::Now
    let api = NodeTestApi::new(|req| {
        if req.starts_with("GET /connections ") {
            (500, r#"{"message":"busy"}"#.into())
        } else {
            (200, "{}".into())
        }
    });
    api.attach(&ctl);
    let clash = ctl.lock().clash.clone().unwrap();
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.gen = 1;
        g.pending_reload = true;
        g.deferred_reload_probe_errs = 0;
    }
    ctl.resume_deferred_reload(1, &clash);
    assert_eq!(ctl.lock().deferred_reload_probe_errs, 1);
    assert!(ctl.lock().reapply_pending.is_none());
    ctl.resume_deferred_reload(1, &clash);
    assert_eq!(ctl.lock().deferred_reload_probe_errs, 2);
    assert!(ctl.lock().reapply_pending.is_none());

    // 第 3 次失败后自动回退为强制重载，触发服务端重启并清除 pending_reload
    ctl.resume_deferred_reload(1, &clash);
    wait_for("forced reload started after bounded probe errors", || !svc.started.lock().unwrap().is_empty());
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scheduled_speedtest_preserves_manual_node_delays() {
    let dir = tmp("scheduled-keeps-node-delays");
    let (mut ctl, _, _) = mk(&dir);
    let service = Arc::new(RunningSvc::new(&dir));
    ctl.backend = service;
    ctl.import(
        ofvpn_core::test_fixtures::fx("vless://[[fake:uuid-one]]@cf.example:8443?security=tls&type=ws#Sample"),
        false,
        None,
    )
    .unwrap();
    let api = NodeTestApi::new(|_| (200, r#"{"Sample":42}"#.into()));
    api.attach(&ctl);
    {
        let mut g = ctl.lock();
        let sample = Ctl::all_nodes(&g).into_iter().find(|n| n.name == "Sample").unwrap();
        g.settings.schedule = "daily".into();
        g.applied = Some(TrafficSettings::default());
        let epoch = g.gen;
        g.node_delays.insert("Sample".into(), (epoch, sample, DelayProbe::Ok(33)));
    }

    ctl.run_scheduled_test();
    wait_for("scheduled speedtest deferred cleanly", || {
        let g = ctl.lock();
        g.scheduled_cf_deferred && g.test == "idle"
    });
    assert_eq!(ctl.lock().node_delays.get("Sample").and_then(|(_, _, p)| p.ms()), Some(33));
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&dir);
}

/// 严格出口笼：笼口是稳定的 loopback 端口（热重载后已启动的浏览器仍指向同一个口），
/// 生成的配置要通过服务端真实策略校验，并且出生即封死。
#[test]
fn cage_gets_a_stable_loopback_port_and_starts_blocked() {
    let d = tmp("cage-ports");
    let (ctl, _, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": { "node": "One" }
    }]}))
    .unwrap();

    let built = ctl.build_config("127.0.0.1:9099").unwrap();
    let cfg = &built.config;
    let port = {
        let g = ctl.lock();
        *g.settings.cage_ports.get("claude").expect("port written back")
    };
    assert!(g_port(cfg, "cage-in-claude") == port, "inbound uses the assigned port");
    assert_eq!(
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["tag"] == "cage-out-claude")
            .map(|o| o["default"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["cage-block"]
    );
    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["action"], "sniff");
    assert!(rules[1..].iter().any(|r| r["inbound"] == json!(["cage-in-claude"])));
    // a rebuild (settings change / hot reload) must not move the port
    let again = ctl.build_config("127.0.0.1:9099").unwrap();
    assert_eq!(g_port(&again.config, "cage-in-claude"), port);

    // the real service-side policy has to accept it
    ofvpn_service::supervisor::validate_config(&cfg.clone(), &d.join("install/rules"), false).unwrap();
    let _ = svc;
    let _ = std::fs::remove_dir_all(&d);
}

/// 进程级绑定不在 sing-box 配置里（内核不认未知字段），所以它必须随 `Start` 一起下发；
/// 只翻转这个开关也必须重新下发，否则服务侧会停在旧的守卫上。
#[test]
fn process_binding_travels_with_start_and_a_toggle_forces_a_new_start() {
    let d = tmp("cage-binding");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let cage = |bound: bool| {
        json!({"cages": [{
            "id": "claude", "preset": "claude", "enabled": true,
            "egress": { "node": "One" }, "processBound": bound
        }]})
    };
    // 新建笼默认就是进程绑定的
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": { "node": "One" }
    }]}))
    .unwrap();
    assert!(ctl.lock().settings.cages[0].process_bound);
    ctl.save_profile("TUN", None).unwrap();
    ctl.connect();
    wait_for("TUN is running", || ctl.lock().conn == "on");
    svc.status.lock().unwrap().protected = true;
    assert_eq!(svc.bound.lock().unwrap().last().unwrap(), &vec!["claude".to_string()]);

    let epoch = ctl.lock().gen;
    ctl.set_settings(&cage(false)).unwrap();
    wait_for("binding change was applied", || !ctl.lock().reapply_worker);
    assert_eq!(svc.bound.lock().unwrap().last().unwrap(), &Vec::<String>::new());
    assert!(ctl.lock().gen > epoch, "the binding toggle alone has to restart the core");
    ctl.disconnect();
}

fn g_port(cfg: &Value, tag: &str) -> u16 {
    cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == tag)
        .map(|i| i["listen_port"].as_u64().unwrap() as u16)
        .unwrap()
}

/// 笼的命名空间与出口选择是策略边界：一个改坏的手写设置不能悄悄变成"不设防"。
#[test]
fn broken_cage_settings_are_refused() {
    let d = tmp("cage-bad");
    let (ctl, _, _) = mk(&d);
    for bad in [
        json!([{ "id": "Bad", "enabled": true }]),
        json!([{ "id": "probe", "enabled": true }]),
        json!([{ "id": "claude", "enabled": true, "egress": { "node": "proxy" } }]),
        json!([{ "id": "claude", "enabled": true }, { "id": "claude", "enabled": true }]),
    ] {
        assert!(ctl.set_settings(&json!({ "cages": bad })).is_err(), "{bad}");
    }
    assert!(ctl.lock().settings.cages.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

/// 笼不是"渲染进程的执行器"：后端只认 Chrome / Edge，且只有连接着（端口真的在监听）才启动。
#[test]
fn a_cage_never_becomes_an_arbitrary_process_launcher() {
    let d = tmp("cage-launch");
    let (ctl, _, _) = mk(&d);
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": "ispExit"
    }]}))
    .unwrap();
    {
        let mut g = ctl.lock();
        g.settings.cage_ports.insert("claude".into(), 24001);
    }
    // 未连接：笼端口没有在监听，点"启动"不能假装成功。
    assert!(ctl.launch_caged("claude", &json!({ "kind": "browser", "browser": "chrome" })).is_err());
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
    }
    // 任意 program / args 的执行面必须不存在。
    assert!(ctl
        .launch_caged("claude", &json!({ "kind": "cli", "program": "powershell.exe", "args": ["-c", "whoami"] }))
        .is_err());
    assert!(ctl.launch_caged("claude", &json!({ "kind": "browser", "browser": "firefox" })).is_err());
    assert!(ctl.launch_caged("nope", &json!({ "kind": "browser", "browser": "chrome" })).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// 钉定出口 IP 的落盘必须排在 `data_ops` 里，并且写的是此刻的实时设置：探活线程手里的旧快照
/// 一旦抢在用户 patch 前面写盘，用户的设置就会被悄悄回滚。
#[test]
fn pinning_persists_live_settings_under_data_ops() {
    let d = tmp("cage-persist");
    let (ctl, _, _) = mk(&d);
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": "ispExit"
    }]}))
    .unwrap();
    let file = d.join("cfg").join("settings.json");

    // 探活线程在锁外读到的旧快照里还没有钉定值，用户 patch 已经进了实时设置。
    let stale = ctl.lock().settings.clone();
    ctl.lock().settings.cages[0].pinned_ip = Some("203.0.113.42".parse().unwrap());
    assert!(stale.cages[0].pinned_ip.is_none());

    // 落盘要排在 data_ops 后面：用户正在改设置时，探活线程不能插队。
    let data = ctl.data_ops.clone();
    let held = data.lock().unwrap();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (me, flag) = (ctl.clone(), done.clone());
    let writer = std::thread::spawn(move || {
        me.persist_settings();
        flag.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(Duration::from_millis(150));
    assert!(!done.load(Ordering::SeqCst), "persist_settings must wait for data_ops");
    drop(held);
    writer.join().unwrap();

    let on_disk: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(on_disk["cages"][0]["pinnedIp"], json!("203.0.113.42"), "盘上必须是实时设置，不能是旧快照");
    let _ = std::fs::remove_dir_all(&d);
}

/// 重新钉定 / 换出口不能等到下一轮探活（最多 20 秒）：笼必须立刻封死、切掉它自己的存量连接，
/// 并叫醒探活线程。
#[test]
fn repinning_seals_the_cage_at_once() {
    let d = tmp("cage-reseal");
    let (ctl, _, _) = mk(&d);
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /connections ") {
            (200, r#"{"connections":[{"id":"conn-1","chains":["cage-out-claude"]}]}"#.into())
        } else {
            (200, "{}".into())
        }
    });
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": "ispExit", "pinnedIp": "203.0.113.42"
    }]}))
    .unwrap();
    api.attach(&ctl);
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": "ispExit", "pinnedIp": null
    }]}))
    .unwrap();

    // tag 在 URL 里是百分号编码的（`cage-out-claude` → `cage%2Dout%2Dclaude`）。
    wait_for("cage sealed on repin", || {
        api.requests.lock().unwrap().iter().any(|r| r.starts_with("PUT /proxies/cage") && r.contains("claude"))
    });
    wait_for("cage connections cut", || {
        api.requests.lock().unwrap().iter().any(|r| r.starts_with("DELETE /connections/conn"))
    });
    let cage = ctl.state().cages.into_iter().find(|c| c.id == "claude").expect("cage in state");
    assert_eq!(cage.state, "blocked", "重新钉定后必须回到等待探活");
    assert!(ctl.lock().cage_kick, "探活线程必须被叫醒");
    let _ = std::fs::remove_dir_all(&d);
}

/// 流量情报、未知连接发现与诚实诊断端到端验证：
/// * `connections()` 自动标注 `cageId` 与服务商/用途分类；
/// * `cage_telemetry()` 汇总用途计数、诚实诊断与不含密钥/路径的脱敏报告；
/// * `ack_cage_host()` 消除未知提醒；`clear_cage_telemetry()` 清空当次会话内存记录。
#[test]
fn cage_telemetry_classifies_hosts_tracks_unknowns_and_redacts_report() {
    let d = tmp("cage-telemetry");
    let (ctl, _, _) = mk(&d);
    ctl.set_settings(&json!({"cages": [{
        "id": "claude", "preset": "claude", "enabled": true, "egress": "ispExit", "pinnedIp": "203.0.113.42"
    }]}))
    .unwrap();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /connections ") {
            (
                200,
                json!({
                    "connections": [
                        {
                            "id": "k1",
                            "upload": 1200,
                            "download": 8400,
                            "chains": ["isp-exit", "cage-out-claude"],
                            "metadata": {
                                "network": "tcp",
                                "type": "socks",
                                "host": "api.anthropic.com",
                                "destinationPort": "443",
                                "processPath": "C:\\Users\\secret-user\\AppData\\Local\\claude.exe"
                            }
                        },
                        {
                            "id": "k2",
                            "upload": 200,
                            "download": 400,
                            "chains": ["isp-exit", "cage-out-claude"],
                            "metadata": {
                                "network": "tcp",
                                "type": "socks",
                                "host": "statsig.anthropic.com",
                                "destinationPort": "443",
                                "processPath": "C:\\Users\\secret-user\\AppData\\Local\\claude.exe"
                            }
                        },
                        {
                            "id": "k3",
                            "upload": 80,
                            "download": 120,
                            "chains": ["isp-exit", "cage-out-claude"],
                            "metadata": {
                                "network": "tcp",
                                "type": "socks",
                                "host": "mystery-plugin.example.invalid",
                                "destinationPort": "443",
                                "processPath": "C:\\Users\\secret-user\\AppData\\Local\\claude.exe"
                            }
                        }
                    ]
                })
                .to_string(),
            )
        } else {
            (200, "{}".into())
        }
    });
    api.attach(&ctl);

    let conns = ctl.connections().unwrap();
    assert_eq!(conns.len(), 3);
    assert!(conns.iter().all(|c| c.cage_id.as_deref() == Some("claude")));
    assert_eq!(
        conns.iter().find(|c| c.host == "api.anthropic.com").unwrap().intel.purpose,
        ofvpn_core::intel::Purpose::Core
    );
    assert_eq!(
        conns.iter().find(|c| c.host == "statsig.anthropic.com").unwrap().intel.purpose,
        ofvpn_core::intel::Purpose::Telemetry
    );

    let report = ctl.cage_telemetry("claude").unwrap();
    assert_eq!(report.summary.total, 3);
    assert_eq!(report.summary.core, 1);
    assert_eq!(report.summary.telemetry, 1);
    assert_eq!(report.summary.unknown, 1);
    assert_eq!(report.summary.unacked_unknown, 1);
    assert!(!report.privacy_guide.is_empty());
    // 未知主机排在第一位
    assert_eq!(report.hosts[0].host, "mystery-plugin.example.invalid");
    // 脱敏报告中绝不能出现本机用户名或进程完整路径
    let serialized = report.redacted_report.to_string();
    assert!(!serialized.contains("secret-user"), "脱敏报告泄漏了本机路径：{serialized}");
    // UiCage 徽标计数同步反映未知主机数
    let ui_cage = ctl.state().cages.into_iter().find(|c| c.id == "claude").unwrap();
    assert_eq!(ui_cage.observed_hosts, 3);
    assert_eq!(ui_cage.unknown_hosts, 1);

    // 标为已知后，未确认未知数清零
    ctl.ack_cage_host("claude", "mystery-plugin.example.invalid").unwrap();
    assert_eq!(ctl.state().cages.into_iter().find(|c| c.id == "claude").unwrap().unknown_hosts, 0);

    // 清空当次观测记录
    ctl.clear_cage_telemetry("claude").unwrap();
    let ui_after = ctl.state().cages.into_iter().find(|c| c.id == "claude").unwrap();
    assert_eq!(ui_after.observed_hosts, 0);
    assert_eq!(ui_after.unknown_hosts, 0);
    assert!(ctl.cage_telemetry("nope").is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopted_core_check_groups_marks_missing_fail_closed_groups_blocked() {
    let dir = tmp("adopted-fail-closed-blocked");
    let (ctl, _, _) = mk(&dir);
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": true,
            "groups": [
                {
                    "id": "pinned",
                    "name": "Pinned Strict",
                    "type": "fallback",
                    "members": ["Backup"],
                    "manualMember": "Removed",
                    "failClosed": true
                },
                {
                    "id": "auto_strict",
                    "name": "Auto Strict",
                    "type": "auto",
                    "members": ["MissingA"],
                    "failClosed": true
                }
            ],
            "rules": []
        }
    }))
    .unwrap();

    // Simulate an adopted running core where both strict groups were compiled to reject
    // (so neither has a /proxies/group-<id> outbound), while /version proves Clash is alive.
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            return (200, json!({ "version": "1.14.10" }).to_string());
        }
        (404, json!({ "message": "not found" }).to_string())
    });
    api.attach(&ctl);
    let (gen, clash) = {
        let mut g = ctl.lock();
        g.group_available.clear();
        g.group_current.insert("pinned".into(), "Removed".into());
        (g.gen, g.clash.clone().unwrap())
    };

    ctl.check_groups(gen, &clash);

    let st = ctl.state();
    let pinned = st.group_status.iter().find(|x| x.id == "pinned").unwrap();
    assert_eq!(pinned.state, "blocked");
    assert_eq!(pinned.current, None);
    let auto_strict = st.group_status.iter().find(|x| x.id == "auto_strict").unwrap();
    assert_eq!(auto_strict.state, "blocked");
    assert_eq!(auto_strict.current, None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_settings_invalidates_group_runtime_snapshot_when_fail_closed_changes() {
    let dir = tmp("set-settings-fail-closed-snapshot");
    let (ctl, _, _) = mk(&dir);
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": true,
            "groups": [
                {
                    "id": "work",
                    "name": "Work",
                    "type": "fallback",
                    "members": ["NodeA", "NodeB"],
                    "manualMember": "Removed",
                    "failClosed": true
                }
            ],
            "rules": []
        }
    }))
    .unwrap();
    {
        let mut g = ctl.lock();
        g.group_available.insert("work".into(), Vec::new());
    }
    assert_eq!(ctl.state().group_status[0].state, "blocked");

    // Turning failClosed off (and releasing the removed pin) with the exact same members list
    // must clear the stale empty group_available entry immediately.
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": true,
            "groups": [
                {
                    "id": "work",
                    "name": "Work",
                    "type": "fallback",
                    "members": ["NodeA", "NodeB"],
                    "manualMember": null,
                    "failClosed": false
                }
            ],
            "rules": []
        }
    }))
    .unwrap();
    assert!(!ctl.lock().group_available.contains_key("work"));
    assert_eq!(ctl.state().group_status[0].state, "ok");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn redact_diagnostic_text_still_redacts_uuid_before_chinese_text_and_extra_schemes() {
    let sample = ofvpn_core::test_fixtures::fx("id=[[fake:uuid-nil]] 连接失败; proxy socks5://demo-user:demo-pass@1.2.3.4:1080 link clash://install-config?url=demo");
    let r = redact_diagnostic_text(sample);
    assert!(
        !r.contains(ofvpn_core::test_fixtures::fx("[[fake:uuid-nil]]")),
        "UUID before non-ASCII text must be redacted: {r}"
    );
    assert!(r.contains("[UUID_REDACTED]"), "UUID placeholder missing: {r}");
    assert!(r.contains("socks5://[REDACTED]"), "socks5 URI must be redacted: {r}");
    assert!(r.contains("clash://[REDACTED]"), "clash deeplink must be redacted: {r}");
    assert!(!r.contains("demo-pass"), "credentials must not leak: {r}");
}

#[test]
fn check_update_does_not_clobber_active_download_state() {
    let dir = tmp("check-update-active-download");
    let (ctl, _, _) = mk(&dir);
    {
        let mut g = ctl.lock();
        g.update.status = "downloading".into();
        g.update.latest_version = Some("9.9.9".into());
        g.update.downloaded_bytes = 512;
        g.update.total_bytes = 2048;
    }
    let st = ctl.check_update(true).unwrap();
    assert_eq!(st.status, "downloading");
    assert_eq!(st.downloaded_bytes, 512);
    assert_eq!(ctl.state().update.status, "downloading");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reset_config_preserves_last_listen_and_clears_group_runtime() {
    let dir = tmp("reset-config-runtime-state");
    let (ctl, _, _) = mk(&dir);
    {
        let mut g = ctl.lock();
        g.settings.last_listen = Some("127.0.0.1:19090".into());
        g.group_current.insert("work".into(), "NodeA".into());
        g.group_available.insert("work".into(), vec!["NodeA".into()]);
    }
    ctl.reset_config().unwrap();
    let g = ctl.lock();
    assert_eq!(g.settings.last_listen.as_deref(), Some("127.0.0.1:19090"));
    assert!(g.group_current.is_empty());
    assert!(g.group_available.is_empty());
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clear_local_data_clears_transient_link_offer_and_group_runtime() {
    let dir = tmp("clear-local-data-transient");
    let (ctl, _, _) = mk(&dir);
    assert!(ctl.offer_link("clash://install-config?url=https%3A%2F%2Fa.example%2Fsub"));
    {
        let mut g = ctl.lock();
        g.group_current.insert("work".into(), "NodeA".into());
    }
    ctl.clear_local_data().unwrap();
    let g = ctl.lock();
    assert!(g.link_offer.is_none());
    assert!(g.group_current.is_empty());
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_backup_strips_machine_local_cage_ports_and_import_clears_transient_state() {
    let dir = tmp("backup-cage-ports-and-transient");
    let (ctl, _, _) = mk(&dir);
    {
        let mut g = ctl.lock();
        g.settings.cage_ports.insert("work".into(), 23456);
        g.settings.cage_probe_port = Some(23457);
        g.group_current.insert("grp".into(), "NodeA".into());
        g.delays.insert("NodeA".into(), 42);
    }
    assert!(ctl.offer_link("clash://install-config?url=https%3A%2F%2Fa.example%2Fsub"));

    let exported = ctl.export_backup(false, None).unwrap();
    let text = std::fs::read_to_string(&exported.path).unwrap();
    assert!(!text.contains("23456"), "machine-local cage_ports must not be exported: {text}");
    assert!(!text.contains("23457"), "machine-local cage_probe_port must not be exported: {text}");

    ctl.import_backup(&text, None).unwrap();
    let g = ctl.lock();
    assert!(g.group_current.is_empty());
    assert!(g.delays.is_empty());
    assert!(g.link_offer.is_none());
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cage_pin_refuses_to_open_when_cage_was_concurrently_modified() {
    let dir = tmp("cage-pin-toctou");
    let (ctl, _, _) = mk(&dir);
    let old_egress = ofvpn_core::cage::CageEgress::Node("OldNode".into());
    let cur_egress = ofvpn_core::cage::CageEgress::Node("NodeA".into());
    let gen = {
        let mut g = ctl.lock();
        g.settings.cages.push(ofvpn_core::cage::Cage {
            id: "work".into(),
            preset: Some("claude".into()),
            egress: cur_egress.clone(),
            pinned_ip: None,
            enabled: true,
            process_bound: false,
        });
        g.gen
    };

    // Concurrent egress change before pin() must return false so check_one() does not open the cage.
    assert!(!cages::pin(&ctl, gen, "work", &old_egress, "198.51.100.10"));
    assert_eq!(ctl.lock().settings.cages[0].pinned_ip, None);

    // Matching egress pins once and returns true; a second pin attempt sees already-pinned and returns false.
    assert!(cages::pin(&ctl, gen, "work", &cur_egress, "198.51.100.10"));
    assert_eq!(ctl.lock().settings.cages[0].pinned_ip, Some("198.51.100.10".parse().unwrap()));
    assert!(!cages::pin(&ctl, gen, "work", &cur_egress, "203.0.113.99"));
    assert_eq!(ctl.lock().settings.cages[0].pinned_ip, Some("198.51.100.10".parse().unwrap()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn redact_diagnostic_text_hides_basic_auth_api_keys_and_extra_tunnel_uris() {
    let sample = "Authorization: Basic dXNlcjpwYXNz; x-api-key: demo_key_123; private_key=abc123; socks5h://u:p@1.2.3.4:1080 wireguard://priv@5.6.7.8:51820";
    let r = redact_diagnostic_text(sample);
    assert!(!r.contains("dXNlcjpwYXNz"), "Basic auth credential leaked: {r}");
    assert!(r.contains("Authorization: Basic [REDACTED]"), "Basic auth redaction format wrong: {r}");
    assert!(!r.contains("demo_key_123"), "x-api-key leaked: {r}");
    assert!(!r.contains("abc123"), "private_key leaked: {r}");
    assert!(r.contains("socks5h://[REDACTED]"), "socks5h URI not redacted: {r}");
    assert!(r.contains("wireguard://[REDACTED]"), "wireguard URI not redacted: {r}");
}

fn manual_fixture(name: &str) -> Value {
    json!({"name": name, "server": "192.0.2.4", "port":443,
           "kind":{"protocol":"shadowsocks","method":"aes-256-gcm","password":fx("[[fake:random]]")}})
}

#[test]
fn disabling_cf_optimization_persists_the_selection_fallback() {
    let dir = tmp("disable-cf-selection");
    let (ctl, _, _) = mk(&dir);
    ctl.import(&selection_link("Line", false), false, None).unwrap();
    ctl.lock().settings.cf_ips.push(CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None });
    ctl.select_node(Some("Line-优选1".into())).unwrap();
    ctl.set_settings(&json!({"cfMode": "only", "cfNames": ["Line"]})).unwrap();
    assert_persisted_selection(&ctl, Some("Line-优选1"));
    ctl.set_settings(&json!({"cfNames": []})).unwrap();
    assert_persisted_selection(&ctl, None);
    ctl.set_settings(&json!({"cfMode": "auto"})).unwrap();
    ctl.select_node(Some("Line-优选1".into())).unwrap();
    ctl.set_settings(&json!({"cfMode": "none"})).unwrap();
    assert_persisted_selection(&ctl, None);
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.state().selected, None);
    check_offline_config(&reopened, &dir);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_rename_follows_the_optimized_copy_across_literal_tag_collisions() {
    let dir = tmp("manual-copy-collision");
    let (ctl, _, _) = mk(&dir);
    ctl.import(&selection_link("New-优选2", false), false, None).unwrap();
    ctl.add_manual_node(Some(selection_link("Old", false)), None).unwrap();
    ctl.lock().settings.cf_ips =
        ["192.0.2.1", "192.0.2.2"].into_iter().map(|ip| CfIp { ip: ip.into(), ms: 1.0, mbps: None }).collect();
    ctl.set_settings(&json!({"cfMode": "only", "cfNames": ["Old"]})).unwrap();
    ctl.select_node(Some("Old-优选2".into())).unwrap();
    ctl.lock().settings.routing = serde_json::from_value(json!({"groups":[{
        "id":"g", "name":"group", "type":"fallback", "members":["Old-优选2", "New-优选2"]
    }]}))
    .unwrap();
    ctl.save_profile("Travel", None).unwrap();
    for (from, to, expected) in [("Old", "New", "New-优选2 (2)"), ("New", "Next", "Next-优选2")] {
        let mut line = ctl.get_manual_node(from).unwrap();
        line["name"] = json!(to);
        ctl.update_manual_node(from, line).unwrap();
        assert_persisted_selection(&ctl, Some(expected));
        assert_eq!(ctl.lock().settings.profiles[0].selected.as_deref(), Some(expected));
        assert_eq!(ctl.lock().settings.routing.groups[0].members, [expected, "New-优选2"]);
        let state = ctl.state();
        let selected = state.nodes.iter().find(|n| n.id == expected).unwrap();
        assert_eq!(selected.optimized_base.as_deref(), Some(to));
        assert_eq!(selected.optimized_index, Some(2));
        assert!(state.nodes.iter().any(|n| n.id == "New-优选2" && n.optimized_base.is_none()));
    }
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.state().selected.as_deref(), Some("Next-优选2"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_edit_persists_fallback_for_a_skipped_optimized_copy() {
    let dir = tmp("manual-optimized-selection");
    let (ctl, _, _) = mk(&dir);
    ctl.import(&selection_test_links(), false, None).unwrap();
    ctl.lock().settings.cf_ips.push(CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None });
    ctl.select_node(Some("Line-优选1".into())).unwrap();

    let link = format!("vless://{}@manual.example:443?security=tls&type=ws#Manual", U());
    ctl.add_manual_node(Some(link), None).unwrap();
    assert_persisted_selection(&ctl, Some("Line-优选1"));

    ctl.select_node(Some("Manual-优选1".into())).unwrap();
    let mut line = ctl.get_manual_node("Manual").unwrap();
    line["port"] = json!(8443);
    ctl.update_manual_node("Manual", line.clone()).unwrap();
    assert_persisted_selection(&ctl, Some("Manual-优选1"));

    line["kind"]["security"]["insecure"] = json!(true);
    ctl.update_manual_node("Manual", line).unwrap();
    assert_persisted_selection(&ctl, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn manual_edit_persists_fallback_when_the_selected_node_becomes_skipped() {
    let dir = tmp("manual-skipped-selection");
    let (ctl, _, _) = mk(&dir);
    let link = fx("trojan://[[fake:random]]@192.0.2.1:443#Tokyo");
    let tag = ctl.add_manual_node(Some(link.into()), None).unwrap();
    ctl.add_manual_node(None, Some(manual_fixture("Spare"))).unwrap();
    ctl.select_node(Some(tag.clone())).unwrap();
    let mut form = ctl.get_manual_node(&tag).unwrap();
    form["kind"]["tls"]["insecure"] = json!(true);
    ctl.update_manual_node(&tag, form).unwrap();
    assert_eq!(ctl.state().selected, None);
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.state().selected, None);
    reopened.build_config("127.0.0.1:9090").unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn manual_share_link_trims_clipboard_bom() {
    let dir = tmp("manual-bom");
    let (ctl, _, _) = mk(&dir);
    let link = fx(" \u{feff} trojan://[[fake:random]]@192.0.2.1:443#Tokyo\u{feff} ");
    assert_eq!(ctl.add_manual_node(Some(link.into()), None).unwrap(), "Tokyo");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn manual_unnamed_ipv6_nodes_use_bracketed_endpoints() {
    let dir = tmp("manual-ipv6");
    let (ctl, _, _) = mk(&dir);
    let link = fx("trojan://[[fake:random]]@[2001:db8::1]:443");
    let tag = ctl.add_manual_node(Some(link.into()), None).unwrap();
    assert_eq!(tag, "[2001:db8::1]:443");
    let mut form = manual_fixture("");
    form["server"] = json!(" [2001:db8::2] ");
    assert_eq!(ctl.add_manual_node(None, Some(form)).unwrap(), "[2001:db8::2]:443");
    assert_eq!(mk(&dir).0.get_manual_node(&tag).unwrap()["server"], "2001:db8::1");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn manual_node_legacy_body_loads_edits_and_reopens_without_losing_fields() {
    let dir = tmp("manual-legacy");
    let (ctl, _, _) = mk(&dir);
    let mut legacy = manual_fixture("legacy");
    // Early v1 records have no source, pin, bandwidth or port hopping fields.
    legacy["kind"] = json!({"protocol":"hysteria2", "password":"x".repeat(8), "obfs_password":" padded "});
    let body = format!("{}[{}]", crate::manual::MANUAL_PREFIX, legacy);
    ctl.secrets.big.set(&key_body("manual"), &Secret::new(body)).unwrap();
    ctl.lock().settings.upsert_source(SourceMeta {
        id: "manual".into(),
        origin: "inline".into(),
        node_count: 1,
        ..Default::default()
    });
    ctl.save_settings();
    let (ctl, _, _) = mk(&dir);
    assert_eq!(ctl.lock().parsed["manual"][0].name, "legacy");
    let mut node = ctl.get_manual_node("legacy").unwrap();
    assert_eq!(node["source"], "manual");
    node["name"] = json!("edited");
    ctl.update_manual_node("legacy", node).unwrap();
    let (ctl, _, _) = mk(&dir);
    let edited = ctl.get_manual_node("edited").unwrap();
    assert!(edited["kind"]["obfs_password"] == legacy["kind"]["obfs_password"]);
    assert!(edited["kind"]["password"] == legacy["kind"]["password"]);
    assert_eq!(ctl.lock().parsed["manual"].len(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_node_commit_preserves_background_settings_in_memory_and_on_disk() {
    struct PausedStore {
        file: FileStore,
        pause: Arc<std::sync::Barrier>,
    }
    impl SecretStore for PausedStore {
        fn get(&self, key: &str) -> ofvpn_core::error::Result<Option<Secret>> {
            self.file.get(key)
        }
        fn set(&self, key: &str, value: &Secret) -> ofvpn_core::error::Result<()> {
            if key == key_body("manual") {
                self.pause.wait();
                self.pause.wait();
            }
            self.file.set(key, value)
        }
        fn delete(&self, key: &str) -> ofvpn_core::error::Result<()> {
            self.file.delete(key)
        }
    }
    let dir = tmp("manual-concurrent");
    let (mut ctl, _, _) = mk(&dir);
    let pause = Arc::new(std::sync::Barrier::new(2));
    ctl.secrets = Arc::new(Secrets {
        small: Box::new(FileStore::new(dir.join("small.json"))),
        big: Box::new(PausedStore { file: FileStore::new(dir.join("big.json")), pause: pause.clone() }),
    });
    std::thread::scope(|scope| {
        let edit = scope.spawn(|| ctl.add_manual_node(None, Some(manual_fixture("one"))));
        pause.wait();
        // DNS consent can run without data_ops. Force it into the snapshot window
        // if the edit has released inner, otherwise queue it behind the commit.
        let can_update = ctl.inner.try_lock().is_ok();
        let update = scope.spawn(|| ctl.answer_dns_fallback(false, true));
        if can_update {
            update.join().unwrap();
        }
        pause.wait();
        edit.join().unwrap().unwrap();
    });
    for settings in [ctl.lock().settings.clone(), Settings::load(&dir.join("cfg/settings.json"))] {
        assert_eq!(settings.source("manual").unwrap().node_count, 1);
        assert_eq!(settings.node_dns_fallback, "never");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_node_store_errors_never_overwrite_or_publish_partial_edits() {
    #[derive(Clone, Default)]
    struct Store {
        value: Arc<Mutex<Option<Secret>>>,
        fail: Arc<Mutex<Option<&'static str>>>,
    }
    impl Store {
        fn check(&self, operation: &str) -> ofvpn_core::error::Result<()> {
            let mut fail = self.fail.lock().unwrap();
            if *fail == Some(operation) {
                *fail = None;
                return Err(ofvpn_core::error::Error::Secret("private diagnostic".into()));
            }
            Ok(())
        }
    }
    impl SecretStore for Store {
        fn get(&self, _: &str) -> ofvpn_core::error::Result<Option<Secret>> {
            self.check("read")?;
            Ok(self.value.lock().unwrap().clone())
        }
        fn set(&self, _: &str, value: &Secret) -> ofvpn_core::error::Result<()> {
            *self.value.lock().unwrap() = Some(value.clone());
            self.check("write")
        }
        fn delete(&self, _: &str) -> ofvpn_core::error::Result<()> {
            *self.value.lock().unwrap() = None;
            self.check("delete")
        }
    }

    let dir = tmp("manual-fault");
    let (mut ctl, _, _) = mk(&dir);
    let store = Store::default();
    ctl.secrets =
        Arc::new(Secrets { small: Box::new(FileStore::new(dir.join("small.json"))), big: Box::new(store.clone()) });
    ctl.add_manual_node(None, Some(manual_fixture("old"))).unwrap();
    ctl.lock().settings.selected = Some("old".into());
    let original = store.value.lock().unwrap().clone().unwrap();
    let unchanged = || {
        assert!(store.value.lock().unwrap().as_ref().unwrap().expose() == original.expose());
        let g = ctl.lock();
        assert_eq!(g.settings.selected.as_deref(), Some("old"));
        assert_eq!(g.parsed["manual"].len(), 1);
        assert_eq!(g.parsed["manual"][0].name, "old");
    };
    *store.fail.lock().unwrap() = Some("read");
    let err = ctl.add_manual_node(None, Some(manual_fixture("new"))).unwrap_err();
    assert!(!err.msg.contains("private diagnostic") && !err.detail.contains("private diagnostic"));
    unchanged();
    *store.fail.lock().unwrap() = Some("write");
    assert!(ctl.update_manual_node("old", manual_fixture("new")).is_err());
    unchanged();
    *store.fail.lock().unwrap() = Some("delete");
    assert!(ctl.delete_manual_node("old").is_err());
    unchanged();

    for bad in [
        "broken".to_owned(),
        format!("{}[", crate::manual::MANUAL_PREFIX),
        format!("{}[{},{}]", crate::manual::MANUAL_PREFIX, manual_fixture("old"), manual_fixture("old")),
    ] {
        *store.value.lock().unwrap() = Some(Secret::new(bad.clone()));
        assert!(ctl.duplicate_manual_node("old").is_err());
        assert!(ctl.add_manual_node(None, Some(manual_fixture("new"))).is_err());
        assert!(store.value.lock().unwrap().as_ref().unwrap().expose() == bad);
    }
    *store.value.lock().unwrap() = None;
    assert!(ctl.add_manual_node(None, Some(manual_fixture("new"))).is_err());
    assert!(ctl.export_backup(true, Some("test passphrase")).is_err());
    *store.value.lock().unwrap() = Some(original.clone());
    // Force the atomic settings replacement to fail after the body has been written.
    let file = dir.join("cfg/settings.json");
    std::fs::rename(&file, dir.join("previous.json")).unwrap();
    std::fs::create_dir(file).unwrap();
    assert!(ctl.delete_manual_node("old").is_err());
    unchanged();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_node_rename_reserves_sibling_tags_and_follows_all_saved_references() {
    use ofvpn_core::cage::{Cage, CageEgress};
    let dir = tmp("manual-tags");
    let (ctl, _, _) = mk(&dir);
    ctl.import(&format!("trojan://{}@192.0.2.1:443#Shared", "x".repeat(8)), false, None).unwrap();
    ctl.add_manual_node(None, Some(manual_fixture("first"))).unwrap();
    let mut sibling = manual_fixture("Shared (2)");
    sibling["port"] = json!(8443);
    ctl.add_manual_node(None, Some(sibling)).unwrap();
    {
        let mut g = ctl.lock();
        let s = &mut g.settings;
        s.selected = Some("first".into());
        s.last_connected_line = s.selected.clone();
        s.favorite_nodes = vec!["first".into(), "Shared (2)".into()];
        s.cf_names = s.favorite_nodes.clone();
        s.isp = IspSettings {
            enabled: true,
            exit_kind: "node".into(),
            exit_node: s.selected.clone(),
            scope: "all".into(),
            ..Default::default()
        };
        s.cages.push(Cage {
            id: "app".into(),
            enabled: true,
            egress: CageEgress::Node("first".into()),
            pinned_ip: Some("192.0.2.9".parse().unwrap()),
            ..Default::default()
        });
        s.routing = serde_json::from_value(json!({"groups":[{"id":"g","name":"group","type":"fallback",
            "members":["first","Shared (2)"],"manualMember":"first","failClosed":true}]}))
        .unwrap();
        s.profiles.push(Profile {
            id: "p".into(),
            name: "profile".into(),
            selected: s.selected.clone(),
            routing: s.routing.clone(),
            sources: vec!["manual".into()],
            ..Default::default()
        });
    }
    let new = ctl.update_manual_node("first", manual_fixture("Shared")).unwrap();
    assert_eq!(new, "Shared (3)");
    assert_eq!(ctl.get_manual_node("Shared (2)").unwrap()["port"], 8443);
    assert_eq!(ctl.get_manual_node(&new).unwrap()["port"], 443);
    assert!(ctl.get_manual_node("Shared").is_err());
    assert!(ctl.delete_manual_node("Shared").is_err());
    let (restored, _, _) = mk(&dir);
    let mut g = restored.lock();
    let s = &mut g.settings;
    assert_eq!(s.favorite_nodes, [new.as_str(), "Shared (2)"]);
    assert_eq!(s.cf_names, s.favorite_nodes);
    for selected in [&s.selected, &s.last_connected_line, &s.isp.exit_node, &s.profiles[0].selected] {
        assert_eq!(selected.as_deref(), Some(new.as_str()));
    }
    for routing in [&s.routing, &s.profiles[0].routing] {
        assert_eq!(routing.groups[0].members, s.favorite_nodes);
        assert_eq!(routing.groups[0].manual_member.as_deref(), Some(new.as_str()));
    }
    assert_eq!(s.cages[0].egress, CageEgress::Node(new.clone()));
    assert!(s.cages[0].pinned_ip.is_some());
    drop(g);
    assert!(restored.delete_manual_node(&new).is_err());
    restored.lock().settings.isp.enabled = false;
    assert!(restored.delete_manual_node(&new).is_err());
    restored.lock().settings.cages.clear();
    restored.lock().settings.routing.groups[0].fail_closed = false;
    assert!(restored.delete_manual_node(&new).is_err(), "saved strict pin must also be protected");
    restored.lock().settings.profiles[0].routing.groups[0].fail_closed = false;
    restored.delete_manual_node(&new).unwrap();
    let g = restored.lock();
    let s = &g.settings;
    assert!(s.selected.is_none() && s.last_connected_line.is_none() && s.isp.exit_node.is_none());
    assert!(s.profiles[0].selected.is_none());
    assert_eq!(s.favorite_nodes, ["Shared (2)"]);
    for routing in [&s.routing, &s.profiles[0].routing] {
        assert_eq!(routing.groups[0].members, ["Shared (2)"]);
        assert!(routing.groups[0].manual_member.is_none());
    }
    drop(g);
    restored.delete_manual_node("Shared (2)").unwrap();
    assert!(restored.lock().settings.profiles[0].routing.groups.is_empty());
    assert!(restored.lock().settings.profiles[0].sources.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

fn check_offline_config(ctl: &Ctl, dir: &std::path::Path) {
    let config = ctl.build_config("127.0.0.1:9090").unwrap().config;
    ofvpn_service::supervisor::validate_config(&config, &dir.join("install/rules"), false).unwrap();
    if let Some(binary) = std::env::var_os("OFVPN_TEST_SING_BOX") {
        let path = dir.join("offline-check.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let result = std::process::Command::new(PathBuf::from(binary).canonicalize().unwrap())
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(result.status.success(), "configuration failed the local checker");
    }
}

#[test]
fn manual_node_new_host_is_pinned_before_reapply_and_validated_offline() {
    let dir = tmp("manual-host");
    let (ctl, _, _) = mk(&dir);
    ctl.lock().settings.routing.cn_direct = false;
    let mut n = manual_fixture("entry");
    for host in ["first.example", "second.example"] {
        n["server"] = json!(host);
        if host == "first.example" {
            ctl.add_manual_node(None, Some(n.clone())).unwrap();
        } else {
            ctl.update_manual_node("entry", n.clone()).unwrap();
        }
        assert!(ctl.lock().pins.contains_key(host));
        check_offline_config(&ctl, &dir);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_nodes_crud_share_link_form_rename_collision_duplicate_and_encrypted_backup() {
    let dir = tmp("manual-nodes-e2e");
    let (ctl, _, _) = mk(&dir);

    // 1. Add via single share link (Shadowsocks + AnyTLS).
    let ss_tag = ctl
        .add_manual_node(
            Some(ofvpn_core::test_fixtures::fx("ss://[[fake:ss-demo]]@198.51.100.10:8388#Manual%20SS").into()),
            None,
        )
        .unwrap();
    assert_eq!(ss_tag, "Manual SS");

    let anytls_tag = ctl
        .add_manual_node(Some("anytls://demo-pass@198.51.100.11:443?sni=edge.example#Manual%20AnyTLS".into()), None)
        .unwrap();
    assert_eq!(anytls_tag, "Manual AnyTLS");

    // Multi-line paste and invalid inputs are rejected cleanly.
    assert!(ctl.add_manual_node(Some("ss://a\nss://b".into()), None).is_err());
    assert!(ctl
        .add_manual_node(
            None,
            Some(serde_json::json!({
                "name": "Bad VLESS",
                "server": "198.51.100.12",
                "port": 443,
                "kind": {
                    "protocol": "vless",
                    "uuid": "not-a-uuid",
                    "flow": null,
                    "security": { "type": "none" },
                    "transport": { "type": "tcp" }
                }
            })),
        )
        .is_err());

    // 2. Add via structured form JSON (VLESS Reality).
    let vless_tag = ctl
        .add_manual_node(
            None,
            Some(serde_json::json!({
                "name": "Manual Reality",
                "server": "203.0.113.5",
                "port": 443,
                "kind": {
                    "protocol": "vless",
                    "uuid": ofvpn_core::test_fixtures::fx("[[fake:uuid-demo-one]]"),
                    "flow": "xtls-rprx-vision",
                    "security": {
                        "type": "reality",
                        "sni": "example.com",
                        "public_key": "demo-public-key",
                        "short_id": "0102",
                        "fingerprint": "chrome"
                    },
                    "transport": { "type": "tcp" }
                }
            })),
        )
        .unwrap();
    assert_eq!(vless_tag, "Manual Reality");

    // 3. Favorite + select + policy group reference survive rename.
    {
        let mut g = ctl.lock();
        g.settings.favorite_nodes.push("Manual Reality".into());
        g.settings.selected = Some("Manual Reality".into());
        g.settings.routing.groups.push(ofvpn_core::rules::PolicyGroup {
            id: "grp1".into(),
            name: "G1".into(),
            kind: ofvpn_core::rules::GroupKind::Fallback,
            members: vec!["Manual Reality".into()],
            manual_member: Some("Manual Reality".into()),
            fail_closed: false,
            source_subscription: None,
        });
    }
    let mut edited = ctl.get_manual_node("Manual Reality").unwrap();
    edited["name"] = serde_json::json!("Manual Reality Renamed");
    edited["port"] = serde_json::json!(8443);
    let renamed = ctl.update_manual_node("Manual Reality", edited).unwrap();
    assert_eq!(renamed, "Manual Reality Renamed");
    {
        let g = ctl.lock();
        assert!(g.settings.favorite_nodes.contains(&"Manual Reality Renamed".to_string()));
        assert_eq!(g.settings.selected.as_deref(), Some("Manual Reality Renamed"));
        assert_eq!(g.settings.routing.groups[0].members, vec!["Manual Reality Renamed"]);
        assert_eq!(g.settings.routing.groups[0].manual_member.as_deref(), Some("Manual Reality Renamed"));
    }

    // 4. Tag collision with an existing subscription node resolves transparently on get/update/delete.
    let sub_id = "sub1".to_string();
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta {
            id: sub_id.clone(),
            name: "Sub 1".into(),
            kind: "third".into(),
            origin: "inline".into(),
            format: "links".into(),
            enabled: true,
            in_auto: false,
            ..SourceMeta::default()
        });
        let sub_body = ofvpn_core::test_fixtures::fx("ss://[[fake:ss-demo]]@198.51.100.20:8388#Shared%20Name");
        ctl.secrets.big.set(&key_body(&sub_id), &Secret::new(sub_body)).unwrap();
        let sub_node = ofvpn_core::subscription::parse_link(sub_body).unwrap();
        g.parsed.insert(sub_id.clone(), vec![sub_node]);
    }
    let collided_tag = ctl
        .add_manual_node(
            Some(ofvpn_core::test_fixtures::fx("ss://[[fake:ss-demo]]@198.51.100.21:8388#Shared%20Name").into()),
            None,
        )
        .unwrap();
    assert_eq!(collided_tag, "Shared Name (2)");
    let fetched = ctl.get_manual_node(&collided_tag).unwrap();
    assert_eq!(fetched["server"], "198.51.100.21");
    ctl.delete_manual_node(&collided_tag).unwrap();
    assert!(ctl.get_manual_node(&collided_tag).is_err());

    // 5. Duplicate subscription node to manual leaves subscription read-only and truncates long names.
    let dup_tag = ctl.duplicate_manual_node("Shared Name").unwrap();
    assert_eq!(dup_tag, "Shared Name 副本");
    assert!(ctl.get_manual_node(&dup_tag).is_ok());

    // 6. Encrypted backup export & restore preserves manual nodes.
    let exp = ctl.export_backup(true, Some("test-passphrase-123")).unwrap();
    assert!(exp.encrypted && exp.with_secrets);
    let backup_text = std::fs::read_to_string(&exp.path).unwrap();

    let dir2 = tmp("manual-nodes-e2e-restore");
    let (ctl2, _, _) = mk(&dir2);
    ctl2.import_backup(&backup_text, Some("test-passphrase-123")).unwrap();
    assert!(ctl2.get_manual_node("Manual SS").is_ok());
    assert!(ctl2.get_manual_node("Manual Reality Renamed").is_ok());
    assert!(ctl2.get_manual_node("Shared Name 副本").is_ok());

    // 7. Removing the manual source via remove_source is blocked; deleting all manual nodes removes it cleanly.
    assert!(ctl2.remove_source(crate::manual::MANUAL_SOURCE).is_err());
    for n in ["Manual SS", "Manual AnyTLS", "Manual Reality Renamed", "Shared Name 副本"] {
        ctl2.delete_manual_node(n).unwrap();
    }
    assert!(ctl2.lock().settings.source(crate::manual::MANUAL_SOURCE).is_none());

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn manual_node_duplicate_truncates_64_char_name_and_manual_decode_rejects_corrupt() {
    let long_name = "A".repeat(64);
    let existing = vec![];
    let dup = crate::manual::make_duplicate_name(&long_name, &existing);
    assert!(dup.chars().count() <= 64, "dup too long: {}", dup.chars().count());
    assert!(dup.ends_with(" 副本"));

    assert!(crate::manual::decode_manual("not-manual").is_err());
    assert!(crate::manual::decode_manual("ofvpn-manual-nodes-v1\n{bad json}").is_err());
}

fn clash_verge_takeover_snapshot() -> NetworkSnapshot {
    use ofvpn_core::netguard::{AdapterInfo, RouteEntry};
    NetworkSnapshot {
        adapters: vec![
            AdapterInfo {
                index: 2,
                luid: 2,
                alias: "Ethernet".into(),
                description: "Intel(R) Ethernet Connection".into(),
                oper_up: true,
                ..Default::default()
            },
            AdapterInfo {
                index: 12,
                luid: 12,
                alias: "Clash Verge".into(),
                description: "Wintun Userspace Tunnel".into(),
                oper_up: true,
                ..Default::default()
            },
        ],
        routes: vec![
            RouteEntry {
                interface_index: 2,
                interface_luid: 2,
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                metric: 25,
            },
            RouteEntry {
                interface_index: 12,
                interface_luid: 12,
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                metric: 1,
            },
        ],
        system_proxy: None,
    }
}

fn mihomo_split_routes_snapshot() -> NetworkSnapshot {
    let mut snap = clash_verge_takeover_snapshot();
    snap.adapters[1].alias = "Mihomo".into();
    let mut route = snap.routes.pop().unwrap();
    route.prefix_len = 16;
    for n in 0..64 {
        route.destination = [10, n, 0, 0].into();
        snap.routes.push(route.clone());
    }
    snap
}

#[test]
fn mihomo_split_routes_block_before_start() {
    let d = tmp("netguard-mihomo");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.import("trojan://placeholder@198.51.100.31:443#Example", false, None).unwrap();
    ctl.set_netguard_probe(mihomo_split_routes_snapshot);
    ctl.refresh_netguard();
    assert!(ctl.state().corp_vpns.is_empty());
    assert_eq!(ctl.state().conflict.unwrap().program, "Clash / Mihomo");

    ctl.connect();
    wait_for("Mihomo split routes refuse connection", || {
        ctl.state().conn == "off"
            && sink.toasts.lock().unwrap().iter().any(|t| t.title == "Clash / Mihomo 正在接管网络，请先关闭")
    });
    assert!(svc.started.lock().unwrap().is_empty());
    assert!(ctl.state().corp_vpns.is_empty());
    assert_eq!(ctl.state().conflict.unwrap().kind, ConflictKind::DefaultRouteTakeover);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn generic_tap_routes_cannot_become_openvpn_exclusions() {
    let d = tmp("netguard-generic-tap");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.import("trojan://placeholder@198.51.100.31:443#Example", false, None).unwrap();
    let mut snap = mihomo_split_routes_snapshot();
    snap.adapters[1].alias = "Office".into();
    snap.adapters[1].description = "TAP-Windows Adapter V9".into();
    ctl.set_netguard_probe(move || snap.clone());
    ctl.connect();
    wait_for("generic TAP refused", || {
        ctl.state().conn == "off" && sink.toasts.lock().unwrap().iter().any(|t| t.title.contains("TAP"))
    });
    assert!(svc.started.lock().unwrap().is_empty());
    assert!(ctl.state().corp_vpns.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

fn globalprotect_split_tunnel_snapshot() -> NetworkSnapshot {
    use ofvpn_core::netguard::{AdapterInfo, RouteEntry};
    NetworkSnapshot {
        adapters: vec![
            AdapterInfo {
                index: 2,
                luid: 2,
                alias: "Ethernet".into(),
                description: "Intel(R) Ethernet Connection".into(),
                oper_up: true,
                ..Default::default()
            },
            AdapterInfo {
                index: 15,
                luid: 15,
                alias: "Ethernet 2".into(),
                description: "PANGP Virtual Ethernet Adapter".into(),
                proxy_owner: None,
                tunnel: false,
                ppp: None,
                oper_up: true,
                dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 50, 0, 53))],
                dns_suffixes: vec!["corp.example".into()],
                unicast_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2))],
            },
        ],
        routes: vec![
            RouteEntry {
                interface_index: 2,
                interface_luid: 2,
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                metric: 25,
            },
            RouteEntry {
                interface_index: 2,
                interface_luid: 2,
                destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                prefix_len: 32,
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                metric: 5,
            },
            RouteEntry {
                interface_index: 15,
                interface_luid: 15,
                destination: IpAddr::V4(Ipv4Addr::new(10, 50, 0, 0)),
                prefix_len: 16,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
                metric: 10,
            },
        ],
        system_proxy: None,
    }
}

#[test]
fn netguard_preconnect_clash_verge_conflict_refuses_connect() {
    let d = tmp("netguard-clash-conflict");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();
    ctl.set_netguard_probe(clash_verge_takeover_snapshot);

    ctl.connect();
    wait_for("Clash Verge default-route conflict refuses connection", || {
        ctl.state().conn == "off"
            && sink.toasts.lock().unwrap().iter().any(|t| t.title == "Clash Verge 正在接管网络，请先关闭")
    });

    assert!(svc.started.lock().unwrap().is_empty(), "core must not be started on conflict");
    let conflict = ctl.state().conflict.expect("state().conflict should be populated");
    assert_eq!(conflict.kind, ConflictKind::DefaultRouteTakeover);
    assert_eq!(conflict.program, "Clash Verge");
    assert_eq!(conflict.message, "Clash Verge 正在接管网络，请先关闭");

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn manual_office_wintun_learns_dns_and_endpoint_without_bypassing_split_policy() {
    use ofvpn_core::split_tunnel::{SplitTunnelSettings, DNS_TAG};

    let d = tmp("office-wintun");
    let (mut ctl, _, _) = mk(&d);
    ctl.import("trojan://pw@198.51.100.31:443#Office", false, None).unwrap();
    let mut snap = globalprotect_split_tunnel_snapshot();
    snap.adapters[1].alias = "Office".into();
    snap.adapters[1].description = "Wintun Userspace Tunnel".into();
    ctl.set_netguard_probe(move || snap.clone());
    ctl.lock().settings.traffic.split_tunnel = Some(SplitTunnelSettings {
        interface: "Office".into(),
        cidrs: vec!["10.50.0.0/16".into(), "10.51.0.0/16".into()],
        dns_server: None,
        dns_suffixes: vec![],
    });
    ctl.refresh_netguard();
    let state = ctl.state();
    assert!(state.conflict.is_none());
    let office = &state.corp_vpns[0];
    assert_eq!(office.subnets, ["10.50.0.0/16"]);
    assert_eq!(office.endpoint_ips, ["203.0.113.10"]);
    assert_eq!(office.dns_servers, ["10.50.0.53"]);
    assert_eq!(office.dns_suffixes, ["corp.example"]);
    assert_eq!(aiguard::collect_corp_excluded_cidrs(&ctl.lock()), ["10.50.0.0/16", "10.51.0.0/16", "203.0.113.10/32"]);

    let cfg = ctl.build_config("127.0.0.1:9090").unwrap().config;
    let tun = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").unwrap();
    assert_eq!(tun["route_exclude_address"], json!(["203.0.113.10/32"]));
    assert!(tun["route_address"].as_array().unwrap().contains(&json!("10.50.0.0/16")));
    assert!(cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| { s["tag"] == DNS_TAG && s["server"] == "10.50.0.53" && s["bind_interface"] == "Office" }));
    assert!(cfg["dns"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["server"] == DNS_TAG && r["domain_suffix"] == json!(["corp.example"])));
    assert!(ofvpn_core::killswitch::audit(&cfg).is_empty());

    {
        let mut g = ctl.lock();
        let split = g.settings.traffic.split_tunnel.as_mut().unwrap();
        split.dns_server = Some("10.51.0.53".into());
        split.dns_suffixes = vec!["manual.example".into()];
    }
    let configured = ctl.build_config("127.0.0.1:9090").unwrap().config;
    let servers = configured["dns"]["servers"].as_array().unwrap();
    assert!(servers.iter().any(|s| s["tag"] == DNS_TAG && s["server"] == "10.51.0.53"));
    assert!(!servers.iter().any(|s| s["server"] == "10.50.0.53"));

    let mut g = ctl.lock();
    g.settings.traffic.mode = Mode::Proxy;
    g.corp_vpns.clear();
    assert!(aiguard::collect_corp_excluded_cidrs(&g).is_empty());
    drop(g);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn manual_tap_and_globalprotect_keep_separate_audited_dns_paths() {
    use ofvpn_core::netguard::{AdapterInfo, RouteEntry};
    use ofvpn_core::split_tunnel::{SplitTunnelSettings, DNS_TAG};

    let d = tmp("tap-and-globalprotect");
    let (mut ctl, _, _) = mk(&d);
    ctl.import("trojan://pw@198.51.100.31:443#Office", false, None).unwrap();
    let mut snap = globalprotect_split_tunnel_snapshot();
    snap.adapters.push(AdapterInfo {
        index: 16,
        luid: 16,
        alias: "Office".into(),
        description: "TAP-Windows Adapter V9".into(),
        oper_up: true,
        dns_servers: vec![IpAddr::from([10, 60, 0, 53])],
        dns_suffixes: vec!["office".into(), "hq.office.example".into(), "office.example".into()],
        ..Default::default()
    });
    snap.routes.push(RouteEntry {
        interface_index: 16,
        interface_luid: 16,
        destination: IpAddr::from([10, 60, 0, 0]),
        prefix_len: 16,
        next_hop: IpAddr::from([10, 60, 0, 1]),
        metric: 10,
    });
    ctl.set_netguard_probe(move || snap.clone());
    ctl.lock().settings.traffic.split_tunnel = Some(SplitTunnelSettings {
        interface: "Office".into(),
        cidrs: vec!["10.60.0.0/16".into()],
        dns_server: None,
        dns_suffixes: vec![],
    });
    ctl.refresh_netguard();
    let state = ctl.state();
    assert!(state.conflict.is_none());
    assert_eq!(state.corp_vpns.len(), 2);
    let cfg = ctl.build_config("127.0.0.1:9090").unwrap().config;
    ofvpn_service::supervisor::validate_config(&cfg, &d.join("install/rules"), false).unwrap();
    let servers = cfg["dns"]["servers"].as_array().unwrap();
    assert!(servers
        .iter()
        .any(|s| s["tag"] == DNS_TAG && s["server"] == "10.60.0.53" && s["bind_interface"] == "Office"));
    assert!(servers.iter().any(|s| s["tag"] == "dns-corp-0" && s["server"] == "10.50.0.53" && s["detour"] == "direct"));
    let rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["server"] == DNS_TAG && r["domain_suffix"] == json!(["office.example"])));
    assert!(rules.iter().any(|r| r["server"] == "dns-corp-0" && r["domain_suffix"] == json!(["corp.example"])));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn netguard_public_office_routes_and_dns_reach_the_audited_config() {
    let d = tmp("public-office-routes");
    let (mut ctl, _, _) = mk(&d);
    ctl.import("trojan://pw@198.51.100.31:443#Office", false, None).unwrap();
    let mut snap = globalprotect_split_tunnel_snapshot();
    snap.routes[2].destination = IpAddr::from([203, 0, 114, 0]);
    snap.routes[2].prefix_len = 24;
    snap.adapters[1].dns_servers = vec![IpAddr::from([203, 0, 114, 53])];
    ctl.set_netguard_probe(move || snap.clone());
    ctl.refresh_netguard();
    let cfg = ctl.build_config("127.0.0.1:9090").unwrap().config;
    let tun = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").unwrap();
    assert!(tun["route_exclude_address"].as_array().unwrap().contains(&json!("203.0.114.0/24")));
    assert!(cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["tag"] == "dns-corp-0" && s["server"] == "203.0.114.53"));
    assert!(ofvpn_core::killswitch::audit(&cfg).is_empty());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn netguard_start_rechecks_all_modes_and_publishes_late_conflicts_before_proxy_apply() {
    use ofvpn_core::netguard::SystemProxyInfo;
    for mode in [Mode::Proxy, Mode::Tun, Mode::Both] {
        // Report 1 is preflight, 2 follows pins, 3 follows service setup, 4 precedes proxy apply.
        for hit in 2..=if mode.system_proxy() { 4 } else { 3 } {
            let d = tmp(&format!("late-conflict-{mode:?}-{hit}"));
            let (mut ctl, sink, _) = mk(&d);
            let svc = Arc::new(RunningSvc::new(&d));
            ctl.backend = svc.clone();
            ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();
            let epoch = {
                let mut g = ctl.lock();
                g.settings.traffic.mode = mode;
                g.settings.traffic.proxy_port = free_port();
                g.conn = "connecting".into();
                g.gen
            };
            let calls = AtomicUsize::new(0);
            let states_before = Arc::new(AtomicUsize::new(0));
            let before = states_before.clone();
            let events = sink.clone();
            ctl.set_netguard_probe(move || {
                if calls.fetch_add(1, Ordering::SeqCst) + 1 < hit {
                    return NetworkSnapshot::default();
                }
                before.store(events.states.load(Ordering::SeqCst), Ordering::SeqCst);
                NetworkSnapshot {
                    system_proxy: Some(SystemProxyInfo { enabled: true, server: "127.0.0.1:7890".into() }),
                    ..globalprotect_split_tunnel_snapshot()
                }
            });
            let err = ctl.start_core(epoch).unwrap_err();
            assert!(err.starts_with("conflict: sysproxy:"), "{mode:?}/{hit} {err}");
            assert!(sink.states.load(Ordering::SeqCst) > states_before.load(Ordering::SeqCst));
            assert_eq!(ctl.state().conflict.unwrap().detail, "127.0.0.1:7890");
            assert_eq!(ctl.state().corp_vpns[0].name, "GlobalProtect");
            assert_eq!(svc.started.lock().unwrap().len(), usize::from(hit == 4));
            assert!(!svc.status.lock().unwrap().running);
            assert!(!ctl.sysproxy.pending());
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

#[test]
fn netguard_start_rebuilds_when_a_split_vpn_joins_or_leaves_during_setup() {
    for (change, joins) in [(2, true), (2, false), (3, true), (3, false)] {
        let d = tmp(&format!("late-office-{change}-{joins}"));
        let (mut ctl, _, svc) = mk(&d);
        ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();
        let epoch = {
            let mut g = ctl.lock();
            g.conn = "connecting".into();
            g.gen
        };
        let calls = AtomicUsize::new(0);
        ctl.set_netguard_probe(move || {
            if (calls.fetch_add(1, Ordering::SeqCst) + 1 >= change) == joins {
                globalprotect_split_tunnel_snapshot()
            } else {
                NetworkSnapshot::default()
            }
        });
        assert!(ctl.start_core(epoch).unwrap_err().contains("validated, not started"));
        let starts = svc.started.lock().unwrap();
        assert_eq!(starts.len(), 1);
        let tun = starts[0]["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").unwrap();
        assert_eq!(
            tun["route_exclude_address"].as_array().is_some_and(|routes| routes.contains(&json!("10.50.0.0/16"))),
            joins
        );
        assert_eq!(starts[0]["dns"]["servers"].as_array().unwrap().iter().any(|s| s["server"] == "10.50.0.53"), joins);
        assert_eq!(ctl.state().corp_vpns.len(), usize::from(joins));
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn netguard_cancelled_start_does_not_publish_the_late_probe_or_start() {
    let d = tmp("netguard-cancel-at-gate");
    let (mut ctl, _, svc) = mk(&d);
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();
    let epoch = {
        let mut g = ctl.lock();
        g.conn = "connecting".into();
        g.gen
    };
    let inner = ctl.inner.clone();
    let calls = AtomicUsize::new(0);
    ctl.set_netguard_probe(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            inner.lock().unwrap().gen += 1;
            clash_verge_takeover_snapshot()
        } else {
            NetworkSnapshot::default()
        }
    });
    assert_eq!(ctl.start_core(epoch).unwrap_err(), "cancelled");
    assert!(ctl.state().conflict.is_none());
    assert!(svc.started.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn netguard_scheduler_adopts_the_background_tun_before_the_first_patrol() {
    let d = tmp("adopt-background-tun");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.lock().settings.last_listen = Some(format!("127.0.0.1:{}", free_port()));
    let mut own = clash_verge_takeover_snapshot();
    own.adapters[1].alias = "ofVPN".into();
    own.adapters[1].unicast_addrs = vec![IpAddr::from([172, 19, 0, 1])];
    let snapshot = own.clone();
    ctl.set_netguard_probe(move || snapshot.clone());
    let traffic = ctl.lock().settings.traffic.clone();
    assert!(ctl.network_report(&traffic).conflict.is_some(), "an alias and address alone do not prove ownership");
    *svc.status.lock().unwrap() = CoreStatus { wanted: true, running: true, protected: true, ..Default::default() };
    assert!(ctl.network_report(&traffic).conflict.is_none());
    let (sent, received) = std::sync::mpsc::channel();
    let inner = ctl.inner.clone();
    ctl.set_netguard_probe(move || {
        let g = inner.lock().unwrap();
        let _ = sent.send((g.conn.clone(), g.applied.is_some()));
        own.clone()
    });
    ctl.spawn_scheduler();
    assert_eq!(received.recv_timeout(Duration::from_secs(5)).unwrap(), ("on".into(), true));
    assert!(ctl.state().conflict.is_none());
    ctl.disconnect();
}

#[test]
fn netguard_adoption_leaves_a_replacement_system_proxy_alone() {
    use crate::sysproxy::{MemoryBackend, ProxyState, SysProxy, PROXY};
    use ofvpn_core::netguard::SystemProxyInfo;

    let d = tmp("adopt-external-proxy");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    *svc.status.lock().unwrap() = CoreStatus { wanted: true, running: true, ..Default::default() };
    ctl.backend = svc;
    {
        let mut g = ctl.lock();
        g.settings.traffic.mode = Mode::Proxy;
        g.settings.last_listen = Some(format!("127.0.0.1:{}", free_port()));
    }
    let original = ProxyState { flags: PROXY, server: Some("127.0.0.1:7890".into()), ..Default::default() };
    let sys = Arc::new(MemoryBackend(Mutex::new(original.clone())));
    ctl.set_sysproxy(SysProxy::new(Box::new(sys.clone()), d.join("sysproxy-backup.json")));
    ctl.set_netguard_probe(|| NetworkSnapshot {
        system_proxy: Some(SystemProxyInfo { enabled: true, server: "127.0.0.1:7890".into() }),
        ..Default::default()
    });
    ctl.adopt_running_core();
    assert_eq!(sys.read().unwrap(), original);
    assert!(ctl.check_live_netguard());
    assert_eq!(sys.read().unwrap(), original);
    assert_eq!(ctl.state().conn, "off");
}

#[test]
fn netguard_preconnect_globalprotect_split_tunnel_succeeds_and_excludes_routes() {
    let d = tmp("netguard-gp-split");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();
    ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);

    // 连接前主动刷新也能提前暴露已检测到的分流模式企业 VPN。
    ctl.refresh_netguard();
    assert_eq!(ctl.state().corp_vpns.len(), 1);
    assert_eq!(ctl.state().corp_vpns[0].name, "GlobalProtect");

    ctl.connect();
    wait_for("GlobalProtect split-tunnel connect reaches on", || ctl.state().conn == "on");

    let st = ctl.state();
    assert!(st.conflict.is_none());
    assert_eq!(st.corp_vpns.len(), 1);
    assert_eq!(st.corp_vpns[0].name, "GlobalProtect");

    let starts = svc.started.lock().unwrap();
    assert_eq!(starts.len(), 1);
    let cfg = &starts[0];
    let tun = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").expect("tun inbound must exist");
    let excludes: Vec<&str> = tun["route_exclude_address"]
        .as_array()
        .expect("route_exclude_address must be generated")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(excludes.contains(&"10.50.0.0/16"), "excludes={excludes:?}");
    assert!(excludes.contains(&"203.0.113.10/32"), "excludes={excludes:?}");

    let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
    assert!(
        dns_servers.iter().any(|s| s["tag"] == "dns-corp-0" && s["server"] == "10.50.0.53"),
        "expected dns-corp-0 in {dns_servers:?}"
    );
    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(
        dns_rules.iter().any(|r| {
            r["server"] == "dns-corp-0"
                && r["domain_suffix"].as_array().is_some_and(|arr| arr.iter().any(|v| v == "corp.example"))
        }),
        "expected dns-corp-0 suffix rule in {dns_rules:?}"
    );
    drop(starts);

    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn netguard_live_takeover_disconnects_fail_closed() {
    check_live_takeover("netguard-live-takeover", clash_verge_takeover_snapshot(), "Clash Verge");
}

#[test]
fn netguard_live_mihomo_split_routes_disconnect_without_exclusions() {
    check_live_takeover("netguard-live-mihomo", mihomo_split_routes_snapshot(), "Clash / Mihomo");
}

fn check_live_takeover(test_dir: &str, takeover: NetworkSnapshot, program: &str) {
    let d = tmp(test_dir);
    let (mut ctl, sink, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();

    let snap = Arc::new(Mutex::new(NetworkSnapshot::default()));
    let snap_probe = snap.clone();
    ctl.set_netguard_probe(move || snap_probe.lock().unwrap().clone());

    ctl.connect();
    wait_for("connected before live takeover", || ctl.state().conn == "on");
    assert!(ctl.state().conflict.is_none());

    *snap.lock().unwrap() = takeover;
    ctl.check_live_netguard();

    let st = ctl.state();
    assert_eq!(st.conn, "off", "live takeover must disconnect fail-closed");
    assert!(!svc.status.lock().unwrap().running, "service core should be stopped");
    assert!(st.corp_vpns.is_empty());
    let conflict = st.conflict.expect("live takeover should set state().conflict");
    assert_eq!(conflict.kind, ConflictKind::DefaultRouteTakeover);
    assert_eq!(conflict.program, program);
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| {
            t.title == "检测到外部接管，已自动断开保护"
                && t.description.as_deref() == Some(conflict.message.as_str())
                && t.tone == "bad"
        }),
        "expected fail-closed takeover toast"
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn netguard_live_corp_vpn_updates_state_toasts_and_reapplies() {
    let d = tmp("netguard-live-corp");
    let (mut ctl, sink, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();

    let snap = Arc::new(Mutex::new(NetworkSnapshot::default()));
    let snap_probe = snap.clone();
    ctl.set_netguard_probe(move || snap_probe.lock().unwrap().clone());

    ctl.connect();
    wait_for("connected before corp vpn appears", || ctl.state().conn == "on");
    svc.status.lock().unwrap().protected = true;
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert!(ctl.state().corp_vpns.is_empty());

    *snap.lock().unwrap() = globalprotect_split_tunnel_snapshot();
    ctl.check_live_netguard();

    wait_for("live corp vpn triggers config reapply", || {
        svc.started.lock().unwrap().len() >= 2 && !ctl.lock().reapply_worker
    });

    let st = ctl.state();
    assert!(st.conflict.is_none());
    assert_eq!(st.corp_vpns.len(), 1);
    assert_eq!(st.corp_vpns[0].name, "GlobalProtect");
    let expected_toast = st.corp_vpns[0].summary_zh();
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| t.title == expected_toast),
        "expected corp vpn toast `{expected_toast}`"
    );

    let starts = svc.started.lock().unwrap();
    let latest = starts.last().unwrap();
    let tun =
        latest["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").expect("tun inbound must exist");
    assert!(tun.get("route_exclude_address").is_some());
    assert!(latest["dns"]["servers"].as_array().unwrap().iter().any(|s| s["tag"] == "dns-corp-0"));
    drop(starts);

    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn netguard_proxy_mode_detects_external_sysproxy_conflict() {
    use ofvpn_core::netguard::SystemProxyInfo;

    let d = tmp("netguard-proxy-sysproxy");
    let (mut ctl, sink, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();

    let mut proxy_port = free_port();
    if proxy_port == 7890 {
        proxy_port = free_port();
    }
    ctl.set_settings(&json!({ "traffic": { "mode": "proxy", "proxyPort": proxy_port } })).unwrap();
    assert_eq!(ctl.lock().settings.traffic.mode, Mode::Proxy);

    let external_sysproxy = NetworkSnapshot {
        system_proxy: Some(SystemProxyInfo { enabled: true, server: "127.0.0.1:7890".into() }),
        ..Default::default()
    };
    let snap = Arc::new(Mutex::new(external_sysproxy.clone()));
    let snap_probe = snap.clone();
    ctl.set_netguard_probe(move || snap_probe.lock().unwrap().clone());

    // 连接前：Proxy 模式下检测到其他程序接管系统代理（127.0.0.1:7890），必须拒绝连接。
    ctl.connect();
    wait_for("proxy mode pre-connect refuses external sysproxy", || {
        ctl.state().conn == "off"
            && sink
                .toasts
                .lock()
                .unwrap()
                .iter()
                .any(|t| t.title == "Clash（127.0.0.1:7890）正在接管系统代理，请先关闭")
    });
    assert!(svc.started.lock().unwrap().is_empty(), "core must not be started on sysproxy conflict");
    let conflict = ctl.state().conflict.expect("state().conflict should be populated");
    assert_eq!(conflict.kind, ConflictKind::SystemProxyTakeover);
    assert_eq!(conflict.program, "Clash");
    assert_eq!(conflict.detail, "127.0.0.1:7890");

    // 清除外部冲突（或指向本客户端自身代理端口）后，Proxy 模式可正常连接，且自身端口不被误报。
    *snap.lock().unwrap() = NetworkSnapshot {
        system_proxy: Some(SystemProxyInfo { enabled: true, server: format!("127.0.0.1:{proxy_port}") }),
        ..Default::default()
    };
    sink.toasts.lock().unwrap().clear();
    ctl.connect();
    wait_for("proxy mode connects when sysproxy is ours", || ctl.state().conn == "on");
    assert_eq!(ctl.state().applied_mode.as_deref(), Some("proxy"));
    assert!(ctl.state().conflict.is_none());
    assert!(!ctl.check_live_netguard(), "our own proxy port must be exempted");
    assert_eq!(ctl.state().conn, "on");

    // 连接中：系统代理被外部程序劫持到 127.0.0.1:7890 时，实时巡检应立即 fail-closed 断开。
    *snap.lock().unwrap() = external_sysproxy;
    assert!(ctl.check_live_netguard(), "hijacked sysproxy in Proxy mode must trigger disconnect");

    let st = ctl.state();
    assert_eq!(st.conn, "off", "live sysproxy hijack must disconnect fail-closed");
    assert!(!svc.status.lock().unwrap().running, "service core should be stopped");
    let conflict = st.conflict.expect("live sysproxy hijack should set state().conflict");
    assert_eq!(conflict.kind, ConflictKind::SystemProxyTakeover);
    assert_eq!(conflict.program, "Clash");
    assert_eq!(conflict.detail, "127.0.0.1:7890");
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| {
            t.title == "检测到外部接管，已自动断开保护"
                && t.description.as_deref() == Some(conflict.message.as_str())
                && t.tone == "bad"
        }),
        "expected fail-closed sysproxy hijack toast"
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn netguard_network_resume_triggers_live_corp_vpn_reapply_and_conflict_disconnect() {
    let d = tmp("netguard-network-resume");
    let (mut ctl, sink, _) = mk(&d);
    let svc = Arc::new(RunningSvc::new(&d));
    ctl.backend = svc.clone();
    ctl.import("trojan://pw@198.51.100.31:443#NetGuardNode", false, None).unwrap();
    ctl.set_ipv6_probe(|| false);
    ctl.set_net_resume_debounce(Duration::ZERO);

    let snap = Arc::new(Mutex::new(NetworkSnapshot::default()));
    let snap_probe = snap.clone();
    ctl.set_netguard_probe(move || snap_probe.lock().unwrap().clone());

    ctl.connect();
    wait_for("connected before network resume", || ctl.state().conn == "on");
    svc.status.lock().unwrap().protected = true;
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert!(ctl.state().corp_vpns.is_empty());

    // 1. 连接态下 GlobalProtect 分流企业 VPN 接入，网卡变动通知应立即触发重载绕开内网网段与 DNS。
    *snap.lock().unwrap() = globalprotect_split_tunnel_snapshot();
    ctl.on_network_or_power_resume("network");

    wait_for("network resume triggers corp vpn reapply", || {
        svc.started.lock().unwrap().len() >= 2 && !ctl.lock().reapply_worker
    });

    let st = ctl.state();
    assert_eq!(st.conn, "on");
    assert!(st.conflict.is_none());
    assert_eq!(st.corp_vpns.len(), 1);
    assert_eq!(st.corp_vpns[0].name, "GlobalProtect");
    let expected_toast = st.corp_vpns[0].summary_zh();
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| t.title == expected_toast),
        "expected corp vpn toast `{expected_toast}`"
    );
    let starts = svc.started.lock().unwrap();
    let latest = starts.last().unwrap();
    let tun =
        latest["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").expect("tun inbound must exist");
    assert!(tun.get("route_exclude_address").is_some());
    assert!(latest["dns"]["servers"].as_array().unwrap().iter().any(|s| s["tag"] == "dns-corp-0"));
    drop(starts);

    // 2. 连接态下 Clash Verge 接管默认路由，网卡变动通知应立即触发 fail-closed 断开。
    *snap.lock().unwrap() = clash_verge_takeover_snapshot();
    ctl.on_network_or_power_resume("network");

    let st = ctl.state();
    assert_eq!(st.conn, "off", "network resume with Clash Verge takeover must disconnect fail-closed");
    assert!(!svc.status.lock().unwrap().running, "service core should be stopped");
    let conflict = st.conflict.expect("network resume takeover should set state().conflict");
    assert_eq!(conflict.kind, ConflictKind::DefaultRouteTakeover);
    assert_eq!(conflict.program, "Clash Verge");
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| {
            t.title == "检测到外部接管，已自动断开保护"
                && t.description.as_deref() == Some(conflict.message.as_str())
                && t.tone == "bad"
        }),
        "expected fail-closed takeover toast on network resume"
    );

    // 3. 断开态收到网卡变动通知也应立即刷新网络环境状态。
    *snap.lock().unwrap() = globalprotect_split_tunnel_snapshot();
    ctl.on_network_or_power_resume("network");
    let st = ctl.state();
    assert_eq!(st.conn, "off");
    assert!(st.conflict.is_none());
    assert_eq!(st.corp_vpns.len(), 1);
    assert_eq!(st.corp_vpns[0].name, "GlobalProtect");

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn http_subscription_gate_enforces_persisted_setting_on_import_edit_and_refresh() {
    let d = tmp("http-sub-gate");
    let (mut ctl, _, _) = mk(&d);

    let fetches: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let fetches_cb = Arc::clone(&fetches);
    let body_v1 = "trojan://sample@example.com:443#HttpLineV1";
    let body_v2 = "trojan://sample@example.com:443#HttpLineV2";
    let body_https = "trojan://sample@example.com:443#HttpsLine";
    let rev = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let rev_cb = Arc::clone(&rev);
    ctl.set_sub_fetcher(Arc::new(move |url: &Secret, _proxy: Option<&str>| {
        let u = url.expose().to_string();
        fetches_cb.lock().unwrap().push(u.clone());
        let body = if u.starts_with("https://") {
            body_https
        } else if rev_cb.load(std::sync::atomic::Ordering::SeqCst) == 1 {
            body_v1
        } else {
            body_v2
        };
        Ok(ofvpn_core::subscription::Fetched { body: body.into(), userinfo: None })
    }));

    // 1. Default OFF: preview, import (lower/upper), deep link, and edit all reject HTTP without fetching.
    assert_eq!(ctl.state().settings["allowHttpSubscriptions"], json!(false));

    let pv_off = ctl.preview("http://example.com/sub?feed=main", false);
    assert_eq!(pv_off.error_code.as_deref(), Some("SUB_URL_NOT_HTTPS"));
    let pv_msg = pv_off.error.as_deref().unwrap_or("");
    assert!(pv_msg.contains("设置 → 高级") && pv_msg.contains("允许未加密的 HTTP 订阅链接"), "{pv_msg}");

    for url in ["http://example.com/sub?feed=main", "HTTP://example.com/sub?feed=upper"] {
        let err = ctl.import(url, false, Some("HTTP测试".into())).unwrap_err();
        assert_eq!(err.code, "SUB_URL_NOT_HTTPS");
        assert!(err.msg.contains("设置 → 高级") && err.msg.contains("允许未加密的 HTTP 订阅链接"), "{}", err.msg);
    }

    assert!(ctl.offer_link("clash://install-config?url=http%3A%2F%2Fexample.com%2Fsub&name=DeepHttp"));
    let link_err = ctl.accept_link().unwrap_err();
    assert_eq!(link_err.code, "SUB_URL_NOT_HTTPS");
    assert!(link_err.msg.contains("设置 → 高级"), "{}", link_err.msg);
    assert!(fetches.lock().unwrap().is_empty(), "blocked HTTP calls must never reach fetcher");

    // Import an HTTPS subscription while OFF to verify HTTPS works and stays independent.
    ctl.import("https://example.com/secure", false, Some("HTTPS订阅".into())).unwrap();
    let https_id = ctl.state().sources.iter().find(|s| s.name == "HTTPS订阅").unwrap().id.clone();
    assert_eq!(fetches.lock().unwrap().len(), 1);

    // Editing a URL source to HTTP while OFF is rejected before fetching.
    let edit_err = ctl.set_source(&https_id, &json!({ "url": "http://example.com/edit" })).unwrap_err();
    assert_eq!(edit_err.code, "SUB_URL_NOT_HTTPS");
    assert_eq!(fetches.lock().unwrap().len(), 1);

    // Non-HTTP(S) schemes are rejected when OFF.
    for bad in ["ftp://example.com/sub", "file:///etc/passwd"] {
        let e = ctl.set_source(&https_id, &json!({ "url": bad })).unwrap_err();
        assert_eq!(e.code, "SUB_URL_UNSUPPORTED_SCHEME", "{bad}: {e:?}");
    }
    assert_eq!(fetches.lock().unwrap().len(), 1);

    // 2. Turn ON: setting persists to disk, HTTP preview/import/edit/manual refresh/auto refresh work.
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    assert_eq!(ctl.state().settings["allowHttpSubscriptions"], json!(true));
    assert!(
        crate::settings::Settings::load(&d.join("cfg").join("settings.json")).allow_http_subscriptions,
        "allowHttpSubscriptions must persist to settings.json"
    );

    let pv_on = ctl.preview("http://example.com/sub?feed=main", false);
    assert!(pv_on.error.is_none(), "{pv_on:?}");
    assert_eq!(pv_on.ok, 1);

    let imp = ctl.import("http://example.com/sub?feed=main", false, Some("HTTP订阅".into())).unwrap();
    assert_eq!(imp.ok, 1);
    let http_src = ctl.state().sources.iter().find(|s| s.name == "HTTP订阅").unwrap().clone();
    let http_id = http_src.id.clone();
    assert_eq!(http_src.origin, "url");
    assert!(http_src.masked.as_deref().is_some_and(|m| m.starts_with("http://example.com/")));
    assert!(ctl.state().nodes.iter().any(|n| n.name == "HttpLineV1"));

    // Deep link HTTP import succeeds when ON.
    assert!(ctl.offer_link("clash://install-config?url=http%3A%2F%2Fexample.com%2Fdeep&name=DeepHttp"));
    let deep_pv = ctl.accept_link().unwrap();
    assert_eq!(deep_pv.ok, 1);
    let deep_id = ctl.state().sources.iter().find(|s| s.name == "DeepHttp").unwrap().id.clone();
    ctl.remove_source(&deep_id).unwrap();

    // Edit URL to another HTTP URL succeeds when ON.
    ctl.set_source(&http_id, &json!({ "url": "http://example.com/sub?feed=updated" })).unwrap();

    // Manual refresh succeeds when ON and picks up updated nodes.
    rev.store(2, std::sync::atomic::Ordering::SeqCst);
    ctl.refresh(Some(http_id.clone())).unwrap();
    assert!(ctl.state().nodes.iter().any(|n| n.name == "HttpLineV2"));

    // Automatic background refresh succeeds when ON.
    {
        let mut g = ctl.lock();
        g.settings.source_mut(&http_id).unwrap().updated_at = Some(1);
    }
    let before_bg_on = fetches.lock().unwrap().len();
    ctl.refresh_background();
    assert_eq!(fetches.lock().unwrap().len(), before_bg_on + 1);

    // Non-HTTP(S) schemes remain rejected even when ON.
    for bad in ["ftp://example.com/sub", "file:///etc/passwd", "gopher://example.com/sub"] {
        let e = ctl.set_source(&http_id, &json!({ "url": bad })).unwrap_err();
        assert_eq!(e.code, "SUB_URL_UNSUPPORTED_SCHEME", "{bad}: {e:?}");
        let own_err = ctl.import(bad, true, None).unwrap_err();
        assert_eq!(own_err.code, "OWN_NEEDS_URL", "{bad}: {own_err:?}");
        let third_err = ctl.import(bad, false, None).unwrap_err();
        assert_eq!(third_err.code, "NO_USABLE_LINES", "{bad}: {third_err:?}");
    }

    // Other HTTPS-only features are NOT weakened when allowHttpSubscriptions is ON.
    assert!(crate::updater::validate_download_url("http://example.com/setup.exe", false).is_err());
    assert!(crate::settings::normalize_upload_base("http://example.com").is_err());
    assert!(crate::settings::normalize_probe_url("http://example.com/probe").is_err());

    // 3. Turn OFF again: keep saved HTTP subscription and nodes, but block manual & automatic refreshes.
    ctl.set_settings(&json!({ "allowHttpSubscriptions": false })).unwrap();
    assert!(!crate::settings::Settings::load(&d.join("cfg").join("settings.json")).allow_http_subscriptions);
    assert!(ctl.state().sources.iter().any(|s| s.id == http_id), "saved HTTP subscription must be kept");
    assert!(ctl.state().nodes.iter().any(|n| n.name == "HttpLineV2"), "cached nodes must be kept");

    let count_before_off_refresh = fetches.lock().unwrap().len();
    let refresh_err = ctl.refresh(Some(http_id.clone())).unwrap_err();
    assert_eq!(refresh_err.code, "SUB_URL_NOT_HTTPS");
    assert!(
        refresh_err.msg.contains("设置 → 高级") && refresh_err.msg.contains("允许未加密的 HTTP 订阅链接"),
        "{}",
        refresh_err.msg
    );
    assert_eq!(fetches.lock().unwrap().len(), count_before_off_refresh, "manual refresh must not fetch HTTP when OFF");
    let src_after = ctl.state().sources.iter().find(|s| s.id == http_id).unwrap().clone();
    assert_eq!(src_after.last_error.as_deref(), Some(refresh_err.msg.as_str()));
    assert!(ctl.state().nodes.iter().any(|n| n.name == "HttpLineV2"), "cached nodes must remain after blocked refresh");

    // Automatic background refresh skips HTTP without fetching it, while still refreshing sibling HTTPS source.
    {
        let mut g = ctl.lock();
        g.settings.source_mut(&http_id).unwrap().updated_at = Some(1);
        g.settings.source_mut(&https_id).unwrap().updated_at = Some(1);
    }
    ctl.refresh_background();
    let recorded = fetches.lock().unwrap();
    assert_eq!(recorded.len(), count_before_off_refresh + 1, "only HTTPS sibling should refresh");
    assert_eq!(recorded.last().map(String::as_str), Some("https://example.com/secure"));
    drop(recorded);

    // 4. Reloading Ctl from disk honors persisted OFF setting, and reset_config returns to OFF while keeping sources.
    let (mut ctl_reloaded, _, _) = mk(&d);
    ctl_reloaded.secrets = Arc::clone(&ctl.secrets);
    ctl_reloaded.load_cached();
    let reloaded_fetches = Arc::new(Mutex::new(Vec::<String>::new()));
    let reloaded_cb = Arc::clone(&reloaded_fetches);
    ctl_reloaded.set_sub_fetcher(Arc::new(move |url: &Secret, _proxy: Option<&str>| {
        reloaded_cb.lock().unwrap().push(url.expose().to_string());
        Ok(ofvpn_core::subscription::Fetched { body: body_v2.into(), userinfo: None })
    }));
    assert_eq!(ctl_reloaded.state().settings["allowHttpSubscriptions"], json!(false));
    assert_eq!(ctl_reloaded.refresh(Some(http_id.clone())).unwrap_err().code, "SUB_URL_NOT_HTTPS");
    assert!(reloaded_fetches.lock().unwrap().is_empty());

    ctl_reloaded.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    ctl_reloaded.refresh(Some(http_id.clone())).unwrap();
    assert_eq!(reloaded_fetches.lock().unwrap().len(), 1);

    ctl_reloaded.reset_config().unwrap();
    assert_eq!(ctl_reloaded.state().settings["allowHttpSubscriptions"], json!(false));
    assert!(ctl_reloaded.state().sources.iter().any(|s| s.id == http_id));
    assert_eq!(ctl_reloaded.refresh(Some(http_id.clone())).unwrap_err().code, "SUB_URL_NOT_HTTPS");
    assert_eq!(reloaded_fetches.lock().unwrap().len(), 1);

    // A non-HTTP(S) URL in the secret store is refused on refresh even when allowHttpSubscriptions is ON.
    ctl_reloaded.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    ctl_reloaded.secrets.small.set(&key_url(&http_id), &Secret::new("ftp://example.com/sub")).unwrap();
    let bad_scheme_refresh = ctl_reloaded.refresh(Some(http_id)).unwrap_err();
    assert_eq!(bad_scheme_refresh.code, "SUB_URL_UNSUPPORTED_SCHEME");
    assert_eq!(reloaded_fetches.lock().unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn ctl_real_http_loopback_import_and_redirect_gate() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first_line = String::new();
            let _ = reader.read_line(&mut first_line);
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let resp = match path {
                "/redir" => "HTTP/1.1 302 Found\r\nLocation: /feed\r\nConnection: close\r\n\r\n",
                "/feed" => concat!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
                    "trojan://sample@example.com:443#LoopbackLine\n"
                ),
                "/bad-scheme" => "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nConnection: close\r\n\r\n",
                _ => "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n",
            };
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let d = tmp("http-sub-loopback");
    let (ctl, _, _) = mk(&d);

    // OFF: refuses without hitting loopback.
    assert_eq!(ctl.import(&format!("http://{addr}/redir"), false, None).unwrap_err().code, "SUB_URL_NOT_HTTPS");

    // ON: imports across HTTP -> HTTP redirect, rejects HTTP -> file:// redirect.
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let imported = ctl.import(&format!("http://{addr}/redir"), false, Some("回环HTTP".into())).unwrap();
    assert_eq!(imported.ok, 1);
    assert!(ctl.state().nodes.iter().any(|n| n.name == "LoopbackLine"));

    let bad_redir = ctl.import(&format!("http://{addr}/bad-scheme"), false, None).unwrap_err();
    assert_eq!(bad_redir.code, "SUB_URL_UNSUPPORTED_SCHEME");

    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn reset_config_clears_preview_cache_and_prevents_stale_reuse() {
    let d = tmp("reset-clears-preview-cache");
    let (mut ctl, _, _) = mk(&d);

    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetches_cb = Arc::clone(&fetches);
    let rev = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let rev_cb = Arc::clone(&rev);
    ctl.set_sub_fetcher(Arc::new(move |_url: &Secret, _proxy: Option<&str>| {
        fetches_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = if rev_cb.load(std::sync::atomic::Ordering::SeqCst) == 1 {
            "trojan://sample@example.com:443#StaleLine"
        } else {
            "trojan://sample@example.com:443#FreshLine"
        };
        Ok(ofvpn_core::subscription::Fetched { body: body.into(), userinfo: None })
    }));

    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let pv = ctl.preview("http://example.com/sub", false);
    assert!(pv.error.is_none(), "{pv:?}");
    assert!(ctl.lock().preview_cache.is_some(), "preview should populate preview_cache");
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);

    // reset_config resets allow_http_subscriptions to false and clears preview_cache.
    ctl.reset_config().unwrap();
    assert!(!ctl.lock().settings.allow_http_subscriptions);
    assert!(ctl.lock().preview_cache.is_none(), "reset_config must clear preview_cache");

    // Re-enabling the toggle within the 60s TTL must not reuse the pre-reset preview cache.
    rev.store(2, std::sync::atomic::Ordering::SeqCst);
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let imp = ctl.import("http://example.com/sub", false, Some("ResetFresh".into())).unwrap();
    assert_eq!(imp.ok, 1);
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 2, "import must re-fetch after reset_config");
    assert!(ctl.state().nodes.iter().any(|n| n.name == "FreshLine"));
    assert!(!ctl.state().nodes.iter().any(|n| n.name == "StaleLine"));

    // reset_config also clears an HTTPS preview cache.
    let https_pv = ctl.preview("https://example.com/secure", false);
    assert!(https_pv.error.is_none(), "{https_pv:?}");
    assert!(ctl.lock().preview_cache.is_some());
    ctl.reset_config().unwrap();
    assert!(ctl.lock().preview_cache.is_none());

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn in_flight_http_preview_cannot_repopulate_cache_after_toggle_off_or_reset() {
    use std::sync::mpsc;

    enum Invalidator {
        ToggleOff,
        ToggleOffThenOn,
        ResetThenToggleOn,
        ImportBackup,
        ImportBackupKeepingHttpOn,
        ClearLocalData,
        ClearLocalDataThenToggleOn,
    }

    for (label, action) in [
        ("toggle-off", Invalidator::ToggleOff),
        ("toggle-off-then-on", Invalidator::ToggleOffThenOn),
        ("reset-then-toggle-on", Invalidator::ResetThenToggleOn),
        ("import-backup", Invalidator::ImportBackup),
        ("import-backup-keeping-http-on", Invalidator::ImportBackupKeepingHttpOn),
        ("clear-local-data", Invalidator::ClearLocalData),
        ("clear-local-data-then-toggle-on", Invalidator::ClearLocalDataThenToggleOn),
    ] {
        let d = tmp(&format!("inflight-preview-{label}"));
        let (mut ctl, _, _) = mk(&d);

        let backup_http_off = std::fs::read_to_string(ctl.export_backup(false, None).unwrap().path).unwrap();

        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let started_tx = Mutex::new(Some(started_tx));
        let release_rx = Mutex::new(release_rx);
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetches_cb = Arc::clone(&fetches);

        ctl.set_sub_fetcher(Arc::new(move |_url: &Secret, _proxy: Option<&str>| {
            let n = fetches_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                if let Some(tx) = started_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                Ok(ofvpn_core::subscription::Fetched {
                    body: "trojan://sample@example.com:443#StaleInFlight".into(),
                    userinfo: None,
                })
            } else {
                Ok(ofvpn_core::subscription::Fetched {
                    body: "trojan://sample@example.com:443#FreshAfterInvalidation".into(),
                    userinfo: None,
                })
            }
        }));

        ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
        let backup_http_on = std::fs::read_to_string(ctl.export_backup(false, None).unwrap().path).unwrap();
        let ctl_bg = ctl.clone();
        let handle = std::thread::spawn(move || ctl_bg.preview("http://example.com/sub", false));

        started_rx.recv_timeout(Duration::from_secs(5)).expect("in-flight preview did not start");

        match action {
            Invalidator::ToggleOff => {
                ctl.set_settings(&json!({ "allowHttpSubscriptions": false })).unwrap();
            }
            Invalidator::ToggleOffThenOn => {
                ctl.set_settings(&json!({ "allowHttpSubscriptions": false })).unwrap();
                ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
            }
            Invalidator::ResetThenToggleOn => {
                ctl.reset_config().unwrap();
                ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
            }
            Invalidator::ImportBackup => {
                ctl.import_backup(&backup_http_off, None).unwrap();
            }
            Invalidator::ImportBackupKeepingHttpOn => {
                ctl.import_backup(&backup_http_on, None).unwrap();
            }
            Invalidator::ClearLocalData => {
                ctl.clear_local_data().unwrap();
            }
            Invalidator::ClearLocalDataThenToggleOn => {
                ctl.clear_local_data().unwrap();
                ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
            }
        }

        let _ = release_tx.send(());
        let pv = handle.join().unwrap();
        assert!(pv.error.is_none(), "{label}: {pv:?}");
        assert!(
            ctl.lock().preview_cache.is_none(),
            "{label}: in-flight preview started before invalidation must not populate preview_cache"
        );

        match action {
            Invalidator::ToggleOff | Invalidator::ImportBackup | Invalidator::ClearLocalData => {
                let err = ctl.import("http://example.com/sub", false, None).unwrap_err();
                assert_eq!(err.code, "SUB_URL_NOT_HTTPS");
                assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
            }
            Invalidator::ToggleOffThenOn
            | Invalidator::ResetThenToggleOn
            | Invalidator::ImportBackupKeepingHttpOn
            | Invalidator::ClearLocalDataThenToggleOn => {
                let imp = ctl.import("http://example.com/sub", false, Some("Fresh".into())).unwrap();
                assert_eq!(imp.ok, 1);
                assert_eq!(
                    fetches.load(std::sync::atomic::Ordering::SeqCst),
                    2,
                    "{label}: import must fetch fresh content instead of reusing pre-invalidation preview"
                );
                assert!(ctl.state().nodes.iter().any(|n| n.name == "FreshAfterInvalidation"));
                assert!(!ctl.state().nodes.iter().any(|n| n.name == "StaleInFlight"));
            }
        }

        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn in_flight_https_preview_cannot_replace_a_fresh_preview() {
    use std::sync::mpsc;

    const URL: &str = "https://example.com/preview";
    for action in ["overlap", "import", "clear", "reset", "restore", "disable-http", "enable-http"] {
        let dir = tmp(&format!("inflight-https-{action}"));
        let (mut ctl, _, _) = mk(&dir);
        if action == "disable-http" {
            ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
        }

        // Pause only the first fetch. A newer preview or import for the same URL
        // must win even if the old request finishes last.
        let (started, wait_started) = mpsc::channel();
        let (release, wait_release) = mpsc::channel();
        let wait_release = Mutex::new(wait_release);
        let fetches = Arc::new(AtomicUsize::new(0));
        let count = fetches.clone();
        ctl.set_sub_fetcher(Arc::new(move |_, _| {
            let mut body = links();
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                started.send(()).unwrap();
                wait_release.lock().unwrap().recv_timeout(Duration::from_secs(10)).unwrap();
                body.truncate(body.find('\n').unwrap());
            }
            Ok(subscription::Fetched { body, userinfo: None })
        }));
        let other = ctl.clone();
        let old = std::thread::spawn(move || other.preview(URL, false));
        wait_started.recv_timeout(Duration::from_secs(5)).unwrap();
        match action {
            "overlap" | "import" => {}
            "clear" => ctl.clear_local_data().unwrap(),
            "reset" => ctl.reset_config().unwrap(),
            "restore" => {
                let backup = std::fs::read_to_string(ctl.export_backup(false, None).unwrap().path).unwrap();
                ctl.import_backup(&backup, None).unwrap();
            }
            "disable-http" => ctl.set_settings(&json!({ "allowHttpSubscriptions": false })).unwrap(),
            "enable-http" => ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap(),
            _ => unreachable!(),
        }
        let fresh = if action == "import" { ctl.import(URL, false, None).unwrap() } else { ctl.preview(URL, false) };
        assert_eq!(fresh.ok, 3, "{action}");
        release.send(()).unwrap();
        assert_eq!(old.join().unwrap().ok, 1, "{action}");
        assert_eq!(ctl.import(URL, false, None).unwrap().ok, fresh.ok, "{action}");
        // An import consumes its result. Only a fresh preview can save another fetch.
        assert_eq!(fetches.load(Ordering::SeqCst), if action == "import" { 3 } else { 2 }, "{action}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn import_backup_and_clear_local_data_clear_preview_cache_and_prevent_stale_reuse() {
    let d = tmp("backup-clear-preview-cache");
    let (mut ctl, _, _) = mk(&d);

    let backup_http_off = std::fs::read_to_string(ctl.export_backup(false, None).unwrap().path).unwrap();

    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetches_cb = Arc::clone(&fetches);
    let rev = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let rev_cb = Arc::clone(&rev);
    ctl.set_sub_fetcher(Arc::new(move |_url: &Secret, _proxy: Option<&str>| {
        fetches_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let r = rev_cb.load(std::sync::atomic::Ordering::SeqCst);
        Ok(ofvpn_core::subscription::Fetched {
            body: format!("trojan://sample@example.com:443#LineRev{r}"),
            userinfo: None,
        })
    }));

    // 1. import_backup clears cached HTTP preview and forces re-fetch on subsequent import.
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let pv = ctl.preview("http://example.com/sub", false);
    assert!(pv.error.is_none(), "{pv:?}");
    assert!(ctl.lock().preview_cache.is_some());
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);

    ctl.import_backup(&backup_http_off, None).unwrap();
    assert!(!ctl.lock().settings.allow_http_subscriptions);
    assert!(ctl.lock().preview_cache.is_none(), "import_backup must clear preview_cache");

    rev.store(2, std::sync::atomic::Ordering::SeqCst);
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let imp = ctl.import("http://example.com/sub", false, Some("AfterBackup".into())).unwrap();
    assert_eq!(imp.ok, 1);
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(ctl.state().nodes.iter().any(|n| n.name == "LineRev2"));
    assert!(!ctl.state().nodes.iter().any(|n| n.name == "LineRev1"));

    // import_backup also clears cached HTTPS preview.
    let https_pv = ctl.preview("https://example.com/secure", false);
    assert!(https_pv.error.is_none(), "{https_pv:?}");
    assert!(ctl.lock().preview_cache.is_some());
    ctl.import_backup(&backup_http_off, None).unwrap();
    assert!(ctl.lock().preview_cache.is_none());

    // 2. clear_local_data clears cached HTTP preview and forces re-fetch on subsequent import.
    rev.store(3, std::sync::atomic::Ordering::SeqCst);
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let pv2 = ctl.preview("http://example.com/sub", false);
    assert!(pv2.error.is_none(), "{pv2:?}");
    assert!(ctl.lock().preview_cache.is_some());
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 4);

    ctl.clear_local_data().unwrap();
    assert!(!ctl.lock().settings.allow_http_subscriptions);
    assert!(ctl.lock().preview_cache.is_none(), "clear_local_data must clear preview_cache");

    rev.store(4, std::sync::atomic::Ordering::SeqCst);
    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let imp2 = ctl.import("http://example.com/sub", false, Some("AfterClear".into())).unwrap();
    assert_eq!(imp2.ok, 1);
    assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 5);
    assert!(ctl.state().nodes.iter().any(|n| n.name == "LineRev4"));
    assert!(!ctl.state().nodes.iter().any(|n| n.name == "LineRev3"));

    // clear_local_data also clears cached HTTPS preview.
    let https_pv2 = ctl.preview("https://example.com/secure", false);
    assert!(https_pv2.error.is_none(), "{https_pv2:?}");
    assert!(ctl.lock().preview_cache.is_some());
    ctl.clear_local_data().unwrap();
    assert!(ctl.lock().preview_cache.is_none());

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn starts_with_scheme_ci_and_reachable_paths_handle_multibyte_utf8_without_panicking() {
    // Direct helper checks: multi-byte characters straddling byte indices 7 ("http://") and 8 ("https://").
    let non_ascii_cases = [
        "你好世界",         // '世' spans bytes 6..9 (straddles 7 and 8)
        "a你好世界",        // '世' spans bytes 7..10 (straddles 8)
        "ab你好世界",       // '好' spans bytes 5..8 (straddles 7)
        "🚀🎉🔥✨",         // '🎉' spans bytes 4..8 (straddles 7)
        "a🚀🎉🔥",          // '🎉' spans bytes 5..9 (straddles 7 and 8)
        "订阅链接测试内容", // multi-byte Chinese text
        "你",               // shorter than scheme prefix
        "",
    ];
    for s in non_ascii_cases {
        assert!(!starts_with_scheme_ci(s, "http://"), "unexpected http match for {s:?}");
        assert!(!starts_with_scheme_ci(s, "https://"), "unexpected https match for {s:?}");
    }
    // IDN HTTP URL: byte 7..10 is '中', which straddles byte index 8 when checking "https://".
    assert!(starts_with_scheme_ci("http://中文.example/sub", "http://"));
    assert!(!starts_with_scheme_ci("http://中文.example/sub", "https://"));
    assert!(starts_with_scheme_ci("HTTP://中文.example/sub", "http://"));
    assert!(!starts_with_scheme_ci("HTTP://中文.example/sub", "https://"));
    assert!(starts_with_scheme_ci("HtTpS://中文.example/sub", "https://"));
    assert!(!starts_with_scheme_ci("HtTpS://中文.example/sub", "http://"));

    // 1. classify() path
    for s in non_ascii_cases {
        assert!(classify(s).is_none(), "expected None from classify({s:?})");
    }
    let idn_offer = classify("http://中文.example/sub").expect("IDN http URL should classify");
    assert_eq!(idn_offer.kind, "url");
    assert_eq!(idn_offer.hint, "xn--fiq228c.example");
    let mixed_link_offer = classify("你好世界 trojan://sample@example.com:443#中文节点")
        .expect("single-line share link with Chinese prefix should classify");
    assert_eq!(mixed_link_offer.kind, "links");

    let d = tmp("multibyte-scheme-check");
    let (mut ctl, _, _) = mk(&d);
    ctl.set_sub_fetcher(Arc::new(|_url: &Secret, _proxy: Option<&str>| {
        Ok(ofvpn_core::subscription::Fetched { body: "trojan://sample@example.com:443#IdnLine".into(), userinfo: None })
    }));

    // 2. preview() path
    for s in ["你好世界", "a你好世界", "ab你好世界", "🚀🎉🔥✨", "a🚀🎉🔥"] {
        let pv_third = ctl.preview(s, false);
        assert_eq!(pv_third.format, "无法识别", "preview({s:?}, false): {pv_third:?}");
        assert!(pv_third.error.is_some(), "preview({s:?}, false): {pv_third:?}");

        let pv_own = ctl.preview(s, true);
        assert_eq!(pv_own.error_code.as_deref(), Some("OWN_NEEDS_URL"), "preview({s:?}, true): {pv_own:?}");
    }
    let pv_idn_blocked = ctl.preview("http://中文.example/sub", false);
    assert_eq!(pv_idn_blocked.error_code.as_deref(), Some("SUB_URL_NOT_HTTPS"));

    // 3. import() path
    for s in ["你好世界", "a你好世界", "ab你好世界", "🚀🎉🔥✨", "a🚀🎉🔥"] {
        assert!(ctl.import(s, false, None).is_err(), "import({s:?}, false) should fail cleanly");
        assert_eq!(ctl.import(s, true, None).unwrap_err().code, "OWN_NEEDS_URL");
    }
    let imp_idn_blocked = ctl.import("http://中文.example/sub", false, None).unwrap_err();
    assert_eq!(imp_idn_blocked.code, "SUB_URL_NOT_HTTPS");

    ctl.set_settings(&json!({ "allowHttpSubscriptions": true })).unwrap();
    let pv_idn_ok = ctl.preview("http://中文.example/sub", false);
    assert!(pv_idn_ok.error.is_none(), "{pv_idn_ok:?}");
    assert_eq!(pv_idn_ok.ok, 1);
    let imp_idn_ok = ctl.import("http://中文.example/sub", false, Some("中文域名".into())).unwrap();
    assert_eq!(imp_idn_ok.ok, 1);

    // 4. clipboard_check() path
    {
        let _clip_guard = CLIPBOARD_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let f = d.join("clip-utf8.txt");
        std::env::set_var("OFVPN_DEV_CLIPBOARD_FILE", &f);

        for s in ["你好世界", "a你好世界", "ab你好世界", "a🚀🎉🔥"] {
            std::fs::write(&f, s).unwrap();
            assert!(ctl.clipboard_check().is_none(), "clipboard_check({s:?}) should return None");
        }
        std::fs::write(&f, "http://中文.example/clipboard-sub").unwrap();
        let clip_url = ctl.clipboard_check().expect("IDN http URL in clipboard should be offered");
        assert_eq!(clip_url.kind, "url");
        assert_eq!(clip_url.hint, "xn--fiq228c.example");

        std::fs::write(&f, "你好世界 trojan://sample@example.com:443#中文节点").unwrap();
        let clip_links = ctl.clipboard_check().expect("share link with Chinese prefix should be offered");
        assert_eq!(clip_links.kind, "links");

        std::env::remove_var("OFVPN_DEV_CLIPBOARD_FILE");
    }

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn https_to_http_downgrade_redirect_returns_dedicated_error_regardless_of_toggle() {
    let d = tmp("https-downgrade-error");
    let (mut ctl, _, _) = mk(&d);

    let fail_downgrade = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_cb = Arc::clone(&fail_downgrade);
    ctl.set_sub_fetcher(Arc::new(move |_url: &Secret, _proxy: Option<&str>| {
        if fail_cb.load(std::sync::atomic::Ordering::SeqCst) {
            Err(ofvpn_core::error::Error::Invalid("redirect downgraded from https to http".into()))
        } else {
            Ok(ofvpn_core::subscription::Fetched {
                body: "trojan://sample@example.com:443#SecureLine".into(),
                userinfo: None,
            })
        }
    }));

    // Import a valid HTTPS source first so we can also test refresh and edit downgrade paths.
    ctl.import("https://example.com/sub", false, Some("HTTPS源".into())).unwrap();
    let src_id = ctl.state().sources.iter().find(|s| s.name == "HTTPS源").unwrap().id.clone();

    fail_downgrade.store(true, std::sync::atomic::Ordering::SeqCst);

    for allow_http in [false, true] {
        ctl.set_settings(&json!({ "allowHttpSubscriptions": allow_http })).unwrap();

        let pv = ctl.preview("https://example.com/downgrade", false);
        assert_eq!(pv.error_code.as_deref(), Some("SUB_URL_HTTPS_DOWNGRADE"), "allow_http={allow_http}");
        let pv_msg = pv.error.as_deref().unwrap_or("");
        assert!(pv_msg.contains("HTTPS") && pv_msg.contains("HTTP"), "{pv_msg}");
        assert!(!pv_msg.contains("设置 → 高级"), "{pv_msg}");
        assert!(!pv_msg.contains("允许未加密的 HTTP 订阅链接"), "{pv_msg}");

        let imp_err = ctl.import("https://example.com/downgrade", false, None).unwrap_err();
        assert_eq!(imp_err.code, "SUB_URL_HTTPS_DOWNGRADE", "allow_http={allow_http}");
        assert!(!imp_err.msg.contains("设置 → 高级"), "{}", imp_err.msg);

        let ref_err = ctl.refresh(Some(src_id.clone())).unwrap_err();
        assert_eq!(ref_err.code, "SUB_URL_HTTPS_DOWNGRADE", "allow_http={allow_http}");
        let saved_err = ctl.state().sources.iter().find(|s| s.id == src_id).unwrap().last_error.clone();
        assert_eq!(saved_err.as_deref(), Some(ref_err.msg.as_str()));

        let edit_err = ctl.set_source(&src_id, &json!({ "url": "https://example.com/downgrade" })).unwrap_err();
        assert_eq!(edit_err.code, "SUB_URL_HTTPS_DOWNGRADE", "allow_http={allow_http}");
    }

    // Via-proxy fetch path also preserves SUB_URL_HTTPS_DOWNGRADE (does not collapse into SUB_PROXY_UNAVAILABLE).
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.applied = Some(TrafficSettings { mode: Mode::Proxy, proxy_port: 17890, ..TrafficSettings::default() });
    }
    let proxy_err = ctl.import("https://example.com/downgrade", false, None).unwrap_err();
    assert_eq!(proxy_err.code, "SUB_URL_HTTPS_DOWNGRADE");

    let _ = std::fs::remove_dir_all(&d);
}

/// Regression: a tray 国内直连 / 全局 toggle must read live `routing` under `data_ops` so any
/// concurrent routing change (subscription import/refresh, rules edit, backup restore) between
/// the tray decision and the write is never overwritten.
#[test]
fn set_cn_direct_preserves_concurrent_routing_updates_under_data_ops() {
    let d = tmp("tray-cn-direct-race");
    let (ctl, sink, svc) = mk(&d);
    ctl.import("trojan://demo-pass@198.51.100.11:443#LineOne", false, None).unwrap();
    assert!(ctl.lock().settings.routing.cn_direct);

    // Hold `data_ops` to simulate an in-flight routing update (e.g. rules edit / sub import)
    // racing with a tray click that was decided while `routing` had no rules or groups.
    let held = ctl.data_ops.lock().unwrap();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (me, flag) = (ctl.clone(), done.clone());
    let tray_thread = std::thread::spawn(move || {
        let res = me.set_cn_direct(false);
        flag.store(true, Ordering::SeqCst);
        res
    });
    std::thread::sleep(Duration::from_millis(100));
    assert!(!done.load(Ordering::SeqCst), "set_cn_direct must wait on data_ops");

    // Simulate newer rules, policy group, and rule set arriving before the tray write executes.
    {
        let mut g = ctl.lock();
        g.settings.routing.groups.push(ofvpn_core::rules::PolicyGroup {
            id: "g-stream".into(),
            source_subscription: None,
            name: "Streaming".into(),
            kind: ofvpn_core::rules::GroupKind::Auto,
            members: vec!["LineOne".into()],
            manual_member: None,
            fail_closed: false,
        });
        g.settings.routing.rules.push(ofvpn_core::rules::UserRule {
            id: "r-example".into(),
            kind: ofvpn_core::rules::RuleKind::DomainSuffix,
            value: "example.com".into(),
            action: ofvpn_core::rules::RuleAction::Proxy,
            group: Some("g-stream".into()),
            enabled: true,
            note: "added concurrently".into(),
        });
        g.settings.routing.rule_sets.push(ofvpn_core::rules::CuratedRuleSet {
            id: "netflix".into(),
            enabled: true,
            action: ofvpn_core::rules::RuleAction::Proxy,
            group: Some("g-stream".into()),
        });
    }
    drop(held);
    tray_thread.join().unwrap().unwrap();

    // Verify in-memory state preserved all concurrent routing additions and flipped only cnDirect.
    let st = ctl.state();
    assert_eq!(st.settings["routing"]["cnDirect"], json!(false));
    assert_eq!(st.settings["routing"]["rules"].as_array().unwrap().len(), 1);
    assert_eq!(st.settings["routing"]["rules"][0]["id"], json!("r-example"));
    assert_eq!(st.settings["routing"]["groups"].as_array().unwrap().len(), 1);
    assert_eq!(st.settings["routing"]["groups"][0]["id"], json!("g-stream"));
    assert_eq!(st.settings["routing"]["ruleSets"].as_array().unwrap().len(), 1);
    assert_eq!(st.settings["routing"]["ruleSets"][0]["id"], json!("netflix"));

    // Verify persisted settings.json matches.
    let on_disk: Value = serde_json::from_slice(&std::fs::read(d.join("cfg/settings.json")).unwrap()).unwrap();
    assert_eq!(on_disk["routing"]["cnDirect"], json!(false));
    assert_eq!(on_disk["routing"]["rules"][0]["id"], json!("r-example"));
    assert_eq!(on_disk["routing"]["groups"][0]["id"], json!("g-stream"));
    assert_eq!(on_disk["routing"]["ruleSets"][0]["id"], json!("netflix"));

    // Already in requested state -> no-op (no state emit, newer rules/groups stay untouched).
    let emits_before = sink.states.load(Ordering::SeqCst);
    ctl.set_cn_direct(false).unwrap();
    assert_eq!(sink.states.load(Ordering::SeqCst), emits_before, "redundant set_cn_direct must be a no-op");

    // While connected, flipping cnDirect triggers reload/reapply just like set_settings.
    ctl.lock().conn = "on".into();
    ctl.set_cn_direct(true).unwrap();
    wait_for("reapply after set_cn_direct", || !ctl.lock().reapply_worker);
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert_eq!(ctl.state().settings["routing"]["cnDirect"], json!(true));
    assert_eq!(ctl.state().settings["routing"]["rules"][0]["id"], json!("r-example"));
    assert_eq!(ctl.state().settings["routing"]["groups"][0]["id"], json!("g-stream"));

    let _ = std::fs::remove_dir_all(&d);
}

/// Regression: tray traffic mode switch reads live `traffic` under `data_ops`, respecting
/// concurrent `allowLan` changes, preserving other `traffic` fields, keeping no-op behavior,
/// and propagating validation failures.
#[test]
fn set_traffic_mode_reads_live_state_under_data_ops() {
    let d = tmp("tray-traffic-mode-race");
    let (ctl, sink, _) = mk(&d);
    ctl.set_settings(&json!({ "traffic": { "mode": "both", "allowLan": false } })).unwrap();

    // Hold `data_ops` while a tray click requests TUN mode; concurrently enable `allowLan`.
    let held = ctl.data_ops.lock().unwrap();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (me, flag) = (ctl.clone(), done.clone());
    let tray_thread = std::thread::spawn(move || {
        let res = me.set_traffic_mode("tun");
        flag.store(true, Ordering::SeqCst);
        res
    });
    std::thread::sleep(Duration::from_millis(100));
    assert!(!done.load(Ordering::SeqCst), "set_traffic_mode must wait on data_ops");

    {
        let mut g = ctl.lock();
        g.settings.traffic.allow_lan = true;
        g.settings.traffic.ipv6 = false;
        g.settings.traffic.proxy_port = 17999;
    }
    let emits_before = sink.states.load(Ordering::SeqCst);
    drop(held);
    tray_thread.join().unwrap().unwrap();

    // Live `allowLan` became true, so TUN switch must be a no-op without failing or clobbering fields.
    assert_eq!(sink.states.load(Ordering::SeqCst), emits_before);
    let traffic = &ctl.state().settings["traffic"];
    assert_eq!(traffic["mode"], json!("both"));
    assert_eq!(traffic["allowLan"], json!(true));
    assert_eq!(traffic["ipv6"], json!(false));
    assert_eq!(traffic["proxyPort"], json!(17999));

    // Disable `allowLan` and switch to TUN: succeeds and preserves concurrent traffic fields.
    ctl.set_settings(&json!({ "traffic": { "allowLan": false } })).unwrap();
    ctl.set_traffic_mode("tun").unwrap();
    let on_disk: Value = serde_json::from_slice(&std::fs::read(d.join("cfg/settings.json")).unwrap()).unwrap();
    assert_eq!(on_disk["traffic"]["mode"], json!("tun"));
    assert_eq!(on_disk["traffic"]["ipv6"], json!(false));
    assert_eq!(on_disk["traffic"]["proxyPort"], json!(17999));

    // Redundant and unknown mode values are no-ops.
    let emits_before = sink.states.load(Ordering::SeqCst);
    ctl.set_traffic_mode("tun").unwrap();
    ctl.set_traffic_mode("bogus").unwrap();
    assert_eq!(sink.states.load(Ordering::SeqCst), emits_before);

    // Validation failures still surface as UserError (for the tray error toast).
    ctl.set_settings(&json!({
        "traffic": {
            "mode": "proxy",
            "splitTunnel": {
                "interface": "CorpVPN",
                "cidrs": ["10.0.0.0/16"],
                "dnsServer": "10.0.0.53",
                "dnsSuffixes": ["corp.example.com"]
            }
        },
        "dns": { "hijack": false }
    }))
    .unwrap();
    let err = ctl.set_traffic_mode("tun").unwrap_err();
    assert_eq!(err.code, "SPLIT_TUNNEL_NEEDS_DNS");

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn subscription_input_trims_bom_and_whitespace_at_both_ends() {
    let d = tmp("subscription-trim");
    let (mut ctl, _, _) = mk(&d);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    ctl.set_sub_fetcher(Arc::new(move |url, _| {
        assert_eq!(url.expose(), "https://example.com/list");
        count.fetch_add(1, Ordering::SeqCst);
        Ok(subscription::Fetched { body: links(), userinfo: None })
    }));

    let input = "\u{feff}\u{0085} https://example.com/list\u{feff}\u{0085}";
    let preview = ctl.preview(input, false);
    assert_eq!(preview.format, "订阅地址");
    assert!(preview.ok > 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Even an identical URL in the preview cache must be ignored for file content.
    assert_eq!(ctl.preview_with_options(input, false, true).ok, 0);
    let err = ctl.import_with_locale_and_options(input, false, None, false, None, true).unwrap_err();
    assert_eq!(err.code, "NO_USABLE_LINES");
    assert!(ctl.state().sources.is_empty());

    let imported = ctl.import(input, false, None).unwrap();
    assert_eq!(imported.ok, preview.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let source = &ctl.state().sources[0];
    assert_eq!(source.origin, "url");
    ctl.set_source(&source.id, &json!({ "url": input })).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(ctl.state().sources[0].masked, source.masked, "the same URL must keep its mask after editing");
    assert!(ctl.secrets.small.get(&key_url(&source.id)).unwrap().unwrap().expose() == trim_import_input(input));

    let http = "\u{feff}http://example.com/list\u{feff}";
    assert_eq!(ctl.preview(http, false).error_code.as_deref(), Some("SUB_URL_NOT_HTTPS"));
    assert_eq!(ctl.import(http, false, None).unwrap_err().code, "SUB_URL_NOT_HTTPS");
    assert_eq!(ctl.import("\u{feff}\u{0085}", false, None).unwrap_err().code, "EMPTY_INPUT");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn inline_source_edits_preserve_bom_and_ignore_cached_urls() {
    let dir = tmp("inline-edits");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_sub_fetcher(Arc::new(|_, _| Ok(subscription::Fetched { body: links(), userinfo: None })));
    let url = "\u{0085}\u{feff}https://example.com/subscription\u{feff} ";
    let preview = ctl.preview(url, false);
    assert!(preview.ok > 0);
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("inline edits must never fetch or evict the remote preview")));

    ctl.import_with_locale_and_options(YAML(), false, None, false, None, true).unwrap();
    let settings = ctl.lock().settings.clone();
    let id = &settings.sources[0].id;
    for (body, expected) in [(url, "NO_USABLE_LINES"), ("\u{feff}\u{0085} ", "EMPTY_INPUT")] {
        let err = ctl.set_source(id, &json!({ "body": body, "enabled": false })).unwrap_err();
        assert_eq!(err.code, expected);
        assert!(ctl.lock().settings == settings);
        assert!(ctl.secrets.big.get(&key_body(id)).unwrap().unwrap().expose() == YAML().trim());
    }

    let yaml = format!("\u{0085}\u{feff}{}", clash_groups::clash_fixture());
    ctl.set_source(id, &json!({ "body": yaml })).unwrap();
    assert_eq!(ctl.state().sources[0].origin, "inline");
    assert!(ctl.secrets.small.get(&key_url(id)).unwrap().is_none());
    assert!(ctl.secrets.big.get(&key_body(id)).unwrap().unwrap().expose() == yaml.trim());
    assert_eq!(ctl.import(url, false, None).unwrap().ok, preview.ok);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Regression: local file content (`inline_only = true`) must never be fetched as a remote URL
/// or stored with `origin = "url"`, even when wrapped in Unicode whitespace such as U+0085
/// (NEXT LINE) or U+FEFF (BOM), while valid local files and normal pasted/typed URLs keep working.
#[test]
fn inline_only_import_never_fetches_urls_even_with_unicode_whitespace() {
    let d = tmp("inline-only-no-url-fetch");
    let (mut ctl, _, _) = mk(&d);
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("inline_only must never fetch remote URLs")));

    let url_inputs = [
        "https://example.com/sub",
        "\u{0085}https://example.com/sub",
        "\u{feff}\u{0085}https://example.com/sub",
        " \u{0085} https://example.com/sub\u{0085}",
        "http://example.com/sub",
        "\u{0085}http://example.com/sub",
    ];

    for allow_http in [false, true] {
        ctl.set_settings(&json!({ "allowHttpSubscriptions": allow_http })).unwrap();
        for input in url_inputs {
            let pv = ctl.preview_with_options(input, false, true);
            assert_eq!(pv.ok, 0, "inline_only preview must not fetch {input:?}");
            assert_ne!(pv.format, "订阅地址", "inline_only must not classify {input:?} as a remote URL");
            assert!(ctl.lock().preview_cache.is_none());

            let own_pv = ctl.preview_with_options(input, true, true);
            assert_eq!(own_pv.error_code.as_deref(), Some("OWN_NEEDS_URL"));

            let imp_err =
                ctl.import_with_locale_and_options(input, false, Some("Local".into()), false, None, true).unwrap_err();
            assert_eq!(imp_err.code, "NO_USABLE_LINES");
            assert!(ctl.state().sources.is_empty());

            let own_err =
                ctl.import_with_locale_and_options(input, true, Some("Self".into()), false, None, true).unwrap_err();
            assert_eq!(own_err.code, "OWN_NEEDS_URL");
        }
    }

    // Valid local file content prefixed with U+0085 / U+FEFF still previews and imports inline.
    let local_yaml = "\u{0085}proxies:\n  - { name: LocalLine, type: trojan, server: 192.0.2.1, port: 443, password: demo-password }\n";
    let local_pv = ctl.preview_with_options(local_yaml, false, true);
    assert_eq!(local_pv.format, "Clash YAML");
    assert_eq!(local_pv.ok, 1);
    let local_imp =
        ctl.import_with_locale_and_options(local_yaml, false, Some("LocalFile".into()), false, None, true).unwrap();
    assert_eq!(local_imp.ok, 1);
    let local_src = ctl.state().sources.iter().find(|s| s.name == "LocalFile").unwrap().clone();
    assert_eq!(local_src.origin, "inline");
    assert!(ctl.secrets.small.get(&key_url(&local_src.id)).unwrap().is_none());

    // Normal pasted/typed URLs (`inline_only = false`) continue to fetch and store as `origin = "url"`.
    ctl.set_sub_fetcher(Arc::new(|url, _| {
        assert_eq!(url.expose(), "https://example.com/sub");
        Ok(ofvpn_core::subscription::Fetched {
            body: "trojan://demo-pass@192.0.2.2:443#RemoteLine".into(),
            userinfo: None,
        })
    }));
    let remote_pv = ctl.preview("https://example.com/sub", false);
    assert_eq!(remote_pv.format, "订阅地址");
    assert_eq!(remote_pv.ok, 1);
    let remote_imp = ctl.import("https://example.com/sub", false, Some("RemoteSub".into())).unwrap();
    assert_eq!(remote_imp.ok, 1);
    let remote_src = ctl.state().sources.iter().find(|s| s.name == "RemoteSub").unwrap().clone();
    assert_eq!(remote_src.origin, "url");

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn source_edit_persists_selection_fallback_across_restart() {
    let dir = tmp("edit-selection");
    let (ctl, _, _) = mk(&dir);
    let line = fx("trojan://[[fake:random]]@192.0.2.1:443#東京");
    ctl.import(line, false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    ctl.select_node(Some("東京".into())).unwrap();
    ctl.set_source(&id, &json!({ "body": line.replace("東京", "大阪") })).unwrap();
    assert_eq!(ctl.state().selected, None);
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.state().selected, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn removing_last_subscription_forgets_its_selected_node() {
    let dir = tmp("remove-selection");
    let (ctl, _, _) = mk(&dir);
    ctl.import(fx("trojan://[[fake:random]]@192.0.2.1:443#東京"), false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    ctl.select_node(Some("東京".into())).unwrap();
    ctl.remove_source(&id).unwrap();
    assert_eq!(ctl.state().selected, None);
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.state().selected, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn removing_last_enabled_source_does_not_select_a_future_namesake() {
    let dir = tmp("remove-enabled-selection");
    let (ctl, _, _) = mk(&dir);
    ctl.import(fx("trojan://[[fake:random]]@192.0.2.1:443#Spare"), false, None).unwrap();
    let spare = ctl.state().sources[0].id.clone();
    ctl.set_source(&spare, &json!({"enabled": false})).unwrap();
    ctl.import(fx("trojan://[[fake:random]]@192.0.2.2:443#Tokyo"), false, None).unwrap();
    let active = ctl.state().nodes[0].source_id.clone();
    ctl.select_node(Some("Tokyo".into())).unwrap();
    ctl.remove_source(&active).unwrap();

    let (reopened, _, _) = mk(&dir);
    reopened.import(fx("trojan://[[fake:random]]@192.0.2.3:443#Tokyo"), false, None).unwrap();
    assert_eq!(reopened.state().selected, None);
    let _ = std::fs::remove_dir_all(dir);
}

fn selection_link(name: &str, insecure: bool) -> String {
    let mut id = hex::encode(rand::random::<[u8; 16]>());
    for pos in [20, 16, 12, 8] {
        id.insert(pos, '-');
    }
    format!("vless://{id}@edge.example.org:443?security=tls&type=ws&allowInsecure={insecure}#{name}")
}

fn serve_selection(ctl: &mut Ctl, body: String) {
    ctl.set_sub_fetcher(Arc::new(move |_, _| Ok(subscription::Fetched { body: body.clone(), userinfo: None })));
}

#[track_caller]
fn assert_pending_sources(ctl: &Ctl, expected: &[&str]) {
    assert_eq!(ctl.lock().settings.pending_selection_sources, expected);
    let saved = Settings::load(&ctl.paths.config_dir.join("settings.json"));
    assert_eq!(saved.pending_selection_sources, expected);
}

// A URL backup carries its settings and URL, never the previously fetched nodes.
#[track_caller]
fn restore_url_selection(dir: &std::path::Path, selected: &str, allow_insecure: bool) -> Ctl {
    let (ctl, _, _) = mk(dir);
    let settings = Settings {
        selected: Some(selected.into()),
        sources: vec![SourceMeta { id: "feed".into(), allow_insecure, ..Default::default() }],
        cf_ips: vec![CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None }],
        ..Default::default()
    };
    let mut secrets = backup::BackupSecrets::default();
    secrets.urls.insert("feed".into(), "https://feed.example.org/sub".into());
    let text = backup::Backup::new(settings, secrets).to_json();
    assert_eq!(ctl.import_backup(&text, None).unwrap().missing_urls, 0);
    assert!(ctl.lock().parsed.is_empty());
    assert!(ctl.state().settings.get("pendingSelectionSources").is_none());
    assert_persisted_selection(&ctl, Some(selected));
    assert_pending_sources(&ctl, &["feed"]);
    ctl
}

#[test]
fn backup_restore_url_only_preserves_selection_after_refresh() {
    let dir = tmp("restore-url-selection");
    let (mut source, _, _) = mk(&dir.join("source"));
    let body = selection_link("Line", false);
    serve_selection(&mut source, body.clone());
    source.import("https://feed.example.org/sub", false, None).unwrap();
    source.select_node(Some("Line".into())).unwrap();
    let pass = hex::encode(rand::random::<[u8; 16]>());
    let export = source.export_backup(true, Some(&pass)).unwrap();
    let text = std::fs::read_to_string(export.path).unwrap();

    let (mut restored, _, _) = mk(&dir.join("restored"));
    restored.import_backup(&text, Some(&pass)).unwrap();
    assert!(restored.state().nodes.is_empty());
    assert_persisted_selection(&restored, Some("Line"));
    serve_selection(&mut restored, body);
    restored.refresh(None).unwrap();
    assert_persisted_selection(&restored, Some("Line"));
    assert_pending_sources(&restored, &[]);
    assert_eq!(restored.state().nodes[0].id, "Line");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_waits_for_the_selected_url_source_only() {
    let dir = tmp("restore-selected-source");
    let (mut source, _, _) = mk(&dir.join("source"));
    serve_selection(&mut source, selection_link("Other", false));
    source.import("https://other.example.org/sub", false, None).unwrap();
    let other = source.state().sources[0].id.clone();
    serve_selection(&mut source, selection_link("Line", false));
    source.import("https://feed.example.org/sub", false, None).unwrap();
    let feed = source.state().sources[1].id.clone();
    source.lock().settings.cf_ips.push(CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None });
    source.select_node(Some("Line-优选1".into())).unwrap();
    let pass = hex::encode(rand::random::<[u8; 16]>());
    let export = source.export_backup(true, Some(&pass)).unwrap();
    let text = std::fs::read_to_string(export.path).unwrap();
    let path = dir.join("restored");
    let (mut ctl, _, _) = mk(&path);
    ctl.import_backup(&text, Some(&pass)).unwrap();
    // A new literal name in the other subscription must not take the pending copy's tag.
    serve_selection(&mut ctl, selection_link("Line-优选1", false));
    ctl.refresh(Some(other)).unwrap();
    assert_persisted_selection(&ctl, Some("Line-优选1"));
    assert_pending_sources(&ctl, &[&feed]);
    assert_eq!(ctl.state().nodes[0].id, "Line-优选1 (2)");
    let (mut reopened, _, _) = mk(&path);
    serve_selection(&mut reopened, selection_link("Line", false));
    reopened.refresh(Some(feed.clone())).unwrap();
    assert_persisted_selection(&reopened, Some("Line-优选1"));
    let selected = reopened.state().nodes.into_iter().find(|n| n.id == "Line-优选1").unwrap();
    assert_eq!(selected.optimized_base.as_deref(), Some("Line"));
    assert_eq!(selected.source_id, feed);
    assert!(Settings::load(&path.join("cfg/settings.json")).pending_selection_sources.is_empty());

    reopened.import_backup(&text, Some(&pass)).unwrap();
    reopened.set_source(&feed, &json!({"enabled": false})).unwrap();
    assert_persisted_selection(&reopened, None);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_optimized_collision_follows_the_copy_in_either_refresh_order() {
    let dir = tmp("restore-copy-collision");
    let base = selection_link("Line", false);
    let literal = selection_link("Line-优选1", false);
    let serve_both = |ctl: &mut Ctl| {
        let (a, b) = (base.clone(), literal.clone());
        ctl.set_sub_fetcher(Arc::new(move |url, _| {
            let body = if url.expose().ends_with("/a") { a.clone() } else { b.clone() };
            Ok(subscription::Fetched { body, userinfo: None })
        }));
    };
    let (mut source, _, _) = mk(&dir.join("source"));
    serve_both(&mut source);
    source.import("https://feed.example.org/a", false, None).unwrap();
    source.import("https://feed.example.org/b", false, None).unwrap();
    let feeds = source.state().sources;
    let (owner, other) = (&feeds[0].id, &feeds[1].id);
    source.lock().settings.cf_ips.push(CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None });
    let tag = "Line-优选1 (2)";
    source.select_node(Some(tag.into())).unwrap();
    let pass = hex::encode(rand::random::<[u8; 16]>());
    let export = source.export_backup(true, Some(&pass)).unwrap();
    let text = std::fs::read_to_string(export.path).unwrap();

    for order in ["all", "owner-first", "other-first"] {
        let path = dir.join(order);
        let (mut ctl, _, _) = mk(&path);
        ctl.import_backup(&text, Some(&pass)).unwrap();
        assert_pending_sources(&ctl, &[owner]);
        assert!(ctl.state().settings.get("pendingOptimizedSelection").is_none());
        serve_both(&mut ctl);
        if order == "all" {
            ctl.refresh(None).unwrap();
        } else {
            let (first, second) = if order == "owner-first" { (owner, other) } else { (other, owner) };
            ctl.refresh(Some(first.clone())).unwrap();
            if first == owner {
                assert_persisted_selection(&ctl, Some("Line-优选1"));
                assert_pending_sources(&ctl, &[]);
            } else {
                assert_persisted_selection(&ctl, Some(tag));
                assert_pending_sources(&ctl, &[owner]);
            }
            (ctl, _, _) = mk(&path);
            serve_both(&mut ctl);
            ctl.refresh(Some(second.clone())).unwrap();
        }
        assert_persisted_selection(&ctl, Some(tag));
        assert_pending_sources(&ctl, &[]);
        assert!(ctl.lock().settings.pending_optimized_selection.is_none());
        let (reopened, _, _) = mk(&path);
        assert_persisted_selection(&reopened, Some(tag));
        let copy = reopened.state().nodes.into_iter().find(|n| n.id == tag).unwrap();
        assert_eq!(&copy.source_id, owner);
        assert_eq!(copy.optimized_base.as_deref(), Some("Line"));
        assert_eq!(copy.optimized_index, Some(1));
        reopened.remove_source(other).unwrap();
        assert_persisted_selection(&reopened, Some("Line-优选1"));
    }
    // The owning feed now contains only a literal with the saved copy's name.
    // It must not inherit the choice when the original base has disappeared.
    let (mut changed, _, _) = mk(&dir.join("changed"));
    changed.import_backup(&text, Some(&pass)).unwrap();
    serve_selection(&mut changed, selection_link(tag, false));
    changed.refresh(Some(owner.clone())).unwrap();
    assert_persisted_selection(&changed, None);
    assert_pending_sources(&changed, &[]);
    assert!(changed.lock().settings.pending_optimized_selection.is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_legacy_optimized_collision_waits_for_the_remaining_literal() {
    let dir = tmp("restore-legacy-copy");
    let tag = "Line-优选1 (2)";
    for known_owner in [false, true] {
        let settings = Settings {
            selected: Some(tag.into()),
            sources: ["a", "b"].map(|id| SourceMeta { id: id.into(), ..Default::default() }).into(),
            pending_selection_sources: if known_owner { vec!["a".into()] } else { vec![] },
            cf_ips: vec![CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None }],
            ..Default::default()
        };
        let mut data = backup::BackupSecrets::default();
        for id in ["a", "b"] {
            data.urls.insert(id.into(), format!("https://feed.example.org/{id}"));
        }
        let text = backup::Backup::new(settings, data).to_json();
        for (literal, expected) in [("Line-优选1", Some(tag)), ("Unrelated", None)] {
            let (mut ctl, _, _) = mk(&dir);
            ctl.import_backup(&text, None).unwrap();
            serve_selection(&mut ctl, selection_link("Line", false));
            ctl.refresh(Some("a".into())).unwrap();
            assert_persisted_selection(&ctl, Some(tag));
            assert!(ctl.lock().settings.effective_selection().is_none());
            let (mut reopened, _, _) = mk(&dir);
            serve_selection(&mut reopened, selection_link(literal, false));
            reopened.refresh(Some("b".into())).unwrap();
            assert_persisted_selection(&reopened, expected);
            assert_pending_sources(&reopened, &[]);
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manual_literal_insertion_preserves_the_selected_optimized_copy() {
    let dir = tmp("manual-copy-insert");
    let (ctl, _, _) = mk(&dir);
    ctl.import(&selection_link("Line", false), false, None).unwrap();
    ctl.lock().settings.cf_ips.push(CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None });
    ctl.select_node(Some("Line-优选1".into())).unwrap();
    ctl.add_manual_node(Some(selection_link("Line-优选1", false)), None).unwrap();
    assert_persisted_selection(&ctl, Some("Line-优选1 (2)"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_pending_literal_survives_another_sources_optimized_copy() {
    let dir = tmp("pending-literal");
    let tag = "Line-优选1";
    let ctl = restore_url_selection(&dir, tag, false);
    // Until the URL supplies the literal tag, the manual line generates a copy with that name.
    ctl.add_manual_node(Some(selection_link("Line", false)), None).unwrap();
    assert!(ctl.state().nodes.iter().any(|n| n.id == tag && n.optimized_base.as_deref() == Some("Line")));
    assert_persisted_selection(&ctl, Some(tag));
    let (mut ctl, _, _) = mk(&dir);
    assert_eq!(ctl.build_config("127.0.0.1:9090").unwrap().selected, None);
    let mut line = ctl.get_manual_node("Line").unwrap();
    line["name"] = json!("Renamed");
    ctl.update_manual_node("Line", line).unwrap();
    assert_persisted_selection(&ctl, Some(tag));
    assert_eq!(ctl.lock().settings.pending_selection_sources, ["feed"]);
    serve_selection(&mut ctl, selection_link(tag, false));
    ctl.refresh(Some("feed".into())).unwrap();
    assert_eq!(ctl.build_config("127.0.0.1:9090").unwrap().selected.as_deref(), Some(tag));
    assert!(ctl.state().nodes.iter().any(|n| n.id == tag && n.source_id == "feed" && n.optimized_base.is_none()));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_legacy_mixed_sources_only_defer_unresolved_tags() {
    let dir = tmp("restore-mixed-sources");
    let (ctl, _, _) = mk(&dir);
    let mut secrets = backup::BackupSecrets::default();
    secrets.urls.insert("feed".into(), "https://feed.example.org/sub".into());
    secrets.bodies.insert("inline".into(), selection_link("Known", true));
    for (tag, enabled, expected) in [
        ("Pending", true, Some("Pending")),
        ("Known", true, None),
        ("Known", false, None),
        ("Known-优选1", false, None),
        ("..", true, None),
        (TAG_AUTO, true, None),
    ] {
        let settings = Settings {
            selected: Some(tag.into()),
            sources: vec![
                SourceMeta { id: "feed".into(), ..Default::default() },
                SourceMeta { id: "inline".into(), origin: "inline".into(), enabled, ..Default::default() },
            ],
            cf_ips: vec![CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None }],
            ..Default::default()
        };
        let text = backup::Backup::new(settings, secrets.clone()).to_json();
        ctl.import_backup(&text, None).unwrap();
        assert_persisted_selection(&ctl, expected);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn legacy_alias_backup() -> String {
    // Older backups omit pendingSelectionSources but still record collision aliases.
    json!({
        "format": "ofvpn-backup", "version": 1, "app": "0.6.0",
        "settings": {"selected": "Line (2)", "sources": [
            {"id": "a", "origin": "url"},
            {"id": "b", "origin": "url", "tagAliases": {"Line": "Line (2)"}}
        ]},
        "secrets": {"urls": {"a": "https://a.example.org/sub", "b": "https://b.example.org/sub"}}
    })
    .to_string()
}

#[test]
fn backup_restore_legacy_alias_waits_for_its_owner() {
    let dir = tmp("pending-legacy-alias");
    let (mut ctl, _, _) = mk(&dir);
    ctl.import_backup(&legacy_alias_backup(), None).unwrap();
    assert_pending_sources(&ctl, &["b"]);

    // A new literal tag in the first subscription must not claim the saved alias.
    serve_selection(&mut ctl, selection_link("Line (2)", false));
    ctl.refresh(Some("a".into())).unwrap();
    assert_pending_sources(&ctl, &["b"]);
    assert!(ctl.state().nodes.iter().all(|n| n.id != "Line (2)"));

    let (mut reopened, _, _) = mk(&dir);
    assert_pending_sources(&reopened, &["b"]);
    serve_selection(&mut reopened, selection_link("Line", false));
    reopened.refresh(Some("b".into())).unwrap();
    assert_pending_sources(&reopened, &[]);
    assert_persisted_selection(&reopened, Some("Line (2)"));
    assert!(reopened.state().nodes.iter().any(|n| n.id == "Line (2)" && n.source_id == "b"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_legacy_alias_does_not_override_a_new_choice_on_restart() {
    let dir = tmp("pending-alias-replaced");
    let (mut ctl, _, _) = mk(&dir);
    ctl.import_backup(&legacy_alias_backup(), None).unwrap();
    ctl.select_node(None).unwrap();
    serve_selection(&mut ctl, selection_link("Line (2)", false));
    ctl.refresh(Some("a".into())).unwrap();
    ctl.select_node(Some("Line (2)".into())).unwrap();

    let (reopened, _, _) = mk(&dir);
    assert_pending_sources(&reopened, &[]);
    assert_persisted_selection(&reopened, Some("Line (2)"));
    assert!(reopened.state().nodes.iter().any(|n| n.id == "Line (2)" && n.source_id == "a"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_legacy_pending_choice_does_not_block_connect_or_override_a_new_choice() {
    let dir = tmp("pending-legacy-connect");
    let (mut ctl, _, _) = mk(&dir);
    // Version 1 backups from main and earlier subscription builds contain only the selected tag.
    let text = json!({
        "format": "ofvpn-backup", "version": 1,
        "settings": {"selected": "Pending", "sources": [
            {"id": "a", "origin": "url"}, {"id": "b", "origin": "url"}
        ]},
        "secrets": {"urls": {"a": "https://a.example.org/sub", "b": "https://b.example.org/sub"}}
    })
    .to_string();
    ctl.import_backup(&text, None).unwrap();
    assert_eq!(ctl.lock().settings.pending_selection_sources, ["a", "b"]);
    serve_selection(&mut ctl, selection_link("Available", false));
    ctl.refresh(Some("a".into())).unwrap();
    ctl.set_sub_fetcher(Arc::new(|_, _| Err(ofvpn_core::error::Error::Http("offline".into()))));
    assert!(ctl.refresh(Some("b".into())).is_err());
    assert_persisted_selection(&ctl, Some("Pending"));
    let (mut ctl, _, _) = mk(&dir);
    assert_eq!(ctl.lock().settings.pending_selection_sources, ["b"]);
    let built = ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(built.selected, None);
    assert_eq!(built.config["outbounds"][built.primary_selector]["default"], TAG_AUTO);
    ctl.backend = Arc::new(RunningSvc::new(&dir));
    ctl.connect();
    wait_for("connected with an unresolved selection", || ctl.lock().conn == "on");
    ctl.disconnect();
    assert_persisted_selection(&ctl, Some("Pending"));
    ctl.select_node(Some("Available".into())).unwrap();
    assert_persisted_selection(&ctl, Some("Available"));
    assert_pending_sources(&ctl, &[]);
    let (mut ctl, _, _) = mk(&dir);
    assert_persisted_selection(&ctl, Some("Available"));
    assert_pending_sources(&ctl, &[]);
    serve_selection(&mut ctl, selection_link("Pending", false));
    ctl.refresh(Some("b".into())).unwrap();
    assert_persisted_selection(&ctl, Some("Available"));
    assert!(ctl.lock().settings.pending_selection_sources.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_pending_choice_ends_when_source_is_removed_disabled_or_exhausted() {
    for action in ["remove", "disable", "missing", "skipped", "insecure"] {
        let dir = tmp("pending-source-terminal");
        let mut ctl = restore_url_selection(&dir, "Line", action == "insecure");
        ctl.import(&selection_link("Available", false), false, None).unwrap();
        assert_persisted_selection(&ctl, Some("Line"));
        match action {
            "remove" => ctl.remove_source("feed").unwrap(),
            "disable" => ctl.set_source("feed", &json!({"enabled": false})).unwrap(),
            _ => {
                let body =
                    if action == "missing" { selection_link("Other", false) } else { selection_link("Line", true) };
                serve_selection(&mut ctl, body);
                ctl.refresh(Some("feed".into())).unwrap();
            }
        }
        assert_persisted_selection(&ctl, None);
        assert_pending_sources(&ctl, &[]);
        let (mut reopened, _, _) = mk(&dir);
        assert_persisted_selection(&reopened, None);
        assert_pending_sources(&reopened, &[]);
        check_offline_config(&reopened, &dir);
        if action == "remove" {
            reopened.import(&selection_link("Line", false), false, None).unwrap();
        } else {
            reopened.set_source("feed", &json!({"enabled": true})).unwrap();
            serve_selection(&mut reopened, selection_link("Line", false));
            reopened.refresh(Some("feed".into())).unwrap();
        }
        assert_persisted_selection(&reopened, None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn backup_restore_keeps_pending_choice_while_refresh_is_off() {
    let dir = tmp("pending-refresh-off");
    let mut ctl = restore_url_selection(&dir, "Line", false);
    ctl.set_settings(&json!({"subRefreshInterval":"off"})).unwrap();
    ctl.set_sub_fetcher(Arc::new(|_, _| Err(ofvpn_core::error::Error::Http("offline".into()))));
    assert!(ctl.refresh(None).is_err());
    let (mut reopened, _, _) = mk(&dir);
    reopened.set_sub_fetcher(Arc::new(|_, _| panic!("refresh is off")));
    reopened.refresh_background();
    assert_persisted_selection(&reopened, Some("Line"));
    let saved = Settings::load(&dir.join("cfg/settings.json"));
    assert_eq!(saved.pending_selection_sources, ["feed"]);
    serve_selection(&mut reopened, selection_link("Line", false));
    reopened.refresh(None).unwrap();
    assert_persisted_selection(&reopened, Some("Line"));
    assert!(reopened.lock().settings.pending_selection_sources.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_can_select_automatic_before_any_nodes_load() {
    let dir = tmp("pending-select-auto");
    let ctl = restore_url_selection(&dir, "Line", false);
    assert!(ctl.state().nodes.is_empty());
    ctl.select_node(None).unwrap();
    assert_persisted_selection(&ctl, None);
    assert_pending_sources(&ctl, &[]);

    let (mut reopened, _, _) = mk(&dir);
    assert_persisted_selection(&reopened, None);
    assert_pending_sources(&reopened, &[]);
    serve_selection(&mut reopened, selection_link("Line", false));
    reopened.refresh(None).unwrap();
    assert_persisted_selection(&reopened, None);
    let built = reopened.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(built.config["outbounds"][built.primary_selector]["default"], TAG_AUTO);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_pending_choice_does_not_override_startup_reconnect() {
    let dir = tmp("pending-reconnect");
    let ctl = restore_url_selection(&dir, "Pending", false);
    ctl.import(&selection_link("Last", false), false, None).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.autostart = true;
        g.settings.auto_connect_on_start = true;
        g.settings.last_connected_line = Some("Last".into());
    }
    ctl.save_settings();

    let (mut ctl, sink, failing) = mk(&dir);
    let check_start = |started: &Mutex<Vec<Value>>| {
        let started = started.lock().unwrap();
        assert_eq!(started.len(), 1);
        let proxy = started[0]["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(proxy["default"], "Last");
    };
    ctl.auto_connect_on_startup().unwrap();
    wait_for("startup failure", || sink.toasts.lock().unwrap().iter().any(|toast| toast.title == "开机自动连接失败"));
    check_start(&failing.started);
    assert_persisted_selection(&ctl, Some("Pending"));
    assert_eq!(ctl.lock().settings.pending_selection_sources, ["feed"]);

    let running = Arc::new(RunningSvc::new(&dir));
    ctl.backend = running.clone();
    ctl.auto_connect_on_startup().unwrap();
    wait_for("startup reconnect", || ctl.lock().conn == "on");
    ctl.disconnect();
    check_start(&running.started);
    assert_persisted_selection(&ctl, Some("Pending"));
    assert_eq!(Settings::load(&dir.join("cfg/settings.json")).pending_selection_sources, ["feed"]);

    // Resolve the pending tag after startup has picked Last but before it builds the config.
    // The first Start still targets Last, and a failed attempt must not undo the refresh.
    let (mut ctl, sink, failing) = mk(&dir);
    serve_selection(&mut ctl, selection_link("Pending", false));
    let operation = ctl.connection_ops.lock().unwrap();
    ctl.auto_connect_on_startup().unwrap();
    ctl.refresh(Some("feed".into())).unwrap();
    drop(operation);
    wait_for("startup failure", || sink.toasts.lock().unwrap().iter().any(|toast| toast.title == "开机自动连接失败"));
    check_start(&failing.started);
    assert_persisted_selection(&ctl, Some("Pending"));
    let built = ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(built.selected.as_deref(), Some("Pending"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn startup_refresh_after_validation_keeps_the_resolved_choice_on_success_and_failure() {
    for succeeds in [true, false] {
        let dir = tmp("startup-refresh-after-validation");
        let ctl = restore_url_selection(&dir, "Pending", false);
        ctl.import(&selection_link("Last", false), false, None).unwrap();
        {
            let mut g = ctl.lock();
            g.settings.autostart = true;
            g.settings.auto_connect_on_start = true;
            g.settings.last_connected_line = Some("Last".into());
        }
        ctl.save_settings();
        let (mut ctl, sink, failing) = mk(&dir);
        let running = Arc::new(RunningSvc::new(&dir));
        if succeeds {
            ctl.backend = running.clone();
        }
        serve_selection(&mut ctl, selection_link("Pending", false));
        // The first point at which refresh can acquire the lock after target
        // validation. Dispatch has not yet started the connection worker.
        let attempt = ctl.begin_startup_connect().unwrap().unwrap();
        ctl.refresh(Some("feed".into())).unwrap();
        assert_pending_sources(&ctl, &[]);
        if !succeeds {
            ctl.set_source("feed", &json!({"name": "Renamed"})).unwrap();
        }
        assert_persisted_selection(&ctl, Some("Pending"));
        assert_eq!(ctl.build_config("127.0.0.1:9090").unwrap().selected.as_deref(), Some("Last"));
        ctl.run_connect(attempt);
        let started = if succeeds {
            wait_for("successful startup", || ctl.lock().conn == "on");
            ctl.disconnect();
            &running.started
        } else {
            wait_for("startup failure", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "开机自动连接失败"));
            &failing.started
        };
        let started = started.lock().unwrap();
        let proxy = started[0]["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(proxy["default"], "Last");
        assert_persisted_selection(&ctl, Some("Pending"));
        let (reopened, _, _) = mk(&dir);
        assert_pending_sources(&reopened, &[]);
        assert_persisted_selection(&reopened, Some("Pending"));
        assert_eq!(reopened.build_config("127.0.0.1:9090").unwrap().selected.as_deref(), Some("Pending"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn startup_only_commits_an_ordinary_history_choice_after_success() {
    let dir = tmp("startup-ordinary-selection");
    let (mut ctl, _, _) = mk(&dir);
    ctl.backend = Arc::new(RunningSvc::new(&dir));
    ctl.import(&selection_link("Last", false), false, None).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.autostart = true;
        g.settings.auto_connect_on_start = true;
        g.settings.last_connected_line = Some("Last".into());
    }
    ctl.save_settings();
    let attempt = ctl.begin_startup_connect().unwrap().unwrap();
    ctl.save_settings();
    assert_persisted_selection(&ctl, None);
    ctl.run_connect(attempt);
    wait_for("successful startup", || ctl.lock().conn == "on");
    ctl.disconnect();
    assert_persisted_selection(&ctl, Some("Last"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_startup_only_prunes_invalid_tags_and_removed_or_disabled_sources() {
    for reason in ["deleted", "disabled", "missing-url", "invalid-tag", "reserved"] {
        let dir = tmp("pending-stale-on-disk");
        let ctl = restore_url_selection(&dir, "Line", false);
        match reason {
            "deleted" => ctl.lock().settings.sources.clear(),
            "disabled" => ctl.lock().settings.sources[0].enabled = false,
            "missing-url" => ctl.secrets.small.delete(&key_url("feed")).unwrap(),
            "invalid-tag" => ctl.lock().settings.selected = Some("..".into()),
            _ => ctl.lock().settings.selected = Some(TAG_AUTO.into()),
        }
        ctl.save_settings();
        let (reopened, _, _) = mk(&dir);
        if reason == "missing-url" {
            assert_persisted_selection(&reopened, Some("Line"));
            assert_pending_sources(&reopened, &["feed"]);
        } else {
            assert_persisted_selection(&reopened, None);
            assert_pending_sources(&reopened, &[]);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn backup_restore_failed_url_lookup_keeps_the_enabled_sources_pending_choice() {
    let dir = tmp("pending-lost-url");
    let mut ctl = restore_url_selection(&dir, "Line-优选1", false);
    // A failed URL lookup must not activate this unrelated optimized copy.
    ctl.add_manual_node(Some(selection_link("Line", false)), None).unwrap();
    let small = FaultStore::default();
    small.0.lock().unwrap().fail_read = 1;
    ctl.secrets = Arc::new(Secrets { small: Box::new(small), big: Box::new(FaultStore::default()) });
    assert_eq!(ctl.refresh(None).unwrap_err().code, "SECRET_STORE");
    assert_persisted_selection(&ctl, Some("Line-优选1"));
    assert_eq!(ctl.refresh(None).unwrap_err().code, "NO_SUB_URL");
    ctl.refresh_background();
    assert_persisted_selection(&ctl, Some("Line-优选1"));
    assert_pending_sources(&ctl, &["feed"]);
    assert_eq!(ctl.build_config("127.0.0.1:9090").unwrap().selected, None);
    let (mut reopened, _, _) = mk(&dir);
    assert_pending_sources(&reopened, &["feed"]);
    serve_selection(&mut reopened, selection_link("Line-优选1", false));
    reopened.refresh(None).unwrap();
    assert_persisted_selection(&reopened, Some("Line-优选1"));
    assert_pending_sources(&reopened, &[]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_pending_selection_survives_restart() {
    let dir = tmp("restore-url-restart");
    drop(restore_url_selection(&dir, "Line-优选1", false));
    let (mut ctl, _, _) = mk(&dir);
    assert_persisted_selection(&ctl, Some("Line-优选1"));
    assert_eq!(ctl.lock().settings.pending_selection_sources, ["feed"]);
    serve_selection(&mut ctl, selection_link("Line", false));
    ctl.refresh(Some("feed".into())).unwrap();
    assert_persisted_selection(&ctl, Some("Line-优选1"));
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.state().selected.as_deref(), Some("Line-优选1"));
    check_offline_config(&reopened, &dir);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_insecure_line_requires_an_explicit_choice_even_when_allowed() {
    let dir = tmp("restore-url-manual-only");
    let mut ctl = restore_url_selection(&dir, "Manual", true);
    serve_selection(&mut ctl, selection_link("Manual", true));
    ctl.refresh(None).unwrap();
    assert_persisted_selection(&ctl, None);
    assert_pending_sources(&ctl, &[]);
    let (ctl, _, _) = mk(&dir);
    assert_persisted_selection(&ctl, None);
    ctl.select_node(Some("Manual".into())).unwrap();
    assert_persisted_selection(&ctl, Some("Manual"));
    let built = ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(built.selected.as_deref(), Some("Manual"));
    assert!(!built.config["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == TAG_AUTO));
    ofvpn_service::supervisor::validate_config(&built.config, &dir.join("install/rules"), false).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_failed_refresh_preserves_pending_selection() {
    let dir = tmp("restore-url-failure");
    let mut ctl = restore_url_selection(&dir, "Line", false);
    assert_eq!(ctl.select_node(Some("Unknown".into())).unwrap_err().code, "NO_SUCH_LINE");
    assert_pending_sources(&ctl, &["feed"]);
    ctl.set_sub_fetcher(Arc::new(|_, _| Err(ofvpn_core::error::Error::Http("offline".into()))));
    assert!(ctl.refresh(None).is_err());
    assert_persisted_selection(&ctl, Some("Line"));
    assert_pending_sources(&ctl, &["feed"]);
    serve_selection(&mut ctl, String::new());
    assert!(ctl.refresh(None).is_err());
    assert!(ctl.lock().parsed.is_empty());
    assert_persisted_selection(&ctl, Some("Line"));
    assert_pending_sources(&ctl, &["feed"]);
    let (mut reopened, _, _) = mk(&dir);
    assert_pending_sources(&reopened, &["feed"]);
    serve_selection(&mut reopened, selection_link("Line", false));
    reopened.refresh_background();
    assert!(reopened.lock().parsed.contains_key("feed"));
    assert_persisted_selection(&reopened, Some("Line"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_background_refresh_clears_missing_skipped_or_insecure_selection() {
    for (selected, body, allow_insecure) in [
        ("Line", selection_link("Replacement", false), false),
        ("Line", selection_link("Line", true), false),
        ("Line-优选1", selection_link("Line", true), false),
        ("Line-优选1", selection_link("Line", true), true),
    ] {
        let dir = tmp("restore-url-invalid");
        let mut ctl = restore_url_selection(&dir, selected, allow_insecure);
        serve_selection(&mut ctl, body);
        ctl.refresh_background();
        assert!(ctl.lock().settings.source("feed").unwrap().updated_at.is_some());
        assert_persisted_selection(&ctl, None);
        assert_pending_sources(&ctl, &[]);
        let (reopened, _, _) = mk(&dir);
        assert_eq!(reopened.state().selected, None);
        assert_pending_sources(&reopened, &[]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn backup_restore_refresh_rollback_preserves_pending_selection() {
    let dir = tmp("restore-url-rollback");
    let mut ctl = restore_url_selection(&dir, "Line", false);
    serve_selection(&mut ctl, selection_link("Replacement", false));
    // The store can report failure after modifying the body.
    let big = FaultStore::default();
    big.0.lock().unwrap().fail_write = 1;
    ctl.secrets =
        Arc::new(Secrets { small: Box::new(FileStore::new(dir.join("small.json"))), big: Box::new(big.clone()) });
    assert_eq!(ctl.refresh(None).unwrap_err().code, "SECRET_STORE");
    assert!(big.get(&key_body("feed")).unwrap().is_none());
    assert_persisted_selection(&ctl, Some("Line"));
    assert!(ctl.lock().parsed.is_empty());

    // Fail the settings commit after the new body was written and the candidate selection cleared.
    let path = ctl.paths.config_dir.join("settings.json");
    let saved = dir.join("saved.json");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(ctl.refresh(None).unwrap_err().code, "SECRET_STORE");
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(saved, &path).unwrap();
    assert_persisted_selection(&ctl, Some("Line"));
    assert!(ctl.lock().parsed.is_empty());
    assert_eq!(ctl.lock().settings.pending_selection_sources, ["feed"]);
    assert!(ctl.secrets.big.get(&key_body("feed")).unwrap().is_none());
    assert_eq!(ctl.lock().settings.source("feed").unwrap().updated_at, None);
    let (mut reopened, _, _) = mk(&dir);
    assert_persisted_selection(&reopened, Some("Line"));
    serve_selection(&mut reopened, selection_link("Replacement", false));
    reopened.refresh(None).unwrap();
    assert_persisted_selection(&reopened, None);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backup_restore_persists_only_selectable_nodes() {
    let dir = tmp("restore-selection");
    let (ctl, _, _) = mk(&dir);
    let mut secrets = backup::BackupSecrets::default();
    secrets.bodies.insert("sub".into(), selection_test_links());
    for (selected, enabled, allow_insecure, expected) in [
        ("Line-优选1", true, false, Some("Line-优选1")),
        ("Missing", true, false, None),
        ("Line", false, false, None),
        (TAG_AUTO, true, false, None),
        ("..", true, false, None),
        ("Skipped", true, true, Some("Skipped")),
        ("Skipped", true, false, None),
    ] {
        let settings = Settings {
            selected: Some(selected.into()),
            sources: vec![SourceMeta {
                id: "sub".into(),
                origin: "inline".into(),
                enabled,
                allow_insecure,
                ..Default::default()
            }],
            cf_ips: vec![CfIp { ip: "192.0.2.1".into(), ms: 1.0, mbps: None }],
            ..Default::default()
        };
        let text = backup::Backup::new(settings, secrets.clone()).to_json();
        ctl.import_backup(&text, None).unwrap();
        assert_persisted_selection(&ctl, expected);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[track_caller]
fn assert_persisted_selection(ctl: &Ctl, expected: Option<&str>) {
    assert_eq!(ctl.lock().settings.selected.as_deref(), expected);
    let bytes = std::fs::read(ctl.paths.config_dir.join("settings.json")).unwrap();
    let saved: Settings = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved.selected.as_deref(), expected);
}

fn selection_test_links() -> String {
    format!(
        "vless://{id}@line.example:443?security=tls&type=ws#Line\n\
         vless://{id}@reserved.example:443?security=tls#{TAG_AUTO}\n\
         vless://{id}@invalid.example:443?security=tls#..\n\
         vless://{id}@skipped.example:443#Skipped",
        id = U()
    )
}

#[test]
fn disabled_backup_placeholder_does_not_preserve_an_unrelated_selection() {
    let dir = tmp("placeholder-selection");
    let (ctl, _, _) = mk(&dir);
    let mut settings = Settings::default();
    settings.upsert_source(SourceMeta { id: "placeholder".into(), ..Default::default() });
    let backup = backup::Backup::new(settings, Default::default()).to_json();
    assert_eq!(ctl.import_backup(&backup, None).unwrap().missing_urls, 1);
    assert!(!ctl.state().sources[0].enabled);
    ctl.import(fx("trojan://[[fake:random]]@192.0.2.1:443#Tokyo"), false, None).unwrap();
    let id = ctl.state().nodes[0].source_id.clone();
    ctl.select_node(Some("Tokyo".into())).unwrap();
    ctl.remove_source(&id).unwrap();
    let (reopened, _, _) = mk(&dir);
    reopened.import(fx("trojan://[[fake:random]]@192.0.2.2:443#Tokyo"), false, None).unwrap();
    assert_eq!(reopened.state().selected, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn applying_a_profile_does_not_reselect_a_now_skipped_node() {
    let dir = tmp("profile-skipped-selection");
    let (ctl, _, _) = mk(&dir);
    let body = fx(r#"proxies:
  - {name: Tokyo, type: trojan, server: 192.0.2.1, port: 443, password: [[fake:random]], skip-cert-verify: true}
  - {name: Osaka, type: trojan, server: 192.0.2.2, port: 443, password: [[fake:random]]}"#);
    ctl.import(body, false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    ctl.set_source(&id, &json!({"allowInsecure": true})).unwrap();
    ctl.select_node(Some("Tokyo".into())).unwrap();
    ctl.save_profile("Travel", None).unwrap();
    let profile = ctl.state().profiles[0].id.clone();
    ctl.set_source(&id, &json!({"allowInsecure": false})).unwrap();
    assert_eq!(ctl.state().selected, None);
    ctl.apply_profile(&profile).unwrap();
    assert_eq!(ctl.state().selected, None);
    let (reopened, _, _) = mk(&dir);
    reopened.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(reopened.state().selected, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn source_edit_falls_back_when_selected_tag_becomes_skipped() {
    let dir = tmp("skipped-selection");
    let (ctl, _, _) = mk(&dir);
    let body = fx(r#"proxies:
  - {name: Tokyo, type: trojan, server: 192.0.2.1, port: 443, password: [[fake:random]], skip-cert-verify: false}
  - {name: Osaka, type: trojan, server: 192.0.2.2, port: 443, password: [[fake:random]]}"#);
    ctl.import(body, false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    ctl.select_node(Some("Tokyo".into())).unwrap();
    ctl.set_source(&id, &json!({"body": body.replace("false", "true")})).unwrap();
    let (reopened, _, _) = mk(&dir);
    assert!(reopened.state().nodes.iter().any(|n| n.id == "Tokyo" && n.skipped));
    reopened.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(reopened.state().selected, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn node_list_and_selection_skip_tags_rejected_by_sing_box() {
    let dir = tmp("skip-tags");
    let (ctl, _, _) = mk(&dir);
    let body = ["direct", "cage-test", "..", "bad%0Aname", "東京"]
        .map(|name| format!("trojan://{}@192.0.2.1:443#{name}", fx("[[fake:random]]")))
        .join("\n");
    ctl.import(&body, false, None).unwrap();
    let state = ctl.state();
    assert_eq!(state.nodes.len(), 5);
    for node in &state.nodes {
        let usable = node.name == "東京";
        assert_eq!(node.skipped, !usable, "{}", node.name);
        assert_eq!(node.skip_reason.is_some(), !usable);
        assert_eq!(ctl.select_node(Some(node.id.clone())).is_ok(), usable, "{}", node.name);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cached_unusable_pin_is_retried_before_building_config() {
    let dir = tmp("reload-pins");
    let (mut ctl, _, _) = mk(&dir);
    // Simulate a saved address that today's pin filter rejects.
    ctl.set_pin_resolver(Arc::new(|_| Some("::ffff:127.0.0.1".parse().unwrap())));
    ctl.import(fx("trojan://[[fake:random]]@node.example.test:443#Tokyo"), false, None).unwrap();
    let (mut reopened, _, _) = mk(&dir);
    reopened.set_pin_resolver(Arc::new(|_| Some("192.0.2.1".parse().unwrap())));
    reopened.ensure_pins(0).unwrap();
    reopened.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(reopened.lock().pins["node.example.test"].ip, "192.0.2.1".parse::<IpAddr>().unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_optimized_ip_copy_can_connect_without_the_original_host_pin() {
    let dir = tmp("cf-copy-no-pin");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_pin_resolver(Arc::new(|_| None));
    let body = ofvpn_core::test_fixtures::fx(
        "proxies: [{type: vless, name: Line, server: cf.example.test, port: 443, uuid: [[fake:uuid]], tls: true, network: ws}]",
    );
    ctl.import(body, false, None).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.cf_mode = "all".into();
        g.settings.cf_ips = vec![CfIp { ip: "104.16.1.1".into(), ms: 40.0, mbps: None }];
        g.settings.node_dns_fallback = "never".into();
    }
    ctl.select_node(Some("Line-优选1".into())).unwrap();
    ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(ctl.ensure_pins(0), Ok(()));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pre_connect_repin_only_resolves_usable_nodes() {
    let dir = tmp("pre-connect-repin");
    let (mut ctl, _, _) = mk(&dir);
    let disabled = format!("vless://{}@disabled.example:443?security=tls#Disabled", U());
    ctl.import(&disabled, false, None).unwrap();
    let id = ctl.lock().settings.sources[0].id.clone();
    ctl.set_source(&id, &json!({"enabled": false})).unwrap();
    ctl.import(&selection_test_links(), false, None).unwrap();
    assert_eq!(Ctl::all_nodes(&ctl.lock()).len(), 4);
    ctl.lock().pins.retain(|host, _| host == "disabled.example");
    let queries = Arc::new(Mutex::new(Vec::new()));
    let seen = queries.clone();
    ctl.set_pin_resolver(Arc::new(move |host| {
        seen.lock().unwrap().push(host.to_owned());
        (host == "line.example").then_some(IpAddr::from([192, 0, 2, 1]))
    }));
    ctl.ensure_pins(0).unwrap();
    assert_eq!(*queries.lock().unwrap(), ["line.example"]);
    assert!(!ctl.has_unpinned());
    assert!(ctl.lock().pins.contains_key("disabled.example"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn skipped_nodes_do_not_mask_an_unresolved_pool_or_join_dns_fallback() {
    let dir = tmp("skipped-node-pins");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_pin_resolver(Arc::new(|_| None));
    let body = fx(r#"proxies:
  - {name: Ready, type: trojan, server: 192.0.2.1, port: 443, password: [[fake:random]], skip-cert-verify: true}
  - {name: direct, type: trojan, server: skipped.example.test, port: 443, password: [[fake:random]]}
  - {name: Line, type: trojan, server: line.example.test, port: 443, password: [[fake:random]]}"#);
    ctl.import(body, false, None).unwrap();
    ctl.set_settings(&json!({"nodeDnsFallback": "never"})).unwrap();
    assert_eq!(ctl.ensure_pins(0), Err(nodepin::ALL_UNRESOLVED.into()));
    assert_eq!(ctl.unpinned_hosts(), ["line.example.test"]);
    let source = ctl.state().sources[0].id.clone();
    ctl.set_source(&source, &json!({"allowInsecure": true})).unwrap();
    ctl.select_node(Some("Ready".into())).unwrap();
    assert_eq!(ctl.ensure_pins(0), Ok(()));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn wireguard_extra_peer_participates_in_pin_retry_and_fallback() {
    let dir = tmp("wg-peer-pin");
    let (mut ctl, _, _) = mk(&dir);
    ctl.set_pin_resolver(Arc::new(|_| None));
    let body = ofvpn_core::test_fixtures::fx(
        "proxies:
  - name: wg
    type: wireguard
    ip: 10.0.0.3
    private-key: [[fake:key-0]]
    peers:
      - {server: 192.0.2.1, port: 51820, public-key: [[fake:key-1]]}
      - {server: Peer.example.test, port: 51821, public-key: [[fake:key-2]]}",
    );
    ctl.import(body, false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    ctl.set_source(&id, &json!({"auto": true})).unwrap();
    ctl.set_settings(&json!({"nodeDnsFallback": "never"})).unwrap();
    assert_eq!(ctl.ensure_pins(0), Err(nodepin::ALL_UNRESOLVED.into()));
    assert_eq!(ctl.build_config("127.0.0.1:9090").err().as_deref(), Some(nodepin::ALL_UNRESOLVED));
    assert_eq!(ctl.unpinned_hosts(), ["peer.example.test"]);

    ctl.set_source(&id, &json!({"enabled": false})).unwrap();
    assert!(ctl.unpinned_hosts().is_empty());
    ctl.set_source(&id, &json!({"enabled": true})).unwrap();
    ctl.set_pin_resolver(Arc::new(|host| {
        assert_eq!(host, "peer.example.test");
        Some("198.51.100.4".parse().unwrap())
    }));
    ctl.ensure_pins(0).unwrap();
    let built = ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(built.config["endpoints"][0]["peers"][1]["address"], "198.51.100.4");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn clipboard_detects_supported_wireguard_and_mixed_case_links() {
    let private = ofvpn_core::test_fixtures::fx("[[fake:key-7]]");
    let public = ofvpn_core::test_fixtures::fx("[[fake:key-1]]");
    let wg = format!("wg://{private}@192.0.2.1:51820?pk={public}&ip=10.0.0.2#東京");
    let lines = [wg.clone(), wg.replacen("wg:", "WireGuard:", 1), fx("TrOjAn://[[fake:random]]@192.0.2.2:443").into()];
    for line in &lines {
        assert!(subscription::parse_link(line).is_ok());
        assert_eq!(classify(line).map(|o| o.kind), Some("links".into()));
    }
    let offer = classify(&format!("\u{feff}{}", lines.join("\n"))).unwrap();
    assert_eq!(offer.hint, "3 条分享链接");
    assert!(classify("東京\nunsupported://example").is_none());
}

#[test]
fn failed_unrelated_preview_preserves_the_body_offered_for_import() {
    let url = "https://example.test/feed";
    for (other_url, own) in [("https://other.example.test/feed", false), (url, true)] {
        let dir = tmp(if own { "preview-other-owner" } else { "preview-other-url" });
        let (mut ctl, _, _) = mk(&dir);
        ctl.set_sub_fetcher(Arc::new(|_, _| Ok(subscription::Fetched { body: links(), userinfo: None })));
        assert_eq!(ctl.preview(url, false).ok, 3);
        ctl.set_sub_fetcher(Arc::new(|_, _| Err(ofvpn_core::error::Error::Http("unavailable".into()))));
        assert!(ctl.preview(other_url, own).error.is_some());
        assert_eq!(ctl.import(url, false, None).unwrap().ok, 3);
        assert!(ctl.lock().preview_cache.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn failed_repeat_preview_cannot_leave_an_old_body_for_import() {
    let dir = tmp("repeat-preview");
    let (mut ctl, _, _) = mk(&dir);
    let url = "https://example.test/feed";
    ctl.set_sub_fetcher(Arc::new(|_, _| {
        Ok(subscription::Fetched { body: fx("trojan://[[fake:random]]@192.0.2.1:443#Old").into(), userinfo: None })
    }));
    assert_eq!(ctl.preview(url, false).ok, 1);
    ctl.set_sub_fetcher(Arc::new(|_, _| Err(ofvpn_core::error::Error::Http("unavailable".into()))));
    assert_eq!(ctl.preview(url, false).ok, 0);
    assert!(ctl.import(url, false, None).is_err());
    assert!(ctl.state().sources.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn refresh_clears_expiry_when_provider_explicitly_reports_zero() {
    let dir = tmp("subscription-expiry");
    let (mut ctl, _, _) = mk(&dir);
    let serve = |ctl: &mut Ctl, info: &'static str| {
        ctl.set_sub_fetcher(Arc::new(move |_, _| {
            Ok(subscription::Fetched {
                body: fx("trojan://[[fake:random]]@192.0.2.1:443#Tokyo").into(),
                userinfo: UserInfo::parse(info),
            })
        }));
    };
    serve(&mut ctl, "expire=123");
    ctl.import("https://example.test/feed", false, None).unwrap();
    let expiry = |ctl: &Ctl| ctl.state().sources[0].userinfo.as_ref().and_then(|u| u.expire);
    assert_eq!(expiry(&ctl), Some(123));
    serve(&mut ctl, "expire=bad");
    ctl.refresh(None).unwrap();
    assert_eq!(expiry(&ctl), Some(123));
    serve(&mut ctl, "expire=0");
    ctl.refresh(None).unwrap();
    assert_eq!(expiry(&ctl), None);
    assert_eq!(expiry(&mk(&dir).0), None);
    let _ = std::fs::remove_dir_all(dir);
}
