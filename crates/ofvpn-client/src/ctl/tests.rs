use super::*;
use ofvpn_core::secrets::FileStore;
use std::sync::atomic::{AtomicUsize, Ordering};
use crate::sysproxy::ProxyBackend as _;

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
            Request::Start { config, allow_lan } => {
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
    let disconnect = { let ctl = ctl.clone(); std::thread::spawn(move || ctl.disconnect()) };
    wait_for("disconnect cancelled queued changes", || ctl.lock().conn == "off");
    assert!(ctl.lock().reapply_pending.is_none());
    drop(operation);
    disconnect.join().unwrap();
    wait_for("cancelled worker exited", || !ctl.lock().reapply_worker);
    assert!(svc.started.lock().unwrap().is_empty());
}

#[test]
fn cancelled_start_cannot_stop_the_next_connection() {
    use std::sync::{Condvar, mpsc};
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
                        while !*released { released = cv.wait(released).unwrap(); }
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
        fn is_ready(&self, clash: &ClashClient) -> bool { self.service.is_ready(clash) }
        fn select_primary_if_needed(&self, clash: &ClashClient, target: &str) -> Result<bool, String> {
            self.service.select_primary_if_needed(clash, target)
        }
        fn install(&self) -> Result<(), String> { Ok(()) }
    }
    let d = tmp("cancelled-start");
    let (next_start_tx, next_start_rx) = mpsc::channel();
    let service = Arc::new(Gated {
        service: RunningSvc { rules: d.join("install/rules"), started: Mutex::new(vec![]), status: Mutex::new(CoreStatus::default()), install: Mutex::new(Ok(())), installs: AtomicUsize::new(0) },
        first: (Mutex::new(false), Condvar::new()), starts: AtomicUsize::new(0), next_start: next_start_tx, trace: Mutex::new(vec![]),
    });
    let ctl = Ctl::new(Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install/ofvpn.exe") },
        Secrets { small: Box::new(FileStore::new(d.join("small.json"))), big: Box::new(FileStore::new(d.join("big.json"))) }, service.clone(), Arc::new(Sink::default()));
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    wait_for("first start is waiting for its response", || service.starts.load(Ordering::SeqCst) == 1);
    assert!(ctl.connection_ops.try_lock().is_err(), "cleanup must share the operation lock");
    let old_disconnect = { let ctl = ctl.clone(); std::thread::spawn(move || ctl.disconnect()) };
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
                Request::Stop if self.blocked.load(Ordering::SeqCst) => Response::Status(CoreStatus {
                    wanted: true, protected: true, ..Default::default()
                }),
                _ => Response::Status(CoreStatus::default()),
            })
        }
        fn install(&self) -> Result<(), String> { Ok(()) }
    }
    let d = tmp("failed-start-cleanup");
    let service = Arc::new(Cleanup { blocked: std::sync::atomic::AtomicBool::new(true) });
    let ctl = Ctl::new(Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install/ofvpn.exe") },
        Secrets { small: Box::new(FileStore::new(d.join("small.json"))), big: Box::new(FileStore::new(d.join("big.json"))) }, service.clone(), Arc::new(Sink::default()));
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
        std::fs::write(std::path::Path::new(&dir).join("client-manual-only.json"), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    }
    assert!(!config["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "auto"));
    assert_eq!(ctl.select_node(None).unwrap_err().code, "NO_AUTO_LINES");
    assert_eq!(ctl.state().selected.as_deref(), Some("Manual"));
}

#[test]
fn backup_distinguishes_missing_credentials_from_store_errors() {
    #[derive(Clone)]
    struct ReadFailure {
        key: String,
        reads: Arc<AtomicUsize>,
    }
    impl SecretStore for ReadFailure {
        fn get(&self, key: &str) -> ofvpn_core::error::Result<Option<Secret>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if key == self.key {
                return Err(ofvpn_core::error::Error::Secret("synthetic-sensitive-detail".into()));
            }
            Ok(Some(Secret::new("synthetic-value")))
        }
        fn set(&self, _: &str, _: &Secret) -> ofvpn_core::error::Result<()> {
            panic!("a failed snapshot must not change credentials")
        }
        fn delete(&self, _: &str) -> ofvpn_core::error::Result<()> {
            panic!("a failed snapshot must not delete credentials")
        }
    }

    let d = tmp("backup-credential-read");
    let (mut ctl, _, _) = mk(&d);
    ctl.lock().settings.sources = vec![
        SourceMeta { id: OWN.into(), origin: "url".into(), ..Default::default() },
        SourceMeta { id: "t1".into(), origin: "inline".into(), ..Default::default() },
    ];
    let original = ctl.secrets.clone();
    let incoming = backup::Backup::new(Settings::default(), backup::BackupSecrets::default()).to_json();
    let reads = Arc::new(AtomicUsize::new(0));
    for key in [key_url(OWN), key_body("t1"), keys::UPLOAD_KEY.into(), keys::ISP_PASSWORD.into()] {
        let store = ReadFailure { key, reads: reads.clone() };
        ctl.secrets = Arc::new(Secrets { small: Box::new(store.clone()), big: Box::new(store) });
        let err = ctl.export_backup(true).unwrap_err();
        assert_eq!(err.code, "BACKUP_CREDENTIAL_READ");
        assert!(!err.detail.contains("synthetic-sensitive-detail"));
        assert!(!d.join("cfg/backups").exists(), "no partial backup may be written");
        let err = ctl.import_backup(&incoming).unwrap_err();
        assert_eq!(err.code, "BACKUP_CREDENTIAL_READ");
        assert!(!err.detail.contains("synthetic-sensitive-detail"));
        assert_eq!(ctl.lock().settings.sources.len(), 2);
    }

    // Opting out skips storage entirely. A healthy but empty store still yields a valid backup.
    let before = reads.load(Ordering::SeqCst);
    assert!(!ctl.export_backup(false).unwrap().with_secrets);
    assert_eq!(reads.load(Ordering::SeqCst), before);
    ctl.secrets = original;
    let report = ctl.export_backup(true).unwrap();
    assert!(!report.with_secrets);
    let saved = backup::Backup::parse(&std::fs::read_to_string(report.path).unwrap()).unwrap();
    assert!(saved.secrets.is_empty());
    assert_eq!(saved.settings.sources.len(), 2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn failed_backup_write_restores_previous_secrets_and_settings() {
    #[derive(Clone, Default)]
    struct Fallible {
        values: Arc<Mutex<BTreeMap<String, Secret>>>,
        fail: Arc<Mutex<Option<String>>>,
    }
    impl SecretStore for Fallible {
        fn get(&self, key: &str) -> ofvpn_core::error::Result<Option<Secret>> { Ok(self.values.lock().unwrap().get(key).cloned()) }
        fn set(&self, key: &str, value: &Secret) -> ofvpn_core::error::Result<()> {
            let mut fail = self.fail.lock().unwrap();
            if fail.as_deref() == Some(key) {
                *fail = None;
                return Err(ofvpn_core::error::Error::Secret("injected write failure".into()));
            }
            self.values.lock().unwrap().insert(key.into(), value.clone()); Ok(())
        }
        fn delete(&self, key: &str) -> ofvpn_core::error::Result<()> { self.values.lock().unwrap().remove(key); Ok(()) }
    }
    let d = tmp("backup-rollback");
    let small = Fallible::default();
    small.set(&key_url(OWN), &Secret::new("https://old.example/sub")).unwrap();
    small.set(keys::UPLOAD_KEY, &Secret::new("old-key")).unwrap();
    let svc = Arc::new(FakeSvc { rules: d.join("install/rules"), started: Mutex::new(vec![]), stops: AtomicUsize::new(0) });
    let ctl = Ctl::new(Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install/ofvpn.exe") },
        Secrets { small: Box::new(small.clone()), big: Box::new(FileStore::new(d.join("big.json"))) }, svc, Arc::new(Sink::default()));
    let original_body = "trojan://old-dummy@198.51.100.9:443#Old";
    ctl.secrets.big.set(&key_body("inline"), &Secret::new(original_body)).unwrap();
    let mut settings = Settings { sources: vec![SourceMeta { id: OWN.into(), ..Default::default() }, SourceMeta { id: "inline".into(), origin: "inline".into(), ..Default::default() }], ..Default::default() };
    settings.normalize();
    ctl.lock().settings = settings.clone();
    settings.save(&d.join("cfg/settings.json")).unwrap();
    let text = backup::Backup::new(settings.clone(), backup::BackupSecrets {
        urls: BTreeMap::from([(OWN.into(), "https://new.example/sub".into())]),
        bodies: BTreeMap::from([("inline".into(), "trojan://new-dummy@198.51.100.10:443#New".into())]),
        upload_key: Some("new-key".into()), ..Default::default()
    }).to_json();
    *small.fail.lock().unwrap() = Some(keys::UPLOAD_KEY.into());
    assert_eq!(ctl.import_backup(&text).unwrap_err().code, "BACKUP_WRITE");
    assert_eq!(small.get(&key_url(OWN)).unwrap().unwrap().expose(), "https://old.example/sub");
    assert_eq!(small.get(keys::UPLOAD_KEY).unwrap().unwrap().expose(), "old-key");
    assert_eq!(ctl.secrets.big.get(&key_body("inline")).unwrap().unwrap().expose(), original_body);
    assert_eq!(ctl.lock().settings, settings);
    assert_eq!(Settings::load(&d.join("cfg/settings.json")), settings);

    // A settings-file replacement failure must roll back the secret stores too.
    std::fs::remove_file(d.join("cfg/settings.json")).unwrap();
    std::fs::create_dir(d.join("cfg/settings.json")).unwrap();
    assert_eq!(ctl.import_backup(&text).unwrap_err().code, "BACKUP_WRITE");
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
    let ctl = Ctl::new(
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
                if stopping.load(Ordering::SeqCst) { break; }
                let (seen, reply) = (seen.clone(), reply.clone());
                workers.push(std::thread::spawn(move || {
                    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut reader = BufReader::new(&stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).unwrap();
                    loop {
                        let mut header = String::new();
                        reader.read_line(&mut header).unwrap();
                        if header == "\r\n" || header.is_empty() { break; }
                    }
                    let request = request.trim().to_string();
                    seen.lock().unwrap().push(request.clone());
                    let (status, body) = reply(&request);
                    let _ = write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                }));
            }
            for worker in workers { worker.join().unwrap(); }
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
fn test_nodes_only_measures_the_requested_original_tag() {
    let d = tmp("node-test-single");
    let (ctl, sink, svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One / A\ntrojan://dummy@198.51.100.10:443#Two", false, None).unwrap();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") { (200, r#"{"version":"1.14.4"}"#.into()) }
        else { (200, r#"{"delay":42}"#.into()) }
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
            if request.starts_with("GET /version ") { return (200, r#"{"version":"1.14.4"}"#.into()); }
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
        if received.recv_timeout(Duration::from_millis(500)).is_ok() { concurrent += 1; }
        else { break; }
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
            if request.starts_with("GET /version ") { return (200, r#"{"version":"1.14.4"}"#.into()); }
            if !request.starts_with("GET /proxies/Line0/delay?") { await_node_test_gate(&gate); }
            (200, r#"{"delay":28}"#.into())
        }
    });
    api.attach(&ctl);
    for i in 0..10 { ctl.lock().delays.insert(format!("Line{i}"), 99); }
    ctl.test_nodes(None).unwrap();
    wait_for("first result while seven peers are blocked", || ctl.state().node_test.as_ref().is_some_and(|p| p.done == 1));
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
            if request.starts_with("GET /version ") { (200, r#"{"version":"1.14.4"}"#.into()) }
            else { (status, body.into()) }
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
        if request.starts_with("GET /version ") { (200, r#"{"version":"1.14.4"}"#.into()) } else { (504, r#"{"message":"timeout"}"#.into()) }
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
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速已停止"));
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
            if request.starts_with("GET /version ") { (version_status, if version_status == 200 { r#"{"version":"1.14.4"}"#.into() } else { "{}".into() }) }
            else { (status, body.into()) }
        });
        api.attach(&ctl);
        for i in 0..10 { ctl.lock().delays.insert(format!("Line{i}"), 99); }
        ctl.test_nodes(None).unwrap();
        wait_for("API failure releases busy", || ctl.state().node_test.is_none());
        assert!(ctl.state().nodes.iter().all(|n| n.ms == Some(99) && !n.delay_test_failed), "{label}: API failure must keep previous results");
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
        move |_| { await_node_test_gate(&gate); (200, r#"{"delay":28}"#.into()) }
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
        let link = if change == "skipped" { "trojan://dummy@198.51.100.9:443?allowInsecure=1#One" }
            else { "trojan://dummy@198.51.100.9:443#One" };
        ctl.import(link, false, None).unwrap();
        if change == "skipped" {
            let source = ctl.state().sources[0].id.clone();
            ctl.set_source(&source, &json!({"allowInsecure": true})).unwrap();
        }
        let gate = node_test_gate();
        let api = NodeTestApi::new({
            let gate = gate.clone();
            move |_| { await_node_test_gate(&gate); (200, r#"{"delay":28}"#.into()) }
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
        wait_for("changed subscription toast", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速已停止"));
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
        move |_| { await_node_test_gate(&gate); (200, r#"{"delay":28}"#.into()) }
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
    assert_eq!(state.nodes.iter().find(|n| n.id == "One-优选1").unwrap().ms, Some(3), "similar real outbound must stay untouched");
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
    wait_for("manual line completed while down", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "线路测速完成"));
    let state = ctl.state();
    assert_eq!(state.nodes[0].ms, Some(47));
    assert_eq!(state.conn, "down");
    assert_eq!(api.requests.lock().unwrap().len(), 1);
    assert!(api.requests.lock().unwrap()[0].starts_with("GET /proxies/Manual/delay?"));
}

const U: &str = "11111111-2222-4333-8444-555555555555";

fn links() -> String {
    String::from(
        "trojan://fakepw@t.example.com:443?sni=t.example.com#东京 01\n\
         trojan://fakepw@t2.example.com:443?allowInsecure=1#香港 02\n\
         hysteria2://fakepw@hy.example.com:443?sni=hy.example.com#新加坡 03\n\
         wireguard://x@203.0.113.9:51820#WG",
    )
}

const YAML: &str = r#"
proxies:
  - { name: 首尔 01, type: tuic, server: 203.0.113.105, port: 443, uuid: 11111111-2222-4333-8444-555555555555, password: p, skip-cert-verify: true }
  - { name: 洛杉矶 02, type: ss, server: 203.0.113.104, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: 伦敦 03, type: ssr, server: 203.0.113.108, port: 443, cipher: none, password: x }
rules:
  - MATCH,DIRECT
dns: { enable: true }
"#;

#[test]
fn preview_and_import_third_party() {
    let d = tmp("import");
    let (ctl, sink, _) = mk(&d);
    let p = ctl.preview(&links(), false);
    assert_eq!(p.format, "分享链接");
    assert_eq!(p.ok, 3);
    assert_eq!(p.insecure, 1);
    assert_eq!(p.skipped, vec!["WireGuard"]);
    let p = ctl.preview(YAML, false);
    assert_eq!(p.format, "Clash YAML");
    assert_eq!(p.skipped, vec!["SSR"]);
    assert_eq!(p.ignored, vec!["DNS", "分流规则"]);
    // own must be an https URL, and the error the UI sees is the Chinese sentence only
    let err = ctl.import(&links(), true, None).unwrap_err();
    assert_eq!(err.code, "OWN_NEEDS_URL");
    assert!(serde_json::to_value(&err).unwrap().get("detail").is_none());
    assert!(!err.msg.contains("http"));
    ctl.import(&links(), false, Some("朋友分享".into())).unwrap();
    ctl.import(YAML, false, None).unwrap();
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
    assert!(!raw.contains("fakepw") && !raw.contains("trojan://"));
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
    let pk = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc%3D";
    let body = format!(
        "vless://{U}@cf.example.com:443?security=tls&type=ws&path=%2Fw&sni=cf.example.com#洛杉矶 WS\n\
         hysteria2://fakepw@203.0.113.2:443?pinPubSha256={pk}#东京 Hy2\n\
         hysteria2://fakepw@203.0.113.3:443#新加坡 nopin"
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
        g.settings.upsert_source(SourceMeta { id: "t1".into(), name: "third".into(), kind: "third".into(), ..Default::default() });
        g.settings.upsert_source(SourceMeta { id: "sB".into(), name: "B".into(), kind: "self".into(), in_auto: true, ..Default::default() });
        g.settings.upsert_source(SourceMeta { id: "sA".into(), name: "A".into(), kind: "self".into(), in_auto: true, ..Default::default() });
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
    ctl.import("trojan://dummy@198.51.100.9:443#A
trojan://dummy@198.51.100.10:443#B
trojan://dummy@198.51.100.9:8443#C", false, None).unwrap();
    ctl.set_settings(&json!({"routing": {"cnDirect": true, "rules": [], "groups": [
        {"id": "ai", "name": "AI 出口", "type": "fallback", "members": ["A", "B"], "manualMember": null}
    ]}})).unwrap();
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
        g.group_pending.insert("ai".into(), PendingGroupSwitch {
            from: "A".into(), to: "B".into(), from_ip: Some("203.0.113.1".into()), to_ip: Some("203.0.113.2".into()),
        });
    }
    let st = ctl.state();
    assert_eq!(st.group_status[0].state, "pending");
    assert_eq!(st.group_status[0].pending_to.as_deref(), Some("B"));
    let reject_switch = NodeTestApi::new(|_| (503, "{}".into()));
    reject_switch.attach(&ctl);
    assert_eq!(ctl.select_group_member("ai", "B").unwrap_err().code, "SWITCH_FAILED");
    assert!(ctl.lock().settings.routing.groups[0].manual_member.is_none());
    assert_eq!(ctl.resume_group_auto("ai").unwrap_err().code, "SWITCH_FAILED");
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
fn health_checks_auto_before_first_poll_and_distinguishes_sing_box_delay_errors() {
    let d = tmp("health-auto");
    let (ctl, _, _) = mk(&d);
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.7"}"#.into())
        } else if request.contains("gstatic") {
            (503, r#"{"message":"An error occurred in the delay test"}"#.into())
        } else if request.contains("cloudflare") {
            (504, r#"{"message":"timeout"}"#.into())
        } else {
            (200, r#"{"delay":82}"#.into())
        }
    });
    api.attach(&ctl);
    let health = ctl.probe_health().unwrap();
    assert_eq!(health.targets.iter().map(|t| t.ms).collect::<Vec<_>>(), [None, None, Some(82)]);
    assert_eq!(api.requests.lock().unwrap().iter().filter(|r| r.starts_with("GET /proxies/proxy/delay?")).count(), 3);

    let unavailable = NodeTestApi::new(|_| (503, r#"{"message":"unavailable"}"#.into()));
    unavailable.attach(&ctl);
    assert_eq!(ctl.probe_health().unwrap_err().code, "PROBE_FAILED");
}

#[test]
fn chained_health_and_monitor_probe_the_applied_exit_even_with_fresh_entry_history() {
    let d = tmp("health-chained");
    let (mut ctl, sink, _) = mk(&d);
    let service = Arc::new(RunningSvc::new(&d));
    *service.status.lock().unwrap() = CoreStatus {
        wanted: true, running: true, protected: true, pid: Some(1),
        last_error: Some("ISP_AUTH_FAILED".into()), ..Default::default()
    };
    ctl.backend = service;
    ctl.exit_ip_probe = Some(Arc::new(|| Some("203.0.113.2".into())));
    let healthy = Arc::new(AtomicBool::new(false));
    let recovered = healthy.clone();
    let api = NodeTestApi::new(move |req| {
        if req.starts_with("GET /proxies ") {
            (200, r#"{"proxies":{"Entry":{"history":[{"delay":22}]},"isp-exit":{"history":[{"delay":25}]}}}"#.into())
        } else if req.starts_with("GET /proxies/proxy ") {
            (200, r#"{"now":"Entry"}"#.into())
        } else if req.starts_with("GET /version ") {
            (200, r#"{"version":"1.14.7"}"#.into())
        } else if req.starts_with("GET /proxies/isp%2Dexit/delay?") && !recovered.load(Ordering::SeqCst) {
            (503, r#"{"message":"An error occurred in the delay test"}"#.into())
        } else {
            (200, r#"{"delay":22}"#.into())
        }
    });
    api.attach(&ctl);
    let (gen, clash) = {
        let mut g = ctl.lock();
        g.active = Some("Entry".into());
        g.applied_isp = true;
        // The user turned off ISP, but reapply failed and the old core is still running.
        assert!(!g.settings.isp.enabled);
        (g.gen, g.clash.clone().unwrap())
    };
    let health = ctl.probe_health().unwrap();
    assert_eq!(health.line, TAG_ISP);
    assert!(health.targets.iter().all(|t| t.ms.is_none()));
    ctl.refresh_exit_ip(gen, Some("Entry".into()), None);
    assert!(ctl.lock().node_exit_ips.is_empty(), "do not attribute a second hop IP to an entry");
    ctl.spawn_monitor(gen, clash);
    wait_for("first poll", || ctl.lock().delays.contains_key("Entry"));
    assert_eq!(ctl.state().conn, "on");
    wait_for("two failed probes through ISP", || sink.toasts.lock().unwrap().iter()
        .any(|t| t.title == user_error::msg("ISP_AUTH_FAILED")));
    assert_eq!(ctl.state().conn, "down");
    healthy.store(true, Ordering::SeqCst);
    wait_for("ISP and public IP recovered", || ctl.state().conn == "on");
    ctl.disconnect();
}

#[test]
fn a_health_result_cannot_cross_a_selector_change() {
    let d = tmp("health-stale");
    let (ctl, _, _) = mk(&d);
    let other = ctl.clone();
    let api = NodeTestApi::new(move |_| {
        other.lock().active = Some("Two".into());
        (200, r#"{"delay":17}"#.into())
    });
    api.attach(&ctl);
    ctl.lock().active = Some("One".into());
    assert_eq!(ctl.probe_health().unwrap_err().code, "PROBE_FAILED");
    assert_eq!(api.requests.lock().unwrap().len(), 1);
}

#[test]
fn probe_health_measures_three_targets_through_the_active_line() {
    let d = tmp("health-probe");
    let (ctl, _sink, _svc) = mk(&d);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    let api = NodeTestApi::new(|request| {
        if request.starts_with("GET /version ") { (200, r#"{"version":"1.14.4"}"#.into()) } else { (200, r#"{"delay":123}"#.into()) }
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
    ctl.import(YAML, false, None).unwrap();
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

#[test]
fn clipboard_prompt_once_and_take() {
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
    let fixture = include_str!("../../../ofvpn-core/tests/fixtures/all_protocols.txt");
    let pk = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc%3D";
    let cert = "ec20fae9136d58b0f0e6ea1cd979730103a5b42b846b7c30d10ff97c124495d45"[..64].to_string();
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
        ("tun", false, None, Some(json!({"traffic": {"mode": "tun", "proxyPort": 17890}}))),
        ("proxy", false, None, Some(json!({"traffic": {"mode": "proxy", "proxyPort": 17890}}))),
        ("both", false, Some(json!({"cnDirect": true, "rules": rules})), Some(json!({"traffic": {"mode": "both", "proxyPort": 17890}}))),
        ("dns-alt", false, None, Some(json!({"dns": {"remote": "quad9", "cn": "dnspod", "fakeip": false, "hijack": false}}))),
        ("dns-real-ip", false, Some(json!({"cnDirect": true, "rules": rules.clone()})),
            Some(json!({"dns": {"realIpDomains": ["www.baidu.com", "*.Hosts.Example.", "*.corp.example"]}}))),
        ("split-dns-real-ip", false, Some(json!({"cnDirect": true, "rules": rules.clone()})), Some(json!({
            "traffic": {"splitTunnel": {
                "interface": "Enterprise Tunnel", "cidrs": ["10.20.0.0/24"],
                "dnsServer": "10.20.0.53", "dnsSuffixes": ["corp.example", "branch.example"]
            }},
            "dns": {"realIpDomains": ["www.baidu.com", "*.Hosts.Example.", "*.corp.example", "*.branch.example"]}
        }))),
        ("split-tun", false, None, Some(json!({"traffic": {"splitTunnel": {
            "interface": "Corp Tunnel",
            "cidrs": ["10.72.1.10/24"],
            "dnsServer": "10.72.1.53",
            "dnsSuffixes": [".corp.local."]
        }}}))),
        ("doh-hy2", false, None, Some(json!({"dns": {"remote": "https://dns.example/dns-query", "cn": "https://cn.example/dns-query"}}))),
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
                    assert!(o["tls"]["server_name"].as_str().unwrap().parse::<std::net::IpAddr>().is_err(), "SNI stays a name");
                }
            }
            // a name that could not be pinned is left out — never resolved by sing-box itself
            assert!(!nodes.iter().any(|o| o["server"].as_str().unwrap().starts_with("hy")), "unpinned node skipped");
            assert!(!s.contains("dns-bootstrap"), "no bootstrap resolver at all");
        } else {
            assert!(pinned.is_empty(), "default test resolver pins to another IP");
        }
        for o in &nodes {
            assert!(o["server"].as_str().unwrap().parse::<std::net::IpAddr>().is_ok(), "{variant}: every node server is an IP");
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
            assert!(rr.iter().all(|r| r["rule_set"].as_array().is_none_or(|sets| sets.iter().all(|s| s != "geoip-cn"))));
        }
        if routing.is_some() {
            assert!(rr.contains(&json!({ "process_name": ["Game.exe"], "outbound": "direct" })));
            assert!(rr.contains(&json!({ "domain": ["www.baidu.com"], "outbound": final_out })));
            assert!(rr.contains(&json!({ "process_path": ["C:\\Program Files\\Tool\\tool.exe"], "outbound": final_out })));
            assert!(!s.contains("disabled.example"));
        }
        let types: Vec<&str> = cfg["inbounds"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap()).collect();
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
            assert_eq!(dns_rules[3], json!({
                "type":"logical", "mode":"and", "action":"route", "server":"dns-remote",
                "rules":[{"domain":["www.baidu.com"]},{
                    "domain":["www.baidu.com"], "domain_suffix":[".corp.example", ".hosts.example"], "query_type":["A","AAAA"]
                }]
            }));
            assert_eq!(dns_rules[4]["server"], "dns-fakeip");
            assert!(dns_rules.iter().any(|r| r["domain_keyword"] == json!(["adserver"]) && r["rcode"] == "NXDOMAIN"));
            let fallback = &dns_rules[dns_rules.len() - 2];
            assert_eq!(fallback["server"], "dns-remote");
            assert_eq!(fallback["domain_suffix"], json!([".corp.example", ".hosts.example"]));
            assert_eq!(dns_rules.last().unwrap()["server"], "dns-fakeip");
            assert_eq!(cfg["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == "dns-remote").unwrap()["detour"], "proxy");
        }
        if variant == "split-dns-real-ip" {
            let dns = &cfg["dns"];
            let dns_rules = dns["rules"].as_array().unwrap();
            let namespace = json!({"domain_suffix": ["corp.example", "branch.example"]});
            assert_eq!(dns_rules[0]["query_type"], json!(["PTR"]));
            assert_eq!(dns_rules[1], json!({
                "type":"logical","mode":"and",
                "rules":[namespace, {"domain_suffix":["corp.example"]}],
                "action":"route","server":"dns-local-split",
            }));
            assert_eq!(dns_rules[3], json!({
                "type":"logical","mode":"and",
                "rules":[namespace, {"domain_keyword":["adserver"]}],
                "action":"predefined","rcode":"NXDOMAIN",
            }));
            assert_eq!(dns_rules[4], json!({"domain_suffix":["corp.example","branch.example"],"action":"route","server":"dns-local-split"}));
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
    let svc = Arc::new(StatusSvc(Mutex::new(Some(CoreStatus { wanted: true, protected: true, running: true, ..Default::default() }))));
    let ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install").join("ofvpn.exe") },
        Secrets { small: Box::new(FileStore::new(d.join("small.json"))), big: Box::new(FileStore::new(d.join("big.json"))) },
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

#[test]
fn import_queries_new_hosts_without_requerying_fresh_foreign_pins() {
    let d = tmp("incremental-pin-import");
    let (mut ctl, _, _) = mk(&d);
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let observed = Arc::clone(&calls);
    ctl.set_pin_resolver(Arc::new(move |h: &str| {
        observed.lock().unwrap().push(h.into());
        Some("198.51.100.50".parse().unwrap())
    }));
    ctl.import("trojan://dummy@one.example.invalid:443#One", false, Some("one".into())).unwrap();
    ctl.import("trojan://dummy@two.example.invalid:443#Two", false, Some("two".into())).unwrap();
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &["one.example.invalid", "two.example.invalid"],
    );
    let pins = nodepin::usable(&ctl.lock().pins);
    assert!(pins.contains_key("one.example.invalid") && pins.contains_key("two.example.invalid"));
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
        status: Mutex::new(CoreStatus::default()),
        install: Mutex::new(Ok(())),
        installs: AtomicUsize::new(0),
    });
    let mut ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install").join("ofvpn.exe") },
        Secrets { small: Box::new(FileStore::new(d.join("small.json"))), big: Box::new(FileStore::new(d.join("big.json"))) },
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
        ctl.state().conn == "off" && ctl.state().dns_fallback_offer.is_none()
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
    status: Mutex<CoreStatus>,
    install: Mutex<Result<(), String>>,
    installs: AtomicUsize,
}
impl RunningSvc {
    fn new(dir: &std::path::Path) -> Self {
        Self {
            rules: dir.join("install/rules"),
            started: Mutex::default(),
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
            Request::Start { config, allow_lan } => {
                ofvpn_service::supervisor::validate_config(config, &self.rules, *allow_lan)?;
                self.started.lock().unwrap().push(config.clone());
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
        fn is_ready(&self, clash: &ClashClient) -> bool { self.service.is_ready(clash) }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> { Ok(false) }
        fn install(&self) -> Result<(), String> { Ok(()) }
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
            ip: "104.16.0.8".into(), ms: 20.0, mbps: None,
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
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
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
        fn is_ready(&self, clash: &ClashClient) -> bool { self.service.is_ready(clash) }
        fn select_primary_if_needed(&self, clash: &ClashClient, target: &str) -> Result<bool, String> {
            self.service.select_primary_if_needed(clash, target)
        }
        fn install(&self) -> Result<(), String> { self.service.install() }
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
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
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
        status: Mutex::new(CoreStatus::default()),
        install: Mutex::new(Ok(())),
        installs: AtomicUsize::new(0),
    });
    let mut ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install").join("ofvpn.exe") },
        Secrets { small: Box::new(FileStore::new(d.join("small.json"))), big: Box::new(FileStore::new(d.join("big.json"))) },
        svc.clone(),
        sink.clone(),
    );
    let users = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
    let sys = Arc::new(MemoryBackend(Mutex::new(users.clone())));
    ctl.set_sysproxy(SysProxy::new(Box::new(sys.clone()), d.join("cfg").join("sysproxy-backup.json")));
    ctl.import(YAML, false, None).unwrap();
    let inbounds = |c: &Value| c["inbounds"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap().to_string()).collect::<Vec<_>>();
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
    assert_eq!(t.iter().rev().find(|t| t.tone == "bad").unwrap().title, ofvpn_core::user_error::msg("PROXY_PORT_IN_USE"));
    assert_eq!(sys.read().unwrap(), users);
    drop(hold);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn dns_policy_reaches_the_config() {
    let d = tmp("dnspolicy");
    let (ctl, _, svc) = mk(&d);
    ctl.import(YAML, false, None).unwrap();
    ctl.set_settings(&json!({"dns": {"remote": "quad9", "cn": "dnspod", "fakeip": false, "hijack": false}})).unwrap();
    ctl.connect();
    wait_for("started", || !svc.started.lock().unwrap().is_empty());
    let c = svc.started.lock().unwrap()[0].clone();
    let server = |tag: &str| c["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == tag).cloned();
    assert_eq!(server("dns-remote").unwrap()["server"], "9.9.9.9");
    assert_eq!(server("dns-cn").unwrap()["server"], "1.12.12.12");
    assert!(server("dns-fakeip").is_none());
    assert_eq!(c["route"]["rules"][1], json!({"protocol": "dns", "outbound": "proxy"}), "hijack off: into the tunnel, never direct");
    assert!(ofvpn_core::killswitch::audit(&c).is_empty());
    // leaking / free-form choices can't even be saved
    assert!(ctl.set_settings(&json!({"dns": {"remote": "alidns", "cn": "alidns", "fakeip": true, "hijack": true}})).is_err());
    assert!(ctl.set_settings(&json!({"dns": {"remote": "8.8.4.4", "cn": "alidns", "fakeip": true, "hijack": true}})).is_err());
}

#[test]
fn repair_service_reports_uac_denied_and_failure() {
    let d = tmp("repair");
    let sink = Arc::new(Sink::default());
    let svc = Arc::new(RunningSvc {
        rules: d.join("install").join("rules"),
        started: Mutex::new(vec![]),
        status: Mutex::new(CoreStatus::default()),
        install: Mutex::new(Err("需要管理员授权才能安装或修复 ofVPN 核心服务（UAC 被拒绝）".into())),
        installs: AtomicUsize::new(0),
    });
    let ctl = Ctl::new(
        Paths { config_dir: d.join("cfg"), install_dir: d.join("install"), app_exe: d.join("install").join("ofvpn.exe") },
        Secrets { small: Box::new(FileStore::new(d.join("small.json"))), big: Box::new(FileStore::new(d.join("big.json"))) },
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
        kind: ofvpn_core::NodeKind::Shadowsocks { method: "aes-128-gcm".into(), password: "x".into(), plugin: None },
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
    let rows = { let g = ctl.lock(); Ctl::cf_rows(&g, &Ctl::all_nodes(&g)) };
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
    let rows = { let g = ctl.lock(); Ctl::cf_rows(&g, &Ctl::all_nodes(&g)) };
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
        g.settings.upsert_source(SourceMeta { id: OWN.into(), name: "我的订阅".into(), origin: "url".into(), ..Default::default() });
        g.settings.upsert_source(SourceMeta { id: "t1".into(), name: "朋友的".into(), origin: "inline".into(), ..Default::default() });
        g.settings.traffic = TrafficSettings { mode: Mode::Proxy, proxy_port: 20808, ..TrafficSettings::default() };
    }
    ctl.save_profile("家里", None).unwrap();

    // without secrets: no token may appear in the file
    let plain = ctl.export_backup(false).unwrap();
    assert!(!plain.with_secrets);
    assert_eq!((plain.sources, plain.profiles), (2, 1));
    let text = std::fs::read_to_string(&plain.path).unwrap();
    assert!(!text.contains("SECRETTOKEN"), "a secret-less backup must not carry the token");
    assert!(plain.path.contains("backups"));

    // with secrets: the URL and the pasted list are both in there
    let full = ctl.export_backup(true).unwrap();
    assert!(full.with_secrets);
    let text = std::fs::read_to_string(&full.path).unwrap();
    assert!(text.contains("SECRETTOKEN") && text.contains("trojan://fakepw@t.example.com"));

    // restore into a fresh install
    let d2 = tmp("backup-restore");
    let (ctl2, _, _) = mk(&d2);
    let r = ctl2.import_backup(&text).unwrap();
    assert_eq!((r.sources, r.profiles, r.restored_secrets, r.missing_urls), (2, 1, 2, 0));
    let st = ctl2.state();
    assert_eq!(st.settings["traffic"]["proxyPort"], 20808, "settings travel");
    assert_eq!(st.profiles[0].name, "家里");
    assert!(st.sources.iter().all(|s| s.enabled), "both sources are usable again");
    assert!(st.nodes.iter().any(|n| n.name.contains("东京")), "the inline list is re-parsed without a refresh");
    ctl2.import_backup(&std::fs::read_to_string(&plain.path).unwrap()).unwrap();
    assert!(ctl2.secrets.small.get(&key_url(OWN)).unwrap().is_none(), "old URLs must not survive a secret-less restore");
    assert!(ctl2.secrets.big.get(&key_body("t1")).unwrap().is_none(), "old inline credentials must not survive");

    // the secret-less file restores the shape, disables what has no link, and says so
    let d3 = tmp("backup-nosecrets");
    let (ctl3, _, _) = mk(&d3);
    let r = ctl3.import_backup(&std::fs::read_to_string(&plain.path).unwrap()).unwrap();
    assert_eq!(r.missing_urls, 2);
    let st = ctl3.state();
    assert!(st.sources.iter().all(|s| !s.enabled));
    assert!(st.sources.iter().all(|s| s.last_error.as_deref().is_some_and(|e| e.contains("重新填写"))));

    // a file that is not ours is refused with a sentence, not a serde message
    assert_eq!(ctl3.import_backup("{}").unwrap_err().msg, "不是 ofVPN 的备份文件");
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

    assert!(ctl.offer_link("clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%3Ftoken%3DSECRET&name=%E5%AE%B6%E9%87%8C"));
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
        g.settings.upsert_source(SourceMeta { id: "t1".into(), name: "朋友的".into(), origin: "inline".into(), in_auto: true, ..Default::default() });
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
    assert_eq!(ctl.set_source("u1", &json!({ "url": "http://sub.example/api" })).unwrap_err().code, "SUB_URL_NOT_HTTPS");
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
fn self_hosted_source_edits_preserve_own_identity_and_clear_all() {
    let d = tmp("multi-own-edit");
    let (ctl, _, _) = mk(&d);
    let node_a = "vless://11111111-1111-1111-1111-111111111111@v1.example:443?security=tls&type=ws#SelfA";
    let node_b = "vless://22222222-2222-2222-2222-222222222222@v2.example:443?security=tls&type=ws#SelfB";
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
    let link = "vless://11111111-1111-1111-1111-111111111111@cf.example:443?security=tls&type=ws&sni=cf.example#CFLine";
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
    assert_eq!((copy.optimized_base.as_deref(), copy.optimized_index, copy.optimized_ip.as_deref()),
        (Some("CFLine"), Some(1), Some("104.16.1.1")));
    assert_eq!(copy.source_id, base.source_id);
    assert_eq!(copy.ms, Some(55));
    {
        let mut g = ctl.lock();
        g.settings.isp = IspSettings {
            enabled: true, exit_kind: "node".into(), exit_node: Some("CFLine-优选2".into()),
            scope: "all".into(), ..Default::default()
        };
        assert_eq!(Ctl::selection_target(&g, Some("CFLine")).unwrap(), "CFLine");
        assert_eq!(Ctl::selection_target(&g, Some("CFLine-优选2")).unwrap_err().code, "ISP_ENTRY_EXCLUDED");
    }
    ctl.disconnect();
    assert!(ctl.lock().node_delays.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn spawn_monitor_zero_delay_and_two_failures_threshold() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let fail_probe = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::new(AtomicBool::new(false));
    let fail_flag = fail_probe.clone();
    let stop_flag = stop_srv.clone();
    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, body) = if first_line.contains("/version") {
                        ("200 OK", r#"{"version":"1.14.4"}"#.to_string())
                    } else if first_line.contains("/delay") {
                        if fail_flag.load(Ordering::Relaxed) {
                            ("504 Gateway Timeout", r#"{"message":"timeout"}"#.to_string())
                        } else {
                            ("200 OK", r#"{"delay":42}"#.to_string())
                        }
                    } else if first_line.contains("/proxies/proxy") {
                        ("200 OK", r#"{"name":"proxy","now":"LineA"}"#.to_string())
                    } else if first_line.contains("/proxies") {
                        // LineA 历史 delay 为 0（尚未通过 urltest 测过）
                        ("200 OK", r#"{"proxies":{"LineA":{"name":"LineA","history":[{"delay":0}]}}}"#.to_string())
                    } else {
                        ("200 OK", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    let d = tmp("monitor-zero-delay");
    let (ctl, _, _) = mk(&d);
    let clash = Arc::new(ClashClient::new(&addr.to_string(), Secret::new("s")).unwrap());
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.gen = 1;
        g.active = Some("LineA".into());
        g.clash = Some(clash.clone());
    }
    ctl.spawn_monitor(1, clash);
    std::thread::sleep(Duration::from_millis(3400));
    assert_eq!(ctl.state().conn, "on", "历史延迟为 0 但实时探活正常时不应误判为 down");

    fail_probe.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(3200));
    assert_eq!(ctl.state().conn, "on", "单次探活超时应防抖，不立刻置为 down");

    std::thread::sleep(Duration::from_millis(3200));
    assert_eq!(ctl.state().conn, "down", "连续 2 次探活失败后应置为 down");

    ctl.lock().gen = 2;
    stop_srv.store(true, Ordering::Relaxed);
    let _ = srv.join();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn offline_test_never_populates_delays_and_cf_rows_ignores_stale_delays() {
    let d = tmp("offline-no-leak");
    let (ctl, _, _) = mk(&d);
    let link = "vless://11111111-1111-1111-1111-111111111111@198.51.100.88:443?security=tls&type=ws&sni=cf.example#CFDirect";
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
        "vless://11111111-1111-1111-1111-111111111111@cf.example:8443?security=tls&type=ws#Sample",
        false,
        None,
    ).unwrap();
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
        "vless://11111111-1111-1111-1111-111111111111@cf.example:8443?security=tls&type=ws#Sample",
        false,
        None,
    ).unwrap();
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
        "vless://11111111-1111-1111-1111-111111111111@cf.example:8443?security=tls&type=ws#Sample",
        false,
        None,
    ).unwrap();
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
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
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
    let sample = "fetch https://user:pw@sub.example.com/s/secret_tok?k=1 failed \
                  vless://11111111-2222-3333-4444-555555555555@example.com:443#N \
                  Bearer mySecretBearer99 uuid=11111111-2222-3333-4444-555555555555 \
                  upload_key=0123456789abcdef0123456789abcdef \
                  {\"password\": \"hunter2\", \"empty\": {\"password\": \"\"}} \
                  password = foo_bar password is baz123 token: \"tok_abc\" \
                  upload_key = secret001 tokenizer=keepme author: alice";
    let r = redact_diagnostic_text(sample);
    assert!(!r.contains("secret_tok"), "{r}");
    assert!(!r.contains("11111111-2222-3333-4444-555555555555"), "{r}");
    assert!(!r.contains("mySecretBearer99"), "{r}");
    assert!(!r.contains("0123456789abcdef0123456789abcdef"), "{r}");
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
            g.applied = Some(TrafficSettings {
                mode: Mode::Proxy,
                proxy_port: dead_proxy_port,
                ..TrafficSettings::default()
            });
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

        let edit_err = ctl.set_source(&sid, &json!({ "url": format!("https://127.0.0.1:{direct_port}/new") })).unwrap_err();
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
        }
        g.conn = "on".into();
        g.applied = Some(TrafficSettings {
            mode: Mode::Proxy,
            proxy_port: 17890,
            ..TrafficSettings::default()
        });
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
        g.applied = Some(TrafficSettings {
            mode: Mode::Both,
            proxy_port: 17890,
            ..TrafficSettings::default()
        });
        if let Some(m) = g.settings.source_mut(&sid) {
            m.last_error = None;
        }
    }
    sink.toasts.lock().unwrap().clear();
    calls.lock().unwrap().clear();
    *mode_flag.lock().unwrap() = "proxy_fail".into();
    ctl.refresh_background();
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
    wait_for("tun conflict returns conn to off", || ctl.state().conn == "off");
    assert_eq!(svc.started.lock().unwrap().len(), 0);
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("CONFLICT_TUN_ADAPTER")),
        "{:?}",
        *sink.toasts.lock().unwrap()
    );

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
    wait_for("external proxy conflict returns conn to off", || ctl.state().conn == "off");
    assert_eq!(svc.started.lock().unwrap().len(), 0);
    assert!(
        sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("CONFLICT_EXTERNAL_PROXY")),
        "{:?}",
        *sink.toasts.lock().unwrap()
    );

    // 3. 切为系统代理模式（Mode::Proxy）时不受纯 TUN 的外部代理预检拦截，可正常推进到服务校验
    ctl.set_settings(&json!({ "traffic": { "mode": "proxy", "proxyPort": 17890 } })).unwrap();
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
    assert_eq!(ctl.select_group_member("ai", "X").unwrap_err().code, "NODE_UNAVAILABLE");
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
        g.group_pending.insert(
            "ai".into(),
            PendingGroupSwitch { from: "A".into(), to: "B".into(), from_ip: None, to_ip: None },
        );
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
        g.group_pending.insert(
            "ai".into(),
            PendingGroupSwitch { from: "A".into(), to: "B".into(), from_ip: None, to_ip: None },
        );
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
        g.group_pending.insert(
            "ai".into(),
            PendingGroupSwitch { from: "B".into(), to: "A".into(), from_ip: None, to_ip: None },
        );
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
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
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
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::{Read as _, Write as _};

    let payload = b"MZ-fake-ofvpn-setup-0.4.99-binary-content".to_vec();
    let sha256 = hex::encode(Sha256::digest(&payload));
    let sk = SigningKey::from_bytes(&[17u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let canonical = crate::updater::canonical_payload("9.9.9", &sha256, payload.len() as u64);
    let sig_hex = hex::encode(sk.sign(canonical.as_bytes()).to_bytes());

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let manifest_json = serde_json::to_vec(&crate::updater::UpdateManifest {
        version: "9.9.9".into(),
        pub_date: "2026-12-04T08:00:00Z".into(),
        notes: "- 修复稳定性问题".into(),
        url: format!("http://{addr}/ofVPN_9.9.9_x64-setup.exe"),
        mirrors: Vec::new(),
        sha256: sha256.clone(),
        size: payload.len() as u64,
        signature: sig_hex,
    })
    .unwrap();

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
            } else if line.starts_with("GET /ofVPN_9.9.9_x64-setup.exe ") {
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
        pub_hex,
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
    wait_for("background update download completes and verifies", || {
        ctl.state().update.status == "ready"
    });
    let ready_st = ctl.state().update;
    assert!(ready_st.has_badge);
    let installer_path = PathBuf::from(ready_st.downloaded_path.as_ref().unwrap());
    assert!(installer_path.is_file());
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
                Request::Stop => Ok(Response::Status(CoreStatus { running: true, wanted: true, protected: true, ..CoreStatus::default() })),
                _ => Ok(Response::Status(CoreStatus::default())),
            }
        }
        fn install(&self) -> Result<(), String> { Ok(()) }
    }
    let d2 = tmp("update-disconnect-fail");
    let sink2 = Arc::new(Sink::default());
    let mut ctl2 = Ctl::new(
        Paths { config_dir: d2.join("cfg"), install_dir: d2.join("install"), app_exe: d2.join("install/ofVPN.exe") },
        Secrets { small: Box::new(FileStore::new(d2.join("small.json"))), big: Box::new(FileStore::new(d2.join("big.json"))) },
        Arc::new(StubbornSvc),
        sink2,
    );
    let sk2 = SigningKey::from_bytes(&[17u8; 32]);
    let pub_hex2 = hex::encode(sk2.verifying_key().to_bytes());
    ctl2.set_update_config(vec![format!("http://{addr}/latest.json")], pub_hex2, true);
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
    for secret_piece in ["secret-user", "secret-pass", "sub.example.com", "sub_token_999", "SecretNode-123", "203.0.113.88", "super_secret_pw"] {
        assert!(!url.contains(secret_piece), "issue URL leaked secret piece {secret_piece}: {url}");
    }

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn isp_password_read_failure_never_becomes_anonymous_authentication() {
    struct BrokenPasswordStore(FileStore);
    impl SecretStore for BrokenPasswordStore {
        fn get(&self, key: &str) -> ofvpn_core::error::Result<Option<Secret>> {
            if key == keys::ISP_PASSWORD {
                return Err(ofvpn_core::error::Error::Secret("private credential details".into()));
            }
            self.0.get(key)
        }
        fn set(&self, key: &str, value: &Secret) -> ofvpn_core::error::Result<()> { self.0.set(key, value) }
        fn delete(&self, key: &str) -> ofvpn_core::error::Result<()> { self.0.delete(key) }
    }
    let d = tmp("isp-password-read");
    let (mut ctl, _, _) = mk(&d);
    Arc::get_mut(&mut ctl.secrets).unwrap().small = Box::new(BrokenPasswordStore(FileStore::new(d.join("small.json"))));
    ctl.import("trojan://pw@198.51.100.1:443#One\ntrojan://pw@198.51.100.2:443#Two", false, None).unwrap();
    ctl.save_isp(IspSettings {
        enabled: true, scope: "all".into(), server: "203.0.113.3".into(), username: "example".into(),
        ..Default::default()
    }, None).unwrap();
    let error = ctl.build_config("127.0.0.1:19091").err().unwrap();
    assert_eq!(error, user_error::msg("ISP_PASSWORD_READ_FAILED"));
    assert_eq!(user_error::classify_core(&error).code, "ISP_PASSWORD_READ_FAILED");
    ctl.save_isp(IspSettings {
        enabled: true, scope: "all".into(), exit_kind: "node".into(), exit_node: Some("Two".into()),
        ..Default::default()
    }, None).unwrap();
    assert!(ctl.build_config("127.0.0.1:19091").unwrap().isp_enabled);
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
    let proxy_members: Vec<&str> = proxy_ob["outbounds"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(proxy_members.contains(&"SubA-Entry"));
    assert!(!proxy_members.contains(&"SubB-Exit"), "出口节点绝不进入前置入口防环路");

    let _ = std::fs::remove_dir_all(&d);
}

// The fake clock does not sleep or probe an interface. The backend rejects any accidental
// install/repair or other unsolicited operation instead of touching the host.
struct BootSvc {
    service: Arc<FakeSvc>,
    online: AtomicBool,
    polls: AtomicUsize,
    replies: Mutex<VecDeque<Result<Response, String>>>,
}

impl CoreBackend for BootSvc {
    fn call(&self, req: &Request) -> Result<Response, String> {
        match req {
            Request::Status => {
                self.polls.fetch_add(1, Ordering::SeqCst);
                self.replies.lock().unwrap().pop_front().unwrap_or_else(|| Err("starting".into()))
            }
            Request::Start { .. } | Request::Stop => self.service.call(req),
            _ => panic!("unexpected startup request"),
        }
    }
    fn startup_route_ready(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }
    fn install(&self) -> Result<(), String> {
        panic!("startup should never prompt for repair")
    }
}

fn boot_case(name: &str) -> (Ctl, Arc<Sink>, Arc<BootSvc>, startup::Plan) {
    let (mut ctl, sink, service) = mk(&tmp(name));
    ctl.import(
        "trojan://pw@198.51.100.31:443#Manual\ntrojan://pw@198.51.100.32:443#Last",
        false,
        Some("订阅".into()),
    ).unwrap();
    let backend = Arc::new(BootSvc {
        service,
        online: AtomicBool::new(true),
        polls: AtomicUsize::new(0),
        replies: Mutex::new(VecDeque::new()),
    });
    ctl.backend = backend.clone();
    let plan = {
        let mut g = ctl.lock();
        g.settings.autostart = true;
        g.settings.auto_connect_on_start = true;
        g.settings.selected = Some("Manual".into());
        g.settings.last_connected_line = Some("Last".into());
        startup::Plan::capture(&g).unwrap().unwrap()
    };
    (ctl, sink, backend, plan)
}

#[test]
fn autostart_waits_for_route_and_authenticated_idle_service_before_a_single_attempt() {
    let (ctl, sink, backend, plan) = boot_case("boot-readiness");
    backend.online.store(false, Ordering::SeqCst);
    backend.replies.lock().unwrap().extend([
        Err("not yet".into()), Ok(Response::Status(CoreStatus::default())), Ok(Response::Status(CoreStatus::default())),
    ]);
    let now = std::cell::Cell::new(Instant::now());
    let start = now.get();
    assert!(plan.wait(&ctl, || now.get(), |step| {
        assert!(backend.service.started.lock().unwrap().is_empty());
        assert_eq!(ctl.lock().settings.selected.as_deref(), Some("Manual"));
        now.set(now.get() + step);
        backend.online.store(true, Ordering::SeqCst);
    }).unwrap());
    assert_eq!(now.get() - start, Duration::from_secs(1));
    assert_eq!(backend.polls.load(Ordering::SeqCst), 2);
    ctl.connect_inner(Some(plan));
    wait_for("startup failure feedback", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "开机自动连接失败"));
    assert_eq!(backend.polls.load(Ordering::SeqCst), 3);
    let started = backend.service.started.lock().unwrap();
    assert_eq!(started.len(), 1);
    let primary = started[0]["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "proxy").unwrap();
    assert_eq!(primary["default"], "Last");
    assert_eq!(ctl.lock().settings.selected.as_deref(), Some("Manual"));
}

#[test]
fn autostart_deadline_unverified_pipe_and_existing_protection_never_start_or_stop() {
    let (ctl, _, backend, plan) = boot_case("boot-timeout");
    let now = std::cell::Cell::new(Instant::now());
    let start = now.get();
    let advance = |step| now.set(now.get() + step);
    assert_eq!(plan.wait(&ctl, || now.get(), advance), Err(user_error::msg("SERVICE_NOT_RUNNING")));
    assert_eq!(now.get() - start, startup::WINDOW);
    backend.online.store(false, Ordering::SeqCst);
    assert!(plan.wait(&ctl, || now.get(), advance).is_err());
    assert_eq!(now.get() - start, startup::WINDOW * 2);
    backend.online.store(true, Ordering::SeqCst);
    backend.replies.lock().unwrap().push_back(Err(ipc::ERR_UNVERIFIED.into()));
    assert_eq!(plan.wait(&ctl, Instant::now, |_| panic!("must not retry")), Err(user_error::msg("SERVICE_IPC")));
    for st in [
        CoreStatus { wanted: true, ..Default::default() },
        CoreStatus { protected: true, ..Default::default() },
        CoreStatus { running: true, ..Default::default() },
    ] {
        backend.replies.lock().unwrap().push_back(Ok(Response::Status(st)));
        assert_eq!(plan.wait(&ctl, Instant::now, |_| panic!("active session")), Ok(false));
    }
    assert!(backend.service.started.lock().unwrap().is_empty());
    assert_eq!(backend.service.stops.load(Ordering::SeqCst), 0);
}

#[test]
fn autostart_cancelled_by_settings_disconnect_shutdown_or_a_replaced_line() {
    let (ctl, _, backend, plan) = boot_case("boot-cancel");
    backend.online.store(false, Ordering::SeqCst);
    assert_eq!(plan.wait(&ctl, Instant::now, |_| ctl.lock().settings.auto_connect_on_start = false), Ok(false));
    ctl.lock().settings.auto_connect_on_start = true;
    assert_eq!(plan.wait(&ctl, Instant::now, |_| ctl.lock().settings.selected = None), Ok(false));
    ctl.lock().settings.selected = Some("Manual".into());
    assert_eq!(plan.wait(&ctl, Instant::now, |_| ctl.disconnect()), Ok(false));
    assert_eq!(backend.service.stops.load(Ordering::SeqCst), 1, "only explicit disconnect stops");
    assert!(startup::Plan::capture(&ctl.lock()).unwrap().is_none(), "an explicit disconnect rules out login connect");
    ctl.lock().disconnect_requested = false;
    let plan = startup::Plan::capture(&ctl.lock()).unwrap().unwrap();
    assert_eq!(plan.wait(&ctl, Instant::now, |_| ctl.shutdown()), Ok(false));
    let mut g = ctl.lock();
    let plan = startup::Plan::capture(&g).unwrap().unwrap();
    g.parsed.values_mut().flatten().find(|n| n.name == "Last").unwrap().server = "198.51.100.99".into();
    assert!(plan.validate(&g).is_err(), "a same-named replacement is not the original node");
    assert!(backend.service.started.lock().unwrap().is_empty());
    assert_eq!(backend.service.stops.load(Ordering::SeqCst), 1);
}

#[test]
fn autostart_service_change_before_dispatch_cannot_stop_another_session() {
    let (ctl, sink, backend, plan) = boot_case("boot-race");
    backend.replies.lock().unwrap().extend([
        Ok(Response::Status(CoreStatus::default())),
        Ok(Response::Status(CoreStatus { protected: true, ..Default::default() })),
    ]);
    assert!(plan.wait(&ctl, Instant::now, |_| panic!("already ready")).unwrap());
    ctl.connect_inner(Some(plan));
    wait_for("startup stopped before dispatch", || sink.toasts.lock().unwrap().iter().any(|t| t.title == "开机自动连接已跳过"));
    assert_eq!(backend.polls.load(Ordering::SeqCst), 2);
    assert!(backend.service.started.lock().unwrap().is_empty());
    assert_eq!(backend.service.stops.load(Ordering::SeqCst), 0);
    assert_eq!(ctl.lock().settings.selected.as_deref(), Some("Manual"));
}

#[test]
fn autostart_lost_route_before_dispatch_keeps_the_manual_preference() {
    let (ctl, sink, backend, plan) = boot_case("boot-route-race");
    backend.replies.lock().unwrap().extend([
        Ok(Response::Status(CoreStatus::default())), Ok(Response::Status(CoreStatus::default())),
    ]);
    assert!(plan.wait(&ctl, Instant::now, |_| panic!("already ready")).unwrap());
    backend.online.store(false, Ordering::SeqCst);
    ctl.connect_inner(Some(plan));
    wait_for("lost route feedback", || sink.toasts.lock().unwrap().iter()
        .any(|t| t.description.as_deref() == Some(startup::NETWORK_PENDING)));
    assert!(backend.service.started.lock().unwrap().is_empty());
    assert_eq!(backend.service.stops.load(Ordering::SeqCst), 0);
    assert_eq!(ctl.lock().settings.selected.as_deref(), Some("Manual"));
}

#[test]
fn autostart_history_reconnect_obeys_safety_boundaries() {
    let d = tmp("autostart-history");
    let (ctl, _, svc) = mk(&d);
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
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn rejected_live_selection_leaves_the_previous_line_and_can_be_retried() {
    let d = tmp("switch-rejected");
    let (mut ctl, _, _) = mk(&d);
    ctl.exit_ip_probe = Some(Arc::new(|| Some("203.0.113.2".into())));
    ctl.import("trojan://pw@198.51.100.1:443#One\ntrojan://pw@198.51.100.2:443#Two", false, None).unwrap();
    ctl.select_node(Some("One".into())).unwrap();
    let attempts = AtomicUsize::new(0);
    let api = NodeTestApi::new(move |request| {
        if request.starts_with("GET /proxies/proxy ") {
            (200, r#"{"now":"One","all":["auto","One","Two"]}"#.into())
        } else if request.starts_with("PUT /proxies/proxy ") && attempts.fetch_add(1, Ordering::SeqCst) > 0 {
            (204, String::new())
        } else {
            (400, "{}".into())
        }
    });
    api.attach(&ctl);
    ctl.lock().active = Some("One".into());
    assert_eq!(ctl.select_node(Some("Two".into())).unwrap_err().code, "SWITCH_FAILED");
    assert_eq!(ctl.state().selected.as_deref(), Some("One"));
    assert_eq!(ctl.state().active.as_deref(), Some("One"));
    assert_eq!(Settings::load(&d.join("cfg/settings.json")).selected.as_deref(), Some("One"));
    ctl.select_node(Some("Two".into())).unwrap();
    assert_eq!(ctl.state().active.as_deref(), Some("Two"));
    assert_eq!(ctl.state().selected.as_deref(), Some("Two"));
    ctl.disconnect();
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
    assert_ne!(ctl.lock().settings.selected.as_deref(), Some("SubB-Exit"), "被入口范围排除或作为出口的选中项应自动回退");
    assert_eq!(ctl.select_node(Some("SubB-Exit".into())).unwrap_err().code, "ISP_ENTRY_EXCLUDED");
    let exit = ctl.state().nodes.into_iter().find(|n| n.id == "SubB-Exit").unwrap();
    assert!(exit.entry_excluded && !exit.skipped);
    assert_eq!(Ctl::node_test_targets(&ctl.lock()).iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["SubA-Entry"]);
    let built = ctl.build_config("127.0.0.1:19092").unwrap();
    assert_eq!(built.config["route"]["final"], "isp-exit");
    ctl.import("trojan://pw@198.51.100.33:443#Outside", false, Some("订阅 C".into())).unwrap();
    assert_eq!(ctl.select_node(Some("Outside".into())).unwrap_err().code, "ISP_ENTRY_EXCLUDED");
    // An enabled own source outside the entry pool must not disable third-party Auto.
    ctl.secrets.big.set(&key_body(OWN), &Secret::new("trojan://pw@198.51.100.44:443#Own")).unwrap();
    ctl.lock().settings.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
    ctl.load_cached();
    assert_eq!(ctl.select_node(Some("Own".into())).unwrap_err().code, "ISP_ENTRY_EXCLUDED");
    ctl.select_node(Some("SubA-Entry".into())).unwrap();
    ctl.select_node(None).unwrap();
    let mut old = ctl.lock().settings.clone();
    old.selected = Some("Outside".into());
    old.save(&d.join("cfg/settings.json")).unwrap();
    let (restored, _, _) = mk(&d);
    assert_eq!(restored.state().selected, None, "recover a rejected selection saved by an older client");
    let restored_cfg = restored.build_config("127.0.0.1:19092").unwrap().config;
    assert_eq!(restored_cfg["route"]["final"], TAG_ISP);
    let auto = restored_cfg["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == TAG_AUTO).unwrap();
    assert_eq!(auto["outbounds"], json!(["SubA-Entry"]));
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
                Request::Status => Response::Status(CoreStatus {
                    wanted: true,
                    running: true,
                    protected: true,
                    ..Default::default()
                }),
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
    ctl.import(
        "trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Two",
        false,
        None,
    ).unwrap();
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
    ctl.import(
        "trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Two",
        false,
        None,
    ).unwrap();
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
        g.settings.profiles = vec![
            p.clone(),
            Profile { id: "two".into(), name: "Second".into(), selected: Some("Two".into()), ..p },
        ];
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
    ctl.import(
        "trojan://dummy@198.51.100.9:443#One\ntrojan://dummy@198.51.100.10:443#Two",
        false,
        None,
    ).unwrap();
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
        g.settings.profiles = vec![
            p.clone(),
            Profile { id: "two".into(), name: "Second".into(), selected: Some("Two".into()), ..p },
        ];
        g.conn = "on".into();
        g.gen = 1;
    }

    // 1. apply_profile 在等待 connection_ops 期间必须已释放 data_ops
    let conn_guard = ctl.connection_ops.lock().unwrap();
    let ctl_bg = ctl.clone();
    let t1 = std::thread::spawn(move || ctl_bg.apply_profile("two"));
    wait_for("apply_profile persisted new selection", || {
        ctl.lock().settings.selected.as_deref() == Some("Two")
    });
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
    wait_for("forced reload started after bounded probe errors", || {
        !svc.started.lock().unwrap().is_empty()
    });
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
        "vless://11111111-1111-1111-1111-111111111111@cf.example:8443?security=tls&type=ws#Sample",
        false,
        None,
    ).unwrap();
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


#[test]
fn connection_stability_discards_resume_probe_after_disconnect_and_reconnect() {
    use std::sync::mpsc;

    let d = tmp("stale-resume-probe");
    let (mut ctl, _, svc) = mk(&d);
    let (probed, seen) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let resume = Mutex::new(resume);
    ctl.set_ipv6_probe(move || {
        probed.send(()).unwrap();
        resume.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap()
    });
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.gen = 1;
        g.settings.traffic.ipv6 = true;
        g.applied = Some(TrafficSettings { ipv6: false, ..TrafficSettings::default() });
    }
    let event = {
        let ctl = ctl.clone();
        std::thread::spawn(move || ctl.on_network_or_power_resume("sleep"))
    };
    seen.recv_timeout(Duration::from_secs(5)).unwrap();
    ctl.disconnect();
    {
        let mut g = ctl.lock();
        // A later connection has already finished applying its own configuration.
        g.gen += 1;
        g.conn = "on".into();
        g.disconnect_requested = false;
    }
    release.send(true).unwrap();
    event.join().unwrap();
    assert!(!ctl.lock().reapply_worker);
    assert!(svc.started.lock().unwrap().is_empty());
}

#[test]
fn connection_stability_old_resume_timer_cannot_consume_new_window() {
    let d = tmp("stale-resume-timer");
    let (ctl, _, _) = mk(&d);
    let previous_window = Instant::now() - Duration::from_secs(5);
    ctl.lock().last_net_resume = Some(previous_window);
    ctl.disconnect();
    assert!(ctl.lock().last_net_resume.is_none());
    let new_window = Instant::now();
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.disconnect_requested = false;
        g.last_net_resume = Some(new_window);
        g.net_resume_trailing = Some("new network".into());
    }

    ctl.run_trailing_network_resume(previous_window);

    let g = ctl.lock();
    assert_eq!(g.last_net_resume, Some(new_window));
    assert_eq!(g.net_resume_trailing.as_deref(), Some("new network"));
}

#[test]
fn connection_stability_unconfirmed_stop_suppresses_automatic_restart_until_connect() {
    struct StopUnconfirmed(RunningSvc);
    impl CoreBackend for StopUnconfirmed {
        fn call(&self, req: &Request) -> Result<Response, String> {
            if matches!(req, Request::Stop) {
                return Err("temporary service IPC failure".into());
            }
            self.0.call(req)
        }
        fn is_ready(&self, clash: &ClashClient) -> bool { self.0.is_ready(clash) }
        fn select_primary_if_needed(&self, clash: &ClashClient, target: &str) -> Result<bool, String> {
            self.0.select_primary_if_needed(clash, target)
        }
        fn install(&self) -> Result<(), String> { self.0.install() }
    }

    let d = tmp("stop-unconfirmed-no-restart");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(StopUnconfirmed(RunningSvc::new(&d)));
    ctl.backend = svc.clone();
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
    ctl.set_tun_conflict_probe(|| None);
    ctl.set_ipv6_probe(|| true);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.applied = Some(TrafficSettings { ipv6: false, ..TrafficSettings::default() });
    }
    ctl.disconnect();
    assert_eq!(ctl.lock().conn, "down");
    ctl.on_network_or_power_resume("wake");
    ctl.queue_reapply(Reload::WhenIdle);
    assert!(!ctl.lock().reapply_worker);
    assert!(svc.0.started.lock().unwrap().is_empty());

    ctl.connect();
    wait_for("an explicit connect after failed Stop can start again", || ctl.lock().conn == "on");
    assert_eq!(svc.0.started.lock().unwrap().len(), 1);
}

#[test]
fn connection_stability_retries_transient_selector_failure_before_confirming_start() {
    struct TransientSelector {
        service: RunningSvc,
        picks: Mutex<Vec<String>>,
        fail: AtomicBool,
        not_ready_once: AtomicBool,
    }
    impl CoreBackend for TransientSelector {
        fn call(&self, req: &Request) -> Result<Response, String> { self.service.call(req) }
        fn is_ready(&self, clash: &ClashClient) -> bool {
            !self.not_ready_once.swap(false, Ordering::SeqCst) && self.service.is_ready(clash)
        }
        fn select_primary_if_needed(&self, _: &ClashClient, target: &str) -> Result<bool, String> {
            self.picks.lock().unwrap().push(target.into());
            if self.fail.swap(false, Ordering::SeqCst) {
                return Err("http error: clash api unreachable (ConnectionFailed)".into());
            }
            Ok(true)
        }
        fn install(&self) -> Result<(), String> { self.service.install() }
    }

    let d = tmp("transient-selector");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(TransientSelector {
        service: RunningSvc::new(&d),
        picks: Mutex::default(),
        fail: AtomicBool::new(true),
        not_ready_once: AtomicBool::new(false),
    });
    ctl.backend = svc.clone();
    ctl.set_tun_conflict_probe(|| None);
    ctl.set_ipv6_probe(|| true);
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.select_node(Some("One".into())).unwrap();
    ctl.save_profile("One", None).unwrap();
    let profile = ctl.lock().settings.profiles[0].id.clone();
    ctl.connect();
    wait_for("the same listener accepted the second selector call", || ctl.lock().conn == "on");
    assert_eq!(*svc.picks.lock().unwrap(), ["One", "One"]);
    assert_eq!(svc.service.started.lock().unwrap().len(), 1);
    assert_eq!(ctl.lock().settings.last_connected_line.as_deref(), Some("One"));

    svc.service.status.lock().unwrap().protected = true;
    svc.fail.store(true, Ordering::SeqCst);
    svc.not_ready_once.store(true, Ordering::SeqCst);
    ctl.apply_profile(&profile).unwrap();
    assert_eq!(*svc.picks.lock().unwrap(), ["One", "One", "One", "One"]);
    assert_eq!(svc.service.started.lock().unwrap().len(), 1, "the existing core stays up");
    ctl.disconnect();
}

#[test]
fn connection_stability_rejects_ineligible_chained_entry_without_changing_choice() {
    let d = tmp("selector-entry-scope");
    let (mut ctl, _, _) = mk(&d);
    ctl.set_ipv6_probe(|| true);
    ctl.import("trojan://dummy@198.51.100.9:443#Entry", false, Some("Entry subscription".into())).unwrap();
    ctl.import(
        "trojan://dummy@198.51.100.10:443#Exit\ntrojan://dummy@198.51.100.11:443#Excluded",
        false,
        Some("Exit subscription".into()),
    ).unwrap();
    let source = ctl.state().sources.into_iter().find(|m| m.name == "Entry subscription").unwrap();
    ctl.save_isp(IspSettings {
        enabled: true,
        exit_kind: "node".into(),
        exit_node: Some("Exit".into()),
        scope: "sources".into(),
        entry_sources: vec![source.id],
        ..Default::default()
    }, None).unwrap();
    ctl.select_node(Some("Entry".into())).unwrap();

    for line in ["Exit", "Excluded"] {
        let err = ctl.select_node(Some(line.into())).unwrap_err();
        assert_eq!(err.msg, SELECTED_LINE_OUTSIDE_ISP);
        assert_eq!(ctl.lock().settings.selected.as_deref(), Some("Entry"));
    }
    ctl.lock().settings.selected = Some("Exit".into());
    let error = ctl.build_config("127.0.0.1:19092").err().unwrap();
    assert_eq!(error, SELECTED_LINE_OUTSIDE_ISP);
}


#[test]
fn connection_stability_proxy_takeover_finishes_before_stop_restores_user_settings() {
    use crate::sysproxy::{ProxyState, SysProxy, AUTO_DETECT, DIRECT, PROXY};
    use std::sync::mpsc;

    struct BlockFirstTakeover {
        state: Mutex<ProxyState>,
        started: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl crate::sysproxy::ProxyBackend for BlockFirstTakeover {
        fn read(&self) -> Result<ProxyState, String> { Ok(self.state.lock().unwrap().clone()) }
        fn write(&self, state: &ProxyState) -> Result<(), String> {
            if state.flags & PROXY != 0 {
                self.started.send(()).unwrap();
                self.release.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
            }
            *self.state.lock().unwrap() = state.clone();
            Ok(())
        }
    }

    let d = tmp("reassert-proxy-while-stopping");
    let (mut ctl, _, _) = mk(&d);
    let settings = ProxyState { flags: DIRECT | AUTO_DETECT, ..Default::default() };
    let (started, seen) = mpsc::channel();
    let (release, ready) = mpsc::channel();
    let sys = Arc::new(BlockFirstTakeover {
        state: Mutex::new(settings.clone()),
        started,
        release: Mutex::new(ready),
    });
    let path = d.join("proxy-state.json");
    ctl.set_sysproxy(SysProxy::new(Box::new(sys.clone()), path.clone()));
    {
        let mut g = ctl.lock();
        g.conn = "on".into();
        g.applied = Some(TrafficSettings { mode: Mode::Proxy, proxy_port: 17890, ..TrafficSettings::default() });
    }
    let resume_proxy = {
        let ctl = ctl.clone();
        std::thread::spawn(move || ctl.reassert_system_proxy())
    };
    seen.recv_timeout(Duration::from_secs(5)).unwrap();
    let reassert_owns_operation = ctl.connection_ops.try_lock().is_err();
    let disconnect = {
        let ctl = ctl.clone();
        std::thread::spawn(move || ctl.disconnect())
    };
    wait_for("disconnect intent published before proxy IO completes", || ctl.lock().conn == "off");
    release.send(()).unwrap();
    resume_proxy.join().unwrap().unwrap();
    disconnect.join().unwrap();
    assert!(reassert_owns_operation);
    assert_eq!(sys.read().unwrap(), settings);
    assert!(!path.exists());
}

#[test]
fn connection_stability_rejects_permanent_selector_error_before_proxy_takeover() {
    struct RejectSelector {
        service: RunningSvc,
        selections: AtomicUsize,
    }
    impl CoreBackend for RejectSelector {
        fn call(&self, req: &Request) -> Result<Response, String> { self.service.call(req) }
        fn is_ready(&self, clash: &ClashClient) -> bool { self.service.is_ready(clash) }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
            self.selections.fetch_add(1, Ordering::SeqCst);
            Err("http error: clash api HTTP 400".into())
        }
        fn install(&self) -> Result<(), String> { self.service.install() }
    }

    let d = tmp("permanent-selector-error");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(RejectSelector { service: RunningSvc::new(&d), selections: AtomicUsize::new(0) });
    ctl.backend = svc.clone();
    ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.10".into())));
    ctl.set_ipv6_probe(|| false);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.set_settings(&json!({"traffic": {"mode": "proxy"}})).unwrap();
    ctl.select_node(Some("One".into())).unwrap();
    ctl.connect();
    wait_for("permanent error settles the connection attempt", || ctl.lock().conn != "connecting");

    let g = ctl.lock();
    assert_eq!(g.conn, "off");
    assert_eq!(g.settings.selected.as_deref(), Some("One"));
    assert!(g.settings.last_connected_line.is_none());
    assert_eq!(svc.selections.load(Ordering::SeqCst), 1);
    assert_eq!(svc.service.started.lock().unwrap().len(), 1);
    assert!(!svc.service.status.lock().unwrap().running);
    assert!(!ctl.sysproxy.pending());
}

#[test]
fn connection_stability_old_probe_cannot_mark_new_tunnel_unprotected() {
    use std::sync::mpsc;

    struct BlockedStatus {
        checked: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl CoreBackend for BlockedStatus {
        fn call(&self, req: &Request) -> Result<Response, String> {
            match req {
                Request::Ping => Ok(Response::Pong { service_version: "test".into() }),
                Request::Status => {
                    self.checked.send(()).unwrap();
                    self.release.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
                    Err("old connection status unavailable".into())
                }
                _ => Ok(Response::Status(CoreStatus::default())),
            }
        }
        fn install(&self) -> Result<(), String> { Err("no test install".into()) }
    }

    let d = tmp("status-probe-epoch");
    let (mut ctl, sink, _) = mk(&d);
    let (checked, seen) = mpsc::channel();
    let (release, done) = mpsc::channel();
    ctl.backend = Arc::new(BlockedStatus { checked, release: Mutex::new(done) });
    ctl.lock().conn = "on".into();
    let probe = {
        let ctl = ctl.clone();
        std::thread::spawn(move || ctl.probe_service())
    };
    seen.recv_timeout(Duration::from_secs(5)).unwrap();
    ctl.disconnect();
    {
        let mut g = ctl.lock();
        g.gen += 1;
        g.conn = "on".into();
        g.disconnect_requested = false;
    }
    release.send(()).unwrap();
    probe.join().unwrap();
    assert!(!ctl.lock().protection_lost);
    assert!(sink.toasts.lock().unwrap().is_empty());
}


#[test]
fn update_retry_caps_automatic_failures_and_manual_check_bypasses_cooldown() {
    let d = tmp("update-backoff");
    let (ctl, _, _) = mk(&d);
    let start = Instant::now();
    let wall = 1_000_000;
    let old_success = wall - updater::CHECK_INTERVAL_SECS;
    {
        let mut g = ctl.lock();
        g.settings.last_update_check_at = Some(old_success);
        g.update.last_checked_at = Some(old_success);
    }
    let mut hours = 0;
    for delay in [1, 2, 4, 8, 16, 24, 24] {
        let elapsed = Duration::from_secs(hours * 3600);
        let failure = ctl.check_update_with(false, || (wall + elapsed.as_secs(), start + elapsed), || {
            Err("release manifest: HTTP status 404".into())
        }).unwrap();
        assert_eq!(failure.status, "error");
        assert_eq!(failure.last_checked_at, Some(old_success));

        hours += delay;
        let early = Duration::from_secs(hours * 3600 - 1);
        ctl.check_update_with(false, || (wall + early.as_secs(), start + early), || {
            panic!("background must honor the current cooldown")
        }).unwrap();
    }
    let early = Duration::from_secs(hours * 3600 - 1);
    let manual = ctl.check_update_with(true, || (wall + early.as_secs(), start + early), || {
        Err("transport failed".into())
    }).unwrap_err();
    assert_eq!(manual.code, "UPDATE_CHECK_FAILED");
    assert_eq!(ctl.lock().settings.last_update_check_at, Some(old_success));
}

#[test]
fn update_retry_preserves_ready_download_and_success_resets_backoff() {
    let d = tmp("update-backoff-ready");
    let (ctl, _, _) = mk(&d);
    let now = Instant::now();
    let wall = 1_000_000;
    let manifest = updater::UpdateManifest {
        version: "99.0.0".into(), pub_date: String::new(), notes: String::new(),
        url: "https://example.invalid/ofvpn.exe".into(), mirrors: vec![],
        sha256: "0".repeat(64), size: 2048, signature: String::new(),
    };
    {
        let mut g = ctl.lock();
        g.update.status = "downloading".into();
        g.update.latest_version = Some(manifest.version.clone());
        g.update.downloaded_bytes = 1024;
        g.update.total_bytes = manifest.size;
        g.update.has_badge = true;
        g.update_manifest = Some(manifest.clone());
    }
    let state = ctl.check_update_with(false, || (wall, now), || {
        assert_eq!(ctl.lock().update.status, "downloading");
        let mut g = ctl.lock();
        g.update.status = "ready".into();
        g.update.downloaded_bytes = manifest.size;
        g.update.downloaded_path = Some("already-verified.exe".into());
        Err("Ed25519 signature verification failed".into())
    }).unwrap();
    assert_eq!(state.status, "ready");
    assert_eq!(state.error.as_deref(), Some(user_error::msg("UPDATE_SIG_INVALID")));
    assert_eq!(state.downloaded_path.as_deref(), Some("already-verified.exe"));
    assert!(state.has_badge);
    assert_eq!(state.downloaded_bytes, manifest.size);
    assert_eq!(state.last_checked_at, None);
    assert_eq!(ctl.lock().update_manifest.as_ref(), Some(&manifest));

    let current = ctl.lock().update.current_version.clone();
    let state = ctl.check_update_with(true, || (wall, now), || {
        Ok(updater::UpdateManifest { version: current, ..manifest })
    }).unwrap();
    assert_eq!(state.status, "latest");
    assert_eq!(state.last_checked_at, Some(wall));
    assert_eq!(ctl.lock().settings.last_update_check_at, Some(wall));
    assert!(ctl.lock().update_retry.is_none());

    let next = Duration::from_secs(updater::CHECK_INTERVAL_SECS);
    ctl.check_update_with(false, || (wall + next.as_secs() - 1, now + next), || {
        panic!("success still sets the normal daily interval")
    }).unwrap();
    ctl.check_update_with(false, || (wall + next.as_secs(), now + next), || {
        Err("temporary network error".into())
    }).unwrap();
    assert_eq!(ctl.lock().update_retry.as_ref().unwrap().delay, Duration::from_secs(3600));
}

#[test]
fn update_retry_coalesces_concurrent_checks_while_keeping_ready_visible() {
    let d = tmp("update-backoff-overlap");
    let (ctl, _, _) = mk(&d);
    let now = Instant::now();
    ctl.lock().update.status = "ready".into();
    ctl.check_update_with(false, || (1_000_000, now), || {
        let current = ctl.check_update_with(true, || (1_000_000, now), || {
            panic!("a manifest request is already running")
        }).unwrap();
        assert_eq!(current.status, "ready");
        Err("temporary network error".into())
    }).unwrap();
}



#[test]
fn connection_stability_isp_uses_real_base_for_an_own_optimized_node() {
    let d = tmp("chain-own-optimized");
    let (mut ctl, _, _) = mk(&d);
    ctl.set_ipv6_probe(|| false);
    let body = format!(
        "vless://{U}@edge.example.invalid:443?security=tls&type=ws#Already-%E4%BC%98%E9%80%891\n\
         trojan://dummy@192.0.2.12:443#Chain-Exit"
    );
    ctl.secrets.big.set(&key_body(OWN), &Secret::new(body)).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        g.settings.cf_mode = "all".into();
        g.settings.cf_ips = vec![CfIp { ip: "104.16.1.1".into(), ms: 20.0, mbps: None }];
    }
    ctl.load_cached();
    ctl.save_isp(IspSettings {
        enabled: true,
        exit_kind: "node".into(),
        exit_node: Some("Chain-Exit".into()),
        scope: "sources".into(),
        entry_sources: vec![OWN.into()],
        ..Default::default()
    }, None).unwrap();

    let optimized = "Already-优选1-优选1";
    ctl.select_node(Some(optimized.into())).unwrap();
    let built = ctl.build_config("127.0.0.1:19092").unwrap();
    assert_eq!(built.config["outbounds"][built.primary_selector]["default"], optimized);
    assert_eq!(built.config["route"]["final"], "isp-exit");
}

#[test]
fn connection_stability_hy2_unsupported_pin_is_reported_before_dns_without_exposing_names() {
    let d = tmp("hy2-pin-before-dns");
    let (mut ctl, _, _) = mk(&d);
    let queries = Arc::new(Mutex::new(Vec::new()));
    ctl.set_pin_resolver(Arc::new({
        let queries = queries.clone();
        move |host| {
            queries.lock().unwrap().push(host.to_string());
            Some("192.0.2.11".parse().unwrap())
        }
    }));
    ctl.set_ipv6_probe(|| false);
    let pin = "ab".repeat(32);
    ctl.import(
        &format!("hysteria2://dummy@private-hy2.example.invalid:443?pinSHA256={pin}#Private-Line"),
        false,
        None,
    ).unwrap();
    let node = ctl.state().nodes.into_iter().next().unwrap();
    assert!(node.skipped);
    let err = ctl.select_node(Some("Private-Line".into())).unwrap_err();
    assert_eq!(err.code, "HY2_CERT_PIN_UNSUPPORTED");

    ctl.lock().conn = "connecting".into();
    let check = |selected: Option<String>| {
        ctl.lock().settings.selected = selected;
        let error = classify_connection_error(&ctl.start_or_defer_core(0, Reload::Now, None).unwrap_err());
        assert_eq!(error.code, "HY2_CERT_PIN_UNSUPPORTED");
        assert!(!error.detail.contains("Private-Line"));
        assert!(!error.detail.contains("private-hy2"));
    };
    check(None);
    check(Some("Private-Line".into()));
    assert!(queries.lock().unwrap().is_empty());

    {
        let mut g = ctl.lock();
        g.settings.selected = None;
        g.conn = "off".into();
    }
    ctl.import("trojan://dummy@ok.example.invalid:443#Usable-Line", false, None).unwrap();
    assert_eq!(*queries.lock().unwrap(), ["ok.example.invalid"]);
    let built = ctl.build_config("127.0.0.1:19092").unwrap();
    assert!(built.config["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "Usable-Line"));
    assert!(built.warnings.iter().all(|warning| !warning.contains("Private-Line") && !warning.contains("private-hy2")));
}


/// A connected-looking backend whose core reports open connections when told to.
struct BusySvc { svc: RunningSvc, busy: AtomicBool }
impl CoreBackend for BusySvc {
    fn call(&self, req: &Request) -> Result<Response, String> { self.svc.call(req) }
    fn is_ready(&self, clash: &ClashClient) -> bool { self.svc.is_ready(clash) }
    fn has_active_connections(&self, _: &ClashClient) -> Result<bool, String> { Ok(self.busy.load(Ordering::SeqCst)) }
    fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> { Ok(false) }
    fn install(&self) -> Result<(), String> { self.svc.install() }
}
fn pinned_line(name: &str, age: u64, via: nodepin::PinVia) -> (Ctl, Arc<BusySvc>, PathBuf) {
    let d = tmp(name);
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(BusySvc { svc: RunningSvc::new(&d), busy: AtomicBool::new(true) });
    ctl.backend = svc.clone();
    ctl.set_tun_conflict_probe(|| None);
    ctl.set_pin_resolver(Arc::new(|_: &str| Some("198.51.100.1".parse().unwrap())));
    ctl.import("trojan://dummy@vps.example.com:443#One", false, None).unwrap();
    wait_for("import pinned", || !ctl.has_unpinned());
    drop(ctl.repin_ops.lock().unwrap());
    ctl.lock().pins.insert("vps.example.com".into(), nodepin::Pin { ip: "198.51.100.1".parse().unwrap(), at: now_s() - age, via });
    (ctl, svc, d)
}
fn started_servers(svc: &BusySvc) -> Vec<String> {
    svc.svc.started.lock().unwrap().iter().map(|c| {
        c["outbounds"].as_array().unwrap().iter().find(|o| o["type"] == "trojan").unwrap()["server"].as_str().unwrap().to_owned()
    }).collect()
}

#[test]
fn connecting_looks_up_an_old_address_again() {
    let (mut ctl, svc, d) = pinned_line("pin-old", 30 * 86_400, nodepin::PinVia::Foreign);
    ctl.set_pin_resolver(Arc::new(|_: &str| Some("198.51.100.2".parse().unwrap())));
    ctl.connect();
    wait_for("on", || ctl.lock().conn == "on");
    assert_eq!(started_servers(&svc), ["198.51.100.2"]);
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_line_that_went_down_is_looked_up_again_even_if_its_address_is_recent() {
    let (mut ctl, svc, d) = pinned_line("pin-moved", 60, nodepin::PinVia::Foreign);
    let lookups = Arc::new(AtomicUsize::new(0));
    let seen = lookups.clone();
    ctl.set_pin_resolver(Arc::new(move |_: &str| {
        seen.fetch_add(1, Ordering::SeqCst);
        Some("198.51.100.2".parse().unwrap())
    }));
    ctl.connect();
    wait_for("on", || ctl.lock().conn == "on");
    assert_eq!((started_servers(&svc), lookups.load(Ordering::SeqCst)), (vec!["198.51.100.1".to_string()], 0));
    // The core still answers, but every probe of the line fails.
    let api = NodeTestApi::new(|req| {
        if req.contains("/delay?") {
            (504, r#"{"message":"Timeout"}"#.into())
        } else if req.starts_with("GET /proxies/proxy ") {
            (200, r#"{"now":"One"}"#.into())
        } else if req.starts_with("GET /proxies ") {
            (200, r#"{"proxies":{"One":{"history":[]}}}"#.into())
        } else {
            (200, r#"{"version":"sing-box 1.14.10"}"#.into())
        }
    });
    let clash = Arc::new(ClashClient::new(&api.listen, Secret::new("test-secret")).unwrap());
    let gen = { let mut g = ctl.lock(); g.clash = Some(clash.clone()); g.active = Some("One".into()); g.gen };
    ctl.spawn_monitor(gen, clash);
    let deadline = Instant::now() + Duration::from_secs(20);
    while ctl.lock().conn != "down" && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(50)); }
    assert_eq!(ctl.lock().conn, "down");
    ctl.disconnect();
    ctl.connect();
    wait_for("reconnected", || started_servers(&svc).len() == 2 && ctl.lock().conn == "on");
    assert_eq!(started_servers(&svc)[1], "198.51.100.2");
    assert!(ctl.lock().suspect_hosts.is_empty());
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_blocked_lookup_delays_the_connect_only_briefly_and_keeps_the_saved_address() {
    let (mut ctl, svc, d) = pinned_line("pin-blocked", 2 * 86_400, nodepin::PinVia::Foreign);
    ctl.set_pin_resolver(Arc::new(|_: &str| {
        std::thread::sleep(CONNECT_PIN_WAIT + Duration::from_secs(1));
        Some("198.51.100.2".parse().unwrap())
    }));
    let begun = Instant::now();
    ctl.connect();
    let limit = CONNECT_PIN_WAIT + Duration::from_secs(1);
    while ctl.lock().conn != "on" && begun.elapsed() < limit { std::thread::sleep(Duration::from_millis(20)); }
    assert_eq!(ctl.lock().conn, "on");
    assert_eq!(started_servers(&svc), ["198.51.100.1"]);
    // The late answer waits for the open connections instead of cutting them.
    wait_for("late answer deferred", || ctl.lock().pending_reload);
    assert_eq!(started_servers(&svc).len(), 1);
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_changed_address_behind_a_working_line_waits_until_the_core_is_idle() {
    let (mut ctl, svc, d) = pinned_line("pin-rotates", 90_000, nodepin::PinVia::Foreign);
    let svc2 = svc.clone();
    ctl.set_pin_resolver(Arc::new(move |_: &str| {
        // Blocked outside the tunnel; inside it the CDN answers with another address.
        svc2.svc.status.lock().unwrap().running.then(|| "198.51.100.2".parse().unwrap())
    }));
    ctl.connect();
    wait_for("on", || ctl.lock().conn == "on");
    wait_for("tunnel lookup deferred", || ctl.lock().pending_reload);
    assert_eq!(started_servers(&svc), ["198.51.100.1"], "open connections must not be cut");
    let (gen, clash) = { let g = ctl.lock(); (g.gen, g.clash.clone().unwrap()) };
    svc.busy.store(false, Ordering::SeqCst);
    ctl.resume_deferred_reload(gen, &clash);
    wait_for("applied once idle", || started_servers(&svc).len() == 2);
    assert_eq!(started_servers(&svc)[1], "198.51.100.2");
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_domestic_fallback_address_is_still_replaced_at_once() {
    let (mut ctl, svc, d) = pinned_line("pin-domestic", 0, nodepin::PinVia::Domestic);
    ctl.set_pin_resolver(Arc::new(|_: &str| Some("198.51.100.2".parse().unwrap())));
    ctl.connect();
    wait_for("on", || ctl.lock().conn == "on");
    wait_for("replaced", || started_servers(&svc) == ["198.51.100.1", "198.51.100.2"]);
    ctl.disconnect();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_starting_service_is_waited_for_and_only_a_missing_one_is_installed() {
    struct Late { up: Mutex<Option<Instant>>, wait: Duration, svc: RunningSvc }
    impl CoreBackend for Late {
        fn call(&self, req: &Request) -> Result<Response, String> {
            if self.up.lock().unwrap().is_some_and(|at| Instant::now() >= at) { self.svc.call(req) } else { Err("not reachable".into()) }
        }
        fn is_ready(&self, clash: &ClashClient) -> bool { self.svc.is_ready(clash) }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> { Ok(false) }
        fn service_start_wait(&self) -> Duration { self.wait }
        fn install(&self) -> Result<(), String> {
            *self.up.lock().unwrap() = Some(Instant::now());
            self.svc.install()
        }
    }
    for (name, starts, wait, installs) in [
        ("starting", true, Duration::from_secs(15), 0),
        ("missing", false, Duration::ZERO, 1),
        ("stuck", false, Duration::from_millis(600), 1),
    ] {
        let d = tmp(&format!("service-{name}"));
        let (mut ctl, _, _) = mk(&d);
        let up = Mutex::new(starts.then(|| Instant::now() + Duration::from_millis(1500)));
        let svc = Arc::new(Late { up, wait, svc: RunningSvc::new(&d) });
        ctl.backend = svc.clone();
        ctl.set_tun_conflict_probe(|| None);
        ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
        ctl.connect();
        wait_for(name, || ctl.lock().conn == "on");
        assert_eq!(svc.svc.installs.load(Ordering::SeqCst), installs, "{name}");
        ctl.disconnect();
        let _ = std::fs::remove_dir_all(&d);
    }

    // Disconnecting while waiting ends the wait without asking for administrator rights.
    let d = tmp("service-cancel");
    let (mut ctl, _, _) = mk(&d);
    let svc = Arc::new(Late { up: Mutex::new(None), wait: Duration::from_secs(15), svc: RunningSvc::new(&d) });
    ctl.backend = svc.clone();
    ctl.set_tun_conflict_probe(|| None);
    ctl.import("trojan://dummy@198.51.100.9:443#One", false, None).unwrap();
    ctl.connect();
    std::thread::sleep(Duration::from_millis(500));
    let begun = Instant::now();
    ctl.disconnect();
    assert!(begun.elapsed() < Duration::from_secs(3));
    assert_eq!(svc.svc.installs.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&d);
}
