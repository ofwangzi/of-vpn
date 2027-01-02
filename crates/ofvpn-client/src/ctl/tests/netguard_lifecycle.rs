use super::*;
use crate::sysproxy::{MemoryBackend, ProxyBackend, ProxyState, AUTO_DETECT, AUTO_PROXY_URL, DIRECT};
use ofvpn_service::fwplan;
use std::net::TcpListener;

fn setup(label: &str) -> (Ctl, Arc<Sink>, Arc<RunningSvc>, Arc<MemoryBackend>) {
    let dir = tmp(label);
    let (mut ctl, sink, _) = mk(&dir);
    let svc = Arc::new(RunningSvc::new(&dir));
    ctl.backend = svc.clone();
    let proxy = Arc::new(MemoryBackend(Mutex::new(ProxyState { flags: DIRECT, ..Default::default() })));
    ctl.set_sysproxy(SysProxy::new(Box::new(proxy.clone()), dir.join("cfg/sysproxy-backup.json")));
    ctl.import("trojan://placeholder@198.51.100.31:443#Example", false, None).unwrap();
    (ctl, sink, svc, proxy)
}

#[test]
fn pac_blocks_start_and_stops_live_core_in_every_mode() {
    for mode in ["tun", "proxy", "both"] {
        let (ctl, _, svc, proxy) = setup(&format!("netguard-pac-{mode}"));
        ctl.set_settings(&json!({"traffic":{"mode":mode,"proxyPort":free_port()}})).unwrap();
        let pac = ProxyState {
            flags: DIRECT | AUTO_PROXY_URL,
            autoconfig_url: Some("http://example.invalid/test.pac".into()),
            ..Default::default()
        };
        proxy.write(&pac).unwrap();
        ctl.connect();
        wait_for("PAC decision", || ctl.state().conn != "connecting");
        assert_eq!(ctl.state().conn, "off");
        assert!(svc.started.lock().unwrap().is_empty());
        assert_eq!(proxy.read().unwrap(), pac);
        assert_eq!(ctl.state().conflict.unwrap().detail, "PAC");
        proxy.write(&ProxyState { flags: DIRECT, ..Default::default() }).unwrap();
        ctl.connect();
        wait_for("connected", || ctl.state().conn == "on");
        proxy.write(&pac).unwrap();
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.state().conn, "off");
        assert!(!svc.status.lock().unwrap().running);
        assert_eq!(proxy.read().unwrap(), pac);
    }
}

#[test]
fn proxy_appearing_during_build_is_not_overwritten() {
    use crate::sysproxy::PROXY;
    let (mut ctl, _, svc, proxy) = setup("netguard-late-proxy");
    let port = free_port();
    ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":port}})).unwrap();
    let peer = proxy.clone();
    ctl.set_tun_conflict_probe(move || {
        peer.write(&ProxyState { flags: DIRECT | PROXY, server: Some("127.0.0.1:7890".into()), ..Default::default() })
            .unwrap();
        None
    });
    ctl.connect();
    wait_for("conflict", || ctl.state().conn == "off");
    assert!(svc.started.lock().unwrap().is_empty());
    assert_eq!(proxy.read().unwrap().server.as_deref(), Some("127.0.0.1:7890"));
}

enum StartFailure {
    Rejected,
    Ipc,
}

struct FailOnce {
    svc: Arc<RunningSvc>,
    stop: AtomicBool,
    start: Mutex<Option<StartFailure>>,
}

impl FailOnce {
    fn new(svc: &Arc<RunningSvc>, stop: bool) -> Arc<Self> {
        Arc::new(Self { svc: svc.clone(), stop: AtomicBool::new(stop), start: Mutex::new(None) })
    }

    fn reject_next_start(&self) {
        *self.start.lock().unwrap() = Some(StartFailure::Rejected);
    }
}

impl CoreBackend for FailOnce {
    fn is_ready(&self, client: &ClashClient) -> bool {
        self.svc.is_ready(client)
    }
    fn call(&self, req: &Request) -> Result<Response, String> {
        if matches!(req, Request::Stop) && self.stop.swap(false, Ordering::SeqCst) {
            return Err("test IPC outage".into());
        }
        if matches!(req, Request::Start { .. }) {
            match self.start.lock().unwrap().take() {
                Some(StartFailure::Rejected) => {
                    return Ok(Response::Error { message: "test service rejected Start".into() })
                }
                Some(StartFailure::Ipc) => return Err("test IPC outage".into()),
                None => {}
            }
        }
        self.svc.call(req)
    }
    fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn install(&self) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn unconfirmed_stop_is_retried_even_after_conflict_disappears() {
    let (mut ctl, sink, svc, _) = setup("netguard-stop");
    ctl.backend = FailOnce::new(&svc, true);
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    ctl.set_netguard_probe(mihomo_split_routes_snapshot);
    assert!(ctl.check_live_netguard());
    assert!(svc.status.lock().unwrap().running);
    assert_eq!(ctl.state().conn, "down");
    assert!(!sink.toasts.lock().unwrap().iter().any(|t| t.title.contains("已自动断开")));
    ctl.set_netguard_probe(NetworkSnapshot::default);
    ctl.connect();
    assert_eq!(ctl.state().conn, "down");
    assert!(ctl.check_live_netguard());
    assert!(!svc.status.lock().unwrap().running);
    assert_eq!(ctl.state().conn, "off");
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title.contains("已自动断开")));
}

#[test]
fn offline_refresh_cannot_publish_into_a_new_connection() {
    let (mut ctl, _, svc, _) = setup("netguard-offline-refresh");
    let mut background = ctl.clone();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    let blocked = arrived.clone();
    let unblock = release.clone();
    background.set_netguard_probe(move || {
        let empty = NetworkSnapshot::default();
        blocked.wait();
        unblock.wait();
        empty
    });
    let worker = std::thread::spawn(move || background.refresh_netguard());
    arrived.wait();
    ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    assert_eq!(ctl.state().corp_vpns.len(), 1);
    release.wait();
    worker.join().unwrap();
    assert_eq!(ctl.state().corp_vpns.len(), 1);
    ctl.set_netguard_probe(NetworkSnapshot::default);
    assert!(ctl.check_live_netguard());
    wait_for("remove stale exclusions", || svc.started.lock().unwrap().len() == 2 && !ctl.lock().reapply_worker);
    assert!(ctl.state().corp_vpns.is_empty());
    ctl.disconnect();
}

#[test]
fn failed_corporate_reload_retries_unchanged_snapshot_and_delays_success_toast() {
    let (mut ctl, sink, svc, _) = setup("netguard-retry-reload");
    let backend = FailOnce::new(&svc, false);
    ctl.backend = backend.clone();
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    svc.status.lock().unwrap().protected = true;
    backend.reject_next_start();
    ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);
    assert!(ctl.check_live_netguard());
    wait_for("failed first reload", || !ctl.lock().reapply_worker);
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    let title = ctl.state().corp_vpns[0].summary_zh();
    assert!(!sink.toasts.lock().unwrap().iter().any(|t| t.title == title));
    assert!(ctl.check_live_netguard());
    wait_for("retry", || svc.started.lock().unwrap().len() == 2 && !ctl.lock().reapply_worker);
    assert!(sink.toasts.lock().unwrap().iter().any(|t| t.title == title));
    assert!(!ctl.check_live_netguard());
    ctl.disconnect();
}

#[test]
fn failed_probe_refuses_start_but_preserves_last_good_live_routes_and_warns_once() {
    let (mut ctl, sink, svc, _) = setup("netguard-no-data");
    let fail: NetworkProbe = Arc::new(|| Err("GetAdaptersAddresses".into()));
    ctl.netguard_probe = Some(fail.clone());
    ctl.connect();
    wait_for("refused", || ctl.state().conn == "off");
    assert!(svc.started.lock().unwrap().is_empty());
    ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    ctl.netguard_probe = Some(fail);
    ctl.check_live_netguard();
    ctl.check_live_netguard();
    assert_eq!(ctl.state().corp_vpns.len(), 1);
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert_eq!(sink.toasts.lock().unwrap().iter().filter(|t| t.title == "网络检测失败，正在重试").count(), 1);
    ctl.disconnect();
}

#[test]
fn takeover_after_service_start_is_stopped_before_publishing_on() {
    let (mut ctl, _, svc, proxy) = setup("netguard-after-start");
    ctl.set_settings(&json!({"traffic":{"mode":"proxy","proxyPort":free_port()}})).unwrap();
    ctl.backend = FailOnce::new(&svc, true);
    let status = svc.clone();
    let writer = proxy.clone();
    ctl.set_netguard_probe(move || {
        if status.status.lock().unwrap().running {
            writer.write(&ProxyState { flags: AUTO_PROXY_URL, ..Default::default() }).unwrap();
        }
        NetworkSnapshot::default()
    });
    ctl.connect();
    wait_for("unconfirmed stop", || ctl.state().conn == "down");
    assert!(ctl.lock().pending_stop.is_some());
    assert!(svc.status.lock().unwrap().running);
    assert_eq!(proxy.read().unwrap().flags, AUTO_PROXY_URL);
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert!(!svc.status.lock().unwrap().running);
    assert_eq!(proxy.read().unwrap().flags, AUTO_PROXY_URL);
}

#[test]
fn failed_wininet_read_blocks_start_but_cannot_conceal_a_confirmed_tunnel() {
    struct Unavailable;
    impl ProxyBackend for Unavailable {
        fn read(&self) -> Result<ProxyState, String> {
            Err("WinINet unavailable".into())
        }
        fn write(&self, _: &ProxyState) -> Result<(), String> {
            panic!("must not overwrite unknown settings")
        }
    }
    let (mut ctl, sink, svc, _) = setup("netguard-read-error");
    ctl.set_sysproxy(SysProxy::new(Box::new(Unavailable), tmp("netguard-read-backup").join("backup.json")));
    ctl.connect();
    wait_for("unknown WinINet settings blocked", || {
        ctl.state().conn == "off"
            && sink.toasts.lock().unwrap().iter().any(|t| t.title == user_error::msg("NETWORK_CHECK_FAILED"))
    });
    assert!(svc.started.lock().unwrap().is_empty());
    ctl.set_netguard_probe(mihomo_split_routes_snapshot);
    ctl.refresh_netguard();
    assert_eq!(ctl.state().conflict.unwrap().kind, ConflictKind::DefaultRouteTakeover);
}

#[test]
fn conflicting_reapply_stops_even_without_ai_guard() {
    let (mut ctl, _, svc, _) = setup("netguard-reload-conflict");
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    svc.status.lock().unwrap().protected = true;
    ctl.set_netguard_probe(mihomo_split_routes_snapshot);
    ctl.reapply();
    wait_for("conflict stops existing core", || !ctl.lock().reapply_worker);
    assert_eq!(ctl.state().conn, "off");
    assert!(!svc.status.lock().unwrap().running);
}

/// Either acknowledge Stop and go offline, or lose the first Stop and recover.
struct StopService {
    svc: Arc<RunningSvc>,
    stops: AtomicUsize,
    confirm_first: bool,
}

impl CoreBackend for StopService {
    fn call(&self, req: &Request) -> Result<Response, String> {
        if matches!(req, Request::Stop) {
            let first = self.stops.fetch_add(1, Ordering::SeqCst) == 0;
            if first != self.confirm_first {
                return Err("service offline".into());
            }
        } else if self.confirm_first && self.stops.load(Ordering::SeqCst) > 0 {
            return Err("service offline".into());
        }
        self.svc.call(req)
    }
    fn is_ready(&self, client: &ClashClient) -> bool {
        self.svc.is_ready(client)
    }
    fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn install(&self) -> Result<(), String> {
        panic!("service already installed")
    }
}

fn assert_stop_retained(retry: bool, confirm_first: bool) {
    let (mut ctl, _, svc, proxy) = setup(&format!("stop-result-{retry}-{confirm_first}"));
    let port = free_port();
    ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":port}})).unwrap();
    let backend = Arc::new(StopService { svc: svc.clone(), stops: AtomicUsize::new(0), confirm_first });
    ctl.backend = backend.clone();
    ctl.connect();
    wait_for("initial start", || ctl.state().conn == "on");
    let service = svc.clone();
    ctl.set_netguard_probe(move || {
        if service.started.lock().unwrap().len() == 2 {
            mihomo_split_routes_snapshot()
        } else {
            NetworkSnapshot::default()
        }
    });
    if retry {
        ctl.lock().conn = "down".into();
        ctl.connect();
        wait_for("retry cleanup", || ctl.state().conn != "connecting");
    } else {
        ctl.lock().applied_fingerprint = None;
        ctl.reapply();
        wait_for("reload cleanup", || !ctl.lock().reapply_worker);
    }
    // Wait for the caller to finish reconciling the service reply.
    drop(ctl.connection_ops.lock().unwrap());
    assert_eq!(svc.started.lock().unwrap().len(), 2);
    assert_eq!(backend.stops.load(Ordering::SeqCst), 1);
    if !confirm_first {
        assert_eq!(ctl.state().conn, "down");
        assert!(ctl.lock().pending_stop.is_some());
        assert!(svc.status.lock().unwrap().wanted);
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
        ctl.set_netguard_probe(NetworkSnapshot::default);
        assert!(ctl.check_live_netguard());
        assert_eq!(backend.stops.load(Ordering::SeqCst), 2);
    }
    assert!(!svc.status.lock().unwrap().wanted);
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.lock().pending_stop.is_none());
    assert!(ctl.lock().applied.is_none());
    assert!(!ctl.sysproxy.pending());
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
}

#[test]
fn retry_does_not_repeat_confirmed_stop() {
    assert_stop_retained(true, true);
}

#[test]
fn reapply_retains_stop_confirmation_across_ipc_failure() {
    assert_stop_retained(false, true);
}

#[test]
fn retry_and_reapply_leave_unconfirmed_stop_for_the_scheduler() {
    for retry in [true, false] {
        assert_stop_retained(retry, false);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ShutdownDuring {
    Reload,
    StartReply,
    AutomaticStop,
    ManualStop,
}

fn overlapping_disconnect(during: ShutdownDuring, confirm_first: bool) {
    use std::sync::mpsc;
    struct GatedService {
        service: StopService,
        during: ShutdownDuring,
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl GatedService {
        fn pause(&self) {
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv_timeout(Duration::from_secs(10)).unwrap();
        }
    }
    impl CoreBackend for GatedService {
        fn call(&self, req: &Request) -> Result<Response, String> {
            let result = self.service.call(req);
            let hold = match self.during {
                ShutdownDuring::Reload => false,
                ShutdownDuring::StartReply => {
                    matches!(req, Request::Start { .. }) && self.service.svc.started.lock().unwrap().len() == 2
                }
                _ => matches!(req, Request::Stop) && self.service.stops.load(Ordering::SeqCst) == 1,
            };
            if hold {
                self.pause();
            }
            result
        }
        fn is_ready(&self, client: &ClashClient) -> bool {
            self.service.is_ready(client)
        }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn install(&self) -> Result<(), String> {
            panic!("service already installed")
        }
    }

    let (mut ctl, _, svc, proxy) = setup(&format!("overlapping-{during:?}-{confirm_first}"));
    let (entered, waiting) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let backend = Arc::new(GatedService {
        service: StopService { svc: svc.clone(), stops: AtomicUsize::new(0), confirm_first },
        during,
        entered,
        release: Mutex::new(released),
    });
    ctl.backend = backend.clone();
    let port = free_port();
    ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":port}})).unwrap();
    ctl.connect();
    wait_for("initial core", || ctl.state().conn == "on");
    let mut first = ctl.clone();
    if during == ShutdownDuring::Reload {
        // Cancel inside the post-Start check, after readiness but before it
        // can publish the replacement. Its cancellation path owns the Stop.
        let gate = backend.clone();
        first.set_netguard_probe(move || {
            if gate.service.svc.started.lock().unwrap().len() == 2 {
                gate.pause();
            }
            NetworkSnapshot::default()
        });
    }
    let worker = std::thread::spawn(move || match during {
        ShutdownDuring::Reload | ShutdownDuring::StartReply => {
            first.lock().applied_fingerprint = None;
            first.reapply();
            wait_for("cancelled reload finished", || !first.lock().reapply_worker);
        }
        ShutdownDuring::AutomaticStop => {
            first.set_netguard_probe(mihomo_split_routes_snapshot);
            assert!(first.check_live_netguard());
        }
        ShutdownDuring::ManualStop => first.disconnect(),
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let gen = ctl.lock().gen;
    let second = ctl.clone();
    let manual = std::thread::spawn(move || second.disconnect());
    wait_for("manual cancellation published", || ctl.lock().gen != gen);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    release.send(()).unwrap();
    worker.join().unwrap();
    manual.join().unwrap();
    let stops = backend.service.stops.load(Ordering::SeqCst);
    let pending = ctl.lock().pending_stop.is_some();
    let retained = proxy.read().unwrap() == ProxyState::ours(port);
    assert_eq!(
        (stops, ctl.state().conn.as_str(), pending, retained),
        (if confirm_first { 1 } else { 2 }, "off", false, false),
        "{during:?} (Stop count, state, cleanup pending, old proxy retained)"
    );
    assert!(ctl.lock().applied.is_none());
    assert!(!svc.status.lock().unwrap().wanted);
    assert!(!ctl.sysproxy.pending());
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
}

#[test]
fn disconnect_during_reload_retains_confirmed_stop() {
    overlapping_disconnect(ShutdownDuring::Reload, true);
    overlapping_disconnect(ShutdownDuring::StartReply, true);
}

#[test]
fn manual_disconnect_coalesces_with_automatic_stop() {
    overlapping_disconnect(ShutdownDuring::AutomaticStop, true);
}

#[test]
fn concurrent_disconnect_retries_only_unconfirmed_stop() {
    overlapping_disconnect(ShutdownDuring::ManualStop, true);
    for during in
        [ShutdownDuring::ManualStop, ShutdownDuring::AutomaticStop, ShutdownDuring::Reload, ShutdownDuring::StartReply]
    {
        overlapping_disconnect(during, false);
    }
}

#[test]
fn stop_acknowledgement_expires_before_the_next_start_or_adoption() {
    let (ctl, _, svc, _) = setup("stop-confirmation-lifetime");
    for _ in 0..2 {
        ctl.connect();
        wait_for("new connection ready", || ctl.state().conn == "on");
        ctl.disconnect();
        assert!(!svc.status.lock().unwrap().wanted);
    }
    *svc.status.lock().unwrap() = CoreStatus { wanted: true, protected: true, ..Default::default() };
    ctl.adopt_running_core();
    assert_eq!(ctl.state().conn, "down");
    ctl.disconnect();
    assert!(!svc.status.lock().unwrap().wanted);
}

#[test]
fn route_change_while_building_cannot_install_stale_exclusions() {
    let (mut ctl, _, svc, _) = setup("netguard-stale-build");
    // A stable change is rebuilt. Make the VPN leave during every build to
    // exhaust the bounded retries without ever installing stale exclusions.
    let built = Arc::new(AtomicBool::new(false));
    let during_build = built.clone();
    ctl.set_tun_conflict_probe(move || {
        during_build.store(true, Ordering::SeqCst);
        None
    });
    ctl.set_netguard_probe(move || {
        if built.swap(false, Ordering::SeqCst) {
            NetworkSnapshot::default()
        } else {
            globalprotect_split_tunnel_snapshot()
        }
    });
    ctl.connect();
    wait_for("stale network refused", || ctl.state().conn == "off");
    assert!(svc.started.lock().unwrap().is_empty());
    assert!(ctl.state().corp_vpns.is_empty());
}

#[test]
fn stable_change_after_start_rebuilds_before_publishing_on() {
    let (mut ctl, _, svc, _) = setup("netguard-after-start-routes");
    let service = svc.clone();
    ctl.set_netguard_probe(move || {
        if service.started.lock().unwrap().is_empty() {
            globalprotect_split_tunnel_snapshot()
        } else {
            NetworkSnapshot::default()
        }
    });
    ctl.connect();
    wait_for("rebuilt", || ctl.state().conn == "on");
    assert!(ctl.state().corp_vpns.is_empty());
    {
        let starts = svc.started.lock().unwrap();
        assert_eq!(starts.len(), 2);
        for (config, has_vpn) in starts.iter().zip([true, false]) {
            let tun = config["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").unwrap();
            let excluded = tun["route_exclude_address"].as_array().is_some_and(|r| r.contains(&json!("10.50.0.0/16")));
            let split_dns = config["dns"]["servers"].as_array().unwrap().iter().any(|s| s["server"] == "10.50.0.53");
            assert_eq!((excluded, split_dns), (has_vpn, has_vpn));
        }
    }
    ctl.disconnect();
}

// Record every change to the simulated firewall, including a transient
// disarm that would be invisible in the final service status.
struct ProtectedService {
    svc: Arc<RunningSvc>,
    protection: Mutex<Vec<bool>>,
    listener: Mutex<Option<TcpListener>>,
    fail_stop: AtomicBool,
}

impl CoreBackend for ProtectedService {
    fn call(&self, req: &Request) -> Result<Response, String> {
        if matches!(req, Request::Stop) && self.fail_stop.swap(false, Ordering::SeqCst) {
            return Err("no stop reply".into());
        }
        let mut reply = self.svc.call(req)?;
        match (req, &mut reply) {
            (Request::Start { config, .. }, Response::Status(st)) => {
                let exe = self.svc.rules.with_file_name("sing-box.exe");
                st.protected = fwplan::has_tun(config) && fwplan::plan_for(config, &exe).is_kill_switch();
                self.svc.status.lock().unwrap().protected = st.protected;
                self.protection.lock().unwrap().push(st.protected);
                // Keep the real mixed port occupied until the service swaps cores.
                let mut listener = self.listener.lock().unwrap();
                *listener = None;
                if let Some(port) = fwplan::proxy_ports(config).first() {
                    *listener = Some(TcpListener::bind(("127.0.0.1", *port)).unwrap());
                }
            }
            (Request::Stop, _) => {
                self.protection.lock().unwrap().push(false);
                *self.listener.lock().unwrap() = None;
            }
            _ => {}
        }
        Ok(reply)
    }
    fn is_ready(&self, client: &ClashClient) -> bool {
        self.svc.is_ready(client)
    }
    fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn install(&self) -> Result<(), String> {
        panic!("service already installed")
    }
}

fn protected_service(svc: &Arc<RunningSvc>) -> Arc<ProtectedService> {
    Arc::new(ProtectedService {
        svc: svc.clone(),
        protection: Mutex::default(),
        listener: Mutex::default(),
        fail_stop: AtomicBool::new(false),
    })
}

#[test]
fn corporate_route_rebuild_preserves_wfp_continuously() {
    for mode in [Mode::Tun, Mode::Both] {
        let (mut ctl, _, svc, proxy) = setup(&format!("protected-rebuild-{mode:?}"));
        let port = free_port();
        ctl.set_settings(&json!({"traffic":{"mode":mode,"proxyPort":port}})).unwrap();
        let service = protected_service(&svc);
        ctl.backend = service.clone();
        let observed = svc.clone();
        ctl.set_netguard_probe(move || {
            if observed.started.lock().unwrap().is_empty() {
                NetworkSnapshot::default()
            } else {
                globalprotect_split_tunnel_snapshot()
            }
        });
        ctl.connect();
        wait_for("corporate route replacement", || ctl.state().conn != "connecting");
        assert_eq!(*service.protection.lock().unwrap(), [true, true]);
        assert_eq!(ctl.state().conn, "on");
        assert!(svc.status.lock().unwrap().protected);
        assert_eq!(ctl.state().corp_vpns.len(), 1);
        assert_eq!(ctl.lock().applied_corp_vpns.as_ref().unwrap().len(), 1);
        if mode.system_proxy() {
            assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
        }
        ctl.disconnect();
        assert_eq!(*service.protection.lock().unwrap(), [true, true, false]);
        assert_eq!(proxy.read().unwrap().flags, DIRECT);
    }
}

#[test]
fn failed_route_replacement_keeps_cleanup_pending_until_stop_is_confirmed() {
    let (mut ctl, _, svc, proxy) = setup("failed-route-replacement");
    let port = free_port();
    ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":port}})).unwrap();
    let backend = FailOnce::new(&svc, true);
    ctl.backend = backend.clone();
    ctl.connect();
    wait_for("initial connection", || ctl.state().conn == "on");

    // The VPN joins, then leaves just as the first reload starts. Lose the
    // replacement Start and the first cleanup reply with the interim core live.
    let service = backend.clone();
    ctl.set_netguard_probe(move || {
        if service.svc.started.lock().unwrap().len() < 2 {
            globalprotect_split_tunnel_snapshot()
        } else {
            *service.start.lock().unwrap() = Some(StartFailure::Ipc);
            NetworkSnapshot::default()
        }
    });
    assert!(ctl.check_live_netguard());
    wait_for("failed replacement", || !ctl.lock().reapply_worker);
    assert_eq!(svc.started.lock().unwrap().len(), 2);
    assert!(backend.start.lock().unwrap().is_none(), "replacement was never attempted");
    assert_eq!(ctl.state().conn, "down");
    assert!(ctl.lock().pending_stop.is_some());
    assert!(svc.status.lock().unwrap().running);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));

    ctl.set_netguard_probe(NetworkSnapshot::default);
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.lock().pending_stop.is_none());
    assert!(!svc.status.lock().unwrap().wanted);
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
}

#[test]
fn repeated_post_start_route_changes_stop_only_after_the_rebuild_limit() {
    let (mut ctl, _, svc, _) = setup("route-rebuild-limit");
    let backend = Arc::new(StopService { svc: svc.clone(), stops: AtomicUsize::new(0), confirm_first: true });
    ctl.backend = backend.clone();
    let observed = svc.clone();
    ctl.set_netguard_probe(move || {
        if observed.started.lock().unwrap().len() % 2 == 1 {
            globalprotect_split_tunnel_snapshot()
        } else {
            NetworkSnapshot::default()
        }
    });
    ctl.connect();
    wait_for("bounded route rebuilds", || ctl.state().conn == "off");
    assert_eq!(svc.started.lock().unwrap().len(), 4);
    assert_eq!(backend.stops.load(Ordering::SeqCst), 1);
    assert!(!svc.status.lock().unwrap().wanted);
    assert!(ctl.lock().pending_stop.is_none());
}

#[test]
fn protected_pause_keeps_our_proxy_and_wfp_but_detects_a_replacement() {
    for mode in [Mode::Proxy, Mode::Both] {
        let (mut ctl, _, svc, proxy) = setup(&format!("paused-proxy-{mode:?}"));
        let port = free_port();
        ctl.sysproxy.apply_if_free(port, None).unwrap();
        {
            let mut g = ctl.lock();
            g.settings.traffic.mode = mode;
            g.settings.traffic.proxy_port = port;
        }
        // Cover both a pending restart and a running service whose controller
        // is not yet available after a UI restart.
        *svc.status.lock().unwrap() =
            CoreStatus { wanted: true, running: mode == Mode::Both, protected: mode.tun(), ..Default::default() };
        ctl.adopt_running_core();
        assert_eq!(ctl.state().conn, "down");
        assert!(ctl.lock().clash.is_none());
        assert!(!ctl.check_live_netguard());
        assert!(ctl.state().conflict.is_none());
        assert!(svc.status.lock().unwrap().wanted);
        assert_eq!(svc.status.lock().unwrap().protected, mode.tun());
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));

        // The protected retry has no clash_api handle at preflight either.
        ctl.connect();
        wait_for("retry with retained proxy", || ctl.state().conn == "on");
        *svc.status.lock().unwrap() = CoreStatus { wanted: true, protected: mode.tun(), ..Default::default() };
        let backend = FailOnce::new(&svc, false);
        backend.reject_next_start();
        ctl.backend = backend;
        ctl.reapply();
        wait_for("failed reapply", || !ctl.lock().reapply_worker);
        assert_eq!(ctl.state().conn, "down");
        assert!(ctl.lock().clash.is_none());
        assert!(!ctl.check_live_netguard());
        assert!(svc.status.lock().unwrap().wanted);
        assert_eq!(svc.status.lock().unwrap().protected, mode.tun());
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
        let replacement = ProxyState::ours(port - 1);
        proxy.write(&replacement).unwrap();
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.state().conn, "off");
        assert!(ctl.state().conflict.is_some());
        assert_eq!(proxy.read().unwrap(), replacement);
    }
}

fn restart_with_proxy(ctl: &Ctl, svc: Arc<RunningSvc>, proxy: Arc<MemoryBackend>) -> Ctl {
    // Invalidate the old UI's monitors without disconnecting the supervised service.
    ctl.lock().gen += 1;
    let dir = ctl.paths.config_dir.parent().unwrap();
    let (mut restarted, _, _) = mk(dir);
    restarted.backend = svc;
    restarted.set_sysproxy(SysProxy::new(Box::new(proxy), dir.join("cfg/sysproxy-backup.json")));
    restarted.adopt_running_core();
    restarted
}

#[test]
fn adoption_recovers_applied_mode_after_rejected_mode_change() {
    for (installed, requested) in [(Mode::Both, Mode::Tun), (Mode::Proxy, Mode::Both), (Mode::Tun, Mode::Proxy)] {
        let (mut ctl, _, svc, proxy) = setup(&format!("rejected-mode-{installed:?}"));
        let port = free_port();
        ctl.set_settings(&json!({"traffic":{"mode":installed,"proxyPort":port}})).unwrap();
        ctl.connect();
        wait_for("connected", || ctl.state().conn == "on");
        svc.status.lock().unwrap().protected = installed.tun();
        let backend = FailOnce::new(&svc, false);
        backend.reject_next_start();
        ctl.backend = backend.clone();
        ctl.set_settings(&json!({"traffic":{"mode":requested,"proxyPort":port - 1}})).unwrap();
        wait_for("rejected mode switch", || !ctl.lock().reapply_worker);
        assert!(backend.start.lock().unwrap().is_none());
        assert_eq!(ctl.state().conn, "on");

        let restarted = restart_with_proxy(&ctl, svc.clone(), proxy.clone());
        assert_eq!(restarted.state().conn, "on");
        assert_eq!(restarted.lock().applied.as_ref().unwrap().mode, installed);
        assert_eq!(restarted.owned_proxy_port(), installed.system_proxy().then_some(port));
        assert_eq!(restarted.lock().settings.traffic.mode, requested);
        assert_eq!(restarted.lock().settings.traffic.proxy_port, port - 1);
        assert!(restarted.state().conflict.is_none());
        assert!(svc.status.lock().unwrap().wanted);
        if installed.system_proxy() {
            assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
        } else {
            assert_eq!(proxy.read().unwrap().flags, DIRECT);
            assert!(!restarted.sysproxy.pending());
        }
        restarted.disconnect();
        assert_eq!(proxy.read().unwrap().flags, DIRECT);
    }
}

#[test]
fn protected_pause_preserves_proxy_after_interrupted_mode_change() {
    for protected in [true, false] {
        let (ctl, _, svc, proxy) = setup(&format!("interrupted-mode-{protected}"));
        let port = free_port();
        ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":port}})).unwrap();
        ctl.connect();
        wait_for("connected", || ctl.state().conn == "on");
        // Simulate a crash after saving the requested mode but before dispatching its reload.
        ctl.lock().settings.traffic.mode = Mode::Tun;
        ctl.save_settings();
        *svc.status.lock().unwrap() = CoreStatus { wanted: true, protected, ..Default::default() };
        let restarted = restart_with_proxy(&ctl, svc.clone(), proxy.clone());
        assert_eq!(restarted.state().conn, "down");
        assert!(restarted.lock().clash.is_none());
        assert_eq!(restarted.lock().settings.traffic.mode, Mode::Tun);
        assert_eq!(restarted.lock().applied.as_ref().unwrap().mode, Mode::Both);
        assert_eq!(restarted.lock().protection_lost, !protected);
        assert_eq!(restarted.owned_proxy_port(), Some(port));
        assert!(!restarted.check_live_netguard());
        assert!(restarted.state().conflict.is_none());
        assert!(svc.status.lock().unwrap().wanted);
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));

        // A replacement still has to fail ownership verification, even at the saved port.
        let replacement = ProxyState { bypass: None, ..ProxyState::ours(port) };
        proxy.write(&replacement).unwrap();
        assert!(restarted.check_live_netguard());
        assert_eq!(restarted.state().conn, "off");
        assert_eq!(proxy.read().unwrap(), replacement);
    }
}

// Disabled manual settings and auto-detection must survive recovery intact.
fn original_proxy() -> ProxyState {
    ProxyState {
        flags: DIRECT | AUTO_DETECT,
        server: Some("proxy.example.test:8080".into()),
        bypass: Some("intranet.example.test;<local>".into()),
        autoconfig_url: None,
    }
}

fn supervised_session(label: &str, running: bool) -> (Ctl, Arc<RunningSvc>, Arc<MemoryBackend>) {
    let (ctl, _, svc, proxy) = setup(label);
    ctl.lock().settings.last_listen = Some(format!("127.0.0.1:{}", free_port()));
    *svc.status.lock().unwrap() = CoreStatus { wanted: true, protected: true, running, ..Default::default() };
    (ctl, svc, proxy)
}

fn hide_supervised_backup(label: &str, running: bool) -> (Ctl, Arc<RunningSvc>, Arc<MemoryBackend>, u16) {
    let (ctl, svc, proxy) = supervised_session(label, running);
    proxy.write(&original_proxy()).unwrap();
    let port = free_port();
    ctl.sysproxy.apply_if_free_with_mode(port, Some(Mode::Both), None).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.traffic.mode = Mode::Tun;
        g.settings.traffic.proxy_port = port - 1;
    }
    let path = ctl.paths.config_dir.join("sysproxy-backup.json");
    std::fs::rename(&path, path.with_extension("saved")).unwrap();
    (ctl, svc, proxy, port)
}

fn unverified_adoption(label: &str, running: bool) -> (Ctl, Arc<RunningSvc>, Arc<MemoryBackend>, u16) {
    let (ctl, svc, proxy, port) = hide_supervised_backup(label, running);
    // Leave the real snapshot intact, but make its path unreadable as a file.
    let path = ctl.paths.config_dir.join("sysproxy-backup.json");
    std::fs::create_dir(path).unwrap();
    assert!(ctl.sysproxy.supervised_proxy().is_err());
    ctl.adopt_running_core();
    (ctl, svc, proxy, port)
}

fn make_backup_readable(ctl: &Ctl) {
    let path = ctl.paths.config_dir.join("sysproxy-backup.json");
    if path.is_dir() {
        std::fs::remove_dir(&path).unwrap();
    }
    std::fs::rename(path.with_extension("saved"), path).unwrap();
}

fn check_initially_absent_backup(running: bool) {
    let (ctl, svc, proxy, port) = hide_supervised_backup(&format!("initially-absent-{running}"), running);
    assert!(!ctl.sysproxy.pending());
    ctl.adopt_running_core();
    assert_eq!(ctl.state().conn, "down");
    let initial_mode = ctl.lock().applied.as_ref().map(|t| t.mode);
    assert_eq!(ctl.owned_proxy_port(), None);
    assert!(ctl.state().conflict.is_none());
    assert!(svc.status.lock().unwrap().protected);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));

    // The backup returns before the first patrol, with a different mode and port than requested.
    make_backup_readable(&ctl);
    ctl.check_live_netguard();
    assert_eq!(ctl.state().conn, if running { "on" } else { "down" });
    assert_eq!(initial_mode, None);
    assert_eq!(ctl.lock().applied.as_ref().unwrap().mode, Mode::Both);
    assert_eq!(ctl.lock().settings.traffic.mode, Mode::Tun);
    assert_eq!(ctl.owned_proxy_port(), Some(port));
    assert_eq!(ctl.lock().network_check_failures, 0);
    assert!(ctl.state().conflict.is_none());
    assert!(svc.status.lock().unwrap().protected);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    ctl.disconnect();
    assert_eq!(proxy.read().unwrap(), original_proxy());
}

#[test]
fn initially_absent_backup_recovers_running_controller() {
    check_initially_absent_backup(true);
}

#[test]
fn initially_absent_backup_recovers_protected_pause() {
    check_initially_absent_backup(false);
}

#[test]
fn initially_absent_backup_stops_on_fifth_live_patrol() {
    let (ctl, svc, proxy, port) = hide_supervised_backup("initially-absent-limit", true);
    ctl.adopt_running_core();
    for failures in 1..5 {
        ctl.refresh_netguard();
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.lock().network_check_failures, failures);
        assert!(ctl.lock().applied.is_none());
        assert!(svc.status.lock().unwrap().protected);
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    }
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert!(!svc.status.lock().unwrap().wanted);
    assert!(ctl.state().conflict.is_none());
    assert!(ctl.lock().cleanup_pending());
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    make_backup_readable(&ctl);
    ctl.probe_service();
    assert_eq!(proxy.read().unwrap(), original_proxy());
    assert!(!ctl.lock().cleanup_pending());
}

#[test]
fn adoption_without_backup_accepts_tun_only_and_rejects_takeovers() {
    let (ctl, svc, proxy) = supervised_session("no-backup-tun", true);
    ctl.lock().settings.traffic.mode = Mode::Both;
    proxy.write(&original_proxy()).unwrap();
    ctl.adopt_running_core();
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(ctl.lock().applied.as_ref().unwrap().mode, Mode::Tun);
    assert_eq!(ctl.owned_proxy_port(), None);
    assert!(svc.status.lock().unwrap().protected);
    assert_eq!(proxy.read().unwrap(), original_proxy());
    assert!(!ctl.sysproxy.pending());
    ctl.disconnect();

    let (ctl, svc, proxy) = supervised_session("no-backup-pac", true);
    let mut pac = ProxyState::ours(free_port());
    pac.flags |= AUTO_PROXY_URL;
    pac.autoconfig_url = Some("http://example.invalid/test.pac".into());
    proxy.write(&pac).unwrap();
    ctl.adopt_running_core();
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(ctl.state().conflict.unwrap().detail, "PAC");
    assert!(!svc.status.lock().unwrap().wanted);
    assert_eq!(proxy.read().unwrap(), pac);

    // A changed bypass list is conclusive even at the same port during recovery.
    let (ctl, svc, proxy, port) = hide_supervised_backup("no-backup-takeover", false);
    ctl.adopt_running_core();
    let replacement = ProxyState { bypass: None, ..ProxyState::ours(port) };
    proxy.write(&replacement).unwrap();
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(ctl.state().conflict.unwrap().kind, ConflictKind::SystemProxyTakeover);
    assert!(!svc.status.lock().unwrap().wanted);
    assert_eq!(proxy.read().unwrap(), replacement);
}

#[test]
fn adoption_retries_temporarily_unreadable_proxy_backup() {
    for running in [false, true] {
        let (ctl, svc, proxy, port) = unverified_adoption(&format!("unverified-{running}"), running);
        let mode = || ctl.lock().applied.as_ref().map(|t| t.mode);
        let adopted = mode();
        // The review recovered the backup BEFORE the first live patrol. Do
        // not abort on the adopted mode before observing that patrol's effect.
        make_backup_readable(&ctl);
        assert_eq!(ctl.sysproxy.supervised_proxy().unwrap(), Some((port, Some(Mode::Both))));
        ctl.check_live_netguard();
        let protected = svc.status.lock().unwrap().protected;
        assert_eq!(
            (adopted, mode(), ctl.state().conflict.is_some(), protected),
            (None, Some(Mode::Both), false, true),
            "adoption and first patrol (initial mode, recovered mode, takeover, WFP)"
        );
        assert_eq!(ctl.state().conn, if running { "on" } else { "down" });
        assert_eq!(ctl.lock().settings.traffic.mode, Mode::Tun);
        assert_eq!(ctl.owned_proxy_port(), Some(port));
        assert_eq!(ctl.lock().network_check_failures, 0);
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
        ctl.disconnect();
        assert_eq!(proxy.read().unwrap(), original_proxy());
    }
}

#[test]
fn adoption_does_not_infer_tun_from_a_disappearing_backup() {
    let (ctl, svc, proxy, port) = unverified_adoption("adoption-missing-backup", true);
    let path = ctl.paths.config_dir.join("sysproxy-backup.json");
    // A missing file between failed reads and recovery is still no evidence
    // that the supervised core released its listener.
    std::fs::remove_dir(&path).unwrap();
    assert!(ctl.check_live_netguard());
    assert!(svc.status.lock().unwrap().protected);
    assert!(ctl.lock().applied.is_none());
    assert!(ctl.state().conflict.is_none());
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));

    std::fs::rename(path.with_extension("saved"), path).unwrap();
    ctl.check_live_netguard();
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(ctl.owned_proxy_port(), Some(port));
    assert_eq!(ctl.lock().network_check_failures, 0);
    ctl.disconnect();
    assert_eq!(proxy.read().unwrap(), original_proxy());
}

#[test]
fn adoption_rejects_a_changed_port_even_if_status_is_unavailable() {
    let (mut ctl, svc, proxy, port) = unverified_adoption("adoption-changed-port", false);
    make_backup_readable(&ctl);
    let replacement = ProxyState::ours(port - 1);
    proxy.write(&replacement).unwrap();
    let offline =
        Arc::new(UnavailableService { svc: svc.clone(), lose_start_reply: false, stops: AtomicUsize::new(0) });
    ctl.backend = offline.clone();
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conflict.unwrap().kind, ConflictKind::SystemProxyTakeover);
    assert_eq!(offline.stops.load(Ordering::SeqCst), 1);
    assert!(ctl.lock().pending_stop.is_some());
    assert_eq!(proxy.read().unwrap(), replacement);

    ctl.backend = svc;
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(proxy.read().unwrap(), replacement);
    assert!(!ctl.sysproxy.pending());
}

#[test]
fn protected_pause_preserves_wfp_until_ownership_is_verified() {
    let (ctl, svc, proxy, port) = unverified_adoption("paused-unverified", false);
    assert_eq!(ctl.state().conn, "down");
    assert!(ctl.lock().applied.is_none());
    for _ in 1..LIVE_CHECK_FAILURE_LIMIT {
        assert!(ctl.check_live_netguard());
        assert!(svc.status.lock().unwrap().protected);
        assert!(ctl.state().conflict.is_none());
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    }
    make_backup_readable(&ctl);
    assert!(!ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "down");
    assert_eq!(ctl.lock().applied.as_ref().unwrap().mode, Mode::Both);
    assert!(svc.status.lock().unwrap().protected);
    let replacement = ProxyState::ours(port - 1);
    proxy.write(&replacement).unwrap();
    assert!(ctl.check_live_netguard());
    assert!(ctl.state().conflict.is_some());
    assert_eq!(ctl.state().conn, "off");
    assert_eq!(proxy.read().unwrap(), replacement);
}

#[test]
fn unresolved_adoption_bounds_retries_and_still_rejects_a_pac() {
    for pac in [false, true] {
        let (mut ctl, svc, proxy, _) = unverified_adoption(&format!("unverified-limit-{pac}"), false);
        // The service goes offline immediately after acknowledging Stop.
        let backend = Arc::new(StopService { svc: svc.clone(), stops: AtomicUsize::new(0), confirm_first: true });
        ctl.backend = backend.clone();
        let replacement = ProxyState { flags: DIRECT | AUTO_PROXY_URL, ..Default::default() };
        if pac {
            proxy.write(&replacement).unwrap();
        } else {
            for _ in 1..LIVE_CHECK_FAILURE_LIMIT {
                assert!(ctl.check_live_netguard());
                assert!(svc.status.lock().unwrap().protected);
            }
        }
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.state().conflict.is_some(), pac);
        assert_eq!(ctl.state().conn, "off");
        assert!(!svc.status.lock().unwrap().wanted);
        assert!(ctl.lock().cleanup_pending());
        ctl.probe_service();
        assert!(ctl.sysproxy.pending());
        make_backup_readable(&ctl);
        ctl.probe_service();
        assert_eq!(proxy.read().unwrap(), if pac { replacement } else { original_proxy() });
        assert_eq!(backend.stops.load(Ordering::SeqCst), 1);
        assert!(!ctl.lock().cleanup_pending());
        assert!(!ctl.sysproxy.pending());
    }
}

#[test]
fn unresolved_adoption_retries_unconfirmed_cleanup_even_if_the_backup_recovers() {
    let (mut ctl, svc, proxy, port) = unverified_adoption("unverified-stop-retry", false);
    let service = protected_service(&svc);
    service.fail_stop.store(true, Ordering::SeqCst);
    ctl.backend = service.clone();
    // A concurrent banner refresh can prove a competing route even though
    // the live patrol is still unable to verify the retained listener.
    let mut observer = ctl.clone();
    observer.set_netguard_probe(mihomo_split_routes_snapshot);
    ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);
    for failures in 0..LIVE_CHECK_FAILURE_LIMIT {
        observer.refresh_netguard();
        assert!(ctl.state().conflict.is_some());
        ctl.adopt_running_core();
        ctl.reapply();
        assert!(!ctl.lock().reapply_worker);
        assert!(svc.started.lock().unwrap().is_empty());
        assert_eq!(ctl.lock().network_check_failures, failures);
        assert!(ctl.lock().pending_stop.is_none());
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.lock().network_check_failures, failures + 1);
    }
    assert!(ctl.lock().pending_stop.is_some());
    assert!(svc.status.lock().unwrap().protected);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    make_backup_readable(&ctl);
    ctl.connect();
    assert!(ctl.check_live_netguard());
    assert_eq!(*service.protection.lock().unwrap(), [false]);
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.lock().pending_stop.is_none());
    assert_eq!(proxy.read().unwrap(), original_proxy());
    assert!(!ctl.sysproxy.pending());
}

#[test]
fn adoption_waits_for_wininet_and_rechecks_the_live_fingerprint() {
    struct Unreadable(Arc<MemoryBackend>);
    impl ProxyBackend for Unreadable {
        fn read(&self) -> Result<ProxyState, String> {
            Err("WinINet unavailable".into())
        }
        fn write(&self, state: &ProxyState) -> Result<(), String> {
            self.0.write(state)
        }
    }
    let (mut ctl, svc, proxy, port) = unverified_adoption("wininet-unavailable", true);
    make_backup_readable(&ctl);
    let path = ctl.paths.config_dir.join("sysproxy-backup.json");
    ctl.set_sysproxy(SysProxy::new(Box::new(Unreadable(proxy.clone())), path.clone()));
    assert!(ctl.check_live_netguard());
    assert!(svc.status.lock().unwrap().protected);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    let replacement = ProxyState { bypass: None, ..ProxyState::ours(port) };
    proxy.write(&replacement).unwrap();
    ctl.set_sysproxy(SysProxy::new(Box::new(proxy.clone()), path));
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.state().conflict.is_some());
    assert_eq!(proxy.read().unwrap(), replacement);
}

struct FailingRestore {
    proxy: Arc<MemoryBackend>,
    fail: Arc<AtomicBool>,
}

impl ProxyBackend for FailingRestore {
    fn read(&self) -> Result<ProxyState, String> {
        self.proxy.read()
    }

    fn write(&self, state: &ProxyState) -> Result<(), String> {
        if self.fail.load(Ordering::SeqCst) && *state == original_proxy() {
            return Err("WinINet write unavailable".into());
        }
        self.proxy.write(state)
    }
}

struct PendingRestore {
    ctl: Ctl,
    service: Arc<ProtectedService>,
    proxy: Arc<MemoryBackend>,
    fail: Arc<AtomicBool>,
    port: u16,
}

fn switch_with_failed_restore(label: &str) -> PendingRestore {
    let (mut ctl, _, svc, proxy) = setup(label);
    proxy.write(&original_proxy()).unwrap();
    let service = protected_service(&svc);
    ctl.backend = service.clone();
    let fail = Arc::new(AtomicBool::new(true));
    ctl.set_sysproxy(SysProxy::new(
        Box::new(FailingRestore { proxy: proxy.clone(), fail: fail.clone() }),
        ctl.paths.config_dir.join("sysproxy-backup.json"),
    ));
    let port = free_port();
    ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":port}})).unwrap();
    ctl.connect();
    wait_for("both active", || ctl.state().conn == "on");
    ctl.set_settings(&json!({"traffic":{"mode":"tun","proxyPort":port - 1}})).unwrap();
    wait_for("TUN-only switch", || !ctl.lock().reapply_worker);
    assert_eq!(ctl.lock().applied.as_ref().unwrap().mode, Mode::Tun);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    assert!(ctl.sysproxy.pending());
    assert!(svc.status.lock().unwrap().protected);
    assert!(service.listener.lock().unwrap().is_none());
    PendingRestore { ctl, service, proxy, fail, port }
}

#[test]
fn tun_only_switch_retries_failed_proxy_restore_without_disarming_wfp() {
    let PendingRestore { ctl, service, proxy, fail, port } = switch_with_failed_restore("restore-tun-only");
    for _ in 1..LIVE_CHECK_FAILURE_LIMIT - 1 {
        ctl.check_live_netguard();
        let protected = service.svc.status.lock().unwrap().protected;
        assert_eq!(
            (ctl.state().conn.as_str(), ctl.state().conflict.is_some(), protected),
            ("on", false, true),
            "patrol after failed TUN-only restore (state, takeover, WFP)"
        );
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
        assert!(ctl.sysproxy.pending());
    }
    assert_eq!(*service.protection.lock().unwrap(), [true, true]);
    // Missing metadata cannot prove either successful restoration or a takeover.
    let path = ctl.paths.config_dir.join("sysproxy-backup.json");
    std::fs::rename(&path, path.with_extension("saved")).unwrap();
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.owned_proxy_port(), Some(port));
    assert!(ctl.state().conflict.is_none());
    assert!(service.svc.status.lock().unwrap().protected);
    std::fs::rename(path.with_extension("saved"), &path).unwrap();
    fail.store(false, Ordering::SeqCst);
    assert!(!ctl.check_live_netguard());
    assert_eq!(proxy.read().unwrap(), original_proxy());
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(*service.protection.lock().unwrap(), [true, true]);
    assert!(service.svc.status.lock().unwrap().protected);
    assert_eq!(ctl.owned_proxy_port(), None);
    assert!(!ctl.sysproxy.pending());
    ctl.disconnect();
}

#[test]
fn pending_proxy_restore_preserves_third_party_replacement() {
    for takeover in ["bypass", "port", "pac"] {
        let PendingRestore { mut ctl, service, proxy, fail, port } =
            switch_with_failed_restore(&format!("restore-replaced-{takeover}"));
        for _ in 1..LIVE_CHECK_FAILURE_LIMIT {
            ctl.check_live_netguard();
            assert!(service.svc.status.lock().unwrap().protected);
        }
        let replacement = match takeover {
            "port" => ProxyState::ours(port - 1),
            "pac" => ProxyState { flags: DIRECT | AUTO_PROXY_URL, ..Default::default() },
            _ => ProxyState { bypass: None, ..ProxyState::ours(port) },
        };
        if takeover == "pac" {
            // The PAC appears between the last failed write and the live
            // network capture. Report the takeover, not just a timeout.
            let wininet = proxy.clone();
            let pac = replacement.clone();
            ctl.set_netguard_probe(move || {
                wininet.write(&pac).unwrap();
                NetworkSnapshot::default()
            });
        } else {
            proxy.write(&replacement).unwrap();
            fail.store(false, Ordering::SeqCst);
        }
        assert!(ctl.check_live_netguard());
        assert_eq!(proxy.read().unwrap(), replacement);
        assert_eq!(ctl.state().conflict.unwrap().kind, ConflictKind::SystemProxyTakeover);
        assert_eq!(ctl.state().conn, "off");
        assert_eq!(ctl.owned_proxy_port(), None);
        assert!(!ctl.sysproxy.pending());
        assert_eq!(*service.protection.lock().unwrap(), [true, true, false]);
    }
}

#[test]
fn persistent_proxy_restore_failure_has_a_bounded_live_retry_budget() {
    let PendingRestore { mut ctl, service, proxy, fail, port } = switch_with_failed_restore("restore-limit");
    service.fail_stop.store(true, Ordering::SeqCst);
    let mut protection = vec![true, true];
    for patrol in 1..LIVE_CHECK_FAILURE_LIMIT {
        // Add and remove a corporate route on every patrol. Neither the healthy
        // reads nor a new generation can renew the same listener's budget.
        if patrol % 2 == 1 {
            ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);
        } else {
            ctl.set_netguard_probe(NetworkSnapshot::default);
        }
        ctl.refresh_netguard();
        ctl.adopt_running_core();
        assert!(ctl.check_live_netguard());
        wait_for("route rebuild while restore pending", || !ctl.lock().reapply_worker);
        protection.push(true);
        assert_eq!(*service.protection.lock().unwrap(), protection);
        assert_eq!(ctl.state().conn, "on");
        assert!(ctl.lock().pending_stop.is_none());
        assert!(service.svc.status.lock().unwrap().protected);
        assert!(ctl.state().conflict.is_none());
    }
    assert!(ctl.check_live_netguard());
    assert!(ctl.lock().pending_stop.is_some(), "persistent write failure never reached cleanup");
    assert_eq!(ctl.state().conn, "down");
    assert!(service.svc.status.lock().unwrap().protected);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    assert!(ctl.sysproxy.pending());
    assert!(ctl.check_live_netguard());
    protection.push(false);
    assert_eq!(*service.protection.lock().unwrap(), protection);
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.lock().pending_stop.is_none());
    assert!(ctl.sysproxy.pending(), "keep the backup while WinINet still rejects writes");
    assert!(ctl.lock().cleanup_pending());

    // Ping can still succeed while Status no longer reaches the stopped service.
    let offline =
        Arc::new(UnavailableService { svc: service.svc.clone(), lose_start_reply: true, stops: AtomicUsize::new(0) });
    ctl.backend = offline.clone();
    fail.store(false, Ordering::SeqCst);
    ctl.probe_service();
    assert_eq!(proxy.read().unwrap(), original_proxy());
    assert_eq!(offline.stops.load(Ordering::SeqCst), 0);
    assert!(!ctl.lock().cleanup_pending());
    assert!(!ctl.sysproxy.pending());
    assert_eq!(*service.protection.lock().unwrap(), protection);
}

#[test]
fn offline_restore_respects_a_third_party_change_after_stop() {
    let PendingRestore { mut ctl, service, proxy, fail, port } = switch_with_failed_restore("restore-after-stop");
    ctl.disconnect();
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.sysproxy.pending());
    let replacement = ProxyState { bypass: None, ..ProxyState::ours(port) };
    proxy.write(&replacement).unwrap();
    fail.store(false, Ordering::SeqCst);
    ctl.backend =
        Arc::new(UnavailableService { svc: service.svc.clone(), lose_start_reply: false, stops: AtomicUsize::new(0) });
    ctl.probe_service();
    assert_eq!(proxy.read().unwrap(), replacement);
    assert!(!ctl.sysproxy.pending());
    assert!(!ctl.lock().cleanup_pending());
    assert_eq!(ctl.state().conflict.unwrap().kind, ConflictKind::SystemProxyTakeover);
}

#[test]
fn new_service_activity_retires_the_previous_restore_retry() {
    let PendingRestore { mut ctl, service, proxy, fail, port } = switch_with_failed_restore("restore-new-session");
    ctl.disconnect();
    assert!(ctl.sysproxy.pending());
    fail.store(false, Ordering::SeqCst);
    // A protected service is not idle, even before it reports a wanted core.
    service.svc.status.lock().unwrap().protected = true;
    ctl.probe_service();
    ctl.backend =
        Arc::new(UnavailableService { svc: service.svc.clone(), lose_start_reply: true, stops: AtomicUsize::new(0) });
    ctl.probe_service();
    assert!(ctl.sysproxy.pending());
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    ctl.backend = service.clone();
    service.svc.status.lock().unwrap().wanted = true;
    ctl.adopt_running_core();
    assert_eq!(ctl.state().conn, "down");
    assert_eq!(ctl.owned_proxy_port(), Some(port));
    ctl.disconnect();
    assert_eq!(*service.protection.lock().unwrap(), [true, true, false, false]);
    assert_eq!(proxy.read().unwrap(), original_proxy());
    assert!(!ctl.sysproxy.pending());
}

struct UnavailableService {
    svc: Arc<RunningSvc>,
    lose_start_reply: bool,
    stops: AtomicUsize,
}

impl CoreBackend for UnavailableService {
    fn call(&self, req: &Request) -> Result<Response, String> {
        match req {
            Request::Stop => {
                self.stops.fetch_add(1, Ordering::SeqCst);
            }
            Request::Start { .. } if self.lose_start_reply => {
                self.svc.call(req)?;
            }
            Request::Ping if self.lose_start_reply => return self.svc.call(req),
            _ => {}
        }
        Err("service unavailable".into())
    }

    fn install(&self) -> Result<(), String> {
        self.svc.installs.fetch_add(1, Ordering::SeqCst);
        Err("UAC cancelled".into())
    }
}

#[test]
fn preflight_and_install_refusals_need_no_stop_or_service_to_retry() {
    let (mut ctl, _, svc, _) = setup("no-service-before-start");
    let unavailable =
        Arc::new(UnavailableService { svc: svc.clone(), lose_start_reply: false, stops: AtomicUsize::new(0) });
    ctl.backend = unavailable.clone();
    ctl.set_netguard_probe(clash_verge_takeover_snapshot);
    ctl.connect();
    wait_for("refused before install", || ctl.state().conn == "off");
    assert!(ctl.state().conflict.unwrap().message.contains("Clash"));
    assert_eq!(svc.installs.load(Ordering::SeqCst), 0);
    assert!(ctl.lock().pending_stop.is_none());
    ctl.set_netguard_probe(NetworkSnapshot::default);
    ctl.connect();
    wait_for("cancelled install", || ctl.state().conn == "off");
    assert_eq!(svc.installs.load(Ordering::SeqCst), 1);
    assert!(ctl.lock().pending_stop.is_none());
    assert!(!ctl.check_live_netguard());
    assert_eq!(unavailable.stops.load(Ordering::SeqCst), 0);
    assert!(svc.started.lock().unwrap().is_empty());
    ctl.backend = svc;
    ctl.connect();
    wait_for("real retry", || ctl.state().conn == "on");
    ctl.disconnect();
}

#[test]
fn preflight_does_not_disarm_protection_that_this_attempt_never_started() {
    let (mut ctl, _, svc, _) = setup("preflight-existing-protection");
    svc.status.lock().unwrap().protected = true;
    let backend = FailOnce::new(&svc, true);
    ctl.backend = backend.clone();
    ctl.set_netguard_probe(clash_verge_takeover_snapshot);
    ctl.connect();
    wait_for("preflight decision", || ctl.state().conn != "connecting");
    assert!(backend.svc.started.lock().unwrap().is_empty());
    assert!(backend.stop.load(Ordering::SeqCst), "preflight must not issue Stop");
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.lock().pending_stop.is_none());
}

#[test]
fn lost_start_reply_requires_a_confirmed_stop_and_retries_quietly() {
    let (mut ctl, sink, svc, _) = setup("lost-start-reply");
    ctl.backend = Arc::new(UnavailableService { svc: svc.clone(), lose_start_reply: true, stops: AtomicUsize::new(0) });
    ctl.connect();
    wait_for("start may have happened", || ctl.state().conn == "down");
    assert!(ctl.lock().pending_stop.is_some());
    assert!(svc.status.lock().unwrap().running);
    ctl.check_live_netguard();
    let states = sink.states.load(Ordering::SeqCst);
    ctl.connect();
    assert!(ctl.check_live_netguard());
    assert_eq!(sink.states.load(Ordering::SeqCst), states);
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert_eq!(ctl.state().conn, "down");
    ctl.backend = svc.clone();
    assert!(ctl.check_live_netguard());
    assert!(!svc.status.lock().unwrap().running);
    assert!(ctl.lock().pending_stop.is_none());
    assert_eq!(ctl.state().conn, "off");
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ReplacementReply {
    Rejected,
    LostBeforeStart,
    LostAfterStart,
    BothReady,
    NeitherReady,
    StatusUnavailable,
}

fn replacement_reply(reply: ReplacementReply) {
    use ReplacementReply::*;
    struct ReplacementService {
        svc: Arc<ProtectedService>,
        previous: Arc<ClashClient>,
        reply: ReplacementReply,
        stops: AtomicUsize,
    }

    impl CoreBackend for ReplacementService {
        fn call(&self, req: &Request) -> Result<Response, String> {
            match req {
                Request::Start { .. } => {
                    if self.reply == Rejected {
                        return Ok(Response::Error { message: "replacement rejected".into() });
                    }
                    if self.reply != LostBeforeStart {
                        self.svc.call(req)?;
                    }
                    return Err("replacement IPC lost".into());
                }
                Request::Status if self.reply == StatusUnavailable => return Err("no status".into()),
                Request::Stop if self.stops.fetch_add(1, Ordering::SeqCst) == 0 => return Err("no stop reply".into()),
                _ => {}
            }
            self.svc.call(req)
        }
        fn is_ready(&self, client: &ClashClient) -> bool {
            let previous = std::ptr::eq(self.previous.as_ref(), client);
            match self.reply {
                Rejected | BothReady => true,
                LostBeforeStart => previous,
                LostAfterStart | StatusUnavailable => !previous,
                NeitherReady => false,
            }
        }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn install(&self) -> Result<(), String> {
            panic!("service already installed")
        }
    }

    let (mut ctl, _, svc, proxy) = setup(&format!("replacement-{reply:?}"));
    let service = protected_service(&svc);
    ctl.backend = service.clone();
    let old_port = free_port();
    ctl.set_settings(&json!({"traffic":{"mode":"both","proxyPort":old_port}})).unwrap();
    ctl.connect();
    wait_for("previous core ready", || ctl.state().conn == "on");
    let old_listen = ctl.lock().settings.last_listen.clone();
    let backend = Arc::new(ReplacementService {
        svc: service,
        previous: ctl.lock().clash.clone().unwrap(),
        reply,
        stops: AtomicUsize::new(0),
    });
    ctl.backend = backend.clone();
    let port = free_port();
    ctl.set_settings(&json!({"traffic":{"proxyPort":port}})).unwrap();
    wait_for("replacement resolved", || !ctl.lock().reapply_worker);
    assert!(svc.status.lock().unwrap().protected);
    if matches!(reply, BothReady | NeitherReady | StatusUnavailable) {
        assert_eq!(ctl.state().conn, "down");
        assert!(ctl.lock().pending_stop.is_some());
        assert_eq!(backend.stops.load(Ordering::SeqCst), 1);
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(old_port));
        ctl.connect();
        assert!(ctl.check_live_netguard());
        assert_eq!(backend.stops.load(Ordering::SeqCst), 2);
        assert_eq!(ctl.state().conn, "off");
        assert!(ctl.lock().pending_stop.is_none());
        assert!(!svc.status.lock().unwrap().wanted);
        assert_eq!(proxy.read().unwrap().flags, DIRECT);
        assert!(!ctl.sysproxy.pending());
        return;
    }
    let accepted = reply == LostAfterStart;
    let expected = if accepted { port } else { old_port };
    assert_eq!(svc.started.lock().unwrap().len(), if accepted { 2 } else { 1 });
    let active_port = backend.svc.listener.lock().unwrap().as_ref().unwrap().local_addr().unwrap().port();
    assert_eq!(active_port, expected);
    // Exercise all six patrols from the review before asserting the outcome.
    for _ in 0..6 {
        ctl.check_live_netguard();
    }
    let pending = ctl.lock().pending_stop.is_some();
    let points_to_active = proxy.read().unwrap() == ProxyState::ours(active_port);
    assert_eq!(
        (ctl.state().conn.as_str(), pending, backend.stops.load(Ordering::SeqCst), points_to_active),
        ("on", false, 0, true),
        "{reply:?} after six patrols (state, cleanup pending, Stop count, WinINet matches live port)"
    );
    assert!(svc.status.lock().unwrap().running);
    assert_eq!(ctl.lock().settings.last_listen != old_listen, accepted);
    assert_eq!(ctl.lock().applied.as_ref().unwrap().proxy_port, expected);
    assert_eq!(ctl.sysproxy.supervised_proxy().unwrap(), Some((expected, Some(Mode::Both))));
    ctl.backend = backend.svc.clone();
    ctl.disconnect();
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
}

#[test]
fn lost_replacement_start_reply_reconciles_applied_proxy_port() {
    replacement_reply(ReplacementReply::LostAfterStart);
    replacement_reply(ReplacementReply::LostBeforeStart);
}

#[test]
fn rejected_replacement_preserves_previous_working_proxy() {
    replacement_reply(ReplacementReply::Rejected);
}

#[test]
fn unresolved_replacement_schedules_confirmed_cleanup() {
    replacement_reply(ReplacementReply::BothReady);
    replacement_reply(ReplacementReply::NeitherReady);
    replacement_reply(ReplacementReply::StatusUnavailable);
}

#[test]
fn adoption_uses_the_installed_proxy_port_instead_of_deferred_settings() {
    let (ctl, _, svc, proxy) = setup("netguard-deferred-port");
    let port = free_port();
    ctl.sysproxy.apply_if_free(port, None).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.traffic.mode = Mode::Proxy;
        g.settings.traffic.proxy_port = port - 1;
        g.settings.last_listen = Some(format!("127.0.0.1:{}", free_port()));
    }
    *svc.status.lock().unwrap() = CoreStatus { wanted: true, running: true, ..Default::default() };
    ctl.adopt_running_core();
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(ctl.owned_proxy_port(), Some(port));
    assert_eq!(ctl.lock().settings.traffic.proxy_port, port - 1);
    assert_eq!(proxy.read().unwrap(), ProxyState::ours(port));
    ctl.disconnect();
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
}

#[test]
fn preflight_rechecks_a_crash_backup_if_the_service_was_late() {
    struct Starting(Arc<RunningSvc>, AtomicBool);
    impl CoreBackend for Starting {
        fn call(&self, req: &Request) -> Result<Response, String> {
            if matches!(req, Request::Status) && self.1.swap(false, Ordering::SeqCst) {
                return Err("starting".into());
            }
            self.0.call(req)
        }
        fn is_ready(&self, client: &ClashClient) -> bool {
            self.0.is_ready(client)
        }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn install(&self) -> Result<(), String> {
            panic!("service already running")
        }
    }
    let (mut ctl, _, svc, proxy) = setup("late-startup");
    ctl.backend = Arc::new(Starting(svc.clone(), AtomicBool::new(true)));
    ctl.sysproxy.apply_if_free(17890, None).unwrap();
    ctl.connect();
    wait_for("late service preflight", || ctl.state().conn != "connecting");
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(svc.started.lock().unwrap().len(), 1);
    assert!(!ctl.sysproxy.pending());
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
    ctl.disconnect();
}

#[test]
fn crash_backup_is_reconciled_before_manual_and_startup_preflight() {
    for startup in [true, false] {
        let (ctl, _, svc, proxy) = setup(&format!("stale-before-{startup}"));
        ctl.sysproxy.apply_if_free(17890, None).unwrap();
        {
            let mut g = ctl.lock();
            g.settings.autostart = true;
            g.settings.auto_connect_on_start = true;
            g.settings.last_connected_line = Some("Example".into());
        }
        assert!(ctl.owned_proxy_port().is_none());
        if startup {
            ctl.auto_connect_on_startup().unwrap();
        } else {
            ctl.connect();
        }
        wait_for("connected after cleanup", || ctl.state().conn == "on");
        assert_eq!(svc.started.lock().unwrap().len(), 1);
        assert_eq!(proxy.read().unwrap().flags, DIRECT);
        assert!(!ctl.sysproxy.pending());
        ctl.disconnect();
    }
}

#[test]
fn service_recovery_cleans_only_verified_stopped_leftovers() {
    for replaced in [true, false] {
        let (mut ctl, _, svc, proxy) = setup(&format!("service-recovery-{replaced}"));
        ctl.sysproxy.apply_if_free(17890, None).unwrap();
        ctl.backend =
            Arc::new(UnavailableService { svc: svc.clone(), lose_start_reply: false, stops: AtomicUsize::new(0) });
        ctl.adopt_running_core();
        ctl.probe_service();
        ctl.refresh_netguard();
        assert!(ctl.state().conflict.is_some());
        assert!(ctl.sysproxy.pending());
        assert_eq!(proxy.read().unwrap(), ProxyState::ours(17890));
        if replaced {
            proxy.write(&ProxyState::ours(7890)).unwrap();
        }
        ctl.backend = svc.clone();
        svc.status.lock().unwrap().protected = true;
        ctl.probe_service();
        assert!(ctl.sysproxy.pending(), "protection is not stopped");
        svc.status.lock().unwrap().protected = false;
        ctl.probe_service();
        assert!(!ctl.sysproxy.pending());
        assert_eq!(ctl.state().conflict.is_some(), replaced);
        if replaced {
            assert_eq!(proxy.read().unwrap(), ProxyState::ours(7890));
            assert_eq!(ctl.state().conflict.unwrap().detail, "127.0.0.1:7890");
        } else {
            assert_eq!(proxy.read().unwrap().flags, DIRECT);
        }
    }
}

#[test]
fn live_probe_failures_are_bounded_and_success_resets_the_budget() {
    let (mut ctl, _, svc, proxy) = setup("live-probe-budget");
    ctl.set_settings(&json!({"traffic":{"mode":"proxy","proxyPort":free_port()}})).unwrap();
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    let fail: NetworkProbe = Arc::new(|| Err("IP Helper unavailable".into()));
    ctl.netguard_probe = Some(fail.clone());
    for _ in 1..LIVE_CHECK_FAILURE_LIMIT {
        assert!(ctl.check_live_netguard());
    }
    assert!(svc.status.lock().unwrap().running);
    ctl.set_netguard_probe(NetworkSnapshot::default);
    ctl.check_live_netguard();
    ctl.netguard_probe = Some(fail);
    for _ in 1..LIVE_CHECK_FAILURE_LIMIT {
        assert!(ctl.check_live_netguard());
    }
    assert_eq!(ctl.state().conn, "on");
    ctl.backend = FailOnce::new(&svc, true);
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "down");
    assert!(ctl.sysproxy.pending());
    assert!(svc.status.lock().unwrap().running);
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert!(!svc.status.lock().unwrap().running);
    assert_eq!(proxy.read().unwrap().flags, DIRECT);
}

#[test]
fn orphan_route_neither_authorizes_start_nor_hides_a_known_conflict() {
    let (mut ctl, _, svc, _) = setup("orphan-route");
    let partial = |conflict| -> NetworkProbe {
        Arc::new(move || {
            let mut snap = clash_verge_takeover_snapshot();
            if !conflict {
                snap.routes.pop();
            }
            let mut orphan = snap.routes[0].clone();
            orphan.interface_luid = 999;
            snap.routes.push(orphan);
            platform::checked_network_snapshot(snap.adapters, snap.routes, &[])
        })
    };
    ctl.netguard_probe = Some(partial(false));
    ctl.connect();
    wait_for("partial snapshot refused", || ctl.state().conn == "off");
    assert!(svc.started.lock().unwrap().is_empty());
    ctl.set_netguard_probe(globalprotect_split_tunnel_snapshot);
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    let last_good = ctl.state().corp_vpns;
    assert_eq!(last_good.len(), 1);
    ctl.netguard_probe = Some(partial(true));
    assert!(ctl.check_live_netguard());
    assert_eq!(ctl.state().conn, "off");
    assert!(ctl.state().conflict.unwrap().message.contains("Clash"));
    assert_eq!(ctl.state().corp_vpns, last_good);
    assert!(!svc.status.lock().unwrap().running);
}

#[test]
fn route_only_events_refresh_the_offline_banner_in_both_directions() {
    let (mut ctl, _, svc, _) = setup("offline-route-event");
    ctl.set_netguard_probe(mihomo_split_routes_snapshot);
    ctl.on_network_or_power_resume("route");
    assert!(ctl.state().conflict.unwrap().message.contains("Mihomo"));
    ctl.set_netguard_probe(NetworkSnapshot::default);
    ctl.on_network_or_power_resume("route");
    assert!(ctl.state().conflict.is_none());
    assert_eq!(ctl.state().conn, "off");
    assert!(svc.started.lock().unwrap().is_empty());
}
