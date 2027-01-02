use super::*;
use crate::sysproxy::{MemoryBackend, ProxyBackend, ProxyState, AUTO_PROXY_URL, DIRECT};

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

struct FailOnce {
    svc: Arc<RunningSvc>,
    stop: AtomicBool,
    start: AtomicBool,
}
impl CoreBackend for FailOnce {
    fn is_ready(&self, client: &ClashClient) -> bool {
        self.svc.is_ready(client)
    }
    fn call(&self, req: &Request) -> Result<Response, String> {
        if (matches!(req, Request::Stop) && self.stop.swap(false, Ordering::SeqCst))
            || (matches!(req, Request::Start { .. }) && self.start.swap(false, Ordering::SeqCst))
        {
            return Err("test IPC outage".into());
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
    ctl.backend = Arc::new(FailOnce { svc: svc.clone(), stop: AtomicBool::new(true), start: AtomicBool::new(false) });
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
    let backend = Arc::new(FailOnce { svc: svc.clone(), stop: AtomicBool::new(false), start: AtomicBool::new(false) });
    ctl.backend = backend.clone();
    ctl.connect();
    wait_for("connected", || ctl.state().conn == "on");
    svc.status.lock().unwrap().protected = true;
    backend.start.store(true, Ordering::SeqCst);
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
    ctl.backend = Arc::new(FailOnce { svc: svc.clone(), stop: AtomicBool::new(true), start: AtomicBool::new(false) });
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

#[test]
fn corporate_route_rebuild_preserves_wfp_continuously() {
    use ofvpn_service::fwplan;
    use std::net::TcpListener;

    // Record every change to the simulated firewall, including a transient
    // disarm that would be invisible in the final service status.
    struct ProtectedService {
        svc: Arc<RunningSvc>,
        protection: Mutex<Vec<bool>>,
        listener: Mutex<Option<TcpListener>>,
    }

    impl CoreBackend for ProtectedService {
        fn call(&self, req: &Request) -> Result<Response, String> {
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

    for mode in [Mode::Tun, Mode::Both] {
        let (mut ctl, _, svc, proxy) = setup(&format!("protected-rebuild-{mode:?}"));
        let port = free_port();
        ctl.set_settings(&json!({"traffic":{"mode":mode,"proxyPort":port}})).unwrap();
        let service =
            Arc::new(ProtectedService { svc: svc.clone(), protection: Mutex::default(), listener: Mutex::default() });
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
    let backend = Arc::new(FailOnce { svc: svc.clone(), start: AtomicBool::new(false), stop: AtomicBool::new(true) });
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
            service.start.store(true, Ordering::SeqCst);
            NetworkSnapshot::default()
        }
    });
    assert!(ctl.check_live_netguard());
    wait_for("failed replacement", || !ctl.lock().reapply_worker);
    assert_eq!(svc.started.lock().unwrap().len(), 2);
    assert!(!backend.start.load(Ordering::SeqCst), "replacement was never attempted");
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
        ctl.backend =
            Arc::new(FailOnce { svc: svc.clone(), stop: AtomicBool::new(false), start: AtomicBool::new(true) });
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
        let backend =
            Arc::new(FailOnce { svc: svc.clone(), stop: AtomicBool::new(false), start: AtomicBool::new(true) });
        ctl.backend = backend.clone();
        ctl.set_settings(&json!({"traffic":{"mode":requested,"proxyPort":port - 1}})).unwrap();
        wait_for("rejected mode switch", || !ctl.lock().reapply_worker);
        assert!(!backend.start.load(Ordering::SeqCst));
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
    let backend = Arc::new(FailOnce { svc, stop: AtomicBool::new(true), start: AtomicBool::new(false) });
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
    ctl.backend = Arc::new(FailOnce { svc: svc.clone(), stop: AtomicBool::new(true), start: AtomicBool::new(false) });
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
