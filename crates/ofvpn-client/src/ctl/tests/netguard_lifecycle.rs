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
    let status = svc.clone();
    let writer = proxy.clone();
    ctl.set_netguard_probe(move || {
        if status.status.lock().unwrap().running {
            writer.write(&ProxyState { flags: AUTO_PROXY_URL, ..Default::default() }).unwrap();
        }
        NetworkSnapshot::default()
    });
    ctl.connect();
    wait_for("stopped", || ctl.state().conn == "off");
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
