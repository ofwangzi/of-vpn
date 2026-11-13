use super::*;
use ofvpn_core::secrets::FileStore;
use std::sync::atomic::{AtomicUsize, Ordering};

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
            Request::Start { config } => {
                ofvpn_service::supervisor::validate_config(config, &self.rules)?;
                self.started.lock().unwrap().push(config.clone());
                Response::Error { message: "fake service: validated, not started".into() }
            }
            Request::Stop => {
                self.stops.fetch_add(1, Ordering::SeqCst);
                Response::Status(CoreStatus::default())
            }
            _ => Response::Status(CoreStatus::default()),
        })
    }
    fn install(&self) -> Result<(), String> {
        Err("no install in tests".into())
    }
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
         hysteria2://fakepw@203.0.113.6:443?sni=h3.example.com&pinPubSha256={pk}&insecure=1#Hy2 pinned+insecure"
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
    let variants = [
        ("plain", false, None),
        ("isp", true, None),
        ("rules", false, Some(json!({"cnDirect": true, "rules": rules.clone()}))),
        ("global", true, Some(json!({"cnDirect": false, "rules": rules}))),
    ];
    for (variant, isp, routing) in variants {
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
            };
            ctl.save_isp(cfg, Some("fake-isp-pw".into())).unwrap();
        }
        if let Some(r) = &routing {
            ctl.set_settings(&json!({ "routing": r })).unwrap();
            let bad = json!({"routing": {"rules": [{"id": "x", "kind": "domainSuffix", "value": "dns.google", "action": "direct"}]}});
            assert!(ctl.set_settings(&bad).is_err(), "DoH resolver direct refused");
        }
        let st = ctl.state();
        if routing.is_some() {
            assert_eq!(st.settings["routing"]["rules"][5]["value"], "Game.exe", "stored as typed (exe case kept)");
        }
        assert!(st.nodes.iter().find(|n| n.name == "Hy2 certonly").unwrap().skipped, "pinSHA256-only skipped on 1.14");
        assert_eq!(st.settings["coreVersion"], "1.14.4");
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
        let s = cfg.to_string();
        assert!(!s.contains("certificate_sha256\""), "no 1.15-only field");
        assert!(s.contains("certificate_public_key_sha256"));
        let obs = cfg["outbounds"].as_array().unwrap();
        for t in ["vless", "vmess", "trojan", "shadowsocks", "tuic", "hysteria2"] {
            assert!(obs.iter().any(|o| o["type"] == t), "{variant}: {t} generated");
        }
        // insecure third-party node exists (allowed) but never in auto
        let auto = obs.iter().find(|o| o["tag"] == "auto").unwrap();
        assert!(!auto["outbounds"].as_array().unwrap().iter().any(|t| t == "香港 02"));
        // ISP exit: only our own nodes are generated (ISP account never goes via third parties)
        assert_eq!(obs.iter().any(|o| o["tag"] == "香港 02"), !isp, "{variant}");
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
        let final_out = if isp { "isp-exit" } else { "proxy" };
        assert_eq!(cfg["route"]["final"], final_out, "{variant}: final never direct");
        let rr = cfg["route"]["rules"].as_array().unwrap();
        let cn = json!({ "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" });
        assert_eq!(rr.contains(&cn), variant != "global", "{variant}: 国内直连 switch");
        if routing.is_some() {
            assert!(rr.contains(&json!({ "process_name": ["Game.exe"], "outbound": "direct" })));
            assert!(rr.contains(&json!({ "domain": ["www.baidu.com"], "outbound": final_out })));
            assert!(rr.contains(&json!({ "process_path": ["C:\\Program Files\\Tool\\tool.exe"], "outbound": final_out })));
            assert!(!s.contains("disabled.example"));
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

/// Round 2 item 3: if no node name can be pinned through foreign DoH, connecting is refused with
/// a clear message — no CN / plain DNS fallback; a partly pinned list connects without the rest.
#[test]
fn unpinnable_nodes_refuse_to_connect() {
    let d = tmp("nopin");
    let (mut ctl, sink, svc) = mk(&d);
    ctl.set_pin_resolver(Arc::new(|_: &str| None));
    ctl.import(&links(), false, Some("t".into())).unwrap();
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
