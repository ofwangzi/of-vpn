//! Cold-login readiness. No registration changes, repair prompts or proxy changes while waiting.
use super::*;

pub(super) const WINDOW: Duration = Duration::from_secs(30);
pub(super) const NETWORK_PENDING: &str = "网络尚未就绪，请联网后手动连接";
const POLL: Duration = Duration::from_millis(500);

/// Retain the actual source and endpoint, not just its display name: a subscription refresh
/// can replace a node while Windows is bringing up the service or acquiring a route.
pub(super) struct Plan {
    epoch: u64,
    selected: Option<String>,
    node: Node,
    pub(super) sent_start: bool,
}

impl Plan {
    pub(super) fn capture(g: &Inner) -> Result<Option<Self>, String> {
        if !g.settings.autostart || !g.settings.auto_connect_on_start || g.conn != "off" || g.disconnect_requested {
            return Ok(None);
        }
        let Some(last) = &g.settings.last_connected_line else { return Ok(None) };
        let Some(node) = Self::eligible(g, last) else {
            return Err(format!("上次连接成功的线路「{last}」当前不可用，已跳过开机自动连接"));
        };
        Ok(Some(Self { epoch: g.gen, selected: g.settings.selected.clone(), node, sent_start: false }))
    }

    fn eligible(g: &Inner, name: &str) -> Option<Node> {
        let core = CoreVersion::parse(&g.settings.core_version)?;
        let (nodes, source_ids) = Ctl::expanded_nodes_with_source(g);
        let mut matches = nodes.into_iter().filter(|n| n.name == name);
        let node = matches.next()?;
        (matches.next().is_none()
            && Ctl::node_skip_reason(g, &node, &core).is_none()
            && Ctl::node_in_isp_entry(&g.settings.isp, &node, source_ids.get(&node.name)))
        .then_some(node)
    }

    pub(super) fn target(&self) -> &str {
        &self.node.name
    }

    pub(super) fn pending(&self, g: &Inner) -> bool {
        g.gen == self.epoch && g.conn == "off" && !g.disconnect_requested && self.unchanged(g)
    }

    fn unchanged(&self, g: &Inner) -> bool {
        g.settings.autostart
            && g.settings.auto_connect_on_start
            && g.settings.selected == self.selected
            && g.settings.last_connected_line.as_deref() == Some(self.target())
    }

    pub(super) fn validate(&self, g: &Inner) -> Result<(), String> {
        if !self.unchanged(g) || Self::eligible(g, self.target()).as_ref() != Some(&self.node) {
            return Err("开机自动连接已跳过".into());
        }
        Ok(())
    }

    /// Only probe the verified local service and local route table. Neither a transient missing
    /// pipe nor a delayed Wi-Fi connection is a reason to run the elevated installer.
    pub(super) fn wait(
        &self,
        ctl: &Ctl,
        now: impl Fn() -> Instant,
        pause: impl Fn(Duration),
    ) -> Result<bool, &'static str> {
        let deadline = now() + WINDOW;
        let mut reason = user_error::msg("SERVICE_NOT_RUNNING");
        loop {
            if !self.pending(&ctl.lock()) {
                return Ok(false);
            }
            let left = deadline.saturating_duration_since(now());
            if left.is_zero() {
                return Err(reason);
            }
            if !ctl.backend.startup_route_ready() {
                reason = NETWORK_PENDING;
            } else {
                reason = user_error::msg("SERVICE_NOT_RUNNING");
                match ctl.backend.startup_status(left.min(ipc::PING_TIMEOUT)) {
                    Ok(Response::Status(st)) if st.running || st.wanted || st.protected => {
                        // The scheduler owns adoption; never replace or stop an existing session.
                        return Ok(false);
                    }
                    Ok(Response::Status(_)) if now() < deadline => return Ok(self.pending(&ctl.lock())),
                    Err(e) if e.contains(ipc::ERR_UNVERIFIED) => return Err(user_error::msg("SERVICE_IPC")),
                    Err(_) => {}
                    _ => return Err(user_error::msg("SERVICE_IPC")),
                }
            }
            let left = deadline.saturating_duration_since(now());
            if left.is_zero() {
                return Err(reason);
            }
            pause(left.min(POLL));
        }
    }
}

#[cfg(windows)]
pub(super) fn route_ready() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: IP Helper owns a variable-length array with NumEntries rows. Only borrow the rows
    // until FreeMibTable. This local route check sends no traffic and is not an Internet test.
    unsafe {
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return false;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let ready =
            rows.iter().any(|r| r.DestinationPrefix.PrefixLength == 0 && r.Loopback == 0 && r.ValidLifetime != 0);
        FreeMibTable(table.cast());
        ready
    }
}
