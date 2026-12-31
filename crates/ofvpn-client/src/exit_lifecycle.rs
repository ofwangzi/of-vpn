//! 退出与应用内更新生命周期协调器。
//!
//! 防止 `quit()`、`install_update()` 与最终 `RunEvent::Exit` 并发重叠造成不一致状态：
//! * 互斥 `Quitting` 与 `Updating`：退出期间拒绝新的更新安装；更新安装期间拒绝重复的
//!   `install_update()` 并将并发 `quit()` 挂起至更新中止后顺序执行（若更新成功启动则直接退出）。
//! * 串行化失败恢复（`ai_guard_restore_after_failed_exit`）与最终退出清理
//!   （`ai_guard_prepare_exit`），彻底消除 `JoinError` 恢复与 `RunEvent::Exit` 之间的 TOCTOU 窗口，
//!   保证已提交退出或进入 `RunEvent::Exit` 后绝不会残留重新下发的 NRPT 规则。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuitStart {
    /// 已进入 `Quitting` 阶段，调用方继续执行 `hotkeys::stop_for_exit` 与 `ctl.shutdown()`。
    Proceed,
    /// 当前正在执行 `install_update()`；已记录待执行退出请求，若更新未触发退出则在更新结束后自动退出。
    DeferredUntilUpdateFinishes,
    /// 已处于退出流程或最终退出阶段，无需重复执行。
    AlreadyQuitting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateStart {
    /// 已进入 `Updating` 阶段，调用方继续执行 `ctl.install_update()`。
    Proceed,
    /// 已有一次 `install_update()` 正在执行，拒绝并发重复启动安装器。
    AlreadyUpdating,
    /// 应用已进入退出流程，拒绝启动更新安装器。
    Quitting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateRecovery {
    /// `true` 表示确实执行了失败恢复并退回 `Running`（未与最终退出冲突）。
    pub restored: bool,
    /// `true` 表示更新期间收到了并发 `quit()` 请求，调用方应在恢复后触发干净退出。
    pub should_quit: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecyclePhase {
    Running,
    Updating,
    Quitting,
    Exiting { ai_guard_cleaned: bool },
}

struct ExitState {
    phase: LifecyclePhase,
    quit_pending: bool,
}

/// 进程级退出与更新安装生命周期状态机。
///
/// 锁序：`ai_guard_exit_gate` -> `state`（`state` 仅在纳秒级内存状态切换时持有，
/// 绝不跨越阻塞 IPC、UAC 或 `ctl.shutdown()` / `ctl.install_update()`）。
pub struct ExitCoordinator {
    quitting: AtomicBool,
    state: Mutex<ExitState>,
    ai_guard_exit_gate: Mutex<()>,
}

impl Default for ExitCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ExitCoordinator {
    pub const fn new() -> Self {
        Self {
            quitting: AtomicBool::new(false),
            state: Mutex::new(ExitState { phase: LifecyclePhase::Running, quit_pending: false }),
            ai_guard_exit_gate: Mutex::new(()),
        }
    }

    /// 供后台轮询、网络监听与全局热键回调无锁检查应用是否已进入退出流程。
    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::Acquire)
    }

    /// `quit()` 入口状态转移。
    pub fn begin_quit(&self) -> QuitStart {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match s.phase {
            LifecyclePhase::Running => {
                s.phase = LifecyclePhase::Quitting;
                s.quit_pending = false;
                self.quitting.store(true, Ordering::Release);
                QuitStart::Proceed
            }
            LifecyclePhase::Updating => {
                s.quit_pending = true;
                QuitStart::DeferredUntilUpdateFinishes
            }
            LifecyclePhase::Quitting | LifecyclePhase::Exiting { .. } => QuitStart::AlreadyQuitting,
        }
    }

    /// `install_update()` 入口状态转移。
    pub fn begin_update(&self) -> UpdateStart {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match s.phase {
            LifecyclePhase::Running => {
                s.phase = LifecyclePhase::Updating;
                s.quit_pending = false;
                UpdateStart::Proceed
            }
            LifecyclePhase::Updating => UpdateStart::AlreadyUpdating,
            LifecyclePhase::Quitting | LifecyclePhase::Exiting { .. } => UpdateStart::Quitting,
        }
    }

    /// `ctl.shutdown()` 成功完成（已执行 `ai_guard_prepare_exit()`）后提交退出。
    pub fn commit_quit_exit(&self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.phase = LifecyclePhase::Exiting { ai_guard_cleaned: true };
        s.quit_pending = false;
        self.quitting.store(true, Ordering::Release);
    }

    /// `ctl.install_update()` 返回 `Ok(true)`（已启动安装器并执行 `ai_guard_prepare_exit()`）后提交退出。
    pub fn commit_update_exit(&self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.phase = LifecyclePhase::Exiting { ai_guard_cleaned: true };
        s.quit_pending = false;
        self.quitting.store(true, Ordering::Release);
    }

    /// `ctl.install_update()` 正常返回 `Ok(false)` 或 `Err(UserError)`（未调用 `ai_guard_prepare_exit()`）
    /// 时退出 `Updating` 状态。若更新期间收到了并发 `quit()` 请求，返回 `true`。
    pub fn finish_update_without_exit(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if s.phase == LifecyclePhase::Updating {
            s.phase = LifecyclePhase::Running;
            std::mem::take(&mut s.quit_pending)
        } else {
            false
        }
    }

    /// `ctl.shutdown()` 任务发生 `JoinError` 异常中止时，在 `ai_guard_exit_gate` 保护下执行恢复。
    /// 返回 `true` 表示应用已回退到 `Running`（调用方需恢复热键）；若已提交或进入最终退出则返回 `false`。
    pub fn recover_failed_quit(&self, restore: impl FnOnce()) -> bool {
        let _gate = self.ai_guard_exit_gate.lock().unwrap_or_else(|p| p.into_inner());
        {
            let s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if s.phase != LifecyclePhase::Quitting {
                return false;
            }
        }
        restore();
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match s.phase {
            LifecyclePhase::Quitting => {
                s.phase = LifecyclePhase::Running;
                s.quit_pending = false;
                self.quitting.store(false, Ordering::Release);
                true
            }
            LifecyclePhase::Exiting { ref mut ai_guard_cleaned } => {
                // `RunEvent::Exit` 在 `restore()` 期间到达并正在等待 `ai_guard_exit_gate`：
                // 确保其拿到门锁后一定会执行 `prepare_exit()` 撤销本次恢复。
                *ai_guard_cleaned = false;
                false
            }
            LifecyclePhase::Running | LifecyclePhase::Updating => false,
        }
    }

    /// 兜底：若 `recover_failed_quit` 自身的阻塞任务也异常中止，避免状态机永久卡在 `Quitting`。
    pub fn abort_failed_quit_recovery(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if s.phase == LifecyclePhase::Quitting {
            s.phase = LifecyclePhase::Running;
            s.quit_pending = false;
            self.quitting.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// `ctl.install_update()` 任务发生 `JoinError` 异常中止时，在 `ai_guard_exit_gate` 保护下执行恢复。
    pub fn recover_failed_update(&self, restore: impl FnOnce()) -> UpdateRecovery {
        let _gate = self.ai_guard_exit_gate.lock().unwrap_or_else(|p| p.into_inner());
        {
            let s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if s.phase != LifecyclePhase::Updating {
                return UpdateRecovery { restored: false, should_quit: false };
            }
        }
        restore();
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match s.phase {
            LifecyclePhase::Updating => {
                s.phase = LifecyclePhase::Running;
                let should_quit = std::mem::take(&mut s.quit_pending);
                UpdateRecovery { restored: true, should_quit }
            }
            LifecyclePhase::Exiting { ref mut ai_guard_cleaned } => {
                *ai_guard_cleaned = false;
                UpdateRecovery { restored: false, should_quit: false }
            }
            LifecyclePhase::Running | LifecyclePhase::Quitting => {
                UpdateRecovery { restored: false, should_quit: false }
            }
        }
    }

    /// `RunEvent::Exit` 入口：立即进入不可逆的 `Exiting` 阶段，并在 `ai_guard_exit_gate` 内按需执行兜底
    /// `ai_guard_prepare_exit()`。返回 `true` 表示本次执行了兜底清理。
    pub fn on_run_event_exit(&self, prepare_exit: impl FnOnce()) -> bool {
        self.quitting.store(true, Ordering::Release);
        {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            s.quit_pending = false;
            if !matches!(s.phase, LifecyclePhase::Exiting { .. }) {
                s.phase = LifecyclePhase::Exiting { ai_guard_cleaned: false };
            }
        }
        let _gate = self.ai_guard_exit_gate.lock().unwrap_or_else(|p| p.into_inner());
        let need_cleanup = {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match s.phase {
                LifecyclePhase::Exiting { ref mut ai_guard_cleaned } => {
                    if *ai_guard_cleaned {
                        false
                    } else {
                        *ai_guard_cleaned = true;
                        true
                    }
                }
                _ => {
                    s.phase = LifecyclePhase::Exiting { ai_guard_cleaned: true };
                    true
                }
            }
        };
        if need_cleanup {
            prepare_exit();
        }
        need_cleanup
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn install_update_rejects_when_quitting_or_already_updating() {
        let coord = ExitCoordinator::new();
        assert!(!coord.is_quitting());

        // Overlapping quit -> install_update must be rejected immediately.
        assert_eq!(coord.begin_quit(), QuitStart::Proceed);
        assert!(coord.is_quitting());
        assert_eq!(coord.begin_quit(), QuitStart::AlreadyQuitting);
        assert_eq!(coord.begin_update(), UpdateStart::Quitting);

        // Failed quit recovers cleanly back to Running.
        let restores = AtomicUsize::new(0);
        assert!(coord.recover_failed_quit(|| {
            restores.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(restores.load(Ordering::SeqCst), 1);
        assert!(!coord.is_quitting());

        // Duplicate concurrent install_update must be rejected.
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);
        assert_eq!(coord.begin_update(), UpdateStart::AlreadyUpdating);
        assert!(!coord.is_quitting());

        // Normal update failure returns to Running without quitting.
        assert!(!coord.finish_update_without_exit());
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);
        coord.commit_update_exit();
        assert!(coord.is_quitting());
        assert_eq!(coord.begin_update(), UpdateStart::Quitting);
        assert_eq!(coord.begin_quit(), QuitStart::AlreadyQuitting);
    }

    #[test]
    fn quit_during_update_defers_until_update_aborts_and_never_overlaps() {
        let coord = ExitCoordinator::new();
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);

        // Quit arrives while update is in progress: must defer rather than overlap.
        assert_eq!(coord.begin_quit(), QuitStart::DeferredUntilUpdateFinishes);
        assert!(!coord.is_quitting(), "deferred quit must not flip QUITTING while update is still interactive");

        // Normal update abort (e.g. UAC cancel) signals caller to run deferred quit.
        assert!(coord.finish_update_without_exit());
        assert_eq!(coord.begin_quit(), QuitStart::Proceed);
        coord.commit_quit_exit();

        // RunEvent::Exit skips redundant cleanup after commit_quit_exit.
        let cleanups = AtomicUsize::new(0);
        assert!(!coord.on_run_event_exit(|| {
            cleanups.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(cleanups.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn quit_during_panicking_update_recovers_then_triggers_deferred_quit() {
        let coord = ExitCoordinator::new();
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);
        assert_eq!(coord.begin_quit(), QuitStart::DeferredUntilUpdateFinishes);

        let restores = AtomicUsize::new(0);
        let rec = coord.recover_failed_update(|| {
            restores.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(rec, UpdateRecovery { restored: true, should_quit: true });
        assert_eq!(restores.load(Ordering::SeqCst), 1);
        // Now deferred quit can proceed cleanly.
        assert_eq!(coord.begin_quit(), QuitStart::Proceed);
    }

    #[test]
    fn run_event_exit_blocks_subsequent_quit_and_update_panic_recovery() {
        // 1. RunEvent::Exit fires before quit's JoinError recovery runs.
        let coord = ExitCoordinator::new();
        assert_eq!(coord.begin_quit(), QuitStart::Proceed);
        let cleanups = AtomicUsize::new(0);
        assert!(coord.on_run_event_exit(|| {
            cleanups.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);

        let restores = AtomicUsize::new(0);
        assert!(!coord.recover_failed_quit(|| {
            restores.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(restores.load(Ordering::SeqCst), 0, "must not restore AI Guard after RunEvent::Exit");
        assert!(coord.is_quitting(), "must not clear QUITTING after RunEvent::Exit");

        // 2. RunEvent::Exit fires before install_update's JoinError recovery runs.
        let coord2 = ExitCoordinator::new();
        assert_eq!(coord2.begin_update(), UpdateStart::Proceed);
        let cleanups2 = AtomicUsize::new(0);
        assert!(coord2.on_run_event_exit(|| {
            cleanups2.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(cleanups2.load(Ordering::SeqCst), 1);

        let restores2 = AtomicUsize::new(0);
        let rec = coord2.recover_failed_update(|| {
            restores2.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(rec, UpdateRecovery { restored: false, should_quit: false });
        assert_eq!(restores2.load(Ordering::SeqCst), 0, "must not restore AI Guard after RunEvent::Exit");
    }

    #[test]
    fn run_event_exit_waits_for_inflight_recovery_and_cleans_up_after_it() {
        let coord = Arc::new(ExitCoordinator::new());
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);

        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let coord_rec = coord.clone();
        let events_rec = events.clone();
        let t_rec = std::thread::spawn(move || {
            coord_rec.recover_failed_update(|| {
                events_rec.lock().unwrap().push("restore_start");
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                events_rec.lock().unwrap().push("restore_end");
            })
        });

        entered_rx.recv_timeout(Duration::from_secs(5)).expect("recovery must enter restore");

        let coord_exit = coord.clone();
        let events_exit = events.clone();
        let t_exit = std::thread::spawn(move || {
            coord_exit.on_run_event_exit(|| {
                events_exit.lock().unwrap().push("prepare_exit");
            })
        });

        // Give RunEvent::Exit a moment to observe Updating -> Exiting and block on ai_guard_exit_gate.
        std::thread::sleep(Duration::from_millis(30));
        assert!(coord.is_quitting());
        release_tx.send(()).unwrap();

        let rec = t_rec.join().unwrap();
        let cleaned = t_exit.join().unwrap();
        assert_eq!(rec, UpdateRecovery { restored: false, should_quit: false });
        assert!(cleaned, "RunEvent::Exit must run prepare_exit after an in-flight recovery finishes");
        assert_eq!(
            *events.lock().unwrap(),
            vec!["restore_start", "restore_end", "prepare_exit"],
            "final exit cleanup must always execute strictly after in-flight recovery"
        );
    }

    #[test]
    fn commit_update_exit_prevents_stale_quit_recovery_and_skips_duplicate_exit_cleanup() {
        let coord = ExitCoordinator::new();
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);
        assert_eq!(coord.begin_quit(), QuitStart::DeferredUntilUpdateFinishes);

        // Update launches installer and commits exit.
        coord.commit_update_exit();
        assert!(coord.is_quitting());

        // Any stale recovery attempt must be a no-op.
        let restores = AtomicUsize::new(0);
        assert!(!coord.recover_failed_quit(|| {
            restores.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(
            coord.recover_failed_update(|| {
                restores.fetch_add(1, Ordering::SeqCst);
            }),
            UpdateRecovery { restored: false, should_quit: false }
        );
        assert_eq!(restores.load(Ordering::SeqCst), 0);

        // RunEvent::Exit sees ai_guard_cleaned == true and skips redundant prepare_exit.
        let cleanups = AtomicUsize::new(0);
        assert!(!coord.on_run_event_exit(|| {
            cleanups.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(cleanups.load(Ordering::SeqCst), 0);
    }
}
