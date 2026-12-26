use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::proto::{
    ActionResult, CObjectResult, InstallingToolchainEvent, PipelinedMetadataEvent,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustSingleflightKey {
    pub namespace: String,
    pub action_key: String,
    /// Populated only when `req.link_mode == LinkMode::WorkerNativeLibc as i32`.
    pub max_worker_glibc: Option<(u32, u32)>,
    /// True when either CGU sharding or bitcode sharding is eligible for the request,
    /// preventing `allow_cgu_sharding = false` callers from coalescing onto sharded leaders.
    pub sharding_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CSingleflightKey {
    pub namespace: String,
    pub protocol_version: u32,
    pub target_triple: String,
    pub deployment_target: String,
    pub language: String,
    pub compile_flags: Vec<String>,
    pub preprocessed_digest: String,
    pub msvc_compat_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustFlightAccepted {
    pub job_id: String,
    pub slow_spillover: bool,
    pub is_sharded: bool,
}

#[derive(Debug, Clone)]
pub struct RustFlightCompleted {
    pub result: ActionResult,
    pub matched_action_key: Option<String>,
    pub was_sharded: bool,
    pub executed_speed_score: f64,
    pub binary_delta: Option<crate::proto::BinaryDeltaDelivery>,
    pub fast_rmeta_mismatch: bool,
}

#[derive(Debug, Clone)]
pub enum RustFlightTerminal {
    Completed(RustFlightCompleted),
    Fallback,
}

#[derive(Debug, Clone, Default)]
pub struct RustFlightState {
    pub installing_toolchain: Option<InstallingToolchainEvent>,
    pub accepted: Option<RustFlightAccepted>,
    pub pipelined: Option<PipelinedMetadataEvent>,
    pub terminal: Option<RustFlightTerminal>,
}

#[derive(Debug, Clone)]
pub struct CFlightCompleted {
    pub result: CObjectResult,
    pub worker_clang_version: String,
}

#[derive(Debug, Clone)]
pub enum CFlightTerminal {
    Completed(CFlightCompleted),
    Fallback,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SingleflightMetrics {
    pub in_flight: usize,
    pub waiters: usize,
    pub coalesced_total: u64,
}

pub enum RustJoinOrStart {
    Leader {
        leader: RustLeaderGuard,
        subscriber: RustSubscriberGuard,
        all_gone_rx: watch::Receiver<bool>,
    },
    Follower(RustFollowerGuard),
}

pub enum CJoinOrStart {
    Leader {
        leader: CLeaderGuard,
        subscriber: CSubscriberGuard,
        all_gone_rx: watch::Receiver<bool>,
    },
    Follower(CFollowerGuard),
}

#[derive(Debug)]
struct RustFlightInner {
    key: RustSingleflightKey,
    state_tx: watch::Sender<RustFlightState>,
    all_gone_tx: watch::Sender<bool>,
    /// Mutated exclusively while holding `InFlightCompileRegistry::inner`.
    active_subscribers: AtomicUsize,
    /// Mutated exclusively while holding `InFlightCompileRegistry::inner`.
    finished: AtomicBool,
}

#[derive(Debug)]
struct CFlightInner {
    key: CSingleflightKey,
    state_tx: watch::Sender<Option<CFlightTerminal>>,
    all_gone_tx: watch::Sender<bool>,
    /// Mutated exclusively while holding `InFlightCompileRegistry::inner`.
    active_subscribers: AtomicUsize,
    /// Mutated exclusively while holding `InFlightCompileRegistry::inner`.
    finished: AtomicBool,
}

#[derive(Debug, Default)]
struct RegistryInner {
    rust_flights: HashMap<RustSingleflightKey, Arc<RustFlightInner>>,
    c_flights: HashMap<CSingleflightKey, Arc<CFlightInner>>,
    waiters: usize,
    coalesced_total: u64,
}

/// Namespace-isolated in-flight compilation coalescing registry for Rust (`Execute`)
/// and C/C++ (`ExecuteC`) requests.
#[derive(Debug, Default)]
pub struct InFlightCompileRegistry {
    inner: Mutex<RegistryInner>,
}

impl InFlightCompileRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn is_rust_flight_joinable(flight: &RustFlightInner) -> bool {
        flight.active_subscribers.load(Ordering::Relaxed) > 0
            && !flight.finished.load(Ordering::Relaxed)
    }

    fn is_c_flight_joinable(flight: &CFlightInner) -> bool {
        flight.active_subscribers.load(Ordering::Relaxed) > 0
            && !flight.finished.load(Ordering::Relaxed)
    }

    fn attach_rust_follower(
        self: &Arc<Self>,
        inner: &mut RegistryInner,
        flight: &Arc<RustFlightInner>,
    ) -> RustFollowerGuard {
        flight.active_subscribers.fetch_add(1, Ordering::Relaxed);
        inner.waiters += 1;
        inner.coalesced_total += 1;
        let state_rx = flight.state_tx.subscribe();
        RustFollowerGuard {
            _subscriber: RustSubscriberGuard {
                registry: Arc::clone(self),
                flight: Arc::clone(flight),
                is_follower: true,
            },
            state_rx,
        }
    }

    fn attach_c_follower(
        self: &Arc<Self>,
        inner: &mut RegistryInner,
        flight: &Arc<CFlightInner>,
    ) -> CFollowerGuard {
        flight.active_subscribers.fetch_add(1, Ordering::Relaxed);
        inner.waiters += 1;
        inner.coalesced_total += 1;
        let state_rx = flight.state_tx.subscribe();
        CFollowerGuard {
            _subscriber: CSubscriberGuard {
                registry: Arc::clone(self),
                flight: Arc::clone(flight),
                is_follower: true,
            },
            state_rx,
        }
    }

    /// Fast-path attach to an existing Rust flight without creating one.
    pub fn try_join_rust(self: &Arc<Self>, key: &RustSingleflightKey) -> Option<RustFollowerGuard> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let flight = inner.rust_flights.get(key).cloned()?;
        if !Self::is_rust_flight_joinable(&flight) {
            return None;
        }
        Some(self.attach_rust_follower(&mut inner, &flight))
    }

    /// Atomically attach to an existing Rust flight or start a new leader flight.
    pub fn join_or_start_rust(self: &Arc<Self>, key: RustSingleflightKey) -> RustJoinOrStart {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(flight) = inner.rust_flights.get(&key).cloned() {
            if Self::is_rust_flight_joinable(&flight) {
                return RustJoinOrStart::Follower(self.attach_rust_follower(&mut inner, &flight));
            }
            inner.rust_flights.remove(&key);
        }

        let (state_tx, _state_rx) = watch::channel(RustFlightState::default());
        let (all_gone_tx, all_gone_rx) = watch::channel(false);
        let flight = Arc::new(RustFlightInner {
            key: key.clone(),
            state_tx,
            all_gone_tx,
            active_subscribers: AtomicUsize::new(1),
            finished: AtomicBool::new(false),
        });
        inner.rust_flights.insert(key, Arc::clone(&flight));
        RustJoinOrStart::Leader {
            leader: RustLeaderGuard {
                registry: Arc::clone(self),
                flight: Arc::clone(&flight),
                finished: false,
            },
            subscriber: RustSubscriberGuard {
                registry: Arc::clone(self),
                flight,
                is_follower: false,
            },
            all_gone_rx,
        }
    }

    /// Atomically attach to an existing C/C++ flight or start a new leader flight.
    pub fn join_or_start_c(self: &Arc<Self>, key: CSingleflightKey) -> CJoinOrStart {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(flight) = inner.c_flights.get(&key).cloned() {
            if Self::is_c_flight_joinable(&flight) {
                return CJoinOrStart::Follower(self.attach_c_follower(&mut inner, &flight));
            }
            inner.c_flights.remove(&key);
        }

        let (state_tx, _state_rx) = watch::channel(None);
        let (all_gone_tx, all_gone_rx) = watch::channel(false);
        let flight = Arc::new(CFlightInner {
            key: key.clone(),
            state_tx,
            all_gone_tx,
            active_subscribers: AtomicUsize::new(1),
            finished: AtomicBool::new(false),
        });
        inner.c_flights.insert(key, Arc::clone(&flight));
        CJoinOrStart::Leader {
            leader: CLeaderGuard {
                registry: Arc::clone(self),
                flight: Arc::clone(&flight),
                finished: false,
            },
            subscriber: CSubscriberGuard {
                registry: Arc::clone(self),
                flight,
                is_follower: false,
            },
            all_gone_rx,
        }
    }

    /// Removes all active entries for `namespace` from the lookup maps so future requests
    /// do not attach to pre-purge flights; already-attached waiters finish normally.
    pub fn evict_namespace(&self, namespace: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.rust_flights.retain(|k, _| k.namespace != namespace);
        inner.c_flights.retain(|k, _| k.namespace != namespace);
    }

    /// Point-in-time singleflight metrics snapshot (single leaf lock acquisition).
    pub fn metrics(&self) -> SingleflightMetrics {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        SingleflightMetrics {
            in_flight: inner.rust_flights.len() + inner.c_flights.len(),
            waiters: inner.waiters,
            coalesced_total: inner.coalesced_total,
        }
    }
}

#[derive(Debug)]
pub struct RustLeaderGuard {
    registry: Arc<InFlightCompileRegistry>,
    flight: Arc<RustFlightInner>,
    finished: bool,
}

impl RustLeaderGuard {
    pub fn set_installing_toolchain(&self, ev: InstallingToolchainEvent) {
        self.flight.state_tx.send_if_modified(|s| {
            if s.terminal.is_some() || s.installing_toolchain.is_some() {
                false
            } else {
                s.installing_toolchain = Some(ev);
                true
            }
        });
    }

    pub fn set_accepted(&self, accepted: RustFlightAccepted) {
        self.flight.state_tx.send_if_modified(|s| {
            if s.terminal.is_some() {
                false
            } else {
                s.accepted = Some(accepted);
                true
            }
        });
    }

    pub fn set_pipelined(&self, pipelined: PipelinedMetadataEvent) {
        self.flight.state_tx.send_if_modified(|s| {
            if s.terminal.is_some() || s.pipelined.is_some() {
                false
            } else {
                s.pipelined = Some(pipelined);
                true
            }
        });
    }

    fn finish_inner(&mut self, terminal: RustFlightTerminal) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut inner = self
                .registry
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            self.flight.finished.store(true, Ordering::Relaxed);
            if inner
                .rust_flights
                .get(&self.flight.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
            {
                inner.rust_flights.remove(&self.flight.key);
            }
        }
        self.flight.state_tx.send_if_modified(|s| {
            if s.terminal.is_some() {
                false
            } else {
                s.terminal = Some(terminal);
                true
            }
        });
    }

    pub fn finish(mut self, terminal: RustFlightTerminal) {
        self.finish_inner(terminal);
    }
}

impl Drop for RustLeaderGuard {
    fn drop(&mut self) {
        self.finish_inner(RustFlightTerminal::Fallback);
    }
}

#[derive(Debug)]
pub struct RustSubscriberGuard {
    registry: Arc<InFlightCompileRegistry>,
    flight: Arc<RustFlightInner>,
    is_follower: bool,
}

impl Drop for RustSubscriberGuard {
    fn drop(&mut self) {
        let remaining = {
            let mut inner = self
                .registry
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if self.is_follower {
                inner.waiters = inner.waiters.saturating_sub(1);
            }
            let cur = self.flight.active_subscribers.load(Ordering::Relaxed);
            let remaining = cur.saturating_sub(1);
            self.flight
                .active_subscribers
                .store(remaining, Ordering::Relaxed);
            if remaining == 0
                && inner
                    .rust_flights
                    .get(&self.flight.key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
            {
                inner.rust_flights.remove(&self.flight.key);
            }
            remaining
        };
        if remaining == 0 {
            let _ = self.flight.all_gone_tx.send(true);
        }
    }
}

#[derive(Debug)]
pub struct RustFollowerGuard {
    _subscriber: RustSubscriberGuard,
    state_rx: watch::Receiver<RustFlightState>,
}

impl RustFollowerGuard {
    pub fn state_rx(&mut self) -> &mut watch::Receiver<RustFlightState> {
        &mut self.state_rx
    }
}

#[derive(Debug)]
pub struct CLeaderGuard {
    registry: Arc<InFlightCompileRegistry>,
    flight: Arc<CFlightInner>,
    finished: bool,
}

impl CLeaderGuard {
    fn finish_inner(&mut self, terminal: CFlightTerminal) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut inner = self
                .registry
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            self.flight.finished.store(true, Ordering::Relaxed);
            if inner
                .c_flights
                .get(&self.flight.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
            {
                inner.c_flights.remove(&self.flight.key);
            }
        }
        self.flight.state_tx.send_if_modified(|s| {
            if s.is_some() {
                false
            } else {
                *s = Some(terminal);
                true
            }
        });
    }

    pub fn finish(mut self, terminal: CFlightTerminal) {
        self.finish_inner(terminal);
    }
}

impl Drop for CLeaderGuard {
    fn drop(&mut self) {
        self.finish_inner(CFlightTerminal::Fallback);
    }
}

#[derive(Debug)]
pub struct CSubscriberGuard {
    registry: Arc<InFlightCompileRegistry>,
    flight: Arc<CFlightInner>,
    is_follower: bool,
}

impl Drop for CSubscriberGuard {
    fn drop(&mut self) {
        let remaining = {
            let mut inner = self
                .registry
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if self.is_follower {
                inner.waiters = inner.waiters.saturating_sub(1);
            }
            let cur = self.flight.active_subscribers.load(Ordering::Relaxed);
            let remaining = cur.saturating_sub(1);
            self.flight
                .active_subscribers
                .store(remaining, Ordering::Relaxed);
            if remaining == 0
                && inner
                    .c_flights
                    .get(&self.flight.key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
            {
                inner.c_flights.remove(&self.flight.key);
            }
            remaining
        };
        if remaining == 0 {
            let _ = self.flight.all_gone_tx.send(true);
        }
    }
}

#[derive(Debug)]
pub struct CFollowerGuard {
    _subscriber: CSubscriberGuard,
    state_rx: watch::Receiver<Option<CFlightTerminal>>,
}

impl CFollowerGuard {
    pub async fn wait_terminal(&mut self) -> CFlightTerminal {
        loop {
            if let Some(term) = self.state_rx.borrow_and_update().clone() {
                return term;
            }
            if self.state_rx.changed().await.is_err() {
                return CFlightTerminal::Fallback;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::OutputFile;

    fn rust_key(ns: &str, action_key: &str) -> RustSingleflightKey {
        RustSingleflightKey {
            namespace: ns.to_string(),
            action_key: action_key.to_string(),
            max_worker_glibc: None,
            sharding_eligible: true,
        }
    }

    fn c_key(ns: &str, digest: &str) -> CSingleflightKey {
        CSingleflightKey {
            namespace: ns.to_string(),
            protocol_version: 1,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c++".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: digest.to_string(),
            msvc_compat_version: String::new(),
        }
    }

    fn sample_rust_completed() -> RustFlightCompleted {
        RustFlightCompleted {
            result: ActionResult {
                exit_code: 0,
                outputs: vec![OutputFile {
                    rel_path: "libfoo.rlib".to_string(),
                    digest: "a".repeat(64),
                    size_bytes: 128,
                    is_executable: false,
                }],
                ..Default::default()
            },
            matched_action_key: Some("ak-1".to_string()),
            was_sharded: false,
            executed_speed_score: 1.5,
            binary_delta: None,
            fast_rmeta_mismatch: false,
        }
    }

    fn sample_c_completed() -> CFlightCompleted {
        CFlightCompleted {
            result: CObjectResult {
                exit_code: 0,
                object_file: Some(OutputFile {
                    rel_path: "foo.o".to_string(),
                    digest: "b".repeat(64),
                    size_bytes: 64,
                    is_executable: false,
                }),
                ..Default::default()
            },
            worker_clang_version: "18.1.0".to_string(),
        }
    }

    #[tokio::test]
    async fn rust_singleflight_coalesces_leader_and_follower_and_replays_installing_accepted_and_pipelined_to_late_joiner()
     {
        let registry = InFlightCompileRegistry::new();
        let key = rust_key("acme", "ak-1");

        let (leader, leader_sub, all_gone_rx) = match registry.join_or_start_rust(key.clone()) {
            RustJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            RustJoinOrStart::Follower(_) => panic!("expected leader"),
        };

        let mut early_follower = registry.try_join_rust(&key).expect("expected early join");
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 1,
                waiters: 1,
                coalesced_total: 1,
            }
        );

        leader.set_installing_toolchain(InstallingToolchainEvent {
            rustc_release: "1.86.0".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
        });
        leader.set_accepted(RustFlightAccepted {
            job_id: "job-1".to_string(),
            slow_spillover: true,
            is_sharded: false,
        });
        leader.set_pipelined(PipelinedMetadataEvent {
            metadata: Some(OutputFile {
                rel_path: "libfoo.rmeta".to_string(),
                digest: "c".repeat(64),
                size_bytes: 32,
                is_executable: false,
            }),
            json_artifact_line: b"{\"artifact\":\"libfoo.rmeta\"}".to_vec(),
            is_speculative_fast_rmeta: false,
        });

        {
            let snap = early_follower.state_rx().borrow_and_update().clone();
            assert_eq!(
                snap.installing_toolchain.as_ref().map(|e| e.rustc_release.as_str()),
                Some("1.86.0")
            );
            assert_eq!(
                snap.accepted,
                Some(RustFlightAccepted {
                    job_id: "job-1".to_string(),
                    slow_spillover: true,
                    is_sharded: false,
                })
            );
            assert_eq!(
                snap.pipelined
                    .as_ref()
                    .and_then(|p| p.metadata.as_ref())
                    .map(|m| m.rel_path.as_str()),
                Some("libfoo.rmeta")
            );
            assert!(snap.terminal.is_none());
        }

        // Late joiner must replay installing_toolchain, accepted, and pipelined from watch state.
        let mut late_follower = match registry.join_or_start_rust(key.clone()) {
            RustJoinOrStart::Follower(f) => f,
            RustJoinOrStart::Leader { .. } => panic!("expected follower"),
        };
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 1,
                waiters: 2,
                coalesced_total: 2,
            }
        );
        {
            let snap = late_follower.state_rx().borrow_and_update().clone();
            assert_eq!(
                snap.installing_toolchain.as_ref().map(|e| e.rustc_release.as_str()),
                Some("1.86.0")
            );
            assert_eq!(
                snap.accepted.as_ref().map(|a| a.job_id.as_str()),
                Some("job-1")
            );
            assert_eq!(
                snap.pipelined
                    .as_ref()
                    .and_then(|p| p.metadata.as_ref())
                    .map(|m| m.rel_path.as_str()),
                Some("libfoo.rmeta")
            );
            assert!(snap.terminal.is_none());
        }

        leader.finish(RustFlightTerminal::Completed(sample_rust_completed()));

        for f in [&mut early_follower, &mut late_follower] {
            let snap = f.state_rx().borrow_and_update().clone();
            match snap.terminal {
                Some(RustFlightTerminal::Completed(comp)) => {
                    assert_eq!(comp.result.exit_code, 0);
                    assert_eq!(comp.matched_action_key.as_deref(), Some("ak-1"));
                }
                other => panic!("expected completed terminal, got {other:?}"),
            }
        }

        // After finish, entry is removed from lookup map while waiters remain counted until dropped.
        assert!(registry.try_join_rust(&key).is_none());
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 0,
                waiters: 2,
                coalesced_total: 2,
            }
        );

        drop(early_follower);
        drop(late_follower);
        drop(leader_sub);
        assert!(*all_gone_rx.borrow());
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 0,
                waiters: 0,
                coalesced_total: 2,
            }
        );
    }

    #[tokio::test]
    async fn rust_singleflight_leader_drop_keeps_flight_alive_until_last_follower_drops() {
        let registry = InFlightCompileRegistry::new();
        let key = rust_key("acme", "ak-keepalive");

        let (leader, leader_sub, all_gone_rx) = match registry.join_or_start_rust(key.clone()) {
            RustJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            RustJoinOrStart::Follower(_) => panic!("expected leader"),
        };

        let f1 = registry.try_join_rust(&key).expect("follower 1");
        let f2 = registry.try_join_rust(&key).expect("follower 2");

        // Leader client disconnects: flight remains alive for followers.
        drop(leader_sub);
        assert!(!*all_gone_rx.borrow());
        assert_eq!(registry.metrics().waiters, 2);

        drop(f1);
        assert!(!*all_gone_rx.borrow());
        assert_eq!(registry.metrics().waiters, 1);

        // Last follower drops: all_gone_rx transitions to true and map entry is cleaned up.
        drop(f2);
        assert!(*all_gone_rx.borrow());
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 0,
                waiters: 0,
                coalesced_total: 2,
            }
        );

        drop(leader);
    }

    #[tokio::test]
    async fn rust_singleflight_leader_drop_without_finish_signals_fallback_and_cleans_registry() {
        let registry = InFlightCompileRegistry::new();
        let key = rust_key("acme", "ak-abort");

        let (leader, _leader_sub, _all_gone_rx) = match registry.join_or_start_rust(key.clone()) {
            RustJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            RustJoinOrStart::Follower(_) => panic!("expected leader"),
        };

        let mut follower = registry.try_join_rust(&key).expect("follower");
        // Drop leader without calling finish().
        drop(leader);

        assert_eq!(registry.metrics().in_flight, 0);
        assert!(follower.state_rx().changed().await.is_ok());
        let snap = follower.state_rx().borrow_and_update().clone();
        assert!(matches!(snap.terminal, Some(RustFlightTerminal::Fallback)));

        // New caller can immediately become leader for the same key.
        assert!(matches!(
            registry.join_or_start_rust(key),
            RustJoinOrStart::Leader { .. }
        ));
    }

    #[tokio::test]
    async fn rust_singleflight_evict_namespace_prevents_new_joins_without_aborting_active_waiters() {
        let registry = InFlightCompileRegistry::new();
        let key_a = rust_key("tenant-a", "ak-1");
        let key_b = rust_key("tenant-b", "ak-1");

        let (leader_a1, _sub_a1, _gone_a1) = match registry.join_or_start_rust(key_a.clone()) {
            RustJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            RustJoinOrStart::Follower(_) => panic!("expected leader a1"),
        };
        let mut follower_a1 = registry.try_join_rust(&key_a).expect("follower a1");

        let (_leader_b, _sub_b, _gone_b) = match registry.join_or_start_rust(key_b.clone()) {
            RustJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            RustJoinOrStart::Follower(_) => panic!("expected leader b"),
        };

        registry.evict_namespace("tenant-a");

        // Pre-purge tenant-a entry is evicted; tenant-b remains joinable.
        assert!(registry.try_join_rust(&key_a).is_none());
        assert!(registry.try_join_rust(&key_b).is_some());

        // New tenant-a request starts a fresh leader.
        let (_leader_a2, _sub_a2, _gone_a2) = match registry.join_or_start_rust(key_a.clone()) {
            RustJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            RustJoinOrStart::Follower(_) => panic!("expected leader a2"),
        };

        // Already-attached follower_a1 finishes normally without disturbing leader_a2.
        leader_a1.finish(RustFlightTerminal::Completed(sample_rust_completed()));
        let snap = follower_a1.state_rx().borrow_and_update().clone();
        assert!(matches!(snap.terminal, Some(RustFlightTerminal::Completed(_))));
        drop(follower_a1);
        drop(_sub_a1);

        // Fresh leader_a2 is still active and joinable.
        assert!(registry.try_join_rust(&key_a).is_some());
    }

    #[test]
    fn rust_singleflight_isolates_namespaces_glibc_and_sharding_eligibility() {
        let registry = InFlightCompileRegistry::new();

        let base = RustSingleflightKey {
            namespace: "tenant-a".to_string(),
            action_key: "ak-shared".to_string(),
            max_worker_glibc: Some((2, 31)),
            sharding_eligible: true,
        };
        let other_ns = RustSingleflightKey {
            namespace: "tenant-b".to_string(),
            ..base.clone()
        };
        let public_ns = RustSingleflightKey {
            namespace: crate::action_cache::PUBLIC_NAMESPACE.to_string(),
            ..base.clone()
        };
        let other_glibc = RustSingleflightKey {
            max_worker_glibc: Some((2, 35)),
            ..base.clone()
        };
        let no_glibc = RustSingleflightKey {
            max_worker_glibc: None,
            ..base.clone()
        };
        let no_sharding = RustSingleflightKey {
            sharding_eligible: false,
            ..base.clone()
        };

        let mut guards = Vec::new();
        for k in [
            &base,
            &other_ns,
            &public_ns,
            &other_glibc,
            &no_glibc,
            &no_sharding,
        ] {
            match registry.join_or_start_rust(k.clone()) {
                RustJoinOrStart::Leader {
                    leader,
                    subscriber,
                    ..
                } => guards.push((leader, subscriber)),
                RustJoinOrStart::Follower(_) => {
                    panic!("expected isolated leader for key {k:?}");
                }
            }
        }
        assert_eq!(registry.metrics().in_flight, 6);
        assert_eq!(registry.metrics().coalesced_total, 0);
    }

    #[tokio::test]
    async fn c_singleflight_coalesces_and_cancels_only_when_all_subscribers_drop() {
        let registry = InFlightCompileRegistry::new();
        let key = c_key("acme", "deadbeef");

        let (leader, leader_sub, all_gone_rx) = match registry.join_or_start_c(key.clone()) {
            CJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            CJoinOrStart::Follower(_) => panic!("expected c leader"),
        };

        let mut follower = match registry.join_or_start_c(key.clone()) {
            CJoinOrStart::Follower(f) => f,
            CJoinOrStart::Leader { .. } => panic!("expected c follower"),
        };
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 1,
                waiters: 1,
                coalesced_total: 1,
            }
        );

        // Leader disconnect does not cancel while follower is attached.
        drop(leader_sub);
        assert!(!*all_gone_rx.borrow());

        leader.finish(CFlightTerminal::Completed(sample_c_completed()));
        match follower.wait_terminal().await {
            CFlightTerminal::Completed(comp) => {
                assert_eq!(comp.result.exit_code, 0);
                assert_eq!(comp.worker_clang_version, "18.1.0");
            }
            CFlightTerminal::Fallback => panic!("expected completed c flight"),
        }

        drop(follower);
        assert!(*all_gone_rx.borrow());
        assert_eq!(
            registry.metrics(),
            SingleflightMetrics {
                in_flight: 0,
                waiters: 0,
                coalesced_total: 1,
            }
        );

        // Dropping CLeaderGuard without finish() yields Fallback to waiting follower.
        let (leader2, _sub2, _gone2) = match registry.join_or_start_c(key.clone()) {
            CJoinOrStart::Leader {
                leader,
                subscriber,
                all_gone_rx,
            } => (leader, subscriber, all_gone_rx),
            CJoinOrStart::Follower(_) => panic!("expected c leader 2"),
        };
        let mut follower2 = match registry.join_or_start_c(key) {
            CJoinOrStart::Follower(f) => f,
            CJoinOrStart::Leader { .. } => panic!("expected c follower 2"),
        };
        drop(leader2);
        assert!(matches!(
            follower2.wait_terminal().await,
            CFlightTerminal::Fallback
        ));
    }
}
