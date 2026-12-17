use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::telemetry::scrub_secrets_and_paths;

pub const ADMIN_EVENT_RING_CAPACITY: usize = 500;
pub const ADMIN_EVENT_MAX_MESSAGE_BYTES: usize = 512;
pub const DEFAULT_LIST_ADMIN_EVENTS_LIMIT: usize = 100;

/// Exact marker emitted by `src/worker/executor.rs` into stderr on Rust cgroup OOM kills.
pub const RUST_OOM_STDERR_MARKER: &str = "shardc: compilation exceeded worker memory limit";
/// Marker shared by Rust, Clang, and bitcode helper cgroup OOM messages.
pub const WORKER_OOM_MARKER: &str = "exceeded worker memory limit";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdminEventSeverity {
    Warn = 1,
    Error = 2,
    Critical = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminEventCategory {
    WorkerDisconnect = 1,
    OomKill = 2,
    SandboxError = 3,
    ExecError = 4,
    CasError = 5,
    System = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveJobKindSnapshot {
    Rust = 1,
    C = 2,
    CguShard = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminEvent {
    pub id: u64,
    pub unix_secs: u64,
    pub severity: AdminEventSeverity,
    pub category: AdminEventCategory,
    pub worker_id: Option<String>,
    pub tenant_id: Option<String>,
    pub crate_name: Option<String>,
    pub message: String,
}

#[derive(Debug, Default)]
struct AdminEventRingInner {
    next_id: u64,
    events: VecDeque<AdminEvent>,
}

#[derive(Debug)]
pub struct AdminEventRingBuffer {
    capacity: usize,
    inner: Mutex<AdminEventRingInner>,
}

impl Default for AdminEventRingBuffer {
    fn default() -> Self {
        Self::new(ADMIN_EVENT_RING_CAPACITY)
    }
}

impl AdminEventRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            inner: Mutex::new(AdminEventRingInner {
                next_id: 0,
                events: VecDeque::with_capacity(capacity),
            }),
        }
    }

    /// Appends a sanitized event (monotonically increasing `id` starting at 1).
    /// Returns the assigned event ID.
    pub fn record(
        &self,
        severity: AdminEventSeverity,
        category: AdminEventCategory,
        worker_id: Option<String>,
        tenant_id: Option<String>,
        crate_name: Option<String>,
        message: impl AsRef<str>,
    ) -> u64 {
        let sanitized_msg =
            scrub_secrets_and_paths(message.as_ref(), &[], ADMIN_EVENT_MAX_MESSAGE_BYTES);
        let worker_id = worker_id.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        let tenant_id = tenant_id.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        let crate_name = crate_name.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let scrubbed = scrub_secrets_and_paths(trimmed, &[], 128);
            let scrubbed_trimmed = scrubbed.trim();
            (!scrubbed_trimmed.is_empty()).then(|| scrubbed_trimmed.to_string())
        });
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.next_id += 1;
        let id = inner.next_id;
        while inner.events.len() >= self.capacity {
            inner.events.pop_front();
        }
        inner.events.push_back(AdminEvent {
            id,
            unix_secs,
            severity,
            category,
            worker_id,
            tenant_id,
            crate_name,
            message: sanitized_msg,
        });
        id
    }

    /// Returns `(matching_events, latest_event_id)` in ascending `id` order.
    /// - `since_id`: when `Some(s)`, returns only events with `id > s`.
    /// - `min_severity`: when `Some(min)`, returns only events with `severity >= min`.
    /// - `limit`: `0` -> `DEFAULT_LIST_ADMIN_EVENTS_LIMIT` (100); capped at `self.capacity` (500).
    ///   When more than `limit` events match, returns the most recent `limit` matching events
    ///   (still in ascending `id` order) so callers never miss recent critical errors.
    pub fn list(
        &self,
        since_id: Option<u64>,
        min_severity: Option<AdminEventSeverity>,
        limit: usize,
    ) -> (Vec<AdminEvent>, u64) {
        let effective_limit = if limit == 0 {
            DEFAULT_LIST_ADMIN_EVENTS_LIMIT
        } else {
            limit.min(self.capacity)
        };
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let latest_id = inner.next_id;
        let mut matching: Vec<AdminEvent> = inner
            .events
            .iter()
            .filter(|e| {
                since_id.is_none_or(|s| e.id > s) && min_severity.is_none_or(|min| e.severity >= min)
            })
            .cloned()
            .collect();
        if matching.len() > effective_limit {
            let drop_count = matching.len() - effective_limit;
            matching.drain(..drop_count);
        }
        (matching, latest_id)
    }

    pub fn latest_id(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next_id
    }
}

/// Returns `true` when a Rust job (`JobCompleted` or `ShardCompileError`) was OOM-killed
/// by the worker cgroup (`exit_code == 137` and stderr contains `RUST_OOM_STDERR_MARKER`).
pub fn is_rust_oom_completion(exit_code: i32, stderr: &[u8]) -> bool {
    exit_code == 137 && String::from_utf8_lossy(stderr).contains(RUST_OOM_STDERR_MARKER)
}

/// Extracts the Rust OOM marker line from `stderr` so leading compiler warnings
/// do not push the marker past `ADMIN_EVENT_MAX_MESSAGE_BYTES` head truncation.
pub fn extract_rust_oom_message(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    text.lines()
        .rev()
        .find(|line| line.contains(RUST_OOM_STDERR_MARKER))
        .map(|line| line.trim().to_string())
        .unwrap_or_else(|| text.trim().to_string())
}

/// Extracts the MiB limit from a worker OOM diagnostic line such as
/// `shardc: compilation exceeded worker memory limit (3584 MiB)` and returns
/// it in bytes (`limit_mib * 1024 * 1024`). Scans lines in reverse (mirroring
/// `extract_rust_oom_message`) so earlier compiler output cannot shadow the
/// appended worker diagnostic. Returns `None` if no parenthesized MiB value is present.
pub fn parse_rust_oom_limit_bytes(stderr: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .find(|line| line.contains(RUST_OOM_STDERR_MARKER))?;
    let (_, after_marker) = line.split_once(RUST_OOM_STDERR_MARKER)?;
    let open = after_marker.find('(')?;
    let rest = &after_marker[open + 1..];
    let close = rest.find(" MiB)")?;
    let mib: u64 = rest[..close].trim().parse().ok()?;
    if mib == 0 {
        return None;
    }
    mib.checked_mul(1024 * 1024)
}

/// Returns `true` when a worker error string represents a normal client/coordinator
/// cancellation rather than an infrastructure or execution failure.
pub fn is_cancellation_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("cancelled") || lower.contains("canceled")
}

/// Classifies a non-cancellation worker error string (`JobError` / `BitcodeCguDone { ok: false }`)
/// into `(AdminEventSeverity, AdminEventCategory)`.
pub fn classify_worker_error(reason: &str) -> (AdminEventSeverity, AdminEventCategory) {
    let lower = reason.to_ascii_lowercase();
    if lower.contains(WORKER_OOM_MARKER) {
        return (AdminEventSeverity::Error, AdminEventCategory::OomKill);
    }
    if lower.contains("bwrap")
        || lower.contains("sandbox")
        || lower.contains("cgroup")
        || lower.contains("seccomp")
    {
        return (AdminEventSeverity::Error, AdminEventCategory::SandboxError);
    }
    (AdminEventSeverity::Warn, AdminEventCategory::ExecError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_fifo_eviction_and_monotonic_ids() {
        let ring = AdminEventRingBuffer::default();
        for i in 1..=510 {
            let id = ring.record(
                AdminEventSeverity::Warn,
                AdminEventCategory::ExecError,
                Some("w1".to_string()),
                Some("acme".to_string()),
                Some("serde".to_string()),
                format!("event-{i}"),
            );
            assert_eq!(id, i as u64);
        }
        assert_eq!(ring.latest_id(), 510);

        let (events, latest) = ring.list(None, None, ADMIN_EVENT_RING_CAPACITY);
        assert_eq!(latest, 510);
        assert_eq!(events.len(), 500);
        let ids: Vec<u64> = events.iter().map(|e| e.id).collect();
        let expected: Vec<u64> = (11..=510).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn ring_buffer_list_filters_since_id_severity_and_limit() {
        let ring = AdminEventRingBuffer::new(500);
        for i in 1..=150u64 {
            let sev = if i % 15 == 0 {
                AdminEventSeverity::Critical
            } else if i % 3 == 0 {
                AdminEventSeverity::Error
            } else {
                AdminEventSeverity::Warn
            };
            ring.record(
                sev,
                AdminEventCategory::System,
                None,
                None,
                None,
                format!("msg-{i}"),
            );
        }

        // limit == 0 defaults to 100, returning the tail 100 events in ascending ID order.
        let (default_events, latest) = ring.list(None, None, 0);
        assert_eq!(latest, 150);
        assert_eq!(default_events.len(), DEFAULT_LIST_ADMIN_EVENTS_LIMIT);
        assert_eq!(default_events.first().unwrap().id, 51);
        assert_eq!(default_events.last().unwrap().id, 150);

        // since_id filters strictly > s.
        let (since_events, _) = ring.list(Some(145), None, 0);
        let since_ids: Vec<u64> = since_events.iter().map(|e| e.id).collect();
        assert_eq!(since_ids, vec![146, 147, 148, 149, 150]);

        // min_severity filters >= min.
        let (crit_events, _) = ring.list(None, Some(AdminEventSeverity::Critical), 500);
        assert_eq!(crit_events.len(), 10);
        assert!(
            crit_events
                .iter()
                .all(|e| e.severity == AdminEventSeverity::Critical && e.id % 15 == 0)
        );

        // Tail-windowing when matching count > limit.
        let (err_tail, _) = ring.list(Some(100), Some(AdminEventSeverity::Error), 5);
        let err_tail_ids: Vec<u64> = err_tail.iter().map(|e| e.id).collect();
        // Multiples of 3 in 101..=150: ..., 138, 141, 144, 147, 150
        assert_eq!(err_tail_ids, vec![138, 141, 144, 147, 150]);
    }

    #[test]
    fn ring_buffer_sanitizes_secrets_and_truncates_utf8() {
        let ring = AdminEventRingBuffer::new(10);
        let raw = format!(
            "\x1b[31merror\x1b[0m fetching https://user:secret@example.com/tok {}",
            "🦀".repeat(200)
        );
        ring.record(
            AdminEventSeverity::Error,
            AdminEventCategory::CasError,
            Some("  worker-1  ".to_string()),
            Some("   ".to_string()),
            Some("https://tok:pass@crates.io/api".to_string()),
            raw,
        );
        let (events, _) = ring.list(None, None, 10);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.worker_id.as_deref(), Some("worker-1"));
        assert_eq!(ev.tenant_id, None);
        assert!(ev.crate_name.as_deref().unwrap().contains("[REDACTED]"));
        assert!(!ev.message.contains("secret"));
        assert!(!ev.message.contains('\x1b'));
        assert!(ev.message.contains("[REDACTED]"));
        assert!(ev.message.len() <= ADMIN_EVENT_MAX_MESSAGE_BYTES);

        ring.record(
            AdminEventSeverity::Warn,
            AdminEventCategory::ExecError,
            None,
            None,
            Some("\x1b[31m\x00".to_string()),
            "control-only crate_name",
        );
        let (events, _) = ring.list(None, None, 10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].crate_name, None);
    }

    #[test]
    fn extract_rust_oom_message_preserves_marker_after_long_warnings() {
        let warnings = "warning: unused variable `x` in long compiler output\n".repeat(30);
        assert!(warnings.len() > 1024);
        let stderr = format!(
            "{warnings}shardc: compilation exceeded worker memory limit (64 MiB)\n"
        );
        assert_eq!(
            extract_rust_oom_message(stderr.as_bytes()),
            "shardc: compilation exceeded worker memory limit (64 MiB)"
        );
        assert_eq!(
            extract_rust_oom_message(b"  no marker here  \n"),
            "no marker here"
        );
    }

    #[test]
    fn classifiers_handle_oom_sandbox_exec_and_cancellation() {
        assert!(is_rust_oom_completion(
            137,
            b"killed\nshardc: compilation exceeded worker memory limit (cgroup)\n"
        ));
        assert!(!is_rust_oom_completion(
            1,
            b"shardc: compilation exceeded worker memory limit"
        ));
        assert!(!is_rust_oom_completion(137, b"generic SIGKILL"));

        assert_eq!(
            classify_worker_error("clang exceeded worker memory limit"),
            (AdminEventSeverity::Error, AdminEventCategory::OomKill)
        );
        assert_eq!(
            classify_worker_error("bwrap failed to mount /proc"),
            (AdminEventSeverity::Error, AdminEventCategory::SandboxError)
        );
        assert_eq!(
            classify_worker_error("sandbox setup failed"),
            (AdminEventSeverity::Error, AdminEventCategory::SandboxError)
        );
        assert_eq!(
            classify_worker_error("cgroup memory.max write error"),
            (AdminEventSeverity::Error, AdminEventCategory::SandboxError)
        );
        assert_eq!(
            classify_worker_error("seccomp filter rejected syscall"),
            (AdminEventSeverity::Error, AdminEventCategory::SandboxError)
        );
        assert_eq!(
            classify_worker_error("rustc exited unexpectedly"),
            (AdminEventSeverity::Warn, AdminEventCategory::ExecError)
        );

        assert!(is_cancellation_reason("cancelled"));
        assert!(is_cancellation_reason("client canceled request"));
        assert!(is_cancellation_reason("Job Cancelled by coordinator"));
        assert!(!is_cancellation_reason("worker disconnected"));
    }

    #[test]
    fn parse_rust_oom_limit_bytes_extracts_mib_and_handles_missing_or_malformed() {
        assert_eq!(
            parse_rust_oom_limit_bytes(
                b"shardc: compilation exceeded worker memory limit (3584 MiB)\n"
            ),
            Some(3584 * 1024 * 1024)
        );
        // Earlier compiler output mentioning the marker must not shadow the appended worker line.
        assert_eq!(
            parse_rust_oom_limit_bytes(
                b"note: shardc: compilation exceeded worker memory limit (999 MiB)\n\
                  shardc: compilation exceeded worker memory limit (4096 MiB)\n"
            ),
            Some(4096 * 1024 * 1024)
        );
        assert_eq!(
            parse_rust_oom_limit_bytes(b"shardc: compilation exceeded worker memory limit\n"),
            None
        );
        assert_eq!(
            parse_rust_oom_limit_bytes(b"shardc: compilation exceeded worker memory limit (0 MiB)\n"),
            None
        );
        assert_eq!(
            parse_rust_oom_limit_bytes(
                b"shardc: compilation exceeded worker memory limit (abc MiB)\n"
            ),
            None
        );
        assert_eq!(
            parse_rust_oom_limit_bytes(b"unrelated compiler error (3584 MiB)\n"),
            None
        );
        assert_eq!(parse_rust_oom_limit_bytes(b""), None);
    }
}
