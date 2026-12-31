//! Runtime security controls: sliding-window rate limiting, brute-force lockout,
//! CPU-bound crypto concurrency limiting, and log-injection-safe security audit logging.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Local;
use tokio::sync::Semaphore;

const MAX_TRACKED_KEYS: usize = 4096;

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub public_key_max_per_window: usize,
    pub public_key_window: Duration,
    pub login_ip_max_per_window: usize,
    pub login_ip_window: Duration,
    pub login_user_max_failures: usize,
    pub login_user_failure_window: Duration,
    pub login_user_lockout: Duration,
    pub max_active_challenges: i64,
    pub max_sessions_per_user: i64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            public_key_max_per_window: 60,
            public_key_window: Duration::from_secs(60),
            login_ip_max_per_window: 30,
            login_ip_window: Duration::from_secs(60),
            login_user_max_failures: 10,
            login_user_failure_window: Duration::from_secs(600),
            login_user_lockout: Duration::from_secs(300),
            max_active_challenges: 2000,
            max_sessions_per_user: 20,
        }
    }
}

#[derive(Debug, Default)]
struct FailureState {
    timestamps: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

#[derive(Debug)]
pub struct SecurityGuard {
    pub config: RateLimitConfig,
    pub crypto_semaphore: Arc<Semaphore>,
    public_key_hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    login_ip_hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    login_user_failures: Mutex<HashMap<String, FailureState>>,
}

impl Default for SecurityGuard {
    fn default() -> Self {
        Self::new(RateLimitConfig::default())
    }
}

impl SecurityGuard {
    pub fn new(config: RateLimitConfig) -> Self {
        let concurrency = std::thread::available_parallelism()
            .map(|n| (n.get() * 2).max(4))
            .unwrap_or(8);
        Self {
            config,
            crypto_semaphore: Arc::new(Semaphore::new(concurrency)),
            public_key_hits: Mutex::new(HashMap::new()),
            login_ip_hits: Mutex::new(HashMap::new()),
            login_user_failures: Mutex::new(HashMap::new()),
        }
    }

    fn check_window(
        map: &Mutex<HashMap<String, VecDeque<Instant>>>,
        key: &str,
        max_hits: usize,
        window: Duration,
    ) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > MAX_TRACKED_KEYS {
            guard.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        let queue = guard.entry(key.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= max_hits {
            let retry_after = queue
                .front()
                .map(|&oldest| {
                    window
                        .saturating_sub(now.duration_since(oldest))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }
        queue.push_back(now);
        Ok(())
    }

    /// Enforce per-IP sliding window limit for `/api/auth/public-key`.
    pub fn check_public_key_rate(&self, ip: &str) -> Result<(), u64> {
        Self::check_window(
            &self.public_key_hits,
            ip,
            self.config.public_key_max_per_window,
            self.config.public_key_window,
        )
    }

    /// Enforce per-IP rate limit for `/api/login`.
    pub fn check_login_ip_rate(&self, ip: &str) -> Result<(), u64> {
        Self::check_window(
            &self.login_ip_hits,
            ip,
            self.config.login_ip_max_per_window,
            self.config.login_ip_window,
        )
    }

    /// Check if `username` is temporarily locked out due to repeated failed logins.
    pub fn check_user_lockout(&self, username: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut guard = self
            .login_user_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(state) = guard.get_mut(username) {
            if let Some(until) = state.locked_until {
                if now < until {
                    let secs = until.duration_since(now).as_secs().max(1);
                    return Err(secs);
                }
                state.locked_until = None;
                state.timestamps.clear();
            }
        }
        Ok(())
    }

    /// Record a failed password attempt for `username`, engaging lockout once threshold is reached.
    pub fn record_login_failure(&self, username: &str) {
        if username.is_empty() {
            return;
        }
        let now = Instant::now();
        let window = self.config.login_user_failure_window;
        let mut guard = self
            .login_user_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() > MAX_TRACKED_KEYS {
            guard.retain(|_, s| {
                s.locked_until.is_some_and(|u| now < u)
                    || s.timestamps
                        .back()
                        .is_some_and(|&t| now.duration_since(t) < window)
            });
        }
        let state = guard.entry(username.to_string()).or_default();
        while let Some(&front) = state.timestamps.front() {
            if now.duration_since(front) >= window {
                state.timestamps.pop_front();
            } else {
                break;
            }
        }
        state.timestamps.push_back(now);
        if state.timestamps.len() >= self.config.login_user_max_failures {
            state.locked_until = Some(now + self.config.login_user_lockout);
        }
    }

    /// Clear accumulated failure history upon a successful login or password reset.
    pub fn clear_login_failures(&self, username: &str) {
        let mut guard = self
            .login_user_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(username);
    }
}

fn sanitize_log_field(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() || c == '\n' || c == '\r' || c == '\t' {
                '_'
            } else {
                c
            }
        })
        .take(120)
        .collect()
}

/// Emit a structured, log-injection-safe audit log line to stderr (never logs secrets or tokens).
pub fn audit_log(event: &str, actor: &str, target: &str, ip: &str, ok: bool, detail: &str) {
    let ts = Local::now().format("%Y-%m-%dT%H:%M:%S%:z");
    eprintln!(
        "[AUDIT] ts={ts} event={} ok={ok} ip={} actor={} target={} detail={}",
        sanitize_log_field(event),
        sanitize_log_field(ip),
        sanitize_log_field(actor),
        sanitize_log_field(target),
        sanitize_log_field(detail),
    );
}
