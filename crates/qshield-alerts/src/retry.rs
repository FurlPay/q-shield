use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub backoff_seconds: Vec<u64>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            backoff_seconds: vec![5, 30, 120, 300, 900],
        }
    }
}

impl RetryPolicy {
    pub fn delay_for_attempt(&self, failed_attempt_index: usize) -> u64 {
        if self.backoff_seconds.is_empty() {
            return 0;
        }
        let idx = failed_attempt_index.min(self.backoff_seconds.len() - 1);
        self.backoff_seconds[idx]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryAttemptOutcome {
    Success,
    TransientFailure { reason: String },
    PermanentFailure { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryResult {
    pub delivered: bool,
    pub attempts: usize,
    pub backoff_delays_used: Vec<u64>,
    pub last_error: Option<String>,
}

/// Executes an email delivery operation with bounded backoff retries on transient failures only.
/// Permanent failures (e.g. invalid SMTP credentials or rejected recipient) abort immediately.
pub fn execute_with_retry<F, S>(
    policy: &RetryPolicy,
    mut attempt_fn: F,
    mut sleep_fn: S,
) -> RetryResult
where
    F: FnMut(usize) -> DeliveryAttemptOutcome,
    S: FnMut(u64),
{
    let max_attempts = policy.max_attempts.max(1);
    let mut delays = Vec::new();
    let mut last_error = None;

    for attempt in 1..=max_attempts {
        match attempt_fn(attempt) {
            DeliveryAttemptOutcome::Success => {
                return RetryResult {
                    delivered: true,
                    attempts: attempt,
                    backoff_delays_used: delays,
                    last_error: None,
                };
            }
            DeliveryAttemptOutcome::PermanentFailure { reason } => {
                return RetryResult {
                    delivered: false,
                    attempts: attempt,
                    backoff_delays_used: delays,
                    last_error: Some(reason),
                };
            }
            DeliveryAttemptOutcome::TransientFailure { reason } => {
                last_error = Some(reason);
                if attempt < max_attempts {
                    let delay = policy.delay_for_attempt(attempt - 1);
                    delays.push(delay);
                    sleep_fn(delay);
                }
            }
        }
    }

    RetryResult {
        delivered: false,
        attempts: max_attempts,
        backoff_delays_used: delays,
        last_error,
    }
}
