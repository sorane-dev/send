// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-knowledge live cryptography audit logger and posture summarizer (DS-5x1 CA-GOV-04, CA-INV-04).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CryptoAuditEvent {
    pub ts: u64,
    pub event: String,
    pub outcome: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_prefix: Option<String>,
}

impl CryptoAuditEvent {
    pub fn new(
        ts: u64,
        event: impl Into<String>,
        outcome: impl Into<String>,
        profile: impl Into<String>,
    ) -> Self {
        Self {
            ts,
            event: event.into(),
            outcome: outcome.into(),
            profile: profile.into(),
            alg: None,
            error_code: None,
            bucket_prefix: None,
        }
    }

    pub fn with_alg(mut self, alg: Option<String>) -> Self {
        self.alg = alg;
        self
    }

    pub fn with_error(mut self, error_code: impl Into<String>) -> Self {
        self.error_code = Some(error_code.into());
        self
    }

    pub fn with_bucket(mut self, bucket: &str) -> Self {
        self.bucket_prefix = Some(bucket.chars().take(12).collect());
        self
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize)]
pub struct EventOutcomeCounts {
    pub allowed: usize,
    pub denied: usize,
}

#[derive(Clone, PartialEq, Debug, Default, Serialize)]
pub struct CryptoAuditSummary {
    pub total_events: usize,
    pub allowed: usize,
    pub denied: usize,
    pub pqc_events: usize,
    pub classical_events: usize,
    pub classical_ratio: f64,
    pub by_alg: BTreeMap<String, usize>,
    pub by_event: BTreeMap<String, EventOutcomeCounts>,
    pub by_error: BTreeMap<String, usize>,
}

pub fn is_pqc_algorithm_name(alg: &str) -> bool {
    matches!(
        alg,
        "ML-DSA-65"
            | "ML-DSA-87"
            | "X-Wing"
            | "ML-KEM-1024"
            | "SLH-DSA-SHA2-128f"
            | "SLH-DSA-SHAKE-128f"
            | "SLH-DSA-SHA2-256f"
            | "SLH-DSA-SHAKE-256f"
            | "FN-DSA-512"
            | "AES-256-GCM"
            | "Camellia-256-GCM"
            | "ChaCha20-Poly1305"
    )
}

pub struct CryptoAuditLog {
    capacity: usize,
    events: Mutex<VecDeque<CryptoAuditEvent>>,
}

impl Default for CryptoAuditLog {
    fn default() -> Self {
        Self::new(2000)
    }
}

impl CryptoAuditLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            events: Mutex::new(VecDeque::new()),
        }
    }

    pub fn record(&self, mut ev: CryptoAuditEvent) {
        if let Some(prefix) = &ev.bucket_prefix {
            ev.bucket_prefix = Some(prefix.chars().take(12).collect());
        }
        let mut guard = self.events.lock().unwrap();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(ev);
    }

    pub fn summarize(&self) -> CryptoAuditSummary {
        let guard = self.events.lock().unwrap();
        let mut summary = CryptoAuditSummary {
            total_events: guard.len(),
            ..Default::default()
        };
        for ev in guard.iter() {
            if ev.outcome == "allowed" {
                summary.allowed += 1;
            } else {
                summary.denied += 1;
            }
            if let Some(alg) = &ev.alg {
                *summary.by_alg.entry(alg.clone()).or_insert(0) += 1;
                if is_pqc_algorithm_name(alg) {
                    summary.pqc_events += 1;
                } else {
                    summary.classical_events += 1;
                }
            }
            let slot = summary.by_event.entry(ev.event.clone()).or_default();
            if ev.outcome == "allowed" {
                slot.allowed += 1;
            } else {
                slot.denied += 1;
            }
            if let Some(err) = &ev.error_code {
                *summary.by_error.entry(err.clone()).or_insert(0) += 1;
            }
        }
        let total_alg = summary.pqc_events + summary.classical_events;
        if total_alg > 0 {
            summary.classical_ratio =
                ((summary.classical_events as f64 / total_alg as f64) * 10000.0).round() / 10000.0;
        }
        summary
    }

    pub fn to_jsonl(&self) -> String {
        let guard = self.events.lock().unwrap();
        let mut out = String::new();
        for ev in guard.iter() {
            if let Ok(line) = serde_json::to_string(ev) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}
