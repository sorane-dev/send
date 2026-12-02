// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real-time stream hub for WebSocket binary COSE frames and SSE fallback notifications.

use send_types::{EnvelopeId, KeyHash};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

#[derive(Clone, Debug)]
pub enum StreamEvent {
    InboxUpdated {
        recipient_bucket: KeyHash,
        envelope_ids: Vec<EnvelopeId>,
        timestamp_ms: u64,
    },
    ReceiptIssued {
        recipient_bucket: KeyHash,
        envelope_ids: Vec<EnvelopeId>,
        timestamp_ms: u64,
    },
    EphemeralCose(Vec<u8>),
}

#[derive(Clone, Default)]
pub struct StreamHub {
    listeners: Arc<Mutex<HashMap<KeyHash, Vec<mpsc::UnboundedSender<StreamEvent>>>>>,
}

impl StreamHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, bucket: KeyHash) -> mpsc::UnboundedReceiver<StreamEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut guard = self.listeners.lock().unwrap();
        guard.entry(bucket).or_default().push(tx);
        rx
    }

    pub fn publish(&self, bucket: &KeyHash, event: StreamEvent) -> usize {
        let mut guard = self.listeners.lock().unwrap();
        let Some(list) = guard.get_mut(bucket) else {
            return 0;
        };
        let mut delivered = 0;
        list.retain(|tx| {
            if tx.send(event.clone()).is_ok() {
                delivered += 1;
                true
            } else {
                false
            }
        });
        if list.is_empty() {
            guard.remove(bucket);
        }
        delivered
    }
}
