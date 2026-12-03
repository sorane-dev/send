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
    listeners: Arc<Mutex<HashMap<KeyHash, Vec<mpsc::Sender<StreamEvent>>>>>,
}

impl StreamHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, bucket: KeyHash) -> Option<mpsc::Receiver<StreamEvent>> {
        let (tx, rx) = mpsc::channel(16);
        let mut guard = self.listeners.lock().unwrap();
        guard.retain(|_, listeners| {
            listeners.retain(|tx| !tx.is_closed());
            !listeners.is_empty()
        });
        let listeners = guard.entry(bucket).or_default();
        if listeners.len() >= 8 {
            return None;
        }
        listeners.push(tx);
        Some(rx)
    }

    pub fn publish(&self, bucket: &KeyHash, event: StreamEvent) -> usize {
        let mut guard = self.listeners.lock().unwrap();
        let Some(list) = guard.get_mut(bucket) else {
            return 0;
        };
        let mut delivered = 0;
        list.retain(|tx| match tx.try_send(event.clone()) {
            Ok(()) => {
                delivered += 1;
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
        if list.is_empty() {
            guard.remove(bucket);
        }
        delivered
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_types::Digest32;

    #[test]
    fn stream_hub_publishes_and_prunes_closed_subscribers() {
        let hub = StreamHub::new();
        let bucket = KeyHash(Digest32::from_bytes([1u8; 32]));
        assert_eq!(
            hub.publish(&bucket, StreamEvent::EphemeralCose(vec![1, 2])),
            0
        );

        let mut rx1 = hub.subscribe(bucket).unwrap();
        let rx2 = hub.subscribe(bucket).unwrap();
        drop(rx2);

        let delivered = hub.publish(&bucket, StreamEvent::EphemeralCose(vec![9, 8, 7]));
        assert_eq!(delivered, 1);
        let ev = rx1.try_recv().unwrap();
        assert!(matches!(ev, StreamEvent::EphemeralCose(b) if b == vec![9, 8, 7]));

        drop(rx1);
        assert_eq!(hub.publish(&bucket, StreamEvent::EphemeralCose(vec![0])), 0);
    }
}
