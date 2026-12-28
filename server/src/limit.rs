//! Cap on connected clients, so memory has a ceiling.

use std::sync::atomic::{AtomicUsize, Ordering};

use iroh_base::EndpointId;
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId};

#[derive(Debug)]
pub struct MaxClients {
    max: usize,
    connected: AtomicUsize,
}

impl MaxClients {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            connected: AtomicUsize::new(0),
        }
    }

    fn try_admit(&self) -> bool {
        self.connected
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.max).then_some(n + 1)
            })
            .is_ok()
    }

    fn release(&self) {
        self.connected.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AccessControl for MaxClients {
    async fn on_connect(&self, _request: &ClientRequest) -> Access {
        if self.try_admit() {
            Access::Allow
        } else {
            Access::Deny {
                reason: Some("server is full".into()),
            }
        }
    }

    fn on_disconnect(&self, _endpoint_id: EndpointId, _connection_id: ConnectionId) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_past_the_cap_and_recovers() {
        let limit = MaxClients::new(2);
        assert!(limit.try_admit());
        assert!(limit.try_admit());
        assert!(!limit.try_admit());
        limit.release();
        assert!(limit.try_admit());
    }
}
