use crate::wa_binary::BinaryNode;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct OfflineNodeItem {
    pub node_type: String,
    pub node: BinaryNode,
}

/// FIFO queue for offline stanza nodes that processes in configurable batches.
pub struct OfflineNodeProcessor {
    queue: Arc<Mutex<VecDeque<OfflineNodeItem>>>,
    batch_size: usize,
}

impl OfflineNodeProcessor {
    pub fn new(batch_size: usize) -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            batch_size: batch_size.max(1),
        }
    }

    pub async fn enqueue(&self, node_type: impl Into<String>, node: BinaryNode) {
        self.queue.lock().await.push_back(OfflineNodeItem {
            node_type: node_type.into(),
            node,
        });
    }

    pub async fn len(&self) -> usize {
        self.queue.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.queue.lock().await.is_empty()
    }

    pub async fn drain_batch(&self) -> Vec<OfflineNodeItem> {
        let mut q = self.queue.lock().await;
        let mut out = Vec::with_capacity(self.batch_size.min(q.len()));
        for _ in 0..self.batch_size {
            if let Some(item) = q.pop_front() {
                out.push(item);
            } else {
                break;
            }
        }
        out
    }
}
