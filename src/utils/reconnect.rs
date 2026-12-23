use crate::types::DisconnectReason;
use rand::Rng;

const MAX_BACKOFF_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectInitiator {
    Local,
    Remote,
}

#[derive(Debug, Clone, Copy)]
pub struct ReconnectContext {
    pub status_code: Option<u16>,
    pub initiated_by: ReconnectInitiator,
    pub attempt: u32,
    pub is_logged_in: bool,
}

fn is_fatal_status_code(code: u16) -> bool {
    matches!(
        DisconnectReason::from_code(code),
        Some(DisconnectReason::LoggedOut)
            | Some(DisconnectReason::Forbidden)
            | Some(DisconnectReason::ConnectionReplaced)
            | Some(DisconnectReason::MultideviceMismatch)
    )
}

/// Returns `Some(delay_ms)` to reconnect, or `None` to stop reconnecting.
/// Mirrors `defaultReconnectPolicy` in `lib/Utils/reconnect.js`.
pub fn default_reconnect_policy(ctx: ReconnectContext) -> Option<u64> {
    if ctx.status_code == Some(DisconnectReason::RestartRequired.code()) {
        return Some(0);
    }
    if ctx.initiated_by == ReconnectInitiator::Local
        || ctx.status_code.is_some_and(is_fatal_status_code)
    {
        return None;
    }
    if !ctx.is_logged_in {
        return None;
    }
    let exp = ctx.attempt.saturating_sub(1).min(5);
    let backoff = MAX_BACKOFF_MS.min(1000u64 * (1u64 << exp));
    let jitter: u64 = rand::thread_rng().gen_range(0..250);
    Some(backoff + jitter)
}
