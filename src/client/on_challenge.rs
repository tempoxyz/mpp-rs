//! The `on_challenge` callback, which decides whether a selected Challenge is
//! paid, as mppx's `onChallenge` returning `false` to decline.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::payment_lifecycle::{Event, PaymentLifecycle};
use crate::error::MppError;
use crate::protocol::core::PaymentChallenge;

/// What an `on_challenge` callback decided about a selected Challenge.
///
/// Set the callback with
/// [`ClientEvents::with_on_challenge`](super::ClientEvents::with_on_challenge),
/// [`ChargeClient::with_on_challenge`](super::ChargeClient::with_on_challenge),
/// `PaymentMiddleware::with_on_challenge` or `McpClient::with_on_challenge`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeDecision {
    /// Pay the Challenge as usual.
    Allow,
    /// Pay nothing: HTTP clients return the server's `402` response, and MCP
    /// clients fail with [`MppError::PaymentDeclined`].
    Decline,
}

type Decision = Result<ChallengeDecision, Box<dyn Error + Send + Sync>>;
type Callback =
    dyn Fn(PaymentChallenge) -> Pin<Box<dyn Future<Output = Decision> + Send>> + Send + Sync;

/// A registered `on_challenge` callback.
#[derive(Clone)]
pub(crate) struct OnChallenge(Arc<Callback>);

impl fmt::Debug for OnChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnChallenge")
    }
}

impl OnChallenge {
    pub(crate) fn new<F, Fut>(callback: F) -> Self
    where
        F: Fn(PaymentChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Decision> + Send + 'static,
    {
        Self(Arc::new(move |challenge| Box::pin(callback(challenge))))
    }
}

/// Whether `callback`, when one is set, lets the client pay `challenge`, which
/// `lifecycle` has selected. Every client flow asks here before its provider
/// does anything for the Challenge; a declined Challenge ends the lifecycle.
pub(crate) async fn allows_payment(
    callback: Option<&OnChallenge>,
    lifecycle: &mut PaymentLifecycle,
    challenge: &PaymentChallenge,
) -> Result<bool, MppError> {
    let Some(OnChallenge(callback)) = callback else {
        return Ok(true);
    };
    match callback(challenge.clone())
        .await
        .map_err(MppError::OnChallengeFailed)?
    {
        ChallengeDecision::Allow => Ok(true),
        ChallengeDecision::Decline => {
            lifecycle.dispatch(Event::Decline)?;
            Ok(false)
        }
    }
}
