//! The payment lifecycle of one request, as mppx's `PaymentLifecycle`.
//!
//! One request is an HTTP call, an MCP tool call or a WebSocket connection. The
//! lifecycle keeps the money rules every client entry point shares: the client
//! pays at most once per round, pays nothing more once a payment's outcome is
//! unknown, after payment-expired only sends the same Credential again, and
//! sends at most `max_rounds` Credentials. After payment-outcome-unknown, which
//! offers no Challenge, it also only sends the same Credential again, and
//! remembers the unknown outcome so a flow that stops without a settled payment
//! reports the Credential it sent.
//!
//! [`transition`] is pure (time arrives in events) and returns the next [`State`]
//! or an error. [`PaymentLifecycle`] applies it to one request. A flow creates a
//! Credential only after [`Event::Create`] is allowed and sends one only after
//! [`Event::Send`] is: those events are the one place that decides whether the
//! client may sign a new Credential, send the same one again, or stop.
//!
//! | From             | Event       | Guard                                           | To                       |
//! | ---------------- | ----------- | ----------------------------------------------- | ------------------------ |
//! | waiting          | `challenge` | rounds >= max rounds                            | done (exhausted)         |
//! | waiting          | `challenge` | a Credential was sent; invalid-challenge        | done (invalid-challenge) |
//! | waiting          | `challenge` | a Credential was sent; `broadcast`              | done (broadcast)         |
//! | waiting          | `challenge` | the caller's Credential; outcome unknown        | done (outcome-unknown)   |
//! | waiting          | `challenge` | the client sent the Credential; payment-expired | challenged, resend-only  |
//! | waiting          | `challenge` | the client sent the Credential; outcome unknown | challenged, resend-only  |
//! | waiting          | `challenge` | otherwise                                       | challenged               |
//! | waiting          | `answer`    | `receipt`                                       | done (receipt)           |
//! | waiting          | `answer`    | otherwise                                       | done (answered)          |
//! | waiting          | `failed`    |                                                 | done (failed)            |
//! | challenged       | `select`    | resend-only; not the Challenge sent last        | done (resend-only)       |
//! | challenged       | `select`    | not resend-only; `expires` passed or malformed  | error                    |
//! | challenged       | `select`    | otherwise                                       | selected                 |
//! | selected         | `create`    | not resend-only                                 | paying                   |
//! | selected         | `send`      | `resent`; the client sent it, for this Challenge | waiting, rounds + 1     |
//! | selected, paying | `send`      | not `resent`; not resend-only                   | waiting, rounds + 1      |
//! | selected, paying | `decline`   |                                                 | done (declined)          |
//! | selected, paying | `failed`    |                                                 | done (failed)            |
//!
//! payment-outcome-unknown answering a Credential sets `unknown` for the rest of
//! the request, on the last round too. Every other event returns
//! [`TransitionError::NotAllowed`]. `done` is terminal.
//!
//! Where mppx throws for a malformed `expires`, this SDK treats it as expired, as
//! [`PaymentChallenge::is_expired`](crate::PaymentChallenge::is_expired) does, so
//! both end in [`TransitionError::Expired`].

use std::fmt;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Problem type of a Credential whose Challenge expired before it was paid.
const PAYMENT_EXPIRED_TYPE: &str = "https://paymentauth.org/problems/payment-expired";
/// Problem type of a Credential that the server found invalid for its Challenge.
const INVALID_CHALLENGE_TYPE: &str = "https://paymentauth.org/problems/invalid-challenge";
/// Problem type of a paid request whose payment may or may not have settled.
const PAYMENT_OUTCOME_UNKNOWN_TYPE: &str =
    "https://paymentauth.org/problems/payment-outcome-unknown";

/// Where a [`PaymentLifecycle`] is in its request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// A request is out, and its answer is awaited.
    Waiting,
    /// A 402 asked for payment, and no Challenge is selected yet.
    Challenged,
    /// A Challenge is selected, and no Credential is created for it yet.
    Selected,
    /// The client is creating its own Credential for the selected Challenge.
    Paying,
    /// The request is over: see [`State::reason`].
    Done,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Waiting => "waiting",
            Self::Challenged => "challenged",
            Self::Selected => "selected",
            Self::Paying => "paying",
            Self::Done => "done",
        })
    }
}

/// Why a lifecycle is done, by the row of the table that ended it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The server answered without a 402.
    Answered,
    /// The flow declined to pay the selected Challenge.
    Declined,
    /// A 402 followed the last round: it is the server's final answer.
    Exhausted,
    /// invalid-challenge answered a Credential, which may have settled.
    InvalidChallenge,
    /// payment-outcome-unknown answered the caller's Credential.
    OutcomeUnknown,
    /// After payment-expired or payment-outcome-unknown, another Challenge than
    /// the one the sent Credential pays was selected.
    ResendOnly,
    /// A 402 answered a payment that already moved funds.
    Broadcast,
    /// A Receipt came with a 402 for a charge.
    Receipt,
    /// The request, or its round, failed without an answer.
    Failed,
}

/// The Credential sent last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Whether the caller attached it to the first request, rather than the
    /// client sending it.
    pub attached: bool,
    /// The flow's key for the Challenge it pays, when the client can send it
    /// again for it.
    pub key: Option<String>,
}

/// A lifecycle state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Where the lifecycle is.
    pub status: Status,
    /// The most Credentials the client sends for the request.
    pub max_rounds: usize,
    /// How many Credentials the client sent (not the caller's).
    pub rounds: usize,
    /// Set once payment-expired or payment-outcome-unknown, which don't say
    /// whether it settled, answers a Credential the client sent: from then on
    /// only that Credential may be sent again.
    pub resend_only: bool,
    /// Set once payment-outcome-unknown answers a Credential: its payment may
    /// still settle, so a flow that stops without a settled payment reports the
    /// Credential it sent.
    pub unknown: bool,
    /// The Credential sent last.
    pub sent: Option<Sent>,
    /// The flow's key for the Challenge `Selected` (or `Paying`).
    pub key: Option<String>,
    /// Why the lifecycle is `Done`.
    pub reason: Option<Reason>,
}

impl State {
    /// Whether the client may still send a Credential for the request.
    pub fn rounds_left(&self) -> bool {
        self.rounds < self.max_rounds
    }

    /// Whether a Credential was created or sent for the request, so the client
    /// can no longer say that nothing was paid.
    pub fn payment_started(&self) -> bool {
        self.rounds > 0 || self.status == Status::Paying
    }
}

/// What a 402's problem document says about the Credential it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemKind {
    /// invalid-challenge.
    InvalidChallenge,
    /// payment-expired.
    PaymentExpired,
    /// payment-outcome-unknown.
    OutcomeUnknown,
    /// Any other problem.
    Other,
}

impl ProblemKind {
    /// Classifies a problem `type`.
    pub fn from_type(problem: &str) -> Self {
        match problem {
            INVALID_CHALLENGE_TYPE => Self::InvalidChallenge,
            PAYMENT_EXPIRED_TYPE => Self::PaymentExpired,
            PAYMENT_OUTCOME_UNKNOWN_TYPE => Self::OutcomeUnknown,
            _ => Self::Other,
        }
    }
}

/// An event a flow feeds the lifecycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A 402 asks for payment, with its `problem`; `broadcast` when it answers a
    /// push payment.
    Challenge {
        /// What the 402's problem document says, when it was read.
        problem: Option<ProblemKind>,
        /// Whether the 402 answers a push payment that already moved funds.
        broadcast: bool,
    },
    /// The server answered without a 402, or with one carrying a `receipt` for a
    /// charge.
    Answer {
        /// Whether a Receipt came with a 402.
        receipt: bool,
    },
    /// The request carrying a Credential failed without a response, or the round
    /// failed before sending one.
    Failed,
    /// The flow selected a Challenge, by `key`; its `expires` is checked at `now`.
    Select {
        /// The flow's key for the Challenge.
        key: Option<String>,
        /// The Challenge's `expires`.
        expires: Option<String>,
        /// The time `expires` is checked at.
        now: OffsetDateTime,
    },
    /// The client starts creating its own Credential for the selected Challenge.
    Create,
    /// A new Credential goes out for the Challenge `key` names, or, `resent`, the
    /// last one again.
    Send {
        /// The flow's key for the Challenge the Credential pays.
        key: Option<String>,
        /// Whether the Credential sent last goes again.
        resent: bool,
    },
    /// The flow declined to pay the selected Challenge.
    Decline,
}

impl Event {
    /// The event's name, as mppx's event types.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Challenge { .. } => "challenge",
            Self::Answer { .. } => "answer",
            Self::Failed => "failed",
            Self::Select { .. } => "select",
            Self::Create => "create",
            Self::Send { .. } => "send",
            Self::Decline => "decline",
        }
    }
}

/// An event the lifecycle refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransitionError {
    /// The event is not defined in the current state, or its guard failed.
    NotAllowed {
        /// The state the event arrived in.
        status: Status,
        /// The refused event's name.
        event: &'static str,
    },
    /// The selected Challenge's `expires` has passed, or can not be read.
    Expired {
        /// The Challenge's `expires`.
        expires: String,
    },
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAllowed { status, event } => write!(
                f,
                "Payment lifecycle: \"{event}\" is not allowed in state \"{status}\"."
            ),
            Self::Expired { expires } => write!(f, "Challenge expired at {expires}."),
        }
    }
}

impl std::error::Error for TransitionError {}

impl From<TransitionError> for crate::error::MppError {
    fn from(error: TransitionError) -> Self {
        match error {
            TransitionError::Expired { expires } => Self::PaymentExpired(Some(expires)),
            error @ TransitionError::NotAllowed { .. } => Self::Internal(error.to_string()),
        }
    }
}

/// Whether `expires` has passed at `now`. A timestamp that can not be read counts
/// as passed, as [`PaymentChallenge::is_expired`](crate::PaymentChallenge::is_expired)
/// does.
fn has_expired(expires: &str, now: OffsetDateTime) -> bool {
    OffsetDateTime::parse(expires, &Rfc3339).map_or(true, |expires| expires <= now)
}

/// Returns the state `event` leads to from `state`.
///
/// Fails with [`TransitionError::NotAllowed`] for an event `state` doesn't allow,
/// and with [`TransitionError::Expired`] for an expired Challenge.
pub fn transition(state: &State, event: &Event) -> Result<State, TransitionError> {
    let fail = || TransitionError::NotAllowed {
        status: state.status,
        event: event.name(),
    };
    // The next state keeps everything but the selected Challenge and the reason.
    let to = |status: Status, change: &dyn Fn(&mut State)| {
        let mut next = State {
            status,
            key: None,
            reason: None,
            ..state.clone()
        };
        change(&mut next);
        Ok(next)
    };
    let done = |reason: Reason, change: &dyn Fn(&mut State)| {
        to(Status::Done, &|next| {
            next.reason = Some(reason);
            change(next);
        })
    };
    let sent = state.sent.as_ref();
    match event {
        Event::Challenge { problem, broadcast } => {
            if state.status != Status::Waiting {
                return Err(fail());
            }
            let unknown = sent.is_some() && *problem == Some(ProblemKind::OutcomeUnknown);
            let remember = |next: &mut State| next.unknown |= unknown;
            if !state.rounds_left() {
                return done(Reason::Exhausted, &remember);
            }
            if sent.is_some() && *problem == Some(ProblemKind::InvalidChallenge) {
                return done(Reason::InvalidChallenge, &|_| {});
            }
            if sent.is_some() && *broadcast {
                return done(Reason::Broadcast, &|_| {});
            }
            // The caller's Credential is not sent again, and its payment may still settle.
            if sent.is_some_and(|sent| sent.attached) && unknown {
                return done(Reason::OutcomeUnknown, &remember);
            }
            if sent.is_some_and(|sent| !sent.attached)
                && (unknown || *problem == Some(ProblemKind::PaymentExpired))
            {
                return to(Status::Challenged, &|next| {
                    next.resend_only = true;
                    remember(next);
                });
            }
            to(Status::Challenged, &|_| {})
        }
        Event::Answer { receipt } => {
            if state.status != Status::Waiting {
                return Err(fail());
            }
            let reason = if *receipt {
                Reason::Receipt
            } else {
                Reason::Answered
            };
            done(reason, &|_| {})
        }
        Event::Failed => match state.status {
            Status::Waiting | Status::Selected | Status::Paying => done(Reason::Failed, &|_| {}),
            _ => Err(fail()),
        },
        Event::Select { key, expires, now } => {
            if state.status != Status::Challenged {
                return Err(fail());
            }
            if state.resend_only {
                // A Credential sent again goes as it is: whether its Challenge has
                // since expired is the server's to answer, since it may already
                // have settled.
                let same = key.is_some() && *key == sent.and_then(|sent| sent.key.clone());
                return if same {
                    to(Status::Selected, &|next| next.key = key.clone())
                } else {
                    done(Reason::ResendOnly, &|_| {})
                };
            }
            if let Some(expires) = expires.as_deref().filter(|expires| !expires.is_empty()) {
                if has_expired(expires, *now) {
                    return Err(TransitionError::Expired {
                        expires: expires.to_owned(),
                    });
                }
            }
            to(Status::Selected, &|next| next.key = key.clone())
        }
        Event::Create => {
            if state.status == Status::Selected && !state.resend_only {
                to(Status::Paying, &|next| next.key = state.key.clone())
            } else {
                Err(fail())
            }
        }
        Event::Send { key, resent } => {
            if !matches!(state.status, Status::Selected | Status::Paying) {
                return Err(fail());
            }
            if !resent {
                return if state.resend_only {
                    Err(fail())
                } else {
                    to(Status::Waiting, &|next| {
                        next.rounds += 1;
                        next.sent = Some(Sent {
                            attached: false,
                            key: key.clone(),
                        });
                    })
                };
            }
            // Only the Credential the client sent goes again, as it is, and only for
            // the Challenge it pays.
            let bound = sent.is_some_and(|sent| !sent.attached)
                && state.key.is_some()
                && state.key == sent.and_then(|sent| sent.key.clone());
            if state.status == Status::Selected && bound {
                to(Status::Waiting, &|next| next.rounds += 1)
            } else {
                Err(fail())
            }
        }
        Event::Decline => {
            if matches!(state.status, Status::Selected | Status::Paying) {
                done(Reason::Declined, &|_| {})
            } else {
                Err(fail())
            }
        }
    }
}

/// The lifecycle of one request: its current [`State`], and [`dispatch`](Self::dispatch)
/// to apply an [`Event`] to it.
#[derive(Clone, Debug)]
pub struct PaymentLifecycle {
    state: State,
}

impl PaymentLifecycle {
    /// Starts the lifecycle of one request, which the caller sent with a
    /// Credential when `attached`, and for which the client sends at most
    /// `max_rounds` Credentials.
    pub fn new(attached: bool, max_rounds: usize) -> Self {
        Self {
            state: State {
                status: Status::Waiting,
                max_rounds,
                rounds: 0,
                resend_only: false,
                unknown: false,
                sent: attached.then_some(Sent {
                    attached: true,
                    key: None,
                }),
                key: None,
                reason: None,
            },
        }
    }

    /// The current state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Applies `event` and returns the state it led to. The state is unchanged
    /// when the event is refused.
    pub fn dispatch(&mut self, event: Event) -> Result<&State, TransitionError> {
        self.state = transition(&self.state, &event)?;
        Ok(&self.state)
    }

    /// Starts the round over from the selected Challenge without spending it, for
    /// a flow that sends the request again unpaid before it created any
    /// Credential, such as after a provider refreshed its setup. Nothing was
    /// created or sent, so the next 402 is answered as the first of a round.
    /// Refused outside `Selected`.
    pub fn restart_round(&mut self) -> Result<&State, TransitionError> {
        if self.state.status != Status::Selected {
            return Err(TransitionError::NotAllowed {
                status: self.state.status,
                event: "restart",
            });
        }
        self.state = State {
            status: Status::Waiting,
            key: None,
            ..self.state.clone()
        };
        Ok(&self.state)
    }
}

#[cfg(test)]
mod tests;
