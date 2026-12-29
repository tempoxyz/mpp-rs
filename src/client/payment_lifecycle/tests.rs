//! Tests for the payment lifecycle table, ported from mppx's `PaymentLifecycle.test.ts`.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::*;

const MAX_ROUNDS: usize = 3;

fn now() -> OffsetDateTime {
    OffsetDateTime::parse("2025-01-15T12:00:00Z", &Rfc3339).unwrap()
}

const PAST: &str = "2025-01-15T11:55:00Z";

fn key(key: &str) -> Option<String> {
    Some(key.to_owned())
}

/// A Credential the client sent for Challenge `a`.
fn sent_a() -> Sent {
    Sent {
        attached: false,
        key: key("a"),
    }
}

fn base(status: Status) -> State {
    State {
        status,
        max_rounds: MAX_ROUNDS,
        rounds: 0,
        resend_only: false,
        unknown: false,
        sent: None,
        key: None,
        reason: None,
    }
}

/// State fixtures, named by what they set up.
mod states {
    use super::*;

    pub fn waiting() -> State {
        base(Status::Waiting)
    }
    pub fn waiting_attached() -> State {
        State {
            sent: Some(Sent {
                attached: true,
                key: None,
            }),
            ..base(Status::Waiting)
        }
    }
    pub fn waiting_sent() -> State {
        State {
            rounds: 1,
            sent: Some(sent_a()),
            ..base(Status::Waiting)
        }
    }
    pub fn waiting_last_round() -> State {
        State {
            rounds: MAX_ROUNDS,
            sent: Some(sent_a()),
            ..base(Status::Waiting)
        }
    }
    pub fn challenged() -> State {
        base(Status::Challenged)
    }
    pub fn challenged_resend_only() -> State {
        State {
            resend_only: true,
            rounds: 1,
            sent: Some(sent_a()),
            ..base(Status::Challenged)
        }
    }
    pub fn selected() -> State {
        State {
            key: key("a"),
            ..base(Status::Selected)
        }
    }
    pub fn selected_sent() -> State {
        State {
            key: key("a"),
            rounds: 1,
            sent: Some(sent_a()),
            ..base(Status::Selected)
        }
    }
    pub fn selected_resend_only() -> State {
        State {
            resend_only: true,
            ..selected_sent()
        }
    }
    pub fn paying() -> State {
        State {
            key: key("a"),
            ..base(Status::Paying)
        }
    }
    pub fn done() -> State {
        State {
            reason: Some(Reason::Declined),
            ..base(Status::Done)
        }
    }
}

fn challenge(problem: Option<ProblemKind>, broadcast: bool) -> Event {
    Event::Challenge { problem, broadcast }
}

fn select(key_: &str, expires: Option<&str>) -> Event {
    Event::Select {
        key: key(key_),
        expires: expires.map(str::to_owned),
        now: now(),
    }
}

fn send(key_: &str) -> Event {
    Event::Send {
        key: key(key_),
        resent: false,
    }
}

fn resend() -> Event {
    Event::Send {
        key: None,
        resent: true,
    }
}

/// One event of each type.
fn events() -> Vec<Event> {
    vec![
        challenge(None, false),
        Event::Answer { receipt: false },
        Event::Failed,
        select("a", None),
        Event::Create,
        send("a"),
        Event::Decline,
    ]
}

/// What a row of the table leaves in the state: only the fields it names.
#[derive(Default)]
struct Expect {
    status: Option<Status>,
    reason: Option<Reason>,
    resend_only: Option<bool>,
    unknown: Option<bool>,
    rounds: Option<usize>,
    key: Option<Option<String>>,
    sent: Option<Option<Sent>>,
}

impl Expect {
    fn assert(&self, name: &str, state: &State) {
        let Self {
            status,
            reason,
            resend_only,
            unknown,
            rounds,
            key,
            sent,
        } = self;
        if let Some(status) = status {
            assert_eq!(&state.status, status, "{name}: status");
        }
        if let Some(reason) = reason {
            assert_eq!(state.reason, Some(*reason), "{name}: reason");
        }
        if let Some(resend_only) = resend_only {
            assert_eq!(&state.resend_only, resend_only, "{name}: resend_only");
        }
        if let Some(unknown) = unknown {
            assert_eq!(&state.unknown, unknown, "{name}: unknown");
        }
        if let Some(rounds) = rounds {
            assert_eq!(&state.rounds, rounds, "{name}: rounds");
        }
        if let Some(key) = key {
            assert_eq!(&state.key, key, "{name}: key");
        }
        if let Some(sent) = sent {
            assert_eq!(&state.sent, sent, "{name}: sent");
        }
    }
}

fn done_with(reason: Reason) -> Expect {
    Expect {
        status: Some(Status::Done),
        reason: Some(reason),
        ..Expect::default()
    }
}

struct Rule {
    name: &'static str,
    from: State,
    event: Event,
    to: Expect,
}

/// One case per row of the table in `payment_lifecycle.rs`.
fn rules() -> Vec<Rule> {
    use ProblemKind::{InvalidChallenge, OutcomeUnknown, PaymentExpired};
    vec![
        Rule {
            name: "a 402 after the last round is final",
            from: states::waiting_last_round(),
            event: challenge(None, false),
            to: done_with(Reason::Exhausted),
        },
        Rule {
            name: "invalid-challenge answering a Credential is final: it may have settled",
            from: states::waiting_sent(),
            event: challenge(Some(InvalidChallenge), false),
            to: done_with(Reason::InvalidChallenge),
        },
        Rule {
            name: "a 402 answering a push payment leaves its outcome unknown",
            from: states::waiting_sent(),
            event: challenge(None, true),
            to: done_with(Reason::Broadcast),
        },
        Rule {
            name: "payment-expired answering a Credential the client sent allows only resending it",
            from: states::waiting_sent(),
            event: challenge(Some(PaymentExpired), false),
            to: Expect {
                status: Some(Status::Challenged),
                resend_only: Some(true),
                ..Expect::default()
            },
        },
        Rule {
            name: "payment-outcome-unknown answering the caller’s Credential is final: it may still settle",
            from: states::waiting_attached(),
            event: challenge(Some(OutcomeUnknown), false),
            to: Expect {
                unknown: Some(true),
                ..done_with(Reason::OutcomeUnknown)
            },
        },
        Rule {
            name: "payment-outcome-unknown answering a Credential the client sent allows only resending it",
            from: states::waiting_sent(),
            event: challenge(Some(OutcomeUnknown), false),
            to: Expect {
                status: Some(Status::Challenged),
                resend_only: Some(true),
                unknown: Some(true),
                ..Expect::default()
            },
        },
        Rule {
            name: "payment-outcome-unknown after the last round is final and remembered",
            from: states::waiting_last_round(),
            event: challenge(Some(OutcomeUnknown), false),
            to: Expect {
                unknown: Some(true),
                ..done_with(Reason::Exhausted)
            },
        },
        Rule {
            name: "a first 402 starts a round, whatever problem it carries",
            from: states::waiting(),
            event: challenge(Some(InvalidChallenge), true),
            to: Expect {
                status: Some(Status::Challenged),
                resend_only: Some(false),
                rounds: Some(0),
                ..Expect::default()
            },
        },
        Rule {
            name: "a Receipt on a 402 leaves the outcome unknown",
            from: states::waiting_sent(),
            event: Event::Answer { receipt: true },
            to: done_with(Reason::Receipt),
        },
        Rule {
            name: "an answer without a 402 ends the request",
            from: states::waiting_sent(),
            event: Event::Answer { receipt: false },
            to: done_with(Reason::Answered),
        },
        Rule {
            name: "a paid request that fails without a response leaves the outcome unknown",
            from: states::waiting_sent(),
            event: Event::Failed,
            to: done_with(Reason::Failed),
        },
        Rule {
            name: "a round that fails before sending ends the request",
            from: states::selected(),
            event: Event::Failed,
            to: done_with(Reason::Failed),
        },
        Rule {
            name: "a round that fails while creating its Credential ends the request",
            from: states::paying(),
            event: Event::Failed,
            to: done_with(Reason::Failed),
        },
        Rule {
            name: "after payment-expired, another Challenge ends the request",
            from: states::challenged_resend_only(),
            event: select("b", None),
            to: done_with(Reason::ResendOnly),
        },
        Rule {
            name: "selects a Challenge",
            from: states::challenged(),
            event: select("a", Some("2025-01-15T12:05:00Z")),
            to: Expect {
                status: Some(Status::Selected),
                key: Some(key("a")),
                ..Expect::default()
            },
        },
        Rule {
            name: "creates the client’s own Credential",
            from: states::selected(),
            event: Event::Create,
            to: Expect {
                status: Some(Status::Paying),
                key: Some(key("a")),
                ..Expect::default()
            },
        },
        Rule {
            name: "sends the Credential the client sent last again, keeping its Challenge",
            from: states::selected_sent(),
            event: resend(),
            to: Expect {
                status: Some(Status::Waiting),
                rounds: Some(2),
                sent: Some(Some(sent_a())),
                ..Expect::default()
            },
        },
        Rule {
            name: "sends a new Credential, the client’s own or one a hook supplied",
            from: states::paying(),
            event: send("b"),
            to: Expect {
                status: Some(Status::Waiting),
                rounds: Some(1),
                sent: Some(Some(Sent {
                    attached: false,
                    key: key("b"),
                })),
                ..Expect::default()
            },
        },
        Rule {
            name: "declines to pay",
            from: states::selected(),
            event: Event::Decline,
            to: done_with(Reason::Declined),
        },
        Rule {
            name: "declines to pay after the client created its own Credential",
            from: states::paying(),
            event: Event::Decline,
            to: done_with(Reason::Declined),
        },
    ]
}

struct Guarded {
    name: &'static str,
    from: State,
    event: Event,
}

/// Events a state allows only under a guard, sent where the guard fails.
fn guarded() -> Vec<Guarded> {
    vec![
        Guarded {
            name: "create after payment-expired",
            from: states::selected_resend_only(),
            event: Event::Create,
        },
        Guarded {
            name: "a second create for the same Challenge",
            from: states::paying(),
            event: Event::Create,
        },
        Guarded {
            name: "a new Credential after payment-expired",
            from: states::selected_resend_only(),
            event: send("a"),
        },
        Guarded {
            name: "resending before the client sent a Credential",
            from: states::selected(),
            event: resend(),
        },
        Guarded {
            name: "resending a caller-attached Credential",
            from: State {
                sent: Some(Sent {
                    attached: true,
                    key: None,
                }),
                ..states::selected()
            },
            event: resend(),
        },
        Guarded {
            name: "resending for another Challenge than the one it pays",
            from: State {
                key: key("b"),
                ..states::selected_sent()
            },
            event: resend(),
        },
        Guarded {
            name: "resending for a Challenge without a key",
            from: State {
                key: None,
                sent: Some(Sent {
                    attached: false,
                    key: None,
                }),
                ..states::selected_sent()
            },
            event: resend(),
        },
        Guarded {
            name: "resending after creating a new Credential",
            from: State {
                status: Status::Paying,
                ..states::selected_sent()
            },
            event: resend(),
        },
    ]
}

/// Event names each status allows under some guard; every other pair is undefined.
fn allows(status: Status) -> &'static [&'static str] {
    match status {
        Status::Waiting => &["challenge", "answer", "failed"],
        Status::Challenged => &["select"],
        Status::Selected => &["create", "send", "decline", "failed"],
        Status::Paying => &["send", "decline", "failed"],
        Status::Done => &[],
    }
}

/// One fixture per status.
fn by_status() -> [(Status, State); 5] {
    [
        (Status::Waiting, states::waiting_sent()),
        (Status::Challenged, states::challenged()),
        (Status::Selected, states::selected()),
        (Status::Paying, states::paying()),
        (Status::Done, states::done()),
    ]
}

#[test]
fn transition_follows_the_table() {
    for Rule {
        name,
        from,
        event,
        to,
    } in rules()
    {
        let next = transition(&from, &event).unwrap_or_else(|error| panic!("{name}: {error}"));
        to.assert(name, &next);
    }
}

#[test]
fn rules_cover_every_allowed_status_and_event_pair() {
    let rules = rules();
    for status in [
        Status::Waiting,
        Status::Challenged,
        Status::Selected,
        Status::Paying,
        Status::Done,
    ] {
        for name in allows(status) {
            assert!(
                rules
                    .iter()
                    .any(|rule| rule.from.status == status && rule.event.name() == *name),
                "{status} + {name}"
            );
        }
    }
}

#[test]
fn transition_does_not_change_the_state_it_is_given() {
    for Rule { from, event, .. } in rules() {
        let snapshot = from.clone();
        let _ = transition(&from, &event);
        assert_eq!(from, snapshot);
    }
}

#[test]
fn guards_reject_events_where_they_fail() {
    for Guarded { name, from, event } in guarded() {
        assert!(
            matches!(
                transition(&from, &event),
                Err(TransitionError::NotAllowed { .. })
            ),
            "rejects {name}"
        );
    }
}

#[test]
fn events_a_state_does_not_define_are_rejected() {
    for (status, state) in by_status() {
        for event in events() {
            if allows(status).contains(&event.name()) {
                continue;
            }
            let error = transition(&state, &event).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "Payment lifecycle: \"{}\" is not allowed in state \"{status}\".",
                    event.name()
                ),
                "{} in {status}",
                event.name()
            );
        }
    }
}

mod select_checks_expires {
    use super::*;

    fn select_expires(expires: &str) -> Result<State, TransitionError> {
        transition(&states::challenged(), &select("a", Some(expires)))
    }

    #[test]
    fn an_expired_challenge_is_not_paid() {
        assert_eq!(
            select_expires(PAST),
            Err(TransitionError::Expired {
                expires: PAST.to_owned()
            })
        );
    }

    #[test]
    fn a_challenge_expiring_now_has_expired() {
        let expires = now().format(&Rfc3339).unwrap();
        assert_eq!(
            select_expires(&expires),
            Err(TransitionError::Expired { expires })
        );
    }

    #[test]
    fn a_challenge_whose_expires_can_not_be_read_is_not_paid() {
        assert_eq!(
            select_expires("soon"),
            Err(TransitionError::Expired {
                expires: "soon".to_owned()
            })
        );
    }

    #[test]
    fn an_expired_challenge_error_is_the_payment_expired_error() {
        let error = crate::error::MppError::from(select_expires(PAST).unwrap_err());
        assert!(matches!(
            error,
            crate::error::MppError::PaymentExpired(Some(expires)) if expires == PAST
        ));
    }

    #[test]
    fn a_credential_sent_again_after_payment_expired_skips_the_check() {
        let next = transition(&states::challenged_resend_only(), &select("a", Some(PAST))).unwrap();
        assert_eq!(next.status, Status::Selected);
        assert_eq!(next.key, key("a"));
    }
}

/// Requests that paid twice, or could have, before the rule that stops them.
mod double_pay_regressions {
    use ProblemKind::{InvalidChallenge, OutcomeUnknown, PaymentExpired};

    use super::*;

    fn lifecycle() -> PaymentLifecycle {
        PaymentLifecycle::new(false, MAX_ROUNDS)
    }

    fn paid() -> PaymentLifecycle {
        let mut lifecycle = lifecycle();
        lifecycle.dispatch(challenge(None, false)).unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        lifecycle.dispatch(Event::Create).unwrap();
        lifecycle.dispatch(send("a")).unwrap();
        lifecycle
    }

    fn refused(lifecycle: &mut PaymentLifecycle, event: Event) {
        assert!(matches!(
            lifecycle.dispatch(event),
            Err(TransitionError::NotAllowed { .. })
        ));
    }

    #[test]
    fn after_payment_expired_only_the_same_credential_goes_again_for_the_rest_of_the_request() {
        let mut lifecycle = paid();
        lifecycle
            .dispatch(challenge(Some(PaymentExpired), false))
            .unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        refused(&mut lifecycle, Event::Create);
        refused(&mut lifecycle, send("a"));
        lifecycle.dispatch(resend()).unwrap();
        // A later answer without the problem doesn't say the Credential failed either.
        lifecycle.dispatch(challenge(None, false)).unwrap();
        let state = lifecycle.dispatch(select("b", None)).unwrap();
        assert_eq!(state.status, Status::Done);
        assert_eq!(state.reason, Some(Reason::ResendOnly));
    }

    #[test]
    fn after_payment_outcome_unknown_only_the_same_credential_goes_again_and_the_outcome_stays_unknown(
    ) {
        let mut lifecycle = paid();
        lifecycle
            .dispatch(challenge(Some(OutcomeUnknown), false))
            .unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        refused(&mut lifecycle, Event::Create);
        lifecycle.dispatch(resend()).unwrap();
        // A later payment-expired, or a fresh Challenge, doesn't settle it.
        lifecycle
            .dispatch(challenge(Some(PaymentExpired), false))
            .unwrap();
        let state = lifecycle.dispatch(select("b", None)).unwrap();
        assert_eq!(state.reason, Some(Reason::ResendOnly));
        assert_eq!(state.status, Status::Done);
        assert!(state.unknown);
    }

    #[test]
    fn a_credential_sent_again_keeps_the_challenge_it_pays() {
        let mut lifecycle = paid();
        lifecycle
            .dispatch(challenge(Some(PaymentExpired), false))
            .unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        assert_eq!(lifecycle.dispatch(resend()).unwrap().sent, Some(sent_a()));
        lifecycle.dispatch(challenge(None, false)).unwrap();
        assert_eq!(
            lifecycle.dispatch(select("a", None)).unwrap().status,
            Status::Selected
        );
    }

    #[test]
    fn invalid_challenge_answering_a_caller_attached_credential_is_final() {
        let mut lifecycle = PaymentLifecycle::new(true, MAX_ROUNDS);
        let state = lifecycle
            .dispatch(challenge(Some(InvalidChallenge), false))
            .unwrap();
        assert_eq!(state.reason, Some(Reason::InvalidChallenge));
        assert_eq!(state.status, Status::Done);
    }

    #[test]
    fn payment_expired_answering_a_caller_attached_credential_lets_the_client_pay() {
        let mut lifecycle = PaymentLifecycle::new(true, MAX_ROUNDS);
        lifecycle
            .dispatch(challenge(Some(PaymentExpired), false))
            .unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        assert_eq!(
            lifecycle.dispatch(Event::Create).unwrap().status,
            Status::Paying
        );
    }

    #[test]
    fn payment_outcome_unknown_answering_a_caller_attached_credential_is_final() {
        let mut lifecycle = PaymentLifecycle::new(true, MAX_ROUNDS);
        let state = lifecycle
            .dispatch(challenge(Some(OutcomeUnknown), false))
            .unwrap();
        assert_eq!(state.reason, Some(Reason::OutcomeUnknown));
        assert!(state.unknown);
    }

    #[test]
    fn a_push_payment_a_402_answers_is_not_paid_again_even_with_payment_expired() {
        let mut lifecycle = paid();
        let state = lifecycle
            .dispatch(challenge(Some(PaymentExpired), true))
            .unwrap();
        assert_eq!(state.reason, Some(Reason::Broadcast));
        assert_eq!(state.status, Status::Done);
    }

    #[test]
    fn stops_after_max_rounds_credentials_a_zero_limit_included() {
        let state = PaymentLifecycle::new(false, 0)
            .dispatch(challenge(None, false))
            .unwrap()
            .clone();
        assert_eq!(state.reason, Some(Reason::Exhausted));
        assert_eq!(state.status, Status::Done);
    }

    #[test]
    fn the_last_round_is_the_one_that_exhausts_the_limit() {
        let mut lifecycle = PaymentLifecycle::new(false, 2);
        for round in 0..2 {
            assert!(lifecycle.state().rounds_left(), "round {round}");
            lifecycle.dispatch(challenge(None, false)).unwrap();
            lifecycle.dispatch(select("a", None)).unwrap();
            lifecycle.dispatch(Event::Create).unwrap();
            lifecycle.dispatch(send("a")).unwrap();
        }
        assert!(!lifecycle.state().rounds_left());
        assert_eq!(
            lifecycle.dispatch(challenge(None, false)).unwrap().reason,
            Some(Reason::Exhausted)
        );
    }

    #[test]
    fn creating_for_a_round_gone_by_creates_nothing() {
        let mut lifecycle = lifecycle();
        lifecycle.dispatch(challenge(None, false)).unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        lifecycle.dispatch(Event::Create).unwrap();
        // A second create for the same Challenge.
        refused(&mut lifecycle, Event::Create);
        lifecycle.dispatch(send("a")).unwrap();
        // Nor after the Credential went out.
        refused(&mut lifecycle, Event::Create);
    }

    #[test]
    fn the_state_stays_as_it_was_when_an_event_is_refused() {
        let mut lifecycle = lifecycle();
        let before = lifecycle.state().clone();
        refused(&mut lifecycle, Event::Create);
        assert_eq!(lifecycle.state(), &before);
    }

    #[test]
    fn a_round_restarts_from_the_selected_challenge_without_spending_it() {
        let mut lifecycle = lifecycle();
        refused_restart(&mut lifecycle);
        lifecycle.dispatch(challenge(None, false)).unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        let state = lifecycle.restart_round().unwrap();
        assert_eq!(state.status, Status::Waiting);
        assert_eq!(state.rounds, 0);
        assert_eq!(state.key, None);
        assert_eq!(
            lifecycle.dispatch(challenge(None, false)).unwrap().status,
            Status::Challenged
        );
    }

    fn refused_restart(lifecycle: &mut PaymentLifecycle) {
        assert!(matches!(
            lifecycle.restart_round(),
            Err(TransitionError::NotAllowed { .. })
        ));
    }

    #[test]
    fn payment_started_once_a_credential_is_being_created_or_was_sent() {
        let mut lifecycle = lifecycle();
        assert!(!lifecycle.state().payment_started());
        lifecycle.dispatch(challenge(None, false)).unwrap();
        lifecycle.dispatch(select("a", None)).unwrap();
        assert!(!lifecycle.state().payment_started());
        lifecycle.dispatch(Event::Create).unwrap();
        assert!(lifecycle.state().payment_started());
        lifecycle.dispatch(send("a")).unwrap();
        assert!(lifecycle.state().payment_started());
    }
}

#[test]
fn problem_types_are_classified() {
    for (problem, kind) in [
        (
            "https://paymentauth.org/problems/invalid-challenge",
            ProblemKind::InvalidChallenge,
        ),
        (
            "https://paymentauth.org/problems/payment-expired",
            ProblemKind::PaymentExpired,
        ),
        (
            "https://paymentauth.org/problems/payment-outcome-unknown",
            ProblemKind::OutcomeUnknown,
        ),
        (
            "https://paymentauth.org/problems/verification-failed",
            ProblemKind::Other,
        ),
    ] {
        assert_eq!(ProblemKind::from_type(problem), kind, "{problem}");
    }
}
