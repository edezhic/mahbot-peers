//! The operator's vocabulary: the commands, the message printer and the rendering the display and
//! the `peers` command are built from. Nothing here reads a clock of its own, opens a socket or
//! waits on one: every function reads the library's state — `peer_detail` through `rights`, which
//! stamps its answer from the machine's moment — or writes to the process's own output.

use std::fmt::Write as _;
use std::path::PathBuf;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Acceptance, DeliveredAttachment, Deliveries, Delivery, EnvelopeId, Gap, HeldStatus,
    INVITATION_LIFETIME, Invitation, Label, MessageOutcome, MessageOutcomeKind, Outcome,
    PairedPeer, PeerState, Recovery, Refusal, Registration, Right, RightName, Rights, Route,
    Standing, Timestamp,
};

/// The right names this client declares and `client_rights` maps operations to.
pub const RIGHT_WRITE: &str = "write";
pub const RIGHT_TAKE_FILES: &str = "take-files";
pub const RIGHT_WORK: &str = "work";
pub const RIGHT_PUT_FILES: &str = "put-files";

fn rights_list() -> String {
    [RIGHT_WRITE, RIGHT_TAKE_FILES, RIGHT_WORK, RIGHT_PUT_FILES].join(", ")
}

pub enum Command {
    Help,
    Pair(Invitation),
    Wait,
    Send(Fingerprint, String, Vec<PathBuf>),
    SendMultiline(Fingerprint, Vec<PathBuf>),
    Grant(Fingerprint, RightName),
    Withdraw(Fingerprint, RightName),
    Clear(Fingerprint),
    Reconnect,
    Peers,
    Quit,
}

pub fn parse(line: &str) -> Result<Option<Command>, String> {
    let Some((verb, rest)) = take_word(line) else {
        return Ok(None);
    };
    let command = match verb {
        "help" => {
            nothing_more(verb, rest)?;
            Command::Help
        }
        "pair" => Command::Pair(invitation(verb, rest)?),
        "wait" => {
            nothing_more(verb, rest)?;
            Command::Wait
        }
        "send" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            let (text, attachments) = send_body(verb, rest)?;
            match text {
                Some(text) => Command::Send(peer, text, attachments),
                None => Command::SendMultiline(peer, attachments),
            }
        }
        "grant" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            Command::Grant(peer, right_name(verb, rest)?)
        }
        "withdraw" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            Command::Withdraw(peer, right_name(verb, rest)?)
        }
        "clear" => Command::Clear(fingerprint(verb, rest)?),
        "reconnect" => {
            nothing_more(verb, rest)?;
            Command::Reconnect
        }
        "peers" => {
            nothing_more(verb, rest)?;
            Command::Peers
        }
        "quit" => {
            nothing_more(verb, rest)?;
            Command::Quit
        }
        other => {
            return Err(format!(
                "`{other}` is not a command; type `help` for the list"
            ));
        }
    };
    Ok(Some(command))
}

pub fn help() {
    print!(
        "\
help                                  show this list
pair <INVITATION>                     start a pairing with the machine that showed the invitation
wait                                  show an invitation and answer a pairing, for {} minutes
send <FINGERPRINT> <TEXT>             queue a message whose fields stay in memory
send <FINGERPRINT> [--attach <PATH>...]
                                      enter the text over several lines; a line with only `.` ends it
send <FINGERPRINT> --attach <PATH>... [-- <TEXT>]
                                      queue a message with files attached; quote paths with spaces
grant <FINGERPRINT> <RIGHT>           grant a right to that machine
withdraw <FINGERPRINT> <RIGHT>        withdraw a right from that machine
clear <FINGERPRINT>                   clear the pairing attempt lock and its failures
reconnect                             report a network change: end every live connection and dial again
peers                                 print every peer and every right still held
quit                                  leave
rights this client declares: {}
",
        INVITATION_LIFETIME.as_secs() / 60,
        rights_list()
    );
}

/// Parses what follows the fingerprint. `send <FINGERPRINT> <TEXT>` sends one line of text; the
/// attachment form takes one or more `--attach <PATH>` arguments, optionally followed by `-- <TEXT>`.
/// `send <FINGERPRINT>` and `send <FINGERPRINT> --attach <PATH>...` with nothing after them answer
/// no text and start the multiline entry; a trailing `--` with nothing after it sends empty text in
/// one line. A path with spaces is quoted with `"`; `\"` and `\\` escape a quote and a backslash
/// inside the quotes.
fn send_body(verb: &str, rest: &str) -> Result<(Option<String>, Vec<PathBuf>), String> {
    let Some((word, after)) = take_word(rest) else {
        return Ok((None, Vec::new()));
    };
    if word != "--attach" {
        let text = match word {
            "--" => after,
            _ => rest,
        };
        if text.is_empty() {
            return Err(format!(
                "`{verb}` needs the text to send after the fingerprint"
            ));
        }
        return Ok((Some(text.to_owned()), Vec::new()));
    }
    let mut paths = Vec::new();
    let mut rest = rest;
    let mut text = None;
    while let Some((word, after)) = take_word(rest) {
        match word {
            "--attach" => {
                let (path, after) = take_path(verb, after)?;
                paths.push(path);
                rest = after;
            }
            "--" => {
                text = Some(after.to_owned());
                break;
            }
            other => {
                return Err(format!(
                    "`{verb}` expects `--attach <PATH>` or `-- <TEXT>`, and `{other}` was given"
                ));
            }
        }
    }
    if paths.is_empty() {
        return Err(format!("`{verb}` needs a path after `--attach`"));
    }
    Ok((text, paths))
}

fn take_path<'a>(verb: &str, rest: &'a str) -> Result<(PathBuf, &'a str), String> {
    let rest = rest.trim_start();
    let Some(quoted) = rest.strip_prefix('"') else {
        let (word, after) =
            take_word(rest).ok_or_else(|| format!("`{verb}` needs a path after `--attach`"))?;
        return Ok((PathBuf::from(word), after));
    };
    let mut path = String::new();
    let mut chars = quoted.char_indices();
    while let Some((index, character)) = chars.next() {
        match character {
            '"' => {
                let after = &quoted[index + 1..];
                if after
                    .chars()
                    .next()
                    .is_some_and(|next| !next.is_whitespace())
                {
                    return Err(format!(
                        "`{verb}` needs whitespace after a quoted attachment path"
                    ));
                }
                return Ok((PathBuf::from(path), after.trim_start()));
            }
            '\\' => {
                let Some((_, escaped)) = chars.next() else {
                    return Err(format!(
                        "`{verb}` has an unfinished escape in a quoted path"
                    ));
                };
                path.push(escaped);
            }
            other => path.push(other),
        }
    }
    Err(format!(
        "`{verb}` has a quoted attachment path with no closing `\"`"
    ))
}

fn take_word(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    Some(match text.split_once(char::is_whitespace) {
        Some((word, rest)) => (word, rest.trim_start()),
        None => (text, ""),
    })
}

fn nothing_more(verb: &str, rest: &str) -> Result<(), String> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "`{verb}` takes nothing else, and `{rest}` was given"
        ))
    }
}

fn read_fingerprint(verb: &str, word: &str) -> Result<Fingerprint, String> {
    Fingerprint::from_hex(word).ok_or_else(|| {
        format!(
            "`{verb}` needs a fingerprint — 64 lowercase hex characters — and `{word}` is not one"
        )
    })
}

fn fingerprint(verb: &str, rest: &str) -> Result<Fingerprint, String> {
    let (peer, rest) = split_fingerprint(verb, rest)?;
    nothing_more(verb, rest)?;
    Ok(peer)
}

fn invitation(verb: &str, rest: &str) -> Result<Invitation, String> {
    let (word, rest) = take_word(rest).ok_or_else(|| {
        format!("`{verb}` needs an invitation — the text the other machine shows")
    })?;
    nothing_more(verb, rest)?;
    Invitation::parse(word).ok_or_else(|| {
        format!("`{verb}` needs an invitation — `mahbot-invite:` and lowercase hex — and `{word}` is not one")
    })
}

fn split_fingerprint<'a>(verb: &str, rest: &'a str) -> Result<(Fingerprint, &'a str), String> {
    let (word, rest) = take_word(rest)
        .ok_or_else(|| format!("`{verb}` needs a fingerprint — 64 lowercase hex characters"))?;
    Ok((read_fingerprint(verb, word)?, rest))
}

fn right_name(verb: &str, rest: &str) -> Result<RightName, String> {
    let (word, rest) = take_word(rest)
        .ok_or_else(|| format!("`{verb}` needs a right name, one of {}", rights_list()))?;
    nothing_more(verb, rest)?;
    RightName::new(word).map_err(|error| format!("`{word}` is not a right name: {error}"))
}

/// Every character that could break or reorder the line, or reach the terminal as a control
/// sequence, is escaped, so nothing a peer wrote can forge a line.
#[must_use]
pub fn escaped(text: impl std::fmt::Display) -> String {
    let mut out = String::new();
    for character in text.to_string().chars() {
        match character {
            '\'' | '"' => out.push(character),
            other => out.extend(other.escape_debug()),
        }
    }
    out
}

/// The lines of a multiline message text, collected until one is exactly `.`: the text is the
/// lines before it joined with newlines, so the terminator itself is not part of the text.
#[derive(Default)]
pub struct Continuation {
    lines: Vec<String>,
}

impl Continuation {
    /// Take one input line; answer the finished text when the line is the terminator.
    #[must_use]
    pub fn line(&mut self, line: &str) -> Option<String> {
        if line == "." {
            return Some(self.lines.join("\n"));
        }
        self.lines.push(line.to_owned());
        None
    }
}

/// The most bytes of a message's text or metadata the operator's terminal is shown; the rest is
/// only its size.
const MESSAGE_PREVIEW_BYTES: usize = 256;

/// A delivered message split into the facts the printer shows, so its rendering can be tested
/// without an envelope only the machine can mint.
struct ShownDelivery<'a> {
    sender: Fingerprint,
    id: EnvelopeId,
    count: u64,
    composed_at: Timestamp,
    text: &'a str,
    attachments: &'a [DeliveredAttachment],
    metadata: Option<&'a str>,
    gap: Option<Gap>,
}

impl<'a> ShownDelivery<'a> {
    fn of(delivery: &'a Delivery) -> Self {
        Self {
            sender: delivery.sender,
            id: delivery.envelope.id(),
            count: delivery.envelope.count(),
            composed_at: delivery.envelope.composed_at(),
            text: &delivery.text,
            attachments: &delivery.attachments,
            metadata: delivery.metadata.as_deref(),
            gap: delivery.gap,
        }
    }

    fn render(&self) -> String {
        let mut line = format!(
            "message from {} id {} count {} composed at {} {}",
            self.sender,
            self.id.uuid_text(),
            self.count,
            self.composed_at,
            preview(self.text),
        );
        if let Some(metadata) = self.metadata {
            let _ = write!(line, "\n  metadata {}", preview(metadata));
        }
        for attachment in self.attachments {
            let _ = write!(
                line,
                "\n  attachment {} (published {}, {} bytes, sha256 {}): {}",
                escaped(&attachment.name),
                escaped(&attachment.published),
                attachment.size,
                attachment.digest,
                escaped(attachment.path.display()),
            );
        }
        if let Some(gap) = self.gap {
            let _ = write!(line, "\n  gap: {}", gap_text(gap));
        }
        line
    }
}

/// An escaped, bounded preview of a message's text or metadata: at most the first
/// `MESSAGE_PREVIEW_BYTES` bytes, with its full byte count and an ellipsis when cut.
fn preview(text: &str) -> String {
    let mut end = text.len().min(MESSAGE_PREVIEW_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let preview = escaped(&text[..end]);
    if text.len() > MESSAGE_PREVIEW_BYTES {
        format!(
            "({} bytes, first {MESSAGE_PREVIEW_BYTES} shown): {preview}…",
            text.len()
        )
    } else {
        format!("({} bytes): {preview}", text.len())
    }
}

/// How the sender's count moved before a delivery that was not the next count.
fn gap_text(gap: Gap) -> String {
    match gap {
        Gap::Missing { count } => {
            format!("{count} messages before this one were not received")
        }
        Gap::Rewound => "the sender's count rewound; its queue was lost or restored".to_owned(),
        _ => "the sender's count did not move by one".to_owned(),
    }
}

/// Prints each received message's typed fields and takes it. The author is the connection's
/// attested peer; a message may carry text and metadata of up to 4 MiB, so the terminal is shown
/// bounded escaped previews of each, while the typed attachment list is shown in full.
pub struct Printer;

impl Deliveries for Printer {
    fn deliver(&self, delivery: Delivery) -> Acceptance {
        println!("{}", ShownDelivery::of(&delivery).render());
        Acceptance::Taken
    }
}

/// One queued message's terminal outcome as the operator sees it: the peer, the wire id, the
/// product's reference and whether the receiver refused it or the sender dropped it and why.
#[must_use]
pub fn message_outcome(outcome: &MessageOutcome) -> String {
    let kind = match outcome.reason.kind() {
        MessageOutcomeKind::Refused => "refused",
        MessageOutcomeKind::Dropped => "dropped",
        _ => "ended",
    };
    format!(
        "message {kind} for {}: id {}, reference {}, reason {}",
        outcome.peer,
        outcome.id.uuid_text(),
        escaped(&outcome.reference),
        escaped(outcome.reason.as_str()),
    )
}

#[must_use]
pub fn outcome(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Paired { peer, .. } => {
            format!("paired with {peer}: the symbols matched; this client grants its default right")
        }
        Outcome::AlreadyPaired { peer } => {
            format!("already paired with {peer}: nothing was compared")
        }
        Outcome::Rejected { peer } => {
            format!("the symbols for {peer} did not match, so nothing was paired")
        }
        Outcome::PeerRejected { peer } => {
            format!(
                "the other operator said the symbols for {peer} did not match, so nothing was paired"
            )
        }
        _ => "the ceremony ended in a state this client does not know".to_owned(),
    }
}

#[must_use]
pub fn beacon_line(registration: &Registration) -> String {
    format!("beacon   {}", escaped(registration))
}

/// `Route` carries no words of its own, so this is where they are chosen.
#[must_use]
fn route(route: Option<Route>) -> &'static str {
    match route {
        Some(Route::Direct) => "direct",
        Some(Route::Beacon) => "via the beacon",
        None => "none",
        _ => "a route this client does not know",
    }
}

/// The public `Recovery` carries no words of its own, so this is where they are chosen.
#[must_use]
fn recovery(recovery: &Recovery) -> String {
    match recovery {
        Recovery::Idle => "no loop running".to_owned(),
        Recovery::Connected => "connected".to_owned(),
        Recovery::Dialling { dial } => format!("dialling, dial {dial}"),
        Recovery::Waiting { after, dial, .. } => {
            format!("waiting {}s, dial {dial}", after.as_secs())
        }
        Recovery::Exhausted { after, .. } => {
            format!("episode used up, one dial in {}s", after.as_secs())
        }
        Recovery::Stopped { cause } => format!("stopped: {}", escaped(cause)),
        _ => "a state this client does not know".to_owned(),
    }
}

#[must_use]
fn label(label: Option<&Label>) -> String {
    match label {
        Some(label) => format!("\"{label}\""),
        None => "none".to_owned(),
    }
}

#[must_use]
fn rights(rights: &[Right]) -> String {
    if rights.is_empty() {
        return "none".to_owned();
    }
    rights
        .iter()
        .map(|right| right.name().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

#[must_use]
fn held_status(status: HeldStatus) -> &'static str {
    match status {
        HeldStatus::Live => "live",
        HeldStatus::Withdrawn => "withdrawn",
        HeldStatus::Ended => "ended",
        _ => "a status this client does not know",
    }
}

#[must_use]
fn standing(standing: Standing) -> String {
    match standing {
        Standing::Live => "live".to_owned(),
        Standing::Withdrawn(at) => format!("withdrawn at {at}"),
        Standing::Ended(at) => format!("ended at {at}"),
        _ => "a standing this client does not know".to_owned(),
    }
}

/// `state` is `None` when this machine has no runner to ask; a refusal `machine.peer` answered is
/// printed on its own line beside this one.
#[must_use]
pub fn peer_line(peer: &PairedPeer, state: Option<&PeerState>) -> String {
    format!(
        "peer     {}  label {}  route {}  {}  queued {}  rights {}",
        peer.peer,
        label(peer.label.as_ref()),
        route(state.and_then(|state| state.route)),
        recovery(state.map_or(&Recovery::Idle, |state| &state.recovery)),
        state.map_or(0, |state| state.waiting),
        state.map_or_else(|| "none".to_owned(), |state| rights(&state.live_rights)),
    )
}

#[must_use]
pub fn last_line(peer: Fingerprint, refusal: &Refusal) -> String {
    format!("last     {peer}: {}", escaped(refusal))
}

#[must_use]
pub fn trouble_line(peer: Option<Fingerprint>, trouble: impl std::fmt::Display) -> String {
    match peer {
        Some(peer) => format!("trouble  {peer}: {}", escaped(trouble)),
        None => format!("trouble  {}", escaped(trouble)),
    }
}

/// Each right's standing is asked of `rights`, which reads the machine's clock; this module does
/// not.
#[must_use]
pub fn peer_detail(
    peer: &PairedPeer,
    state: Option<&PeerState>,
    trouble: Option<&str>,
    rights: &Rights,
) -> String {
    let mut lines = vec![peer_line(peer, state)];
    if let Some(trouble) = trouble {
        lines.push(trouble_line(Some(peer.peer), trouble));
    }
    if let Some(state) = state {
        for right in &state.rights {
            let record = rights.standing(right);
            let live = state
                .live_rights
                .iter()
                .any(|live| live.label() == right.label() && live.name() == right.name());
            let status = if !rights.declares(right.name()) {
                "not declared".to_owned()
            } else if matches!(record, Standing::Live) && !live {
                "not supplied".to_owned()
            } else {
                standing(record)
            };
            lines.push(format!("  right {status}: {}", right.name()));
        }
        for held in &state.held_rights {
            lines.push(format!(
                "  held {} (label \"{}\"): {}",
                held_status(held.status),
                held.label,
                held.right
            ));
        }
        if let Some(last) = &state.last {
            lines.push(format!("  last refusal: {}", escaped(last)));
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    use mahbot_peers::peer::{Digest, MessageOutcomeReason};

    fn peer() -> String {
        "a".repeat(64)
    }

    fn send(line: &str) -> Result<(String, Vec<PathBuf>), String> {
        match parse(line)? {
            Some(Command::Send(_, text, attachments)) => Ok((text, attachments)),
            _ => Err("not a one-line send".to_owned()),
        }
    }

    fn multiline(line: &str) -> Result<Vec<PathBuf>, String> {
        match parse(line)? {
            Some(Command::SendMultiline(_, attachments)) => Ok(attachments),
            _ => Err("not a multiline send".to_owned()),
        }
    }

    fn sender() -> Fingerprint {
        Fingerprint::from_hex(&peer()).expect("fingerprint")
    }

    fn attachment(
        name: &str,
        published: &str,
        size: u64,
        digest: u8,
        path: &str,
    ) -> DeliveredAttachment {
        DeliveredAttachment {
            name: name.to_owned(),
            published: published.to_owned(),
            size,
            digest: Digest::from_slice(&[digest; 32]).expect("32 bytes"),
            path: PathBuf::from(path),
        }
    }

    fn shown<'a>(
        text: &'a str,
        attachments: &'a [DeliveredAttachment],
        metadata: Option<&'a str>,
        gap: Option<Gap>,
    ) -> ShownDelivery<'a> {
        ShownDelivery {
            sender: sender(),
            id: EnvelopeId::parse_uuid("00000000-0000-4000-8000-000000000000").expect("uuid"),
            count: 1,
            composed_at: Timestamp::from_unix_seconds(1_000_000),
            text,
            attachments,
            metadata,
            gap,
        }
    }

    #[test]
    fn plain_send_keeps_text_as_written() {
        let line = format!("send {} hello there", peer());
        let (text, attachments) = send(&line).expect("plain send parses");
        assert_eq!(text, "hello there");
        assert_eq!(attachments, Vec::<PathBuf>::new());
    }

    #[test]
    fn send_without_text_starts_multiline_entry() {
        let bare = format!("send {}", peer());
        assert_eq!(
            multiline(&bare).expect("bare send starts multiline"),
            Vec::<PathBuf>::new()
        );
        let attaching = format!("send {} --attach /tmp/a", peer());
        assert_eq!(
            multiline(&attaching).expect("attachment send starts multiline"),
            vec![PathBuf::from("/tmp/a")]
        );
        assert!(send(&format!("send {} --", peer())).is_err());
    }

    #[test]
    fn trailing_double_dash_sends_empty_text_with_attachments() {
        let line = format!("send {} --attach /tmp/a --", peer());
        let (text, attachments) = send(&line).expect("attachment send parses");
        assert_eq!(text, "");
        assert_eq!(attachments, vec![PathBuf::from("/tmp/a")]);
    }

    #[test]
    fn continuation_joins_lines_until_dot() {
        let mut continuation = Continuation::default();
        assert_eq!(continuation.line("hello"), None);
        assert_eq!(continuation.line(""), None);
        assert_eq!(continuation.line("world"), None);
        assert_eq!(continuation.line("."), Some("hello\n\nworld".to_owned()));
    }

    #[test]
    fn continuation_may_be_empty_and_only_a_dot_line_terminates() {
        let mut continuation = Continuation::default();
        assert_eq!(continuation.line("."), Some(String::new()));

        let mut continuation = Continuation::default();
        assert_eq!(continuation.line(" ."), None);
        assert_eq!(continuation.line(".."), None);
        assert_eq!(continuation.line("."), Some(" .\n..".to_owned()));
    }

    #[test]
    fn delivered_attachments_are_listed_in_full() {
        let sender = sender();
        let attachments = [
            attachment("note.txt", "note.txt", 4, 7, "/tmp/b/note.txt"),
            attachment(
                "two words.txt",
                "two words-1.txt",
                8,
                9,
                "/tmp/b/two words.txt",
            ),
        ];
        let line = shown("hello", &attachments, None, None).render();
        let id = EnvelopeId::parse_uuid("00000000-0000-4000-8000-000000000000").expect("uuid");
        assert!(line.starts_with(&format!("message from {sender}")));
        assert!(line.contains(&format!(
            "id {} count 1 composed at 1000000",
            id.uuid_text()
        )));
        assert!(line.contains(&format!(
            "\n  attachment note.txt (published note.txt, 4 bytes, sha256 {}): /tmp/b/note.txt",
            attachments[0].digest,
        )));
        assert!(line.contains(&format!(
            "\n  attachment two words.txt (published two words-1.txt, 8 bytes, sha256 {}): /tmp/b/two words.txt",
            attachments[1].digest,
        )));
    }

    #[test]
    fn message_without_attachments_or_metadata_adds_no_lines() {
        let line = shown("hello", &[], None, None).render();
        assert_eq!(line.lines().count(), 1);
        assert!(line.contains("(5 bytes): hello"));
    }

    #[test]
    fn metadata_is_shown_as_supplied_and_previewed() {
        let line = shown("hello", &[], Some(r#"{"room":"ops"}"#), None).render();
        assert_eq!(line.lines().count(), 2);
        assert!(line.contains("\n  metadata (14 bytes): {\"room\":\"ops\"}"));
        let long = "x".repeat(MESSAGE_PREVIEW_BYTES + 4);
        let line = shown("hello", &[], Some(&long), None).render();
        assert!(line.contains(&format!(
            "\n  metadata ({} bytes, first {MESSAGE_PREVIEW_BYTES} shown): {}…",
            long.len(),
            "x".repeat(MESSAGE_PREVIEW_BYTES),
        )));
    }

    #[test]
    fn long_text_is_cut_to_a_bounded_escaped_preview() {
        let text = "é".repeat(MESSAGE_PREVIEW_BYTES);
        let line = shown(&text, &[], None, None).render();
        assert!(line.contains(&format!(
            "({} bytes, first {MESSAGE_PREVIEW_BYTES} shown): ",
            text.len(),
        )));
        assert!(line.ends_with('…'));
    }

    #[test]
    fn attachment_and_metadata_values_are_escaped() {
        let attachments = [attachment("a\nb", "a\u{7}b", 1, 1, "/tmp/b/a\u{7}b")];
        let line = shown("hi", &attachments, Some("{\"k\":\"\u{7}\"}"), None).render();
        assert!(!line.contains('\u{7}'));
        assert!(line.contains("\n  attachment a\\nb (published a\\u{7}b, 1 bytes, sha256 "));
        assert!(line.contains("): /tmp/b/a\\u{7}b"));
        assert!(line.contains("\n  metadata (9 bytes): {\"k\":\"\\u{7}\"}"));
    }

    #[test]
    fn a_gap_is_reported() {
        let line = shown("hello", &[], None, Some(Gap::Missing { count: 2 })).render();
        assert!(line.ends_with("\n  gap: 2 messages before this one were not received"));
        let line = shown("hello", &[], None, Some(Gap::Rewound)).render();
        assert!(
            line.ends_with("\n  gap: the sender's count rewound; its queue was lost or restored")
        );
    }

    #[test]
    fn outcomes_name_kind_reason_peer_id_and_reference() {
        let peer = sender();
        let id = EnvelopeId::parse_uuid("00000000-0000-4000-8000-000000000000").expect("uuid");
        let outcome = MessageOutcome {
            peer,
            id,
            reference: "row-7".to_owned(),
            reason: MessageOutcomeReason::Unfillable,
        };
        let line = message_outcome(&outcome);
        assert!(line.contains(&format!("message dropped for {peer}")));
        assert!(line.contains(&format!("id {}", id.uuid_text())));
        assert!(line.contains("reference row-7"));
        assert!(line.contains("reason unfillable"));
        let refused = MessageOutcome {
            peer,
            id,
            reference: "row-7".to_owned(),
            reason: MessageOutcomeReason::Product,
        };
        let line = message_outcome(&refused);
        assert!(line.contains("message refused"));
        assert!(line.contains("reason product"));
    }

    #[test]
    fn attachments_accept_quoted_paths_and_text_after_double_dash() {
        let line = format!(
            "send {} --attach /tmp/a --attach \"/tmp/b c\" -- hello there",
            peer()
        );
        let (text, attachments) = send(&line).expect("attachment send parses");
        assert_eq!(text, "hello there");
        assert_eq!(
            attachments,
            vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b c")]
        );
    }

    #[test]
    fn double_dash_forces_plain_text() {
        let line = format!("send {} -- --attach not-a-path", peer());
        let (text, attachments) = send(&line).expect("forced text parses");
        assert_eq!(text, "--attach not-a-path");
        assert_eq!(attachments, Vec::<PathBuf>::new());
    }

    #[test]
    fn quoted_paths_must_close() {
        let line = format!("send {} --attach \"/tmp/a b", peer());
        assert!(send(&line).is_err());
    }

    #[test]
    fn pair_takes_an_invitation_and_wait_parses() {
        let text = format!(
            "mahbot-invite:{}{}{:016x}",
            "0a".repeat(32),
            "b".repeat(64),
            1_900_000_000u64
        );
        match parse(&format!("pair {text}")).expect("pair parses") {
            Some(Command::Pair(parsed)) => assert_eq!(parsed.to_string(), text),
            _ => panic!("pair did not take an invitation"),
        }
        assert!(matches!(
            parse("wait").expect("wait parses"),
            Some(Command::Wait)
        ));
        assert!(parse("pair deadbeef").is_err());
    }
}
