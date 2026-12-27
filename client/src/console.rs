//! The operator's vocabulary: the commands, the message printer and the rendering the display and
//! the `peers` command are built from. Nothing here reads a clock of its own, opens a socket or
//! waits on one: every function reads the library's state — `peer_detail` through `rights`, which
//! stamps its answer from the machine's moment — or writes to the process's own output.

use std::path::PathBuf;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Acceptance, Deliveries, Delivery, HeldStatus, Label, Outcome, PairedPeer, PeerState, Recovery,
    Refusal, Registration, Right, RightName, Rights, Route, Standing,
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
    Pair(Fingerprint),
    Wait,
    Send(Fingerprint, String, Vec<PathBuf>),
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
        "pair" => Command::Pair(fingerprint(verb, rest)?),
        "wait" => {
            nothing_more(verb, rest)?;
            Command::Wait
        }
        "send" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            let (text, attachments) = send_body(verb, rest)?;
            Command::Send(peer, text, attachments)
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
pair <FINGERPRINT>                    start a pairing with that machine
wait                                  answer a pairing another machine starts, for five minutes
send <FINGERPRINT> <TEXT>             queue a JSON message with a generated UUID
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
        rights_list()
    );
}

/// The plain form is `send <FINGERPRINT> <TEXT>`; the attachment form starts with `--attach` and
/// takes one or more `--attach <PATH>` arguments, optionally followed by `-- <TEXT>`. A path with
/// spaces is quoted with `"`; `\"` and `\\` escape a quote and a backslash inside the quotes.
fn send_body(verb: &str, rest: &str) -> Result<(String, Vec<PathBuf>), String> {
    let Some((word, after)) = take_word(rest) else {
        return Err("`send` needs the text to send after the fingerprint".to_owned());
    };
    if word != "--attach" {
        let text = match word {
            "--" => after,
            _ => rest,
        };
        if text.is_empty() {
            return Err("`send` needs the text to send after the fingerprint".to_owned());
        }
        return Ok((text.to_owned(), Vec::new()));
    }
    let mut paths = Vec::new();
    let mut rest = rest;
    let mut text = String::new();
    while let Some((word, after)) = take_word(rest) {
        match word {
            "--attach" => {
                let (path, after) = take_path(verb, after)?;
                paths.push(path);
                rest = after;
            }
            "--" => {
                after.clone_into(&mut text);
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

/// The most document bytes the operator's terminal is shown; the rest is only its size.
const MESSAGE_PREVIEW_BYTES: usize = 256;

pub struct Printer;

impl Deliveries for Printer {
    fn deliver(&self, delivery: Delivery) -> Acceptance {
        // The author is the connection's attested peer, never anything in the document. A document
        // may be about 25 MiB, so the terminal is shown a bounded escaped preview and its size.
        println!("{}", message_line(&delivery.sender, &delivery.document));
        Acceptance::Taken
    }
}

fn message_line(sender: &Fingerprint, document: &str) -> String {
    let mut end = document.len().min(MESSAGE_PREVIEW_BYTES);
    while !document.is_char_boundary(end) {
        end -= 1;
    }
    let preview = escaped(&document[..end]);
    if document.len() > MESSAGE_PREVIEW_BYTES {
        format!(
            "message from {sender} ({} bytes, first {MESSAGE_PREVIEW_BYTES} shown): {preview}…",
            document.len()
        )
    } else {
        format!(
            "message from {sender} ({} bytes): {preview}",
            document.len()
        )
    }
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
pub fn trouble_line(peer: Option<Fingerprint>, trouble: &Refusal) -> String {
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
    refusal: Option<&Refusal>,
    rights: &Rights,
) -> String {
    let mut lines = vec![peer_line(peer, state)];
    if let Some(refusal) = refusal {
        lines.push(trouble_line(Some(peer.peer), refusal));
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
        if let Some(trouble) = &state.trouble {
            lines.push(format!("  trouble: {}", escaped(trouble)));
        }
    }
    if let Some(trouble) = &peer.trouble {
        lines.push(format!("  trouble: {}", escaped(trouble)));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> String {
        "a".repeat(64)
    }

    fn send(line: &str) -> Result<(String, Vec<PathBuf>), String> {
        match parse(line)? {
            Some(Command::Send(_, text, attachments)) => Ok((text, attachments)),
            _ => Err("not a send".to_owned()),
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
    fn send_without_text_is_refused_unless_attaching() {
        let bare = format!("send {}", peer());
        assert!(send(&bare).is_err());
        let attaching = format!("send {} --attach /tmp/a", peer());
        let (text, attachments) = send(&attaching).expect("attachment send parses");
        assert_eq!(text, "");
        assert_eq!(attachments, vec![PathBuf::from("/tmp/a")]);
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
}
