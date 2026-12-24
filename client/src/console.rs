//! The operator's vocabulary: the commands, the message printer and the rendering the display and
//! the `peers` command are built from. Nothing here reads a clock of its own, opens a socket or
//! waits on one: every function reads the library's state — `peer_detail` through `rights`, which
//! stamps its answer from the machine's moment — or writes to the process's own output.

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Acceptance, Act, Capability, Deliveries, Delivery, Entry, Label, Outcome, PairedPeer,
    PeerState, Recovery, Refusal, Registration, Right, Rights, Route, Standing, TransferName,
    TransferState,
};

const CAPABILITIES: &str = "write, take-files, work, see-screen, put-files";

pub enum Command {
    Help,
    Pair(Fingerprint),
    Wait,
    Send(Fingerprint, String),
    Offer(Fingerprint, TransferName),
    Grant(Fingerprint, Capability),
    Withdraw(Fingerprint, Capability),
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
            let (peer, text) = take_word(rest)
                .ok_or_else(|| "`send` needs a fingerprint and the text to send".to_owned())?;
            if text.is_empty() {
                return Err("`send` needs the text to send after the fingerprint".to_owned());
            }
            Command::Send(read_fingerprint(verb, peer)?, text.to_owned())
        }
        "offer" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            Command::Offer(peer, name(verb, rest)?)
        }
        "grant" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            Command::Grant(peer, capability(verb, rest)?)
        }
        "withdraw" => {
            let (peer, rest) = split_fingerprint(verb, rest)?;
            Command::Withdraw(peer, capability(verb, rest)?)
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
send <FINGERPRINT> <TEXT>             queue a text message
offer <FINGERPRINT> <NAME>            offer the file NAME from the send directory
grant <FINGERPRINT> <CAPABILITY>      grant a capability to that machine
withdraw <FINGERPRINT> <CAPABILITY>   withdraw a capability from that machine
clear <FINGERPRINT>                   clear the pairing attempt lock and its failures
reconnect                             report a network change: end every live connection and dial again
peers                                 print every peer, every right and every transfer still held
quit                                  leave
capabilities: {CAPABILITIES}
"
    );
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

fn capability(verb: &str, rest: &str) -> Result<Capability, String> {
    let (word, rest) = take_word(rest)
        .ok_or_else(|| format!("`{verb}` needs a capability, one of {CAPABILITIES}"))?;
    nothing_more(verb, rest)?;
    match word {
        "write" => Ok(Capability::WRITE),
        "take-files" => Ok(Capability::TAKE_FILES),
        "work" => Ok(Capability::WORK),
        "see-screen" => Ok(Capability::SEE_SCREEN),
        "put-files" => Ok(Capability::PUT_FILES),
        other => Err(format!(
            "`{other}` is not a capability: one of {CAPABILITIES}"
        )),
    }
}

fn name(verb: &str, rest: &str) -> Result<TransferName, String> {
    let (word, rest) = take_word(rest)
        .ok_or_else(|| format!("`{verb}` needs the name of a file in the send directory"))?;
    nothing_more(verb, rest)?;
    TransferName::new(word)
        .map_err(|error| format!("`{word}` cannot be a transfer's name: {error}"))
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

/// The most body bytes the operator's terminal is shown; the rest is only its size.
const MESSAGE_PREVIEW_BYTES: usize = 256;

pub struct Printer;

impl Deliveries for Printer {
    fn deliver(&self, delivery: Delivery) -> Acceptance {
        // The author is the connection's attested peer, never anything in the body. A body may be
        // four mebibytes, so the terminal is shown a bounded escaped preview and its size.
        println!("{}", message_line(&delivery.sender, &delivery.body));
        Acceptance::Taken
    }
}

fn message_line(sender: &Fingerprint, body: &[u8]) -> String {
    let preview = escaped(String::from_utf8_lossy(
        &body[..body.len().min(MESSAGE_PREVIEW_BYTES)],
    ));
    if body.len() > MESSAGE_PREVIEW_BYTES {
        format!(
            "message from {sender} ({} bytes, first {MESSAGE_PREVIEW_BYTES} shown): {preview}…",
            body.len()
        )
    } else {
        format!("message from {sender} ({} bytes): {preview}", body.len())
    }
}

#[must_use]
pub fn outcome(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Paired { peer, .. } => {
            format!("paired with {peer}: the message right is granted, the file right is not")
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
fn assistant(label: Option<&Label>) -> String {
    match label {
        Some(label) => format!("\"{label}\""),
        None => "none".to_owned(),
    }
}

#[must_use]
fn capabilities(rights: &[Right]) -> String {
    if rights.is_empty() {
        return "none".to_owned();
    }
    rights
        .iter()
        .map(|right| right.capability().to_string())
        .collect::<Vec<_>>()
        .join(", ")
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
        "peer     {}  assistant {}  route {}  {}  queued {}  rights {}",
        peer.peer,
        assistant(peer.assistant.as_ref()),
        route(state.and_then(|state| state.route)),
        recovery(state.map_or(&Recovery::Idle, |state| &state.recovery)),
        state.map_or(0, |state| state.waiting),
        state.map_or_else(
            || "none".to_owned(),
            |state| capabilities(&state.live_rights)
        ),
    )
}

/// The only state the status block reprints, because every other one is reported once.
#[must_use]
pub fn moving(state: &TransferState) -> bool {
    matches!(state, TransferState::Running { .. })
}

#[must_use]
pub fn transfer(direction: &str, name: &TransferName, state: &TransferState) -> String {
    let words = match state {
        TransferState::Waiting => "waiting to go".to_owned(),
        TransferState::Running { moved, of } => format!("{moved} of {of} bytes"),
        TransferState::Finished { bytes } => format!("finished, {bytes} bytes"),
        TransferState::Failed { failure } => format!("failed: {failure}"),
        TransferState::Throttled { retry_after } => {
            format!("throttled for {}s", retry_after.as_secs())
        }
        TransferState::AlreadyRunning => "already running on the other machine".to_owned(),
        TransferState::Stopped => "stopped".to_owned(),
        _ => "in a state this client does not know".to_owned(),
    };
    format!("transfer {direction} {name}  {words}")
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

#[must_use]
pub fn audit_line(entry: &Entry) -> Option<String> {
    match &entry.act {
        Act::Refused {
            pair,
            capability,
            refusal,
            folder,
            ..
        } => {
            let place = match folder {
                Some(folder) => format!(" in folder {}", escaped(folder)),
                None => String::new(),
            };
            Some(format!(
                "audit {} refused {capability} for {}{place}: {}",
                entry.at,
                pair.peer(),
                escaped(refusal)
            ))
        }
        Act::Withdrawn {
            pair,
            capability,
            by,
        } => Some(format!(
            "audit {} withdrew {capability} for {}, by {by}",
            entry.at,
            pair.peer()
        )),
        Act::MessageRefused {
            peer,
            count,
            reason,
            ..
        } => Some(format!(
            "audit {} dropped message {count} to {peer}: {reason}",
            entry.at
        )),
        _ => None,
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
            lines.push(format!(
                "  right {}: {}",
                standing(rights.standing(right)),
                right.capability()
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
