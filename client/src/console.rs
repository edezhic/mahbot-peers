//! The operator's vocabulary: the commands, the message printer and the rendering the display and
//! the `peers` command are built from.
//!
//! Nothing here reads a clock, opens a socket or waits on one. Every function is either a pure
//! reading of the library's public state or a write to the process's own output, so the source
//! scan's rules for a plain file hold here unchanged.

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Act, Capability, Deliveries, Delivery, Entry, Label, Outcome, PairedPeer, PeerState, Recovery,
    Refusal, Registration, Right, Rights, Route, Standing, TransferName, TransferState,
};

/// The capabilities a command may name, as `help` and the parse refusals spell them.
const CAPABILITIES: &str = "write, take-files, work, see-screen, put-files";

/// One line of the operator's vocabulary.
pub enum Command {
    /// Print the command list.
    Help,
    /// Start a pairing with the machine this fingerprint names.
    Pair(Fingerprint),
    /// Answer a pairing another machine starts.
    Wait,
    /// Queue a text message for one machine.
    Send(Fingerprint, String),
    /// Offer one file from the send directory.
    Offer(Fingerprint, TransferName),
    /// Grant a capability to one machine.
    Grant(Fingerprint, Capability),
    /// Withdraw a capability from one machine.
    Withdraw(Fingerprint, Capability),
    /// Clear the pairing attempt lock and its failures.
    Clear(Fingerprint),
    /// Report a network change.
    Reconnect,
    /// Print every peer, every right and every transfer still held.
    Peers,
    /// Leave.
    Quit,
}

/// Read one line as a command: `None` for a blank line, and the problem for a line that is not
/// one of the commands.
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

/// Print the command list, one line per command.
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

/// The first word of `text` and the rest after it, with the space between them removed.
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

/// Refuse anything after a command that takes no argument of its own.
fn nothing_more(verb: &str, rest: &str) -> Result<(), String> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "`{verb}` takes nothing else, and `{rest}` was given"
        ))
    }
}

/// The fingerprint one word names.
fn read_fingerprint(verb: &str, word: &str) -> Result<Fingerprint, String> {
    Fingerprint::from_hex(word).ok_or_else(|| {
        format!(
            "`{verb}` needs a fingerprint — 64 lowercase hex characters — and `{word}` is not one"
        )
    })
}

/// The one fingerprint a command names, with nothing after it.
fn fingerprint(verb: &str, rest: &str) -> Result<Fingerprint, String> {
    let (peer, rest) = split_fingerprint(verb, rest)?;
    nothing_more(verb, rest)?;
    Ok(peer)
}

/// The fingerprint that opens a command's arguments, and the rest after it.
fn split_fingerprint<'a>(verb: &str, rest: &'a str) -> Result<(Fingerprint, &'a str), String> {
    let (word, rest) = take_word(rest)
        .ok_or_else(|| format!("`{verb}` needs a fingerprint — 64 lowercase hex characters"))?;
    Ok((read_fingerprint(verb, word)?, rest))
}

/// The one capability a command names, with nothing after it.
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

/// The one transfer name a command supplies, with nothing after it.
fn name(verb: &str, rest: &str) -> Result<TransferName, String> {
    let (word, rest) = take_word(rest)
        .ok_or_else(|| format!("`{verb}` needs the name of a file in the send directory"))?;
    nothing_more(verb, rest)?;
    TransferName::new(word)
        .map_err(|error| format!("`{word}` cannot be a transfer's name: {error}"))
}

/// A far side's words, as they are printed: every character that could break or reorder the line,
/// or reach the terminal as a control sequence, is escaped, and ordinary punctuation is left as it
/// was written. A message body, a refusal's wording, the beacon's own words and an audit row's
/// refusal all come through here, so nothing a peer wrote can forge a line or move the cursor. A
/// label and a transfer's name need nothing here: the crate refuses every character that could
/// break or reorder a line in either, whether it reads one from the wire or from a record.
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

/// Where received messages go: the operator's own terminal.
pub struct Printer;

impl Deliveries for Printer {
    fn deliver(&self, delivery: Delivery) -> bool {
        // The author is the connection's attested peer, never anything in the body.
        println!(
            "message from {}: {}",
            delivery.sender,
            escaped(String::from_utf8_lossy(&delivery.body))
        );
        true
    }
}

/// How one ceremony ended, in one line.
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

/// The `beacon` line of the status block.
#[must_use]
pub fn beacon_line(registration: &Registration) -> String {
    format!("beacon   {}", escaped(registration))
}

/// How the pair's live connection is carried, or `none` when there is none.
///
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

/// What the recovery policy is doing, in the operator's words.
///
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

/// The assistant a pair is bound to, or `none`.
#[must_use]
fn assistant(label: Option<&Label>) -> String {
    match label {
        Some(label) => format!("\"{label}\""),
        None => "none".to_owned(),
    }
}

/// The capabilities of the rows a pair may exercise here, comma-separated, or `none`.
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

/// Where one right stands now.
#[must_use]
fn standing(standing: Standing) -> String {
    match standing {
        Standing::Live => "live".to_owned(),
        Standing::Withdrawn(at) => format!("withdrawn at {at}"),
        Standing::Ended(at) => format!("ended at {at}"),
        _ => "a standing this client does not know".to_owned(),
    }
}

/// The `peer` line of the status block.
///
/// `state` is `None` when this machine has no runner to ask — a record it could not read — and the
/// line then says what a machine with no loop says, with the trouble on its own line.
#[must_use]
pub fn peer_line(peer: &PairedPeer, state: Option<&PeerState>) -> String {
    format!(
        "peer     {}  assistant {}  route {}  {}  queued {}  rights {}",
        peer.peer,
        assistant(peer.assistant.as_ref()),
        route(state.and_then(|state| state.route)),
        state.map_or_else(
            || recovery(&Recovery::Idle),
            |state| recovery(&state.recovery)
        ),
        state.map_or(0, |state| state.waiting),
        state.map_or_else(
            || "none".to_owned(),
            |state| capabilities(&state.live_rights)
        ),
    )
}

/// Whether a transfer is still moving bytes: the only state the status block reprints, because
/// every other one is reported once when it is reached.
#[must_use]
pub fn moving(state: &TransferState) -> bool {
    matches!(state, TransferState::Running { .. })
}

/// One transfer's line, in the direction it goes and where it stands.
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

/// The last refusal one pair met, when it met one.
#[must_use]
pub fn last_line(peer: Fingerprint, refusal: &Refusal) -> String {
    format!("last     {peer}: {}", escaped(refusal))
}

/// One `trouble` line, naming the peer when the trouble belongs to one.
#[must_use]
pub fn trouble_line(peer: Option<Fingerprint>, trouble: &Refusal) -> String {
    match peer {
        Some(peer) => format!("trouble  {peer}: {}", escaped(trouble)),
        None => format!("trouble  {}", escaped(trouble)),
    }
}

/// One `audit` line, for the acts the client reports as they are written; `None` for an act it
/// leaves to the display.
#[must_use]
pub fn audit_line(entry: &Entry) -> Option<String> {
    match &entry.act {
        Act::Refused {
            pair,
            capability,
            refusal,
        } => Some(format!(
            "audit {} refused {capability} for {}: {}",
            entry.at,
            pair.peer(),
            escaped(refusal)
        )),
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

/// One peer in full, for the `peers` command: the first line is the same line the status block
/// prints, then every right with where it stands, the last refusal and any trouble, indented.
///
/// Each right's standing is asked of `rights`, which reads the machine's clock; this module does
/// not.
#[must_use]
pub fn peer_detail(peer: &PairedPeer, state: Option<&PeerState>, rights: &Rights) -> String {
    let mut lines = vec![peer_line(peer, state)];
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
