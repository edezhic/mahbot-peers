//! The server as the owner runs it: what its command line means, what it
//! advertises to a peer, what it can serve for the memory it is given, and what it
//! refuses to serve.
//!
//! The decisions are the library's, so they are cases like any other; the process
//! entry point only reads the arguments, the files, the memory and the clock and hands them
//! here.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahbot_beacon::capacity::{CONNECTION_CHARGE, Capacity, MAX_CONNECTIONS, SHARE};
use mahbot_beacon::config::{Config, Invocation};
use mahbot_beacon::server::EXCHANGE_TIMEOUT;
use mahbot_peers::internals::beacon::{
    Beacon, BeaconError, FULL_CODE, FULL_REASON, Request, Response,
};
use mahbot_peers::internals::peer::tunnel::Unavailable;
use mahbot_peers::internals::tls::PeerPolicy;

use crate::beacon::{PLENTY, TestBeacon};
use crate::clock::block_on;
use crate::raw::{RawClient, Rogue, RogueBeacon};
use crate::sim::{Sim, within};

use super::support::{BUDGET, io_error};

pub(crate) fn config_parse() -> Result<(), String> {
    let invocation = Invocation::parse(
        [
            "--listen",
            "0.0.0.0:4433",
            "--root",
            "/var/lib/beacon",
            "--memory",
            "536870912",
        ]
        .map(str::to_owned),
    )
    .map_err(|error| error.to_string())?;
    match invocation {
        Invocation::Serve(Config {
            listen,
            root,
            memory,
        }) => {
            if listen != "0.0.0.0:4433".parse().expect("a literal address") {
                return Err(format!("the listening address was read as {listen}"));
            }
            if root != Path::new("/var/lib/beacon") {
                return Err(format!(
                    "the key's directory was read as {}",
                    root.display()
                ));
            }
            if memory != Some(536_870_912) {
                return Err(format!("the memory was read as {memory:?}"));
            }
        }
        Invocation::Help => return Err("a full command line was read as --help".to_owned()),
    }
    // No figure means the machine's own total, which the entry point reads.
    match Invocation::parse(
        ["--listen", "0.0.0.0:1", "--root", "/var/lib/beacon"].map(str::to_owned),
    ) {
        Ok(Invocation::Serve(Config { memory: None, .. })) => {}
        other => {
            return Err(format!(
                "a command line without --memory was read as {other:?}"
            ));
        }
    }
    if !matches!(
        Invocation::parse(["--help".to_owned()]),
        Ok(Invocation::Help)
    ) {
        return Err("--help was not read as a request for the usage".to_owned());
    }

    for bad in [
        vec!["--listen".to_owned()],
        vec!["--root".to_owned()],
        vec!["--listen".to_owned(), "not-an-address".to_owned()],
        vec!["--unknown".to_owned()],
        vec!["--memory".to_owned()],
        vec!["--memory".to_owned(), "half a gigabyte".to_owned()],
    ] {
        if let Ok(invocation) = Invocation::parse(bad.clone()) {
            return Err(format!("{bad:?} was accepted as {invocation:?}"));
        }
    }
    // A missing required argument reports the usage, not a half configuration.
    match Invocation::parse(["--listen".to_owned(), "0.0.0.0:1".to_owned()]) {
        Err(message) if message.contains("usage:") => {}
        other => return Err(format!("a missing --root was answered {other:?}")),
    }
    Ok(())
}

/// Prove the beacon has no room for `machine`: it answers that fact at the handshake, or at the
/// first request on the session it admitted and then closed.
///
/// A full beacon takes the handshake to say "full" — the transport's own refusal is what a beacon
/// that is stopping sends too — so the close can arrive after `connect` has answered with a
/// session. Either way the fact the machine reads is the same one.
pub(crate) async fn turned_away(
    sim: &Sim,
    beacon: &TestBeacon,
    machine: &crate::machine::Machine,
) -> Result<(), String> {
    let probe = machine.fingerprint();
    match within(
        sim,
        EXCHANGE_TIMEOUT + Duration::from_secs(2),
        beacon.client(machine)?.connect(),
    )
    .await?
    {
        Err(BeaconError::Full) => Ok(()),
        Err(other) => Err(format!(
            "a beacon with no room answered {other:?}, not that it is full"
        )),
        Ok(session) => match within(sim, BUDGET, session.lookup(&probe)).await? {
            Err(BeaconError::Full) => Ok(()),
            other => Err(format!(
                "a session a beacon with no room admitted answered {other:?}, not that it is full"
            )),
        },
    }
}

pub(crate) fn connection_cap() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start_with_limit(&sim, 1).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let _held = within(&sim, BUDGET, beacon.client(&first)?.connect())
            .await?
            .map_err(|error| error.to_string())?;

        // The one place is taken: a further connection is refused promptly. A handshake that
        // merely timed out would take the idle timeout and fail this budget, so the answer has to
        // be the refusal itself, and it has to be the beacon being full rather than a silence.
        turned_away(&sim, &beacon, &second).await
    })
}

/// The rule: a quarter of the memory the beacon is told the machine has, at one connection's
/// charge, the fixed ceiling above it, and no capacity at all when the share cannot hold one
/// connection.
///
/// The figure is the host's — the library reads no machine of its own — so what a case can check
/// is the arithmetic it is given and the two answers an operator sees: the count a machine with
/// enough memory still gets, and the refusal to serve nobody.
pub(crate) fn capacity_from_memory() -> Result<(), String> {
    let plenty = Capacity::of(PLENTY).ok_or("a case's plenty of memory serves nothing")?;
    if plenty.connections() != MAX_CONNECTIONS {
        return Err(format!(
            "a machine with {PLENTY} bytes serves {} connections, not the ceiling of {MAX_CONNECTIONS}",
            plenty.connections()
        ));
    }
    // A half-gigabyte host: the share is 128 MiB and 62 connections fit in it.
    let half = Capacity::of(512 * 1024 * 1024).ok_or("a half-gigabyte host serves nothing")?;
    if half.connections() != 62 {
        return Err(format!(
            "a half-gigabyte host serves {} connections, not 62",
            half.connections()
        ));
    }
    // The floor: the share that holds exactly one connection's charge serves one, and one byte
    // less serves nothing at all.
    let one = Capacity::of(SHARE * CONNECTION_CHARGE).ok_or("a share of one connection is none")?;
    if one.connections() != 1 {
        return Err(format!(
            "a share that holds one connection serves {}",
            one.connections()
        ));
    }
    if let Some(none) = Capacity::of(SHARE * CONNECTION_CHARGE - 1) {
        return Err(format!(
            "a share too small for one connection served {}",
            none.connections()
        ));
    }
    // An explicit limit caps the derived figure rather than replacing it: the smaller wins, and
    // zero is a limit like any other — the beacon serves nobody.
    if plenty.capped(1).connections() != 1
        || half.capped(MAX_CONNECTIONS).connections() != 62
        || plenty.capped(0).connections() != 0
    {
        return Err("an explicit connection limit did not cap the derived figure".to_owned());
    }
    Ok(())
}

/// A beacon on a small machine admits what its share allows and refuses the rest, without failing
/// and without dropping what it already serves.
///
/// The count is what a case asks for, and the rig turns it into the memory a host would supply for
/// it: a beacon with room for exactly two admits two, answers on both after a third is refused, and
/// the third meets the same capacity refusal a beacon at its fixed ceiling gives.
pub(crate) fn a_small_beacon_serves_what_its_memory_allows() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start_with_connections(&sim, 2).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let third = sim.machine().map_err(io_error)?;
        let first_session = within(&sim, BUDGET, beacon.client(&first)?.connect())
            .await?
            .map_err(|error| error.to_string())?;
        let second_session = within(&sim, BUDGET, beacon.client(&second)?.connect())
            .await?
            .map_err(|error| error.to_string())?;

        // The next connection is told the beacon is full.
        turned_away(&sim, &beacon, &third).await?;

        // Both admitted connections still answer: the refusal took nothing from them.
        for (session, machine) in [(&first_session, &first), (&second_session, &second)] {
            within(&sim, BUDGET, session.lookup(&machine.fingerprint()))
                .await?
                .map_err(|error| {
                    format!("a machine admitted before the refusal stopped being served: {error}")
                })?;
        }
        Ok(())
    })
}

/// A tunnel dial that meets a full beacon is told the beacon is full, not that it could not be
/// asked.
///
/// The tunnel stage opens a session of its own, so it is the path a capacity fact can be lost on:
/// the beacon refuses the connection and the stage must read that as the beacon being full rather
/// than as a service that did not answer.
pub(crate) fn a_tunnel_dial_meets_a_full_beacon() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start_with_limit(&sim, 1).map_err(io_error)?;
        let holder = sim.machine().map_err(io_error)?;
        let _held = within(&sim, BUDGET, beacon.client(&holder)?.connect())
            .await?
            .map_err(|error| error.to_string())?;

        let dialer = sim.machine().map_err(io_error)?;
        let client = beacon.client(&dialer).map_err(|error| error.to_string())?;
        let runtime = sim.clock().runtime();
        let policy: Arc<dyn PeerPolicy> = Arc::new(dialer.records());
        match within(
            &sim,
            BUDGET,
            mahbot_peers::internals::peer::tunnel::open(
                &client,
                &holder.fingerprint(),
                &dialer.identity,
                &runtime,
                policy,
                &dialer.transport,
            ),
        )
        .await?
        {
            Err(Unavailable::Full(_)) => Ok(()),
            Err(other) => Err(format!(
                "a tunnel dial that met a full beacon answered {other:?}, not that it is full"
            )),
            Ok(_) => Err("a full beacon carried a tunnel it had no room for".to_owned()),
        }
    })
}

/// A request on a session the beacon closed for capacity is answered as the beacon being full,
/// not as the beacon being gone.
///
/// A full beacon takes the handshake and then closes the connection, so `connect` can return a
/// session whose first request is the one that meets the close. The rogue makes that ordering
/// exact: it waits for the first stream before closing, so the close is what the request reads.
pub(crate) fn a_session_closed_for_capacity_answers_full() -> Result<(), String> {
    // A close can arrive while the handshake completes rather than on the first request, and both
    // are the beacon answering: the transport's own error is read the same way the session's close
    // is.
    let closed = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
        error_code: quinn::VarInt::from_u32(FULL_CODE),
        reason: FULL_REASON.into(),
    });
    match mahbot_peers::internals::beacon::closed_for_full(&closed) {
        Some(BeaconError::Full) => {}
        other => {
            return Err(format!(
                "a handshake closed for capacity answered {other:?}, not that the beacon is full"
            ));
        }
    }
    if mahbot_peers::internals::beacon::closed_for_full(&quinn::ConnectionError::TimedOut).is_some()
    {
        return Err("a handshake that timed out was read as the beacon being full".to_owned());
    }
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let rogue = RogueBeacon::start(&sim, beacon.identity(), Rogue::CloseFull)
            .map_err(|error| error.to_string())?;
        let client = Beacon::new(
            machine.endpoint().map_err(|error| error.to_string())?,
            sim.clock().runtime(),
            rogue.address(),
            beacon.key(),
            machine.identity.clone(),
        );
        let session = within(&sim, BUDGET, client.connect())
            .await?
            .map_err(|error| error.to_string())?;
        match within(
            &sim,
            BUDGET,
            session.tunnel_within(machine.fingerprint(), BUDGET),
        )
        .await?
        {
            Err(BeaconError::Full) => Ok(()),
            Err(other) => Err(format!(
                "a request on a session the beacon closed for capacity answered {other:?}, not \
                 that it is full"
            )),
            Ok(_) => Err("a session the beacon closed for capacity answered a request".to_owned()),
        }
    })
}

/// What the beacon advertises to a peer is what it actually serves: no
/// unidirectional stream and no QUIC datagrams, both of which would be receive
/// window a peer could pin on the only internet-facing process.
pub(crate) fn the_beacon_advertises_only_what_it_serves() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let raw = RawClient::connect(&machine, &beacon).await?;

        // A unidirectional stream is granted by credit and nothing else: a peer
        // that asks and waits was granted none.
        match within(&sim, Duration::from_millis(100), raw.open_uni()).await {
            Err(_) | Ok(Err(_)) => {}
            Ok(Ok(_)) => {
                return Err("the beacon granted a unidirectional stream it never reads".to_owned());
            }
        }
        if let Some(size) = raw.max_datagram_size() {
            return Err(format!(
                "the beacon advertises a {size}-byte datagram it never reads"
            ));
        }

        // And the connection is otherwise healthy.
        match Response::decode(&raw.send(&Request::ObservedAddress.encode()).await?)
            .map_err(|error| error.to_string())?
        {
            Response::Observed(address) if address == machine.addr() => Ok(()),
            other => Err(format!(
                "the connection stopped serving after the advertisement probe: {other:?}"
            )),
        }
    })
}
