//! Folder, fetch, watch and byte-stream cases through the seam.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mahbot_peers::internals::beacon::sleep;
use mahbot_peers::internals::identity::PeerId;
use mahbot_peers::internals::net::MAX_STREAM_BYTES;
use mahbot_peers::internals::peer::folder::seed_live_watch;
use mahbot_peers::internals::peer::screen::{clear_live_views, seed_live_view};
use mahbot_peers::internals::peer::streams::{
    clear_live_streams, seed_inbound_stream, seed_outbound_stream,
};
use mahbot_peers::peer::{
    Act, ActionAnswer, ActionId, Capability, ChangeKind, Digest, Direction, Fetched, FileRead,
    Folder, FolderChange, FolderConfigError, FolderEntry, FolderError, FolderName, FolderNameError,
    FolderPath, FolderPathError, FolderRequest, FolderSink, FolderSource, FolderWatch, Limits,
    Listing, Listings, MAX_FETCH_DESTINATIONS, MAX_FILE_READ_BYTES, MAX_FOLDER_COMPONENT_BYTES,
    MAX_FOLDER_ENTRIES, MAX_FOLDER_LISTING_BYTES, MAX_FOLDER_NAME_BYTES, MAX_FOLDER_PATH_BYTES,
    MAX_FOLDERS, MAX_FRAME_BYTES, MAX_IN_FLIGHT_BYTES, MAX_LIVE_STREAMS, MAX_TRANSFER_BYTES,
    MAX_WATCH_QUEUE, MAX_WATCHES, MIN_INTERVAL, MIN_THROTTLE_WAIT, MachineError, OnStale, Pair,
    PersonName, Read, Recovery, Refusal, Retry, Step, Stream, StreamError, StreamHandler,
    TransferOutcome, Transport, Want,
};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::folders::{BytesSource, ListingsGate, MemoryFolder, MemorySink, digest_of, generated};
use crate::machine::Machine;
use crate::pairing::{self, RIGHT_ASSISTANT};
use crate::runner::{Runner, Supplies};
use crate::sim::{Sim, poll_until, within, within_by};
use crate::streams::Accepted;

use super::support::{StrErr, answer_exchange, audit_acts, field, io_error, pair_both};

const BUDGET: Duration = Duration::from_secs(120);

struct RefusingSource;

impl FolderSource for RefusingSource {
    fn read(&self, _name: &FolderPath, _offset: u64, _into: &mut [u8]) -> Read {
        Read::Refused
    }
}

struct Duo {
    sim: Sim,
    _beacon: TestBeacon,
    left: Machine,
    right: Machine,
    left_runner: Arc<Runner>,
    right_runner: Arc<Runner>,
    right_folder: Arc<MemoryFolder>,
    left_sink: Arc<MemorySink>,
    right_streams: Arc<Accepted>,
    executions: Arc<Executions>,
}

impl Duo {
    async fn start(expose_folder: bool, serve_streams: bool) -> Result<Self, String> {
        Self::start_with(expose_folder, serve_streams, true).await
    }

    async fn start_with(
        expose_folder: bool,
        serve_streams: bool,
        left_sink_supplied: bool,
    ) -> Result<Self, String> {
        Self::start_configured(expose_folder, serve_streams, left_sink_supplied, None).await
    }

    async fn start_listings(listings: Arc<dyn Listings>) -> Result<Self, String> {
        Self::start_configured(true, true, true, Some(listings)).await
    }

    async fn start_configured(
        expose_folder: bool,
        serve_streams: bool,
        left_sink_supplied: bool,
        right_listings: Option<Arc<dyn Listings>>,
    ) -> Result<Self, String> {
        let left_folder = MemoryFolder::new();
        let right_folder = MemoryFolder::new();
        let left_sink = MemorySink::new();
        let right_sink = MemorySink::new();
        let left_streams = Arc::new(Accepted::new());
        let right_streams = Arc::new(Accepted::new());
        let left_supplies = Supplies {
            folders: vec![(folder_name(), Arc::clone(&left_folder) as Arc<dyn Folder>)],
            fetch_sinks: left_sink_supplied
                .then(|| (landing(), Arc::clone(&left_sink) as Arc<dyn FolderSink>))
                .into_iter()
                .collect(),
            streams: Some(Arc::clone(&left_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            folders: expose_folder
                .then(|| (folder_name(), Arc::clone(&right_folder) as Arc<dyn Folder>))
                .into_iter()
                .collect(),
            fetch_sinks: vec![(landing(), Arc::clone(&right_sink) as Arc<dyn FolderSink>)],
            streams: serve_streams.then(|| Arc::clone(&right_streams) as Arc<dyn StreamHandler>),
            listings: right_listings,
            ..Supplies::default()
        };
        Self::start_supplies(
            pairing::scaffold()?,
            left_supplies,
            right_supplies,
            right_folder,
            left_sink,
            right_streams,
        )
        .await
    }

    async fn start_with_folders(
        right_folders: Vec<(FolderName, Arc<MemoryFolder>)>,
        left_sinks: Vec<(FolderName, Arc<MemorySink>)>,
    ) -> Result<Self, String> {
        let left_folder = MemoryFolder::new();
        let right_sink = MemorySink::new();
        let left_streams = Arc::new(Accepted::new());
        let right_streams = Arc::new(Accepted::new());
        let left_supplies = Supplies {
            folders: vec![(folder_name(), Arc::clone(&left_folder) as Arc<dyn Folder>)],
            fetch_sinks: left_sinks
                .iter()
                .map(|(name, sink)| (name.clone(), Arc::clone(sink) as Arc<dyn FolderSink>))
                .collect(),
            streams: Some(Arc::clone(&left_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            folders: right_folders
                .iter()
                .map(|(name, folder)| (name.clone(), Arc::clone(folder) as Arc<dyn Folder>))
                .collect(),
            fetch_sinks: vec![(landing(), Arc::clone(&right_sink) as Arc<dyn FolderSink>)],
            streams: Some(Arc::clone(&right_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let right_folder = right_folders
            .first()
            .map_or_else(MemoryFolder::new, |(_, folder)| Arc::clone(folder));
        let left_sink = left_sinks
            .first()
            .map_or_else(MemorySink::new, |(_, sink)| Arc::clone(sink));
        Self::start_supplies(
            pairing::scaffold()?,
            left_supplies,
            right_supplies,
            right_folder,
            left_sink,
            right_streams,
        )
        .await
    }

    async fn start_supplies(
        scaffold: pairing::Scaffold,
        left_supplies: Supplies,
        right_supplies: Supplies,
        right_folder: Arc<MemoryFolder>,
        left_sink: Arc<MemorySink>,
        right_streams: Arc<Accepted>,
    ) -> Result<Self, String> {
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, left_supplies, right_supplies).await?;
        let executions = Arc::clone(&scaffold.executions);
        Ok(Self {
            sim: scaffold.sim,
            _beacon: scaffold.beacon,
            left: scaffold.left,
            right: scaffold.right,
            left_runner,
            right_runner,
            right_folder,
            left_sink,
            right_streams,
            executions,
        })
    }

    fn pair_right(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.left.fingerprint(),
            &mahbot_peers::peer::Label::new(RIGHT_ASSISTANT).str_err()?,
        ))
    }

    fn grant(&self, capability: Capability) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .grant(&self.pair_right()?, capability, person_name("egor")?, None)
            .map(|_| ())
            .str_err()
    }

    fn withdraw(&self, capability: Capability) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .withdraw(&self.pair_right()?, capability, person_name("egor")?)
            .map(|_| ())
            .str_err()
    }

    fn acts(&self) -> Result<Vec<Act>, String> {
        audit_acts(self.right_runner.machine.audit())
    }

    async fn list_folders(&self) -> Result<Result<Vec<FolderName>, FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner.machine.list_folders(&peer),
        )
        .await
    }

    async fn list_folder(
        &self,
        folder: &FolderName,
    ) -> Result<Result<Vec<FolderEntry>, FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner.machine.list_folder(&peer, folder),
        )
        .await
    }

    async fn read_file(
        &self,
        folder: &FolderName,
        name: &FolderPath,
        offset: u64,
        length: usize,
    ) -> Result<Result<FileRead, FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner
                .machine
                .read_file(&peer, folder, name, offset, length),
        )
        .await
    }

    async fn write_file(
        &self,
        folder: &FolderName,
        name: FolderPath,
        source: Arc<dyn FolderSource>,
        length: u64,
        digest: Digest,
    ) -> Result<Result<(), FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner
                .machine
                .write_file(&peer, folder, name, source, length, digest),
        )
        .await
    }

    async fn replace_file(
        &self,
        folder: &FolderName,
        name: FolderPath,
        source: Arc<dyn FolderSource>,
        length: u64,
        digest: Digest,
    ) -> Result<Result<(), FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner
                .machine
                .replace_file(&peer, folder, name, source, length, digest),
        )
        .await
    }

    async fn delete_file(
        &self,
        folder: &FolderName,
        name: &FolderPath,
    ) -> Result<Result<(), FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner.machine.delete_file(&peer, folder, name),
        )
        .await
    }

    async fn rename_file(
        &self,
        folder: &FolderName,
        from: &FolderPath,
        to: &FolderPath,
    ) -> Result<Result<(), FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner
                .machine
                .rename_file(&peer, folder, from, to),
        )
        .await
    }

    async fn fetch(
        &self,
        folder: &FolderName,
        name: &FolderPath,
        destination: &FolderName,
        on_stale: OnStale,
    ) -> Result<Result<Fetched, FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner
                .machine
                .fetch(&peer, folder, name, destination, on_stale),
        )
        .await
    }

    async fn watch_folder(
        &self,
        folder: &FolderName,
    ) -> Result<Result<FolderWatch, FolderError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner.machine.watch_folder(&peer, folder),
        )
        .await
    }

    async fn stream(&self, capability: Capability) -> Result<Result<Stream, StreamError>, String> {
        let peer = self.right.fingerprint();
        within(
            &self.sim,
            BUDGET,
            self.left_runner.machine.stream(&peer, capability),
        )
        .await
    }
}

fn seed_streams(count: usize, what: &str, seed: impl Fn() -> bool) -> Result<(), String> {
    for index in 0..count {
        if !seed() {
            return Err(format!(
                "seeding {what} stream {} of {count} was refused",
                index + 1
            ));
        }
    }
    Ok(())
}

fn refused_by_stream_ceiling(
    result: Result<Result<Stream, StreamError>, String>,
    what: &str,
) -> Result<(), String> {
    match result? {
        Err(StreamError::TooManyStreams { limit }) if limit == MAX_LIVE_STREAMS => Ok(()),
        other => Err(format!("{what} answered {other:?}")),
    }
}

/// Grants `TAKE_FILES`, opens a stream and returns the opened side and the right's accepted side.
async fn granted_stream_pair(duo: &Duo) -> Result<(Stream, Stream), String> {
    duo.grant(Capability::TAKE_FILES)?;
    let opened = duo.stream(Capability::TAKE_FILES).await?.str_err()?;
    let accepted = poll_until(&duo.sim, BUDGET, || Ok(duo.right_streams.take()))
        .await
        .str_err()?;
    Ok((opened, accepted))
}

fn person_name(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

fn path(name: &str) -> Result<FolderPath, String> {
    FolderPath::new(name).str_err()
}

fn named(text: &str) -> FolderName {
    FolderName::new(text).expect("a fixture folder name is valid")
}

fn folder_name() -> FolderName {
    named("shared")
}

fn landing() -> FolderName {
    named("landing")
}

pub(crate) fn folder_lists_reads_and_writes() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.grant(Capability::PUT_FILES)?;
        duo.right_folder.put("a.txt", b"hello")?;
        duo.right_folder.put("sub/b.bin", &[1, 2, 3, 4])?;
        let entries = duo.list_folder(&folder_name()).await?.str_err()?;
        if entries.len() != 2 {
            return Err(format!("the listing carried {} entries", entries.len()));
        }
        if entries[0].name.as_str() != "a.txt" || entries[0].size != 5 {
            return Err("the first listing entry is not a.txt of 5 bytes".to_owned());
        }
        if entries[0].digest != digest_of(b"hello") {
            return Err("the listing's digest is not the file's".to_owned());
        }
        if entries[1].name.as_str() != "sub/b.bin" {
            return Err("a subdirectory name was not listed whole".to_owned());
        }
        let name = path("a.txt")?;
        let part = duo
            .read_file(&folder_name(), &name, 1, 2)
            .await?
            .str_err()?;
        if part.bytes != b"el" || part.eof {
            return Err(format!(
                "a partial read answered {:?} eof {}",
                part.bytes, part.eof
            ));
        }
        let whole = duo
            .read_file(&folder_name(), &name, 0, 64)
            .await?
            .str_err()?;
        if whole.bytes != b"hello" || !whole.eof {
            return Err("a whole read did not answer the file and eof".to_owned());
        }
        let absent = path("absent.txt")?;
        let reads_before = duo
            .acts()?
            .iter()
            .filter(|act| matches!(act, Act::FileRead { .. }))
            .count();
        let missing = duo.read_file(&folder_name(), &absent, 0, 64).await?;
        if !matches!(missing, Err(FolderError::NotFound)) {
            return Err(format!("reading a missing file answered {missing:?}"));
        }
        let reads_after = duo
            .acts()?
            .iter()
            .filter(|act| matches!(act, Act::FileRead { .. }))
            .count();
        if reads_after != reads_before {
            return Err("a missing read left an audit row".to_owned());
        }
        let pushed = b"pushed bytes";
        let source = BytesSource::new(pushed.to_vec());
        let new_name = path("new.txt")?;
        duo.write_file(
            &folder_name(),
            new_name,
            source,
            pushed.len() as u64,
            digest_of(pushed),
        )
        .await?
        .str_err()?;
        if duo.right_folder.get("new.txt").as_deref() != Some(pushed) {
            return Err("the pushed file did not land byte-exact".to_owned());
        }
        let empty_name = path("empty.txt")?;
        duo.write_file(
            &folder_name(),
            empty_name,
            BytesSource::new(Vec::new()),
            0,
            digest_of(b""),
        )
        .await?
        .str_err()?;
        if duo.right_folder.get("empty.txt").as_deref() != Some(b"".as_slice()) {
            return Err("an empty file did not land".to_owned());
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FolderListed {
                    folder: Some(folder),
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the listing left no audit row naming the folder".to_owned());
        }
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FileRead {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the read left no audit row naming the folder".to_owned());
        }
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FileWritten {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the write left no audit row naming the folder".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn folder_write_never_overwrites_and_replace_does() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::PUT_FILES)?;
        duo.right_folder.put("a.txt", b"old")?;
        let fresh = b"new bytes";
        let name = path("a.txt")?;
        let conflict = duo
            .write_file(
                &folder_name(),
                name.clone(),
                BytesSource::new(fresh.to_vec()),
                fresh.len() as u64,
                digest_of(fresh),
            )
            .await?;
        if !matches!(conflict, Err(FolderError::Conflict)) {
            return Err(format!(
                "a plain push over an existing file answered {conflict:?}"
            ));
        }
        if duo.right_folder.get("a.txt").as_deref() != Some(b"old".as_slice()) {
            return Err("a refused push changed the file".to_owned());
        }
        duo.replace_file(
            &folder_name(),
            name,
            BytesSource::new(fresh.to_vec()),
            fresh.len() as u64,
            digest_of(fresh),
        )
        .await?
        .str_err()?;
        if duo.right_folder.get("a.txt").as_deref() != Some(fresh.as_slice()) {
            return Err("a replacement did not overwrite the file".to_owned());
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FileReplaced {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the replacement left no audit row naming the folder".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn folder_deletes_and_renames() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::PUT_FILES)?;
        duo.right_folder.put("gone.txt", b"gone")?;
        duo.right_folder.put("from.txt", b"moved")?;
        duo.right_folder.put("taken.txt", b"taken")?;
        let gone = path("gone.txt")?;
        duo.delete_file(&folder_name(), &gone).await?.str_err()?;
        if duo.right_folder.has("gone.txt") {
            return Err("the deleted file is still there".to_owned());
        }
        let missing = duo.delete_file(&folder_name(), &gone).await?;
        if !matches!(missing, Err(FolderError::NotFound)) {
            return Err(format!("deleting a missing file answered {missing:?}"));
        }
        let from = path("from.txt")?;
        let to = path("sub/to.txt")?;
        duo.rename_file(&folder_name(), &from, &to)
            .await?
            .str_err()?;
        if duo.right_folder.has("from.txt")
            || duo.right_folder.get("sub/to.txt").as_deref() != Some(b"moved".as_slice())
        {
            return Err("the rename did not move the file".to_owned());
        }
        let taken = path("taken.txt")?;
        let conflict = duo.rename_file(&folder_name(), &to, &taken).await?;
        if !matches!(conflict, Err(FolderError::Conflict)) {
            return Err(format!("a rename over a file answered {conflict:?}"));
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FileDeleted {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the delete left no audit row naming the folder".to_owned());
        }
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FileRenamed {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the rename left no audit row naming the folder".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn folder_ops_are_gated_and_audited() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.right_folder.put("a.txt", b"hello")?;
        let name = path("a.txt")?;
        let pair = duo.pair_right()?;
        let fill = MAX_FRAME_BYTES;
        let views = MAX_IN_FLIGHT_BYTES / fill;
        for _ in 0..views {
            if seed_live_view(
                duo.right_runner.machine.views(),
                duo.left.fingerprint(),
                Direction::Watched,
                Some(&pair),
                Want::new(fill, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err("a watched view could not fill the in-flight budget".to_owned());
            }
        }
        let listed = duo.list_folder(&folder_name()).await?;
        if !matches!(
            listed,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("a listing with no right answered {listed:?}"));
        }
        let written = duo
            .write_file(
                &folder_name(),
                name.clone(),
                BytesSource::new(b"x".to_vec()),
                1,
                digest_of(b"x"),
            )
            .await?;
        if !matches!(
            written,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("a write with no right answered {written:?}"));
        }
        let fetched = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(
            fetched,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("a fetch with no right answered {fetched:?}"));
        }
        let watched = duo.watch_folder(&folder_name()).await?;
        if !matches!(
            watched,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("a watch with no right answered {watched:?}"));
        }
        // A full budget does not turn a right refusal into a slow-down.
        duo.withdraw(Capability::WRITE)?;
        duo.left_runner
            .machine
            .send(&duo.right.fingerprint(), b"no-right-budgeted")
            .str_err()?;
        poll_until(&duo.sim, BUDGET, || {
            Ok(duo
                .left_runner
                .machine
                .messages()
                .pending(&duo.right.fingerprint())
                .str_err()?
                .is_empty()
                .then_some(()))
        })
        .await?;
        clear_live_views(duo.right_runner.machine.views());
        duo.grant(Capability::WRITE)?;
        let acts = duo.acts()?;
        let refusals = acts
            .iter()
            .filter(|act| matches!(act, Act::Refused { .. }))
            .count();
        if refusals < 4 {
            return Err(format!("only {refusals} refusals were audited"));
        }
        duo.grant(Capability::TAKE_FILES)?;
        let listed = duo.list_folder(&folder_name()).await?.str_err()?;
        if listed.len() != 1 {
            return Err("a granted listing did not answer".to_owned());
        }
        let denied = duo.delete_file(&folder_name(), &name).await?;
        if !matches!(
            denied,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("a delete under TAKE_FILES answered {denied:?}"));
        }
        duo.executions.run(b"ok".to_vec());
        duo.grant(Capability::WORK)?;
        for _ in 0..views {
            if seed_live_view(
                duo.right_runner.machine.views(),
                duo.left.fingerprint(),
                Direction::Watched,
                Some(&pair),
                Want::new(fill, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err("a watched view could not fill the in-flight budget".to_owned());
            }
        }
        let limited = duo.list_folder(&folder_name()).await?;
        if !matches!(
            limited,
            Err(FolderError::Limit {
                retry_after: Some(wait)
            }) if wait >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "a folder request past the in-flight budget answered {limited:?}"
            ));
        }
        let listing = within(
            &duo.sim,
            BUDGET,
            duo.left_runner.machine.list_tools(&duo.right.fingerprint()),
        )
        .await?
        .str_err()?;
        if !matches!(
            listing,
            Listing::SlowDown { retry_after } if retry_after >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "a tool listing past the in-flight budget answered {listing:?}"
            ));
        }
        let blocked = ActionId::from_bytes([0x71; 16]);
        let answer = within(
            &duo.sim,
            BUDGET,
            duo.left_runner
                .machine
                .request(&duo.right.fingerprint(), blocked, b"blocked"),
        )
        .await?
        .str_err()?;
        if !matches!(
            answer,
            ActionAnswer::SlowDown { retry_after } if retry_after >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "an action past the in-flight budget answered {answer:?}"
            ));
        }
        duo.left_runner
            .machine
            .send(&duo.right.fingerprint(), b"budgeted")
            .str_err()?;
        duo.sim.clock().advance(Duration::from_secs(2)).await;
        if duo
            .left_runner
            .machine
            .messages()
            .pending(&duo.right.fingerprint())
            .str_err()?
            .is_empty()
        {
            return Err("a message was delivered while the receiver's budget was full".to_owned());
        }
        clear_live_views(duo.right_runner.machine.views());
        poll_until(&duo.sim, BUDGET, || {
            Ok(duo
                .left_runner
                .machine
                .messages()
                .pending(&duo.right.fingerprint())
                .str_err()?
                .is_empty()
                .then_some(()))
        })
        .await?;
        duo.list_folder(&folder_name()).await?.str_err()?;
        let answer = within(
            &duo.sim,
            BUDGET,
            duo.left_runner
                .machine
                .request(&duo.right.fingerprint(), blocked, b"blocked"),
        )
        .await?
        .str_err()?;
        if !matches!(answer, ActionAnswer::Ran { .. }) {
            return Err(format!(
                "an action admitted after the budget was released answered {answer:?}"
            ));
        }
        for _ in 0..views {
            if seed_live_view(
                duo.left_runner.machine.views(),
                duo.right.fingerprint(),
                Direction::Watching,
                None,
                Want::new(fill, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err("a viewer view could not fill the in-flight budget".to_owned());
            }
        }
        let limited = duo.list_folder(&folder_name()).await?;
        if !matches!(
            limited,
            Err(FolderError::Limit {
                retry_after: Some(wait)
            }) if wait >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "a folder answer past the in-flight budget answered {limited:?}"
            ));
        }
        let listing = within(
            &duo.sim,
            BUDGET,
            duo.left_runner.machine.list_tools(&duo.right.fingerprint()),
        )
        .await?
        .str_err()?;
        if !matches!(
            listing,
            Listing::SlowDown { retry_after } if retry_after >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "a tool request past the in-flight budget answered {listing:?}"
            ));
        }
        let withheld = ActionId::from_bytes([0x72; 16]);
        let ran = duo.executions.count();
        let answer = within(
            &duo.sim,
            BUDGET,
            duo.left_runner
                .machine
                .request(&duo.right.fingerprint(), withheld, b"answered"),
        )
        .await?
        .str_err()?;
        if !matches!(
            answer,
            ActionAnswer::SlowDown { retry_after } if retry_after >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "an action whose answer the local budget could not reserve answered {answer:?}, not a slow-down"
            ));
        }
        if duo.executions.count() != ran {
            return Err("an action refused by the local outbound budget ran".to_owned());
        }
        let marks = duo
            .left_runner
            .machine
            .actions()
            .unknown(&duo.right.fingerprint())
            .str_err()?;
        if marks.iter().any(|mark| mark.id == withheld) {
            return Err(
                "an action refused by the local outbound budget left an unknown mark".to_owned(),
            );
        }
        clear_live_views(duo.left_runner.machine.views());
        let again = within(
            &duo.sim,
            BUDGET,
            duo.left_runner
                .machine
                .request(&duo.right.fingerprint(), withheld, b"answered"),
        )
        .await?
        .str_err()?;
        if !matches!(again, ActionAnswer::Ran { .. }) || duo.executions.count() != ran + 1 {
            return Err(format!(
                "an action refused by the local outbound budget did not run once after release: {again:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn folder_without_supply_is_unsupplied() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(false, true).await?;
        let granted = duo.right_runner.machine.rights().grant(
            &duo.pair_right()?,
            Capability::TAKE_FILES,
            person_name("egor")?,
            None,
        );
        if !matches!(
            granted,
            Err(mahbot_peers::peer::RightsError::NotSupplied { capability })
                if capability == Capability::TAKE_FILES
        ) {
            return Err(format!(
                "a folderless machine granted take-files: {granted:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn folder_names_stay_inside_the_folder() -> Result<(), String> {
    if FolderPath::new("sub/file.txt").is_err() {
        return Err("a relative path was refused".to_owned());
    }
    for bad in [
        "", "../x", "/abs", "a//b", "a/./b", "a/../b", "a/.. ", "a\\b", "c:x", "a?b", "a\n",
    ] {
        if let Ok(path) = FolderPath::new(bad) {
            return Err(format!("the name {bad:?} became {}", path.as_str()));
        }
    }
    let too_long = "a".repeat(mahbot_peers::peer::MAX_FOLDER_PATH_BYTES + 1);
    if !matches!(
        FolderPath::new(&too_long),
        Err(FolderPathError::TooLong { .. })
    ) {
        return Err("a path past the byte bound was accepted".to_owned());
    }
    let deep = vec!["a"; mahbot_peers::peer::MAX_FOLDER_DEPTH + 1].join("/");
    if !matches!(FolderPath::new(&deep), Err(FolderPathError::TooDeep { .. })) {
        return Err("a path past the depth bound was accepted".to_owned());
    }
    Ok(())
}

/// A unique relative path of exactly `bytes` bytes, split into components of at most
/// [`MAX_FOLDER_COMPONENT_BYTES`].
fn sized_path(tag: char, index: usize, bytes: usize) -> String {
    let mut path = format!("{tag}{index:05}-");
    let mut remaining = bytes - path.len();
    while remaining > MAX_FOLDER_COMPONENT_BYTES + 1 {
        let take = MAX_FOLDER_COMPONENT_BYTES - 1;
        path.push('/');
        path.push_str(&"a".repeat(take));
        remaining -= take + 1;
    }
    path.push('/');
    path.push_str(&"a".repeat(remaining - 1));
    path
}

/// The wire bytes one listing entry adds beyond its name: four field headers, an eight-byte size
/// and a thirty-two-byte digest.
const ENTRY_FRAMING_BYTES: usize = 52;

/// A listing answer carrying `entries` tiny entries, with no folder behind it.
fn raw_listing_answer(entries: usize) -> Vec<u8> {
    raw_listing_answer_of((0..entries).map(|index| format!("f{index:05}")))
}

/// A listing answer carrying `names` as its entries, with no folder behind it.
fn raw_listing_answer_of(names: impl IntoIterator<Item = String>) -> Vec<u8> {
    // Answer fields: status `0x01`, entry `0x04`; an entry's name `0x01`, size `0x02`, digest
    // `0x03`; status `3` is a listing.
    let mut body = Vec::new();
    for name in names {
        let mut entry = Vec::new();
        entry.extend_from_slice(&field(0x01, name.as_bytes()));
        entry.extend_from_slice(&field(0x02, &0u64.to_be_bytes()));
        entry.extend_from_slice(&field(0x03, &[0u8; 32]));
        body.extend_from_slice(&field(0x04, &entry));
    }
    body.extend_from_slice(&field(0x01, &[3]));
    let mut frame = Vec::with_capacity(b"mahbot-peer-folder-answer".len() + 5 + body.len());
    frame.extend_from_slice(b"mahbot-peer-folder-answer");
    frame.push(1);
    frame.extend_from_slice(
        &u32::try_from(body.len())
            .expect("a frame fits a u32")
            .to_be_bytes(),
    );
    frame.extend_from_slice(&body);
    frame
}

/// How one chunk of a paced listing is sent, and how long the peer waits before the next.
const PACED_CHUNK: usize = 64 * 1024;
const PACED_WAIT: Duration = Duration::from_millis(1875);

/// A raw peer that answers every folder request with `answer`, without a folder behind it; with
/// `paced`, it sends one chunk per [`PACED_WAIT`], about thirty-four KiB/s.
fn raw_listing_peer(
    machine: &Machine,
    answer: Vec<u8>,
    paced: bool,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let endpoint = machine.endpoint().str_err()?;
    let clock = machine.clock.clone();
    Ok(tokio::spawn(async move {
        let runtime = clock.runtime();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connecting) = incoming.accept() else {
                continue;
            };
            let Ok(connection) = connecting.await else {
                continue;
            };
            let answer = answer.clone();
            let runtime = runtime.clone();
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let mut request = [0u8; 512];
                    let _ = recv.read(&mut request).await;
                    if paced {
                        for (index, piece) in answer.chunks(PACED_CHUNK).enumerate() {
                            if index > 0 {
                                sleep(&*runtime, PACED_WAIT).await;
                            }
                            if send.write_all(piece).await.is_err() {
                                return;
                            }
                        }
                    } else {
                        let _ = send.write_all(&answer).await;
                    }
                    let _ = send.finish();
                }
            });
        }
    }))
}

pub(crate) fn folder_bounds_hold() -> Result<(), String> {
    block_on(async {
        // Three folders: one over the entry ceiling, one over the byte ceiling with fewer
        // entries than the entry ceiling, and one full listing that reaches both ceilings.
        let per_entry = MAX_FOLDER_LISTING_BYTES / MAX_FOLDER_ENTRIES;
        if per_entry <= ENTRY_FRAMING_BYTES + 7 {
            return Err("the full listing cannot carry a bounded path per entry".to_owned());
        }
        let full_name_len = per_entry - ENTRY_FRAMING_BYTES;
        let full = MemoryFolder::new();
        for index in 0..MAX_FOLDER_ENTRIES {
            full.put(&sized_path('f', index, full_name_len), b"x")?;
        }
        let over = MemoryFolder::new();
        for index in 0..=MAX_FOLDER_ENTRIES {
            over.put(&format!("f{index:05}"), b"x")?;
        }
        let long = MemoryFolder::new();
        let long_count =
            MAX_FOLDER_LISTING_BYTES / (ENTRY_FRAMING_BYTES + MAX_FOLDER_PATH_BYTES) + 1;
        if long_count >= MAX_FOLDER_ENTRIES {
            return Err("the long-path case does not hit the byte ceiling first".to_owned());
        }
        for index in 0..long_count {
            long.put(&sized_path('l', index, MAX_FOLDER_PATH_BYTES), b"x")?;
        }
        let over_folder = named("over");
        let long_folder = named("long");
        let duo = Duo::start_with_folders(
            vec![
                (folder_name(), full),
                (over_folder.clone(), over),
                (long_folder.clone(), long),
            ],
            Vec::new(),
        )
        .await?;
        duo.grant(Capability::PUT_FILES)?;
        duo.grant(Capability::TAKE_FILES)?;
        let name = path("huge.bin")?;
        let too_big = MAX_TRANSFER_BYTES + 1;
        let written = duo
            .write_file(
                &folder_name(),
                name.clone(),
                BytesSource::new(Vec::new()),
                too_big,
                digest_of(b"x"),
            )
            .await?;
        if !matches!(written, Err(FolderError::TooLarge { .. })) {
            return Err(format!("a file past the ceiling answered {written:?}"));
        }
        let read = duo
            .read_file(&folder_name(), &name, 0, MAX_FILE_READ_BYTES + 1)
            .await?;
        if !matches!(read, Err(FolderError::TooLarge { .. })) {
            return Err(format!("a read past its bound answered {read:?}"));
        }
        let listed = duo.list_folder(&over_folder).await?;
        if !matches!(
            listed,
            Err(FolderError::TooManyEntries { limit }) if limit == MAX_FOLDER_ENTRIES
        ) {
            return Err(format!(
                "a listing over the entry ceiling answered {listed:?}"
            ));
        }
        let listed = duo.list_folder(&long_folder).await?;
        if !matches!(
            listed,
            Err(FolderError::TooLarge { bytes: None, limit })
                if limit == MAX_FOLDER_LISTING_BYTES as u64
        ) {
            return Err(format!(
                "a listing over the byte ceiling answered {listed:?}"
            ));
        }
        let listed = duo.list_folder(&folder_name()).await?.str_err()?;
        if listed.len() != MAX_FOLDER_ENTRIES {
            return Err(format!(
                "a full listing carried {} entries, not {MAX_FOLDER_ENTRIES}",
                listed.len()
            ));
        }
        if listed
            .iter()
            .any(|entry| entry.name.as_str().len() != full_name_len)
        {
            return Err("the full listing did not carry every entry at its path".to_owned());
        }
        // A peer that sends more entries than the ceiling allows in a frame the cap admits is
        // refused while decoding, not handed to the product.
        let raw = duo.sim.machine().map_err(io_error)?;
        pair_both(&duo.left, &raw)?;
        let raw_task = raw_listing_peer(&raw, raw_listing_answer(MAX_FOLDER_ENTRIES + 1), false)?;
        let malformed = within(
            &duo.sim,
            BUDGET,
            duo.left_runner
                .machine
                .list_folder(&raw.fingerprint(), &folder_name()),
        )
        .await?;
        raw_task.abort();
        if !matches!(malformed, Err(FolderError::Malformed)) {
            return Err(format!(
                "a listing with more than {MAX_FOLDER_ENTRIES} entries answered {malformed:?}"
            ));
        }
        // A peer that sends a frame under the frame cap but over the listing byte ceiling, with
        // fewer entries than the entry ceiling, is refused while decoding too.
        let byte_cap_listing = long_count * (ENTRY_FRAMING_BYTES + MAX_FOLDER_PATH_BYTES);
        if byte_cap_listing <= MAX_FOLDER_LISTING_BYTES {
            return Err("the byte-cap frame does not cross the listing byte ceiling".to_owned());
        }
        let raw_byte = duo.sim.machine().map_err(io_error)?;
        pair_both(&duo.left, &raw_byte)?;
        let answer = raw_listing_answer_of(
            (0..long_count).map(|index| sized_path('r', index, MAX_FOLDER_PATH_BYTES)),
        );
        if answer.len() > MAX_FOLDER_LISTING_BYTES + 1024 {
            return Err("the byte-cap frame does not fit the answer frame cap".to_owned());
        }
        let byte_task = raw_listing_peer(&raw_byte, answer, false)?;
        let malformed = within(
            &duo.sim,
            BUDGET,
            duo.left_runner
                .machine
                .list_folder(&raw_byte.fingerprint(), &folder_name()),
        )
        .await?;
        byte_task.abort();
        if !matches!(malformed, Err(FolderError::Malformed)) {
            return Err(format!(
                "a listing over the byte ceiling answered {malformed:?}"
            ));
        }
        // A full listing paced at about thirty-four KiB/s arrives inside the exchange allowance.
        let raw_slow = duo.sim.machine().map_err(io_error)?;
        pair_both(&duo.left, &raw_slow)?;
        let slow = raw_listing_answer_of(
            (0..MAX_FOLDER_ENTRIES).map(|index| sized_path('s', index, full_name_len)),
        );
        if slow.len() > MAX_FOLDER_LISTING_BYTES + 1024 {
            return Err("the paced full listing does not fit the answer frame cap".to_owned());
        }
        let slow_task = raw_listing_peer(&raw_slow, slow, true)?;
        let slow_listed = within_by(
            &duo.sim,
            Duration::from_secs(300),
            Duration::from_secs(2),
            duo.left_runner
                .machine
                .list_folder(&raw_slow.fingerprint(), &folder_name()),
        )
        .await?
        .str_err()?;
        slow_task.abort();
        if slow_listed.len() != MAX_FOLDER_ENTRIES {
            return Err(format!(
                "a paced full listing carried {} entries, not {MAX_FOLDER_ENTRIES}",
                slow_listed.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn fetch_resumes_from_partial() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        let bytes = generated(256 * 1024);
        let digest = digest_of(&bytes);
        duo.right_folder.put("big.bin", &bytes)?;
        let cut = 100 * 1024;
        duo.left_sink
            .seed_partial("big.bin", digest, &bytes[..cut])?;
        let name = path("big.bin")?;
        let fetched = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?
            .str_err()?;
        if fetched.bytes != bytes.len() as u64 || fetched.digest != digest {
            return Err("the fetch did not answer the file's length and digest".to_owned());
        }
        if duo.left_sink.get("big.bin").as_deref() != Some(bytes.as_slice()) {
            return Err("the fetched bytes are not the far side's".to_owned());
        }
        if duo.left_sink.writes.load(Ordering::SeqCst) == 0 {
            return Err("a resumed fetch wrote no chunk".to_owned());
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FileFetched {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the fetch left no audit row naming the folder".to_owned());
        }
        duo.right_folder.put("empty.bin", b"")?;
        let empty_name = path("empty.bin")?;
        let empty = duo
            .fetch(&folder_name(), &empty_name, &landing(), OnStale::Refuse)
            .await?
            .str_err()?;
        if empty.bytes != 0 || empty.digest != digest_of(b"") {
            return Err("an empty fetch answered the wrong length or digest".to_owned());
        }
        if duo.left_sink.get("empty.bin").as_deref() != Some(b"".as_slice()) {
            return Err("an empty fetch did not publish".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn fetch_stale_partial_refuses_or_restarts() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        let bytes = generated(64 * 1024);
        let digest = digest_of(&bytes);
        let stale = digest_of(b"an older version");
        duo.right_folder.put("big.bin", &bytes)?;
        let name = path("big.bin")?;
        duo.left_sink
            .seed_partial("big.bin", stale, &bytes[..1024])?;
        let refused = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(refused, Err(FolderError::Stale)) {
            return Err(format!("a stale partial with Refuse answered {refused:?}"));
        }
        if duo.left_sink.get("big.bin").is_some() {
            return Err("a refused fetch published bytes".to_owned());
        }
        let restarted = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Restart)
            .await?
            .str_err()?;
        if restarted.digest != digest
            || duo.left_sink.get("big.bin").as_deref() != Some(bytes.as_slice())
        {
            return Err("a restarted fetch did not land the file".to_owned());
        }
        let outcomes = duo.left_sink.outcomes("big.bin");
        if !outcomes.contains(&TransferOutcome::Unfinished)
            || !outcomes.contains(&TransferOutcome::Matched)
        {
            return Err(format!("the restart's sink outcomes were {outcomes:?}"));
        }
        Ok(())
    })
}

pub(crate) fn fetch_verifies_the_digest() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        let bytes = generated(32 * 1024);
        duo.right_folder.put("bad.bin", &bytes)?;
        duo.left_sink.wrong_digest.store(1, Ordering::SeqCst);
        let name = path("bad.bin")?;
        let fetched = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(fetched, Err(FolderError::DigestMismatch)) {
            return Err(format!("a wrong receiver digest answered {fetched:?}"));
        }
        if !duo
            .left_sink
            .outcomes("bad.bin")
            .contains(&TransferOutcome::Mismatched)
        {
            return Err("the sink was not told the digest mismatched".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn watch_delivers_changes_and_ends() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.grant(Capability::PUT_FILES)?;
        let watch = duo.watch_folder(&folder_name()).await?.str_err()?;
        let name = path("a.txt")?;
        duo.right_runner
            .machine
            .folder_changed(
                &folder_name(),
                &FolderChange {
                    name: name.clone(),
                    kind: ChangeKind::Changed,
                },
            )
            .str_err()?;
        let first = within(&duo.sim, BUDGET, async { watch.next().await })
            .await?
            .str_err()?;
        if first.name != name || first.kind != ChangeKind::Changed {
            return Err(format!("the watch answered {first:?}"));
        }
        let pushed = b"watched";
        let watched_name = path("b.txt")?;
        duo.write_file(
            &folder_name(),
            watched_name,
            BytesSource::new(pushed.to_vec()),
            pushed.len() as u64,
            digest_of(pushed),
        )
        .await?
        .str_err()?;
        let second = within(&duo.sim, BUDGET, async { watch.next().await })
            .await?
            .str_err()?;
        if second.name.as_str() != "b.txt" || second.kind != ChangeKind::Changed {
            return Err(format!("the watch missed the push: {second:?}"));
        }
        watch.stop();
        let ended = within(&duo.sim, BUDGET, async { watch.next().await }).await?;
        if !matches!(ended, Err(FolderError::Ended | FolderError::Lost)) {
            return Err(format!("a stopped watch answered {ended:?}"));
        }
        let watch = duo.watch_folder(&folder_name()).await?.str_err()?;
        duo.withdraw(Capability::TAKE_FILES)?;
        let ended = within(&duo.sim, BUDGET, async { watch.next().await }).await?;
        if !matches!(ended, Err(FolderError::RightWithdrawn { .. })) {
            return Err(format!("a withdrawn watch answered {ended:?}"));
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FolderWatched {
                    folder,
                    ..
                } if folder == &folder_name()
            )
        }) {
            return Err("the watch left no audit row naming the folder".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn stream_moves_bytes_both_ways() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let (opened, accepted) = granted_stream_pair(&duo).await?;
        within(&duo.sim, BUDGET, async {
            let mut buf = [0u8; 5];
            let (written, got) = tokio::join!(opened.write_all(b"hello"), async {
                let mut got = Vec::new();
                while got.len() < 5 {
                    let n = accepted.read(&mut buf).await.str_err()?;
                    let Some(n) = n else { break };
                    got.extend_from_slice(&buf[..n]);
                }
                Ok::<_, String>(got)
            });
            written.str_err()?;
            let got = got?;
            if got != b"hello" {
                return Err(format!("the stream read {got:?}"));
            }
            let mut back_buf = [0u8; 5];
            let (written, got) = tokio::join!(accepted.write_all(b"world"), async {
                let mut got = Vec::new();
                while got.len() < 5 {
                    let n = opened.read(&mut back_buf).await.str_err()?;
                    let Some(n) = n else { break };
                    got.extend_from_slice(&back_buf[..n]);
                }
                Ok::<_, String>(got)
            });
            written.str_err()?;
            let got = got?;
            if got != b"world" {
                return Err(format!("the stream's answer read {got:?}"));
            }
            Ok::<_, String>(())
        })
        .await?
        .str_err()?;
        opened.finish().str_err()?;
        let mut buf = [0u8; 1];
        let end = within(&duo.sim, BUDGET, async { accepted.read(&mut buf).await })
            .await?
            .str_err()?;
        if end.is_some() {
            return Err("a finished stream delivered another byte".to_owned());
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::StreamOpened {
                    capability: Capability::TAKE_FILES,
                    ..
                }
            )
        }) {
            return Err("the stream open left no audit row".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn stream_is_gated_and_withdrawn() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let refused = duo.stream(Capability::TAKE_FILES).await?;
        if !matches!(
            refused,
            Err(StreamError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("an ungranted stream answered {refused:?}"));
        }
        let (opened, accepted) = granted_stream_pair(&duo).await?;
        duo.withdraw(Capability::TAKE_FILES)?;
        let mut buf = [0u8; 1];
        let ended = within(&duo.sim, Duration::from_secs(20), async {
            accepted.read(&mut buf).await
        })
        .await?;
        if !matches!(
            ended,
            Err(StreamError::RightWithdrawn { .. }) | Err(StreamError::Stopped)
        ) {
            return Err(format!("a withdrawn stream answered {ended:?}"));
        }
        let opened_end = within(&duo.sim, Duration::from_secs(20), async {
            opened.read(&mut buf).await
        })
        .await?;
        if !matches!(opened_end, Err(StreamError::Stopped | StreamError::Lost)) {
            return Err(format!(
                "the opener did not see the stream end: {opened_end:?}"
            ));
        }

        duo.grant(Capability::TAKE_FILES)?;
        let left_peer = duo.left.fingerprint();
        let right_peer = duo.right.fingerprint();
        seed_streams(MAX_LIVE_STREAMS, "inbound", || {
            seed_inbound_stream(&duo.right_runner.machine, left_peer)
        })?;
        let acts_before = duo.acts()?.len();
        refused_by_stream_ceiling(
            duo.stream(Capability::TAKE_FILES).await,
            "a stream past the inbound ceiling",
        )?;
        if duo.acts()?.len() != acts_before {
            return Err("a stream refused by the inbound ceiling was audited".to_owned());
        }
        clear_live_streams(&duo.right_runner.machine);
        seed_streams(MAX_LIVE_STREAMS, "outbound", || {
            seed_outbound_stream(&duo.left_runner.machine, right_peer)
        })?;
        refused_by_stream_ceiling(
            duo.stream(Capability::TAKE_FILES).await,
            "a stream past the outbound ceiling",
        )?;
        clear_live_streams(&duo.left_runner.machine);

        seed_streams(MAX_LIVE_STREAMS - 1, "inbound", || {
            seed_inbound_stream(&duo.right_runner.machine, left_peer)
        })?;
        let opened = duo.stream(Capability::TAKE_FILES).await?.str_err()?;
        let accepted = poll_until(&duo.sim, BUDGET, || Ok(duo.right_streams.take()))
            .await
            .str_err()?;
        refused_by_stream_ceiling(
            duo.stream(Capability::TAKE_FILES).await,
            "a stream past the filled inbound ceiling",
        )?;
        opened.stop();
        drop(opened);
        drop(accepted);
        let reopened = duo.stream(Capability::TAKE_FILES).await?.str_err()?;
        let accepted = poll_until(&duo.sim, BUDGET, || Ok(duo.right_streams.take()))
            .await
            .str_err()?;
        drop(accepted);
        drop(reopened);
        clear_live_streams(&duo.right_runner.machine);
        if (StreamError::TooManyStreams {
            limit: MAX_LIVE_STREAMS,
        })
        .person_can_help()
        {
            return Err("a stream ceiling refusal said a person can help".to_owned());
        }
        // A receiver whose record cannot be read answers an unauthorised refusal carrying its
        // retry over the wire.
        let hidden = duo.right.storage().remove_records_dir().map_err(io_error)?;
        let unrecorded = duo.stream(Capability::TAKE_FILES).await?;
        hidden.restore().map_err(io_error)?;
        if !matches!(unrecorded, Err(StreamError::Unauthorised { retry }) if retry == Retry::Now) {
            return Err(format!(
                "a stream whose receiver could not read its record answered {unrecorded:?}, not an \
                 unauthorised refusal retryable now"
            ));
        }
        Ok(())
    })
}

pub(crate) fn stream_without_supply_is_unsupplied() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, false).await?;
        let refused = duo.stream(Capability::TAKE_FILES).await?;
        if !matches!(
            refused,
            Err(StreamError::RefusedByPeer {
                step: Step::Floor,
                ..
            })
        ) {
            return Err(format!("a streamless machine answered {refused:?}"));
        }
        Ok(())
    })
}

pub(crate) fn folder_write_without_streams_or_sink_is_served() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, false).await?;
        duo.grant(Capability::PUT_FILES)?;
        let bytes = b"folder only";
        let name = path("only.txt")?;
        duo.write_file(
            &folder_name(),
            name,
            BytesSource::new(bytes.to_vec()),
            bytes.len() as u64,
            digest_of(bytes),
        )
        .await?
        .str_err()?;
        if !duo.right_folder.has("only.txt") {
            return Err("a folder-only machine did not store the pushed file".to_owned());
        }
        let streams_only = Duo::start(false, true).await?;
        let refused = streams_only.right_runner.machine.rights().grant(
            &streams_only.pair_right()?,
            Capability::PUT_FILES,
            person_name("egor")?,
            None,
        );
        if !matches!(
            refused,
            Err(mahbot_peers::peer::RightsError::NotSupplied { capability })
                if capability == Capability::PUT_FILES
        ) {
            return Err(format!(
                "a streams-only machine granted put-files: {refused:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn folder_write_verifies_the_digest() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::PUT_FILES)?;
        duo.right_folder.wrong_digest.store(1, Ordering::SeqCst);
        let bytes = generated(32 * 1024);
        let name = path("bad.bin")?;
        let written = duo
            .write_file(
                &folder_name(),
                name,
                BytesSource::new(bytes.clone()),
                bytes.len() as u64,
                digest_of(&bytes),
            )
            .await?;
        if !matches!(written, Err(FolderError::DigestMismatch)) {
            return Err(format!("a wrong receiver digest answered {written:?}"));
        }
        Ok(())
    })
}

pub(crate) fn fetch_without_a_sink_refuses() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start_with(true, true, false).await?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.right_folder.put("a.txt", b"hello")?;
        let name = path("a.txt")?;
        let fetched = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(fetched, Err(FolderError::NoFetchSink)) {
            return Err(format!("a fetch without a sink answered {fetched:?}"));
        }
        Ok(())
    })
}

pub(crate) fn stream_backpressures_without_loss() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let (opened, accepted) = granted_stream_pair(&duo).await?;
        let bytes = generated(MAX_STREAM_BYTES as u64 + 64 * 1024);
        let writer = opened.clone();
        let payload = bytes.clone();
        let task = tokio::spawn(async move { writer.write_all(&payload).await });
        let finished = duo
            .sim
            .clock()
            .advance_until(
                Duration::from_millis(500),
                Duration::from_millis(20),
                || task.is_finished(),
            )
            .await;
        if finished {
            return Err("a writer past the stream window finished with no reader".to_owned());
        }
        let received = within(&duo.sim, BUDGET, async {
            let mut got = vec![0u8; bytes.len()];
            let mut filled = 0;
            while filled < got.len() {
                match accepted.read(&mut got[filled..]).await.str_err()? {
                    Some(n) if n > 0 => filled += n,
                    Some(_) => {}
                    None => break,
                }
            }
            Ok::<_, String>(got[..filled].to_vec())
        })
        .await?
        .str_err()?;
        task.await.str_err()?.str_err()?;
        if received != bytes {
            return Err(format!(
                "the backpressured stream delivered {} of {} bytes",
                received.len(),
                bytes.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn stream_and_watch_end_with_the_connection() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let (opened, accepted) = granted_stream_pair(&duo).await?;
        let watch = duo.watch_folder(&folder_name()).await?.str_err()?;
        within(&duo.sim, BUDGET, async {
            opened.write_all(b"x").await.str_err()?;
            let mut byte = [0u8; 1];
            let n = accepted.read(&mut byte).await.str_err()?;
            if n != Some(1) {
                return Err("the stream did not carry the byte".to_owned());
            }
            Ok::<_, String>(())
        })
        .await?
        .str_err()?;

        // A stream task from the old connection is still in flight when the pair replaces it: an
        // action whose executor is held. Its later failure belongs to the old connection and must
        // leave the runner and the replacement alone.
        duo.grant(Capability::WORK)?;
        let hold = Duration::from_secs(300);
        duo.executions.hold_panic_for(&duo.left.fingerprint(), hold);
        let sender = Arc::clone(&duo.left_runner.machine);
        let peer = duo.right.fingerprint();
        let request = tokio::spawn(async move {
            sender
                .request(&peer, ActionId::from_bytes([0x51; 16]), b"a held action")
                .await
        });
        poll_until(&duo.sim, BUDGET, || {
            Ok((duo.executions.count() >= 1).then_some(()))
        })
        .await?;

        duo.right_runner.machine.network_changed();
        let mut byte = [0u8; 1];
        let read = within(&duo.sim, Duration::from_secs(60), async {
            opened.read(&mut byte).await
        })
        .await?;
        if !matches!(read, Err(StreamError::Lost | StreamError::Stopped)) {
            return Err(format!("a lost connection's stream answered {read:?}"));
        }
        let event = within(&duo.sim, Duration::from_secs(10), async {
            watch.next().await
        })
        .await?;
        if !matches!(event, Err(FolderError::Lost | FolderError::Ended)) {
            return Err(format!("a lost connection's watch answered {event:?}"));
        }
        let connected = || -> Result<bool, String> {
            let left = duo
                .left_runner
                .peer_state(&duo.right)
                .ok_or("the left runner holds no peer state")?;
            let right = duo
                .right_runner
                .peer_state(&duo.left)
                .ok_or("the right runner holds no peer state")?;
            Ok(left.route.is_some()
                && left.recovery == Recovery::Connected
                && right.route.is_some()
                && right.recovery == Recovery::Connected)
        };
        poll_until(&duo.sim, BUDGET, || Ok(connected()?.then_some(()))).await?;
        let acts_before = duo.acts()?.len();

        duo.sim.clock().advance(hold + Duration::from_secs(3)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        if duo.left_runner.any_ended() || duo.right_runner.any_ended() {
            return Err("a failure from the replaced connection ended a runner".to_owned());
        }
        if !connected()? {
            return Err(
                "the replacement connection did not stay the pair's live connection".to_owned(),
            );
        }
        if duo.acts()?.len() != acts_before {
            return Err("a discarded failure from a replaced connection was audited".to_owned());
        }
        request.abort();
        Ok(())
    })
}

pub(crate) fn multiple_named_folders_are_listed_and_independent() -> Result<(), String> {
    block_on(async {
        let shared = folder_name();
        let other = named("other");
        let first = MemoryFolder::new();
        let second = MemoryFolder::new();
        let first_sink = MemorySink::new();
        let second_sink = MemorySink::new();
        let second_landing = named("second-landing");
        let duo = Duo::start_with_folders(
            vec![
                (shared.clone(), Arc::clone(&first)),
                (other.clone(), Arc::clone(&second)),
            ],
            vec![
                (landing(), Arc::clone(&first_sink)),
                (second_landing.clone(), Arc::clone(&second_sink)),
            ],
        )
        .await?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.grant(Capability::PUT_FILES)?;
        first.put("one.txt", b"first")?;
        second.put("two.txt", b"second")?;
        let names = duo.list_folders().await?.str_err()?;
        if names.len() != 2 || !names.contains(&shared) || !names.contains(&other) {
            return Err(format!("list_folders answered {names:?}"));
        }
        let first_entries = duo.list_folder(&shared).await?.str_err()?;
        if first_entries.len() != 1
            || first_entries[0].name.as_str() != "one.txt"
            || first_entries[0].size != 5
        {
            return Err(format!("the shared listing answered {first_entries:?}"));
        }
        let second_entries = duo.list_folder(&other).await?.str_err()?;
        if second_entries.len() != 1
            || second_entries[0].name.as_str() != "two.txt"
            || second_entries[0].size != 6
        {
            return Err(format!("the other listing answered {second_entries:?}"));
        }
        let one = path("one.txt")?;
        let two = path("two.txt")?;
        duo.fetch(&shared, &one, &landing(), OnStale::Refuse)
            .await?
            .str_err()?;
        if first_sink.get("one.txt").as_deref() != Some(b"first".as_slice())
            || second_sink.get("one.txt").is_some()
        {
            return Err("fetching from shared landed in the wrong destination".to_owned());
        }
        duo.fetch(&other, &two, &second_landing, OnStale::Refuse)
            .await?
            .str_err()?;
        if second_sink.get("two.txt").as_deref() != Some(b"second".as_slice())
            || first_sink.get("two.txt").is_some()
        {
            return Err("fetching from other landed in the wrong destination".to_owned());
        }
        let pushed = b"only shared";
        let pushed_name = path("pushed.txt")?;
        duo.write_file(
            &shared,
            pushed_name,
            BytesSource::new(pushed.to_vec()),
            pushed.len() as u64,
            digest_of(pushed),
        )
        .await?
        .str_err()?;
        if first.get("pushed.txt").as_deref() != Some(pushed.as_slice()) || second.has("pushed.txt")
        {
            return Err("a write to one folder reached the other".to_owned());
        }
        duo.delete_file(&shared, &one).await?.str_err()?;
        if first.has("one.txt") || !second.has("two.txt") {
            return Err("deleting from one folder changed the other".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn folder_name_listing_is_gated_and_audited() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let refused = duo.list_folders().await?;
        if !matches!(
            &refused,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!("list_folders with no right answered {refused:?}"));
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    capability: Capability::TAKE_FILES,
                    refusal: Refusal::NoRight {
                        capability: Capability::TAKE_FILES,
                    },
                    folder: None,
                    ..
                }
            )
        }) {
            return Err(
                "a refused folder-name listing was not audited with folder None".to_owned(),
            );
        }
        duo.grant(Capability::TAKE_FILES)?;
        let listed = duo.list_folders().await?.str_err()?;
        if listed != vec![folder_name()] {
            return Err(format!("list_folders answered {listed:?}"));
        }
        let acts = duo.acts()?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::FolderListed {
                    capability: Capability::TAKE_FILES,
                    folder: None,
                    count: 1,
                    ..
                }
            )
        }) {
            return Err("a folder-name listing was not audited with folder None".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn unknown_folder_refuses_and_is_audited() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let missing = named("missing");
        let name = path("a.txt")?;
        let other = path("b.txt")?;
        let unauthorised = duo.list_folder(&missing).await?;
        if !matches!(
            &unauthorised,
            Err(FolderError::RefusedByPeer {
                step: Step::Right,
                ..
            })
        ) {
            return Err(format!(
                "an unauthorised unknown-folder listing answered {unauthorised:?}"
            ));
        }
        let acts = duo.acts()?;
        if acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::UnknownFolder,
                    ..
                }
            )
        }) {
            return Err("an unauthorised caller learned a folder is unknown".to_owned());
        }
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    capability: Capability::TAKE_FILES,
                    refusal: Refusal::NoRight {
                        capability: Capability::TAKE_FILES,
                    },
                    folder: Some(folder),
                    ..
                } if folder == &missing
            )
        }) {
            return Err("the unauthorised probe was not audited as a right refusal".to_owned());
        }
        duo.grant(Capability::TAKE_FILES)?;
        duo.grant(Capability::PUT_FILES)?;
        let listed = duo.list_folder(&missing).await?;
        if !matches!(&listed, Err(FolderError::UnknownFolder)) {
            return Err(format!("listing an unknown folder answered {listed:?}"));
        }
        if listed
            .as_ref()
            .err()
            .is_some_and(FolderError::person_can_help)
        {
            return Err("an unknown folder said a person can help".to_owned());
        }
        let read = duo.read_file(&missing, &name, 0, 64).await?;
        if !matches!(&read, Err(FolderError::UnknownFolder)) {
            return Err(format!("reading an unknown folder answered {read:?}"));
        }
        let pushed = b"pushed";
        let pushed_digest = digest_of(pushed);
        for replace in [false, true] {
            let source = BytesSource::new(pushed.to_vec());
            let written = if replace {
                duo.replace_file(
                    &missing,
                    name.clone(),
                    source,
                    pushed.len() as u64,
                    pushed_digest,
                )
                .await?
            } else {
                duo.write_file(
                    &missing,
                    name.clone(),
                    source,
                    pushed.len() as u64,
                    pushed_digest,
                )
                .await?
            };
            if !matches!(&written, Err(FolderError::UnknownFolder)) {
                return Err(format!(
                    "writing to an unknown folder (replace {replace}) answered {written:?}"
                ));
            }
        }
        let fetched = duo
            .fetch(&missing, &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(&fetched, Err(FolderError::UnknownFolder)) {
            return Err(format!(
                "fetching from an unknown folder answered {fetched:?}"
            ));
        }
        let deleted = duo.delete_file(&missing, &name).await?;
        if !matches!(&deleted, Err(FolderError::UnknownFolder)) {
            return Err(format!(
                "deleting from an unknown folder answered {deleted:?}"
            ));
        }
        let renamed = duo.rename_file(&missing, &name, &other).await?;
        if !matches!(&renamed, Err(FolderError::UnknownFolder)) {
            return Err(format!(
                "renaming in an unknown folder answered {renamed:?}"
            ));
        }
        let watched = duo.watch_folder(&missing).await?;
        if !matches!(&watched, Err(FolderError::UnknownFolder)) {
            return Err(format!("watching an unknown folder answered {watched:?}"));
        }
        let acts = duo.acts()?;
        let unknown_rows = acts
            .iter()
            .filter(|act| {
                matches!(
                    act,
                    Act::Refused {
                        refusal: Refusal::UnknownFolder,
                        folder: Some(folder),
                        ..
                    } if folder == &missing
                )
            })
            .count();
        if unknown_rows != 8 {
            return Err(format!(
                "eight unknown-folder operations left {unknown_rows} audit rows"
            ));
        }
        Ok(())
    })
}

pub(crate) fn fetch_unknown_destination_refuses_locally() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.right_folder.put("a.txt", b"hello")?;
        let name = path("a.txt")?;
        let unknown = named("nowhere");
        duo.sim.link().blocks(duo.left.addr(), duo.right.addr());
        duo.sim.link().blocks(duo.right.addr(), duo.left.addr());
        let fetched = duo
            .fetch(&folder_name(), &name, &unknown, OnStale::Refuse)
            .await?;
        if !matches!(&fetched, Err(FolderError::UnknownDestination)) {
            return Err(format!("an unknown fetch destination answered {fetched:?}"));
        }
        if fetched
            .as_ref()
            .err()
            .is_some_and(FolderError::person_can_help)
        {
            return Err("an unknown fetch destination said a person can help".to_owned());
        }
        if duo
            .acts()?
            .iter()
            .any(|act| matches!(act, Act::FileFetched { .. }))
        {
            return Err("an unknown fetch destination reached the peer".to_owned());
        }
        let sinkless = Duo::start_with(true, true, false).await?;
        sinkless.grant(Capability::TAKE_FILES)?;
        sinkless.right_folder.put("a.txt", b"hello")?;
        let fetched = sinkless
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(&fetched, Err(FolderError::NoFetchSink)) {
            return Err(format!("a fetch with no destinations answered {fetched:?}"));
        }
        Ok(())
    })
}

pub(crate) fn folder_watches_are_scoped_and_replace() -> Result<(), String> {
    block_on(async {
        let shared = folder_name();
        let other = named("other");
        let duo = Duo::start_with_folders(
            vec![
                (shared.clone(), MemoryFolder::new()),
                (other.clone(), MemoryFolder::new()),
            ],
            Vec::new(),
        )
        .await?;
        duo.grant(Capability::TAKE_FILES)?;
        let unknown = named("missing");
        let change = FolderChange {
            name: path("a.txt")?,
            kind: ChangeKind::Changed,
        };
        let refused = duo.right_runner.machine.folder_changed(&unknown, &change);
        if !matches!(&refused, Err(FolderError::UnknownFolder)) {
            return Err(format!("announcing an unknown folder answered {refused:?}"));
        }
        if refused
            .as_ref()
            .err()
            .is_some_and(FolderError::person_can_help)
        {
            return Err("an unknown folder announce said a person can help".to_owned());
        }
        let watch_a = duo.watch_folder(&shared).await?.str_err()?;
        if watch_a.folder() != &shared {
            return Err(format!("the shared watch names {}", watch_a.folder()));
        }
        let watch_b = duo.watch_folder(&other).await?.str_err()?;
        if watch_b.folder() != &other {
            return Err(format!("the other watch names {}", watch_b.folder()));
        }
        let a_change = FolderChange {
            name: path("a.txt")?,
            kind: ChangeKind::Changed,
        };
        let b_change = FolderChange {
            name: path("b.txt")?,
            kind: ChangeKind::Removed,
        };
        duo.right_runner
            .machine
            .folder_changed(&shared, &a_change)
            .str_err()?;
        let got_a = within(&duo.sim, BUDGET, async { watch_a.next().await })
            .await?
            .str_err()?;
        if got_a != a_change {
            return Err(format!("the shared watch answered {got_a:?}"));
        }
        duo.right_runner
            .machine
            .folder_changed(&other, &b_change)
            .str_err()?;
        let got_b = within(&duo.sim, BUDGET, async { watch_b.next().await })
            .await?
            .str_err()?;
        if got_b != b_change {
            return Err(format!("the other watch answered {got_b:?}"));
        }
        let replacement = duo.watch_folder(&shared).await?.str_err()?;
        let ended = within(&duo.sim, BUDGET, async { watch_a.next().await }).await?;
        if !matches!(ended, Err(FolderError::Ended | FolderError::Lost)) {
            return Err(format!("a replaced watch answered {ended:?}"));
        }
        let after = FolderChange {
            name: path("c.txt")?,
            kind: ChangeKind::Changed,
        };
        duo.right_runner
            .machine
            .folder_changed(&shared, &after)
            .str_err()?;
        let got = within(&duo.sim, BUDGET, async { replacement.next().await })
            .await?
            .str_err()?;
        if got != after {
            return Err(format!("the replacement watch answered {got:?}"));
        }
        let b_after = FolderChange {
            name: path("d.txt")?,
            kind: ChangeKind::Changed,
        };
        duo.right_runner
            .machine
            .folder_changed(&other, &b_after)
            .str_err()?;
        let got_b = within(&duo.sim, BUDGET, async { watch_b.next().await })
            .await?
            .str_err()?;
        if got_b != b_after {
            return Err(format!("the independent watch answered {got_b:?}"));
        }
        let overflow = FolderChange {
            name: path("overflow.txt")?,
            kind: ChangeKind::Changed,
        };
        for _ in 0..=MAX_WATCH_QUEUE {
            duo.right_runner
                .machine
                .folder_changed(&shared, &overflow)
                .str_err()?;
        }
        let lagged = within(&duo.sim, BUDGET, async { replacement.next().await }).await?;
        if !matches!(lagged, Err(FolderError::Lagged)) {
            return Err(format!("an overflowing watch answered {lagged:?}"));
        }
        let b_after_overflow = FolderChange {
            name: path("e.txt")?,
            kind: ChangeKind::Changed,
        };
        duo.right_runner
            .machine
            .folder_changed(&other, &b_after_overflow)
            .str_err()?;
        let got_b = within(&duo.sim, BUDGET, async { watch_b.next().await })
            .await?
            .str_err()?;
        if got_b != b_after_overflow {
            return Err(format!(
                "the other watch after an overflow answered {got_b:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn folder_config_refuses_duplicate_names_and_excess() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().str_err()?;
        let machine = sim.machine().str_err()?;
        let shared = folder_name();
        let landing_name = landing();
        let folder = MemoryFolder::new();
        let sink = MemorySink::new();
        let duplicate_folders = Supplies {
            folders: vec![
                (shared.clone(), Arc::clone(&folder) as Arc<dyn Folder>),
                (shared.clone(), Arc::clone(&folder) as Arc<dyn Folder>),
            ],
            ..Supplies::default()
        };
        let result = open_with_config(&sim, &machine, duplicate_folders);
        if !matches!(
            &result,
            Err(MachineError::Folders(FolderConfigError::DuplicateFolder { name }))
                if name == &shared
        ) {
            return Err(format!("duplicate folder names answered {result:?}"));
        }
        let duplicate_sinks = Supplies {
            fetch_sinks: vec![
                (
                    landing_name.clone(),
                    Arc::clone(&sink) as Arc<dyn FolderSink>,
                ),
                (
                    landing_name.clone(),
                    Arc::clone(&sink) as Arc<dyn FolderSink>,
                ),
            ],
            ..Supplies::default()
        };
        let result = open_with_config(&sim, &machine, duplicate_sinks);
        if !matches!(
            &result,
            Err(MachineError::Folders(FolderConfigError::DuplicateFetchDestination { name }))
                if name == &landing_name
        ) {
            return Err(format!("duplicate fetch destinations answered {result:?}"));
        }
        let too_many_folders = Supplies {
            folders: (0..=MAX_FOLDERS)
                .map(|index| {
                    (
                        named(&format!("folder-{index}")),
                        Arc::clone(&folder) as Arc<dyn Folder>,
                    )
                })
                .collect(),
            ..Supplies::default()
        };
        let result = open_with_config(&sim, &machine, too_many_folders);
        if !matches!(
            &result,
            Err(MachineError::Folders(FolderConfigError::TooManyFolders { limit }))
                if *limit == MAX_FOLDERS
        ) {
            return Err(format!("too many folders answered {result:?}"));
        }
        let too_many_sinks = Supplies {
            fetch_sinks: (0..=MAX_FETCH_DESTINATIONS)
                .map(|index| {
                    (
                        named(&format!("destination-{index}")),
                        Arc::clone(&sink) as Arc<dyn FolderSink>,
                    )
                })
                .collect(),
            ..Supplies::default()
        };
        let result = open_with_config(&sim, &machine, too_many_sinks);
        if !matches!(
            &result,
            Err(MachineError::Folders(
                FolderConfigError::TooManyFetchDestinations { limit }
            )) if *limit == MAX_FETCH_DESTINATIONS
        ) {
            return Err(format!("too many fetch destinations answered {result:?}"));
        }
        if !matches!(FolderName::new(""), Err(FolderNameError::Empty))
            || !matches!(FolderName::new("   "), Err(FolderNameError::Empty))
        {
            return Err("an empty folder name was accepted".to_owned());
        }
        let long = "a".repeat(MAX_FOLDER_NAME_BYTES + 1);
        if !matches!(
            FolderName::new(&long),
            Err(FolderNameError::TooLong { bytes }) if bytes == long.len()
        ) {
            return Err("an overlong folder name was accepted".to_owned());
        }
        if !matches!(
            FolderName::new("a\nb"),
            Err(FolderNameError::Character { character: '\n' })
        ) {
            return Err("a folder name with a control character was accepted".to_owned());
        }
        for error in [
            FolderNameError::Empty,
            FolderNameError::TooLong {
                bytes: MAX_FOLDER_NAME_BYTES + 1,
            },
            FolderNameError::Character { character: '\n' },
        ] {
            if error.person_can_help() {
                return Err(format!(
                    "a folder name error said a person can help: {error}"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn the_watch_ceiling_is_machine_wide() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::TAKE_FILES)?;
        let pair = duo.pair_right()?;
        let left = duo.left.fingerprint();
        let other = PeerId::from_hex(&"1".repeat(64)).ok_or("a peer id is 64 hex digits")?;
        for index in 0..MAX_WATCHES {
            let peer = if index % 2 == 0 { left } else { other };
            let folder = named(&format!("seeded-{index}"));
            if !seed_live_watch(&duo.right_runner.machine, peer, folder, pair.clone()) {
                return Err(format!(
                    "seeding watch {} of {MAX_WATCHES} was refused",
                    index + 1
                ));
            }
        }
        let refused = duo.watch_folder(&folder_name()).await?;
        let error = match refused {
            Err(error @ FolderError::Limit { retry_after: None }) => error,
            other => {
                return Err(format!(
                    "a watch past the machine-wide ceiling answered {other:?}, not a full-table limit"
                ));
            }
        };
        if error.retry() != Retry::Never || !error.person_can_help() {
            return Err(
                "a full watch table did not answer permanent and person-helpable".to_owned(),
            );
        }
        if duo.acts()?.iter().any(|act| {
            matches!(
                act,
                Act::FolderWatched { folder: name, .. } if name == &folder_name()
            )
        }) {
            return Err("a refused watch still wrote a FolderWatched audit row".to_owned());
        }
        Ok(())
    })
}

fn open_with_config(sim: &Sim, machine: &Machine, supplies: Supplies) -> Result<(), MachineError> {
    let config = Runner::config(
        sim,
        None,
        machine,
        machine.root.path().to_owned(),
        supplies,
        None,
        None,
        Limits::default(),
        Transport::default(),
        sim.clock().runtime(),
    );
    mahbot_peers::peer::Machine::open(config).map(|_| ())
}

pub(crate) fn a_product_refuses_folder_requests_and_streams() -> Result<(), String> {
    block_on(async {
        let gate = ListingsGate::new();
        let duo = Duo::start_listings(Arc::clone(&gate) as Arc<dyn Listings>).await?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.grant(Capability::PUT_FILES)?;
        duo.right_folder.put("a.txt", b"hello")?;
        let name = path("a.txt")?;
        let left = duo.left.fingerprint();
        let refused_audit = |folder: Option<FolderName>| -> Result<bool, String> {
            let acts = duo.acts()?;
            Ok(acts.iter().any(|act| {
                matches!(
                    act,
                    Act::Refused {
                        refusal: Refusal::Product,
                        folder: named,
                        ..
                    } if *named == folder
                )
            }))
        };
        let effect_rows = |acts: &[Act]| -> usize {
            acts.iter()
                .filter(|act| {
                    matches!(
                        act,
                        Act::FileWritten { .. }
                            | Act::FileReplaced { .. }
                            | Act::FileDeleted { .. }
                            | Act::FileRenamed { .. }
                            | Act::FileFetched { .. }
                    )
                })
                .count()
        };
        let before_pre = effect_rows(&duo.acts()?);
        if FolderError::RefusedByProduct.person_can_help() {
            return Err("a product refusal claims a person can mend it".to_owned());
        }
        if StreamError::RefusedByProduct.person_can_help() {
            return Err("a stream product refusal claims a person can mend it".to_owned());
        }

        duo.right_folder.refuse(left, FolderRequest::Listing);
        let listed = duo.list_folder(&folder_name()).await?;
        if !matches!(listed, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused folder listing answered {listed:?}"));
        }
        if !duo
            .right_folder
            .refusals()
            .contains(&(left, FolderRequest::Listing))
        {
            return Err("the folder was not asked about the listing with the peer".to_owned());
        }
        if !refused_audit(Some(folder_name()))? {
            return Err(
                "the refused listing left no product refusal row naming the folder".to_owned(),
            );
        }
        duo.right_folder.accept();

        gate.refuse_folders(left);
        let names = duo.list_folders().await?;
        if !matches!(names, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused folder-name listing answered {names:?}"));
        }
        if gate.seen_folders() != vec![left] {
            return Err("the folder-name listing was not asked with the peer".to_owned());
        }
        if !refused_audit(None)? {
            return Err("the refused folder-name listing left no product refusal row".to_owned());
        }
        gate.allow();

        duo.right_folder.refuse(left, FolderRequest::Read);
        let read = duo.read_file(&folder_name(), &name, 0, 5).await?;
        if !matches!(read, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused read answered {read:?}"));
        }
        duo.right_folder.accept();

        let pushed_name = path("pushed.txt")?;
        duo.right_folder.refuse(left, FolderRequest::Write);
        let write = duo
            .write_file(
                &folder_name(),
                pushed_name,
                BytesSource::new(b"bytes".to_vec()),
                5,
                digest_of(b"bytes"),
            )
            .await?;
        if !matches!(write, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused write answered {write:?}"));
        }
        duo.right_folder.accept();

        duo.right_folder.refuse(left, FolderRequest::Replace);
        let replace = duo
            .replace_file(
                &folder_name(),
                name.clone(),
                BytesSource::new(b"new".to_vec()),
                3,
                digest_of(b"new"),
            )
            .await?;
        if !matches!(replace, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused replace answered {replace:?}"));
        }
        duo.right_folder.accept();

        duo.right_folder.refuse(left, FolderRequest::Delete);
        let delete = duo.delete_file(&folder_name(), &name).await?;
        if !matches!(delete, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused delete answered {delete:?}"));
        }
        duo.right_folder.accept();

        let renamed = path("b.txt")?;
        duo.right_folder.refuse(left, FolderRequest::Rename);
        let rename = duo.rename_file(&folder_name(), &name, &renamed).await?;
        if !matches!(rename, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused rename answered {rename:?}"));
        }
        duo.right_folder.accept();

        duo.right_folder.refuse(left, FolderRequest::Watch);
        let watch = duo.watch_folder(&folder_name()).await?;
        if !matches!(watch, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused watch answered {watch:?}"));
        }
        duo.right_folder.accept();
        if effect_rows(&duo.acts()?) != before_pre {
            return Err("a pre-effect product refusal left an effect row".to_owned());
        }

        // The operation's own answer can refuse too, not only the decision before it.
        let before_ops = duo.acts()?.len();
        duo.right_folder.refuse_operations(true, false, false);
        let read = duo.read_file(&folder_name(), &name, 0, 5).await?;
        if !matches!(read, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused read answered {read:?}"));
        }
        duo.right_folder.refuse_operations(false, true, false);
        let refused_write = path("refused-write.txt")?;
        let write = duo
            .write_file(
                &folder_name(),
                refused_write,
                BytesSource::new(b"bytes".to_vec()),
                5,
                digest_of(b"bytes"),
            )
            .await?;
        if !matches!(write, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused write answered {write:?}"));
        }
        duo.right_folder.refuse_operations(false, false, true);
        let delete = duo.delete_file(&folder_name(), &name).await?;
        if !matches!(delete, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused delete answered {delete:?}"));
        }
        let refused_rename = path("refused-rename.txt")?;
        let rename = duo
            .rename_file(&folder_name(), &name, &refused_rename)
            .await?;
        if !matches!(rename, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused rename answered {rename:?}"));
        }
        duo.right_folder.refuse_operations(false, false, false);
        let acts = duo.acts()?;
        let added = &acts[before_ops..];
        let written = added
            .iter()
            .filter(|act| matches!(act, Act::FileWritten { .. }))
            .count();
        let deleted = added
            .iter()
            .filter(|act| matches!(act, Act::FileDeleted { .. }))
            .count();
        let renamed = added
            .iter()
            .filter(|act| matches!(act, Act::FileRenamed { .. }))
            .count();
        let refused = added
            .iter()
            .filter(|act| {
                matches!(
                    act,
                    Act::Refused {
                        refusal: Refusal::Product,
                        ..
                    }
                )
            })
            .count();
        if written != 1 || deleted != 1 || renamed != 1 || refused != 4 {
            return Err(format!(
                "the operation-refused folder requests left {written} write, {deleted} delete, \
                 {renamed} rename and {refused} refusal rows, not one admitted effect and one \
                 refusal row per request"
            ));
        }

        duo.right_folder.refuse(left, FolderRequest::Read);
        let fetched = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(fetched, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused fetch source answered {fetched:?}"));
        }
        duo.right_folder.accept();

        duo.left_sink.refuse();
        let local = duo
            .fetch(&folder_name(), &name, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(local, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refusing fetch sink answered {local:?}"));
        }
        let left_acts = audit_acts(duo.left_runner.machine.audit())?;
        if !left_acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    ..
                }
            )
        }) {
            return Err("the local fetch sink refusal left no product refusal row".to_owned());
        }
        duo.left_sink.accept();

        let source_refused = path("source-refused.txt")?;
        let before_source = left_acts.len();
        let write = duo
            .write_file(
                &folder_name(),
                source_refused,
                Arc::new(RefusingSource),
                5,
                digest_of(b"bytes"),
            )
            .await?;
        if !matches!(write, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refusing write source answered {write:?}"));
        }
        let left_acts = audit_acts(duo.left_runner.machine.audit())?;
        if !left_acts[before_source..].iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    ..
                }
            )
        }) {
            return Err("the local write source refusal left no product refusal row".to_owned());
        }

        let big = path("big.bin")?;
        let bytes = generated(2 * 64 * 1024);
        duo.right_folder.put("big.bin", &bytes)?;
        let before_mid_fetch = duo.acts()?.len();
        duo.right_folder.refuse_read_from(64 * 1024);
        let mid_fetch = duo
            .fetch(&folder_name(), &big, &landing(), OnStale::Refuse)
            .await?;
        if !matches!(mid_fetch, Err(FolderError::RefusedByProduct)) {
            return Err(format!(
                "a fetch refused after its first bytes answered {mid_fetch:?}"
            ));
        }
        duo.right_folder.allow_reads();
        let acts = duo.acts()?;
        let added = &acts[before_mid_fetch..];
        let fetched_rows = added
            .iter()
            .filter(|act| matches!(act, Act::FileFetched { .. }))
            .count();
        let refusal_rows = added
            .iter()
            .filter(|act| {
                matches!(
                    act,
                    Act::Refused {
                        refusal: Refusal::Product,
                        ..
                    }
                )
            })
            .count();
        if fetched_rows != 1 || refusal_rows != 1 {
            return Err(format!(
                "a fetch refused mid-stream left {fetched_rows} fetch rows and {refusal_rows} \
                 refusal rows, not one fetch row and one refusal row"
            ));
        }

        duo.right_folder.panic_refuses(true);
        let panicked_listing = duo.list_folder(&folder_name()).await?;
        if !matches!(panicked_listing, Err(FolderError::RefusedByProduct)) {
            return Err(format!(
                "a panicking folder refusal answered {panicked_listing:?}"
            ));
        }
        duo.right_folder.panic_refuses(false);

        gate.panic_refuses(true);
        let panicked_names = duo.list_folders().await?;
        if !matches!(panicked_names, Err(FolderError::RefusedByProduct)) {
            return Err(format!(
                "a panicking listings refusal answered {panicked_names:?}"
            ));
        }
        gate.panic_refuses(false);

        duo.right_streams.panic_refuses(true);
        let panicked_stream = duo.stream(Capability::TAKE_FILES).await?;
        if !matches!(panicked_stream, Err(StreamError::RefusedByProduct)) {
            return Err(format!(
                "a panicking stream refusal answered {panicked_stream:?}"
            ));
        }
        duo.right_streams.panic_refuses(false);

        duo.right_streams.refuse(left);
        let stream = duo.stream(Capability::TAKE_FILES).await?;
        if !matches!(stream, Err(StreamError::RefusedByProduct)) {
            return Err(format!("a refused stream open answered {stream:?}"));
        }
        if !duo
            .right_streams
            .seen()
            .contains(&(left, Capability::TAKE_FILES))
        {
            return Err("the stream handler was not asked with the peer and capability".to_owned());
        }
        if !duo.acts()?.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    capability: Capability::TAKE_FILES,
                    ..
                }
            )
        }) {
            return Err("the refused stream open left no product refusal row".to_owned());
        }
        duo.right_streams.accept();
        let opened = duo.stream(Capability::TAKE_FILES).await?;
        if opened.is_err() {
            return Err(format!(
                "a stream the product accepts was refused: {opened:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_panicking_folder_is_a_store_failure() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::PUT_FILES)?;
        duo.grant(Capability::TAKE_FILES)?;
        duo.right_folder.put("a.txt", b"hello")?;
        let name = path("a.txt")?;
        let target = path("b.txt")?;
        let pushed = path("pushed.txt")?;

        duo.right_folder.panic_operations(false, true, false);
        let write = duo
            .write_file(
                &folder_name(),
                pushed,
                BytesSource::new(b"bytes".to_vec()),
                5,
                digest_of(b"bytes"),
            )
            .await?;
        if !matches!(write, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking write answered {write:?}"));
        }

        duo.right_folder.panic_operations(true, false, false);
        let read = duo.read_file(&folder_name(), &name, 0, 5).await?;
        if !matches!(read, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking read answered {read:?}"));
        }

        duo.right_folder.panic_operations(false, false, true);
        let delete = duo.delete_file(&folder_name(), &name).await?;
        if !matches!(delete, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking delete answered {delete:?}"));
        }
        let rename = duo.rename_file(&folder_name(), &name, &target).await?;
        if !matches!(rename, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking rename answered {rename:?}"));
        }
        duo.right_folder.panic_operations(false, false, false);

        let acts = duo.acts()?;
        if acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    ..
                }
            )
        }) {
            return Err("a panicking folder left a product refusal row".to_owned());
        }
        let written = acts
            .iter()
            .filter(|act| matches!(act, Act::FileWritten { .. }))
            .count();
        let deleted = acts
            .iter()
            .filter(|act| matches!(act, Act::FileDeleted { .. }))
            .count();
        let renamed = acts
            .iter()
            .filter(|act| matches!(act, Act::FileRenamed { .. }))
            .count();
        if written != 1 || deleted != 1 || renamed != 1 {
            return Err(format!(
                "a panicking folder left {written} write, {deleted} delete and {renamed} rename \
                 rows, not the one admitted effect row for each"
            ));
        }
        Ok(())
    })
}

/// A folder answering `FolderDone::Failed` is a store failure, not a product refusal.
pub(crate) fn a_failing_folder_is_a_store_failure() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::PUT_FILES)?;
        duo.right_folder.put("a.txt", b"hello")?;
        let name = path("a.txt")?;
        let target = path("b.txt")?;

        duo.right_folder.fail_done(true);
        let delete = duo.delete_file(&folder_name(), &name).await?;
        if !matches!(delete, Err(FolderError::StoreFailed)) {
            return Err(format!("a failing delete answered {delete:?}"));
        }
        let rename = duo.rename_file(&folder_name(), &name, &target).await?;
        if !matches!(rename, Err(FolderError::StoreFailed)) {
            return Err(format!("a failing rename answered {rename:?}"));
        }
        duo.right_folder.fail_done(false);

        if duo.acts()?.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    ..
                }
            )
        }) {
            return Err("a failing folder left a product refusal row".to_owned());
        }
        Ok(())
    })
}
