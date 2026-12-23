//! Folder, fetch, watch and byte-stream cases through the seam.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mahbot_peers::internals::identity::PeerId;
use mahbot_peers::internals::net::MAX_STREAM_BYTES;
use mahbot_peers::internals::peer::folder::seed_live_watch;
use mahbot_peers::peer::{
    Act, Capability, ChangeKind, Folder, FolderChange, FolderConfigError, FolderError, FolderName,
    FolderNameError, FolderPath, FolderPathError, FolderRequest, FolderSink, FolderSource, Limits,
    Listings, MAX_FETCH_DESTINATIONS, MAX_FILE_READ_BYTES, MAX_FOLDER_NAME_BYTES, MAX_FOLDERS,
    MAX_TRANSFER_BYTES, MAX_WATCH_QUEUE, MAX_WATCHES, MachineError, OnStale, Pair, PersonName,
    Read, Refusal, Step, StreamError, StreamHandler, TransferOutcome, Transport,
};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::folders::{BytesSource, ListingsGate, MemoryFolder, MemorySink, digest_of, generated};
use crate::machine::Machine;
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT};
use crate::runner::{Runner, Supplies};
use crate::sim::{Sim, within};
use crate::streams::Accepted;

use super::peer::Shown;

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
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            left_supplies,
            right_supplies,
            Some(pairing::binding(LEFT_ASSISTANT)?),
            Some(pairing::binding(RIGHT_ASSISTANT)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        pairing::connected(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.left,
            &scaffold.right,
        )
        .await?;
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
        })
    }

    fn pair_right(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.left.fingerprint(),
            &mahbot_peers::peer::Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?,
        ))
    }

    fn grant(&self, capability: Capability) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .grant(&self.pair_right()?, capability, person_name("egor")?, None)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    fn withdraw(&self, capability: Capability) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .withdraw(&self.pair_right()?, capability, person_name("egor")?)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    fn acts(&self) -> Result<Vec<Act>, String> {
        self.right_runner
            .machine
            .audit()
            .entries()
            .map(|entries| entries.into_iter().map(|entry| entry.act).collect())
            .map_err(|error| error.to_string())
    }
}

fn person_name(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).map_err(|error| error.to_string())
}

fn path(name: &str) -> Result<FolderPath, String> {
    FolderPath::new(name).map_err(|error| error.to_string())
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
        let entries = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let part = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &folder_name(), &name, 1, 2)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if part.bytes != b"el" || part.eof {
            return Err(format!(
                "a partial read answered {:?} eof {}",
                part.bytes, part.eof
            ));
        }
        let whole = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &folder_name(), &name, 0, 64)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if whole.bytes != b"hello" || !whole.eof {
            return Err("a whole read did not answer the file and eof".to_owned());
        }
        let absent = path("absent.txt")?;
        let reads_before = duo
            .acts()?
            .iter()
            .filter(|act| matches!(act, Act::FileRead { .. }))
            .count();
        let missing = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &folder_name(), &absent, 0, 64)
                .await
        })
        .await?;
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
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    new_name,
                    source,
                    pushed.len() as u64,
                    digest_of(pushed),
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if duo.right_folder.get("new.txt").as_deref() != Some(pushed) {
            return Err("the pushed file did not land byte-exact".to_owned());
        }
        let empty_name = path("empty.txt")?;
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    empty_name,
                    BytesSource::new(Vec::new()),
                    0,
                    digest_of(b""),
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let conflict = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name.clone(),
                    BytesSource::new(fresh.to_vec()),
                    fresh.len() as u64,
                    digest_of(fresh),
                )
                .await
        })
        .await?;
        if !matches!(conflict, Err(FolderError::Conflict)) {
            return Err(format!(
                "a plain push over an existing file answered {conflict:?}"
            ));
        }
        if duo.right_folder.get("a.txt").as_deref() != Some(b"old".as_slice()) {
            return Err("a refused push changed the file".to_owned());
        }
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .replace_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name,
                    BytesSource::new(fresh.to_vec()),
                    fresh.len() as u64,
                    digest_of(fresh),
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &gone)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if duo.right_folder.has("gone.txt") {
            return Err("the deleted file is still there".to_owned());
        }
        let missing = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &gone)
                .await
        })
        .await?;
        if !matches!(missing, Err(FolderError::NotFound)) {
            return Err(format!("deleting a missing file answered {missing:?}"));
        }
        let from = path("from.txt")?;
        let to = path("sub/to.txt")?;
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(&duo.right.fingerprint(), &folder_name(), &from, &to)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if duo.right_folder.has("from.txt")
            || duo.right_folder.get("sub/to.txt").as_deref() != Some(b"moved".as_slice())
        {
            return Err("the rename did not move the file".to_owned());
        }
        let taken = path("taken.txt")?;
        let conflict = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(&duo.right.fingerprint(), &folder_name(), &to, &taken)
                .await
        })
        .await?;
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
        let listed = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?;
        if !matches!(
            listed,
            Err(FolderError::RefusedByPeer { step: Step::Right })
        ) {
            return Err(format!("a listing with no right answered {listed:?}"));
        }
        let written = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name.clone(),
                    BytesSource::new(b"x".to_vec()),
                    1,
                    digest_of(b"x"),
                )
                .await
        })
        .await?;
        if !matches!(
            written,
            Err(FolderError::RefusedByPeer { step: Step::Right })
        ) {
            return Err(format!("a write with no right answered {written:?}"));
        }
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?;
        if !matches!(
            fetched,
            Err(FolderError::RefusedByPeer { step: Step::Right })
        ) {
            return Err(format!("a fetch with no right answered {fetched:?}"));
        }
        let watched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?;
        if !matches!(
            watched,
            Err(FolderError::RefusedByPeer { step: Step::Right })
        ) {
            return Err(format!("a watch with no right answered {watched:?}"));
        }
        let acts = duo.acts()?;
        let refusals = acts
            .iter()
            .filter(|act| matches!(act, Act::Refused { .. }))
            .count();
        if refusals < 4 {
            return Err(format!("only {refusals} refusals were audited"));
        }
        duo.grant(Capability::TAKE_FILES)?;
        let listed = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if listed.len() != 1 {
            return Err("a granted listing did not answer".to_owned());
        }
        let denied = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &name)
                .await
        })
        .await?;
        if !matches!(
            denied,
            Err(FolderError::RefusedByPeer { step: Step::Right })
        ) {
            return Err(format!("a delete under TAKE_FILES answered {denied:?}"));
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

pub(crate) fn folder_bounds_hold() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        duo.grant(Capability::PUT_FILES)?;
        let name = path("huge.bin")?;
        let too_big = MAX_TRANSFER_BYTES + 1;
        let written = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name.clone(),
                    BytesSource::new(Vec::new()),
                    too_big,
                    digest_of(b"x"),
                )
                .await
        })
        .await?;
        if !matches!(written, Err(FolderError::TooLarge { .. })) {
            return Err(format!("a file past the ceiling answered {written:?}"));
        }
        let read = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    0,
                    MAX_FILE_READ_BYTES + 1,
                )
                .await
        })
        .await?;
        if !matches!(read, Err(FolderError::TooLarge { .. })) {
            return Err(format!("a read past its bound answered {read:?}"));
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
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let empty = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &empty_name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let refused = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?;
        if !matches!(refused, Err(FolderError::Stale)) {
            return Err(format!("a stale partial with Refuse answered {refused:?}"));
        }
        if duo.left_sink.get("big.bin").is_some() {
            return Err("a refused fetch published bytes".to_owned());
        }
        let restarted = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Restart,
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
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
        let watch = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
        let first = within(&duo.sim, BUDGET, async { watch.next().await })
            .await?
            .map_err(|error| error.to_string())?;
        if first.name != name || first.kind != ChangeKind::Changed {
            return Err(format!("the watch answered {first:?}"));
        }
        let pushed = b"watched";
        let watched_name = path("b.txt")?;
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    watched_name,
                    BytesSource::new(pushed.to_vec()),
                    pushed.len() as u64,
                    digest_of(pushed),
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        let second = within(&duo.sim, BUDGET, async { watch.next().await })
            .await?
            .map_err(|error| error.to_string())?;
        if second.name.as_str() != "b.txt" || second.kind != ChangeKind::Changed {
            return Err(format!("the watch missed the push: {second:?}"));
        }
        watch.stop();
        let ended = within(&duo.sim, BUDGET, async { watch.next().await }).await?;
        if !matches!(ended, Err(FolderError::Ended | FolderError::Lost)) {
            return Err(format!("a stopped watch answered {ended:?}"));
        }
        let watch = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        duo.grant(Capability::TAKE_FILES)?;
        let opened = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        let accepted = within(&duo.sim, BUDGET, async {
            loop {
                if let Some(stream) = duo.right_streams.take() {
                    return Ok::<_, String>(stream);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
        .map_err(|error| error.to_string())?;
        within(&duo.sim, BUDGET, async {
            let mut buf = [0u8; 5];
            let (written, got) = tokio::join!(opened.write_all(b"hello"), async {
                let mut got = Vec::new();
                while got.len() < 5 {
                    let n = accepted.read(&mut buf).await.map_err(|e| e.to_string())?;
                    let Some(n) = n else { break };
                    got.extend_from_slice(&buf[..n]);
                }
                Ok::<_, String>(got)
            });
            written.map_err(|error| error.to_string())?;
            let got = got?;
            if got != b"hello" {
                return Err(format!("the stream read {got:?}"));
            }
            let mut back_buf = [0u8; 5];
            let (written, got) = tokio::join!(accepted.write_all(b"world"), async {
                let mut got = Vec::new();
                while got.len() < 5 {
                    let n = opened
                        .read(&mut back_buf)
                        .await
                        .map_err(|e| e.to_string())?;
                    let Some(n) = n else { break };
                    got.extend_from_slice(&back_buf[..n]);
                }
                Ok::<_, String>(got)
            });
            written.map_err(|error| error.to_string())?;
            let got = got?;
            if got != b"world" {
                return Err(format!("the stream's answer read {got:?}"));
            }
            Ok::<_, String>(())
        })
        .await?
        .map_err(|error| error.to_string())?;
        opened.finish().map_err(|error| error.to_string())?;
        let mut buf = [0u8; 1];
        let end = within(&duo.sim, BUDGET, async { accepted.read(&mut buf).await })
            .await?
            .map_err(|error| error.to_string())?;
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
        let refused = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?;
        if !matches!(
            refused,
            Err(StreamError::RefusedByPeer { step: Step::Right })
        ) {
            return Err(format!("an ungranted stream answered {refused:?}"));
        }
        duo.grant(Capability::TAKE_FILES)?;
        let opened = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        let accepted = within(&duo.sim, BUDGET, async {
            loop {
                if let Some(stream) = duo.right_streams.take() {
                    return Ok::<_, String>(stream);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        Ok(())
    })
}

pub(crate) fn stream_without_supply_is_unsupplied() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, false).await?;
        let refused = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?;
        if !matches!(
            refused,
            Err(StreamError::RefusedByPeer { step: Step::Floor })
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
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name,
                    BytesSource::new(bytes.to_vec()),
                    bytes.len() as u64,
                    digest_of(bytes),
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let written = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name,
                    BytesSource::new(bytes.clone()),
                    bytes.len() as u64,
                    digest_of(&bytes),
                )
                .await
        })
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
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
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
        duo.grant(Capability::TAKE_FILES)?;
        let opened = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        let accepted = within(&duo.sim, BUDGET, async {
            loop {
                if let Some(stream) = duo.right_streams.take() {
                    return Ok::<_, String>(stream);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
        .map_err(|error| error.to_string())?;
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
                match accepted
                    .read(&mut got[filled..])
                    .await
                    .map_err(|error| error.to_string())?
                {
                    Some(n) if n > 0 => filled += n,
                    Some(_) => {}
                    None => break,
                }
            }
            Ok::<_, String>(got[..filled].to_vec())
        })
        .await?
        .map_err(|error| error.to_string())?;
        task.await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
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
        duo.grant(Capability::TAKE_FILES)?;
        let opened = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        let accepted = within(&duo.sim, BUDGET, async {
            loop {
                if let Some(stream) = duo.right_streams.take() {
                    return Ok::<_, String>(stream);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
        .map_err(|error| error.to_string())?;
        let watch = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        within(&duo.sim, BUDGET, async {
            opened
                .write_all(b"x")
                .await
                .map_err(|error| error.to_string())?;
            let mut byte = [0u8; 1];
            let n = accepted
                .read(&mut byte)
                .await
                .map_err(|error| error.to_string())?;
            if n != Some(1) {
                return Err("the stream did not carry the byte".to_owned());
            }
            Ok::<_, String>(())
        })
        .await?
        .map_err(|error| error.to_string())?;
        duo.sim.link().blocks(duo.left.addr(), duo.right.addr());
        duo.sim.link().blocks(duo.right.addr(), duo.left.addr());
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
        let names = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folders(&duo.right.fingerprint())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if names.len() != 2 || !names.contains(&shared) || !names.contains(&other) {
            return Err(format!("list_folders answered {names:?}"));
        }
        let first_entries = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &shared)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if first_entries.len() != 1
            || first_entries[0].name.as_str() != "one.txt"
            || first_entries[0].size != 5
        {
            return Err(format!("the shared listing answered {first_entries:?}"));
        }
        let second_entries = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &other)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if second_entries.len() != 1
            || second_entries[0].name.as_str() != "two.txt"
            || second_entries[0].size != 6
        {
            return Err(format!("the other listing answered {second_entries:?}"));
        }
        let one = path("one.txt")?;
        let two = path("two.txt")?;
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &shared,
                    &one,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if first_sink.get("one.txt").as_deref() != Some(b"first".as_slice())
            || second_sink.get("one.txt").is_some()
        {
            return Err("fetching from shared landed in the wrong destination".to_owned());
        }
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &other,
                    &two,
                    &second_landing,
                    OnStale::Refuse,
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if second_sink.get("two.txt").as_deref() != Some(b"second".as_slice())
            || first_sink.get("two.txt").is_some()
        {
            return Err("fetching from other landed in the wrong destination".to_owned());
        }
        let pushed = b"only shared";
        let pushed_name = path("pushed.txt")?;
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &shared,
                    pushed_name,
                    BytesSource::new(pushed.to_vec()),
                    pushed.len() as u64,
                    digest_of(pushed),
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if first.get("pushed.txt").as_deref() != Some(pushed.as_slice()) || second.has("pushed.txt")
        {
            return Err("a write to one folder reached the other".to_owned());
        }
        within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &shared, &one)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if first.has("one.txt") || !second.has("two.txt") {
            return Err("deleting from one folder changed the other".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn folder_name_listing_is_gated_and_audited() -> Result<(), String> {
    block_on(async {
        let duo = Duo::start(true, true).await?;
        let refused = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folders(&duo.right.fingerprint())
                .await
        })
        .await?;
        if !matches!(
            &refused,
            Err(FolderError::RefusedByPeer { step: Step::Right })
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
        let listed = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folders(&duo.right.fingerprint())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
        let unauthorised = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &missing)
                .await
        })
        .await?;
        if !matches!(
            &unauthorised,
            Err(FolderError::RefusedByPeer { step: Step::Right })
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
        let listed = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &missing)
                .await
        })
        .await?;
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
        let read = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &missing, &name, 0, 64)
                .await
        })
        .await?;
        if !matches!(&read, Err(FolderError::UnknownFolder)) {
            return Err(format!("reading an unknown folder answered {read:?}"));
        }
        let pushed = b"pushed";
        let pushed_digest = digest_of(pushed);
        for replace in [false, true] {
            let written = within(&duo.sim, BUDGET, async {
                let source = BytesSource::new(pushed.to_vec());
                if replace {
                    duo.left_runner
                        .machine
                        .replace_file(
                            &duo.right.fingerprint(),
                            &missing,
                            name.clone(),
                            source,
                            pushed.len() as u64,
                            pushed_digest,
                        )
                        .await
                } else {
                    duo.left_runner
                        .machine
                        .write_file(
                            &duo.right.fingerprint(),
                            &missing,
                            name.clone(),
                            source,
                            pushed.len() as u64,
                            pushed_digest,
                        )
                        .await
                }
            })
            .await?;
            if !matches!(&written, Err(FolderError::UnknownFolder)) {
                return Err(format!(
                    "writing to an unknown folder (replace {replace}) answered {written:?}"
                ));
            }
        }
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &missing,
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?;
        if !matches!(&fetched, Err(FolderError::UnknownFolder)) {
            return Err(format!(
                "fetching from an unknown folder answered {fetched:?}"
            ));
        }
        let deleted = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &missing, &name)
                .await
        })
        .await?;
        if !matches!(&deleted, Err(FolderError::UnknownFolder)) {
            return Err(format!(
                "deleting from an unknown folder answered {deleted:?}"
            ));
        }
        let renamed = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(&duo.right.fingerprint(), &missing, &name, &other)
                .await
        })
        .await?;
        if !matches!(&renamed, Err(FolderError::UnknownFolder)) {
            return Err(format!(
                "renaming in an unknown folder answered {renamed:?}"
            ));
        }
        let watched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &missing)
                .await
        })
        .await?;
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
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &unknown,
                    OnStale::Refuse,
                )
                .await
        })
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
        let fetched = within(&sinkless.sim, BUDGET, async {
            sinkless
                .left_runner
                .machine
                .fetch(
                    &sinkless.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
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
        let watch_a = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &shared)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if watch_a.folder() != &shared {
            return Err(format!("the shared watch names {}", watch_a.folder()));
        }
        let watch_b = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &other)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
        let got_a = within(&duo.sim, BUDGET, async { watch_a.next().await })
            .await?
            .map_err(|error| error.to_string())?;
        if got_a != a_change {
            return Err(format!("the shared watch answered {got_a:?}"));
        }
        duo.right_runner
            .machine
            .folder_changed(&other, &b_change)
            .map_err(|error| error.to_string())?;
        let got_b = within(&duo.sim, BUDGET, async { watch_b.next().await })
            .await?
            .map_err(|error| error.to_string())?;
        if got_b != b_change {
            return Err(format!("the other watch answered {got_b:?}"));
        }
        let replacement = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &shared)
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
        let got = within(&duo.sim, BUDGET, async { replacement.next().await })
            .await?
            .map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
        let got_b = within(&duo.sim, BUDGET, async { watch_b.next().await })
            .await?
            .map_err(|error| error.to_string())?;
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
                .map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
        let got_b = within(&duo.sim, BUDGET, async { watch_b.next().await })
            .await?
            .map_err(|error| error.to_string())?;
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
        let sim = Sim::new().map_err(|error| error.to_string())?;
        let machine = sim.machine().map_err(|error| error.to_string())?;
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
        let refused = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?;
        if !matches!(&refused, Err(FolderError::Limit { .. })) {
            return Err(format!(
                "a watch past the machine-wide ceiling answered {refused:?}"
            ));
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
        let listed = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?;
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
        let names = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folders(&duo.right.fingerprint())
                .await
        })
        .await?;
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
        let read = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &folder_name(), &name, 0, 5)
                .await
        })
        .await?;
        if !matches!(read, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused read answered {read:?}"));
        }
        duo.right_folder.accept();

        let pushed_name = path("pushed.txt")?;
        duo.right_folder.refuse(left, FolderRequest::Write);
        let write = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    pushed_name,
                    BytesSource::new(b"bytes".to_vec()),
                    5,
                    digest_of(b"bytes"),
                )
                .await
        })
        .await?;
        if !matches!(write, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused write answered {write:?}"));
        }
        duo.right_folder.accept();

        duo.right_folder.refuse(left, FolderRequest::Replace);
        let replace = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .replace_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    name.clone(),
                    BytesSource::new(b"new".to_vec()),
                    3,
                    digest_of(b"new"),
                )
                .await
        })
        .await?;
        if !matches!(replace, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused replace answered {replace:?}"));
        }
        duo.right_folder.accept();

        duo.right_folder.refuse(left, FolderRequest::Delete);
        let delete = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &name)
                .await
        })
        .await?;
        if !matches!(delete, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused delete answered {delete:?}"));
        }
        duo.right_folder.accept();

        let renamed = path("b.txt")?;
        duo.right_folder.refuse(left, FolderRequest::Rename);
        let rename = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(&duo.right.fingerprint(), &folder_name(), &name, &renamed)
                .await
        })
        .await?;
        if !matches!(rename, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused rename answered {rename:?}"));
        }
        duo.right_folder.accept();

        duo.right_folder.refuse(left, FolderRequest::Watch);
        let watch = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .watch_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?;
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
        let read = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &folder_name(), &name, 0, 5)
                .await
        })
        .await?;
        if !matches!(read, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused read answered {read:?}"));
        }
        duo.right_folder.refuse_operations(false, true, false);
        let refused_write = path("refused-write.txt")?;
        let write = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    refused_write,
                    BytesSource::new(b"bytes".to_vec()),
                    5,
                    digest_of(b"bytes"),
                )
                .await
        })
        .await?;
        if !matches!(write, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused write answered {write:?}"));
        }
        duo.right_folder.refuse_operations(false, false, true);
        let delete = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &name)
                .await
        })
        .await?;
        if !matches!(delete, Err(FolderError::RefusedByProduct)) {
            return Err(format!("an operation-refused delete answered {delete:?}"));
        }
        let refused_rename = path("refused-rename.txt")?;
        let rename = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &refused_rename,
                )
                .await
        })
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
        let fetched = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?;
        if !matches!(fetched, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refused fetch source answered {fetched:?}"));
        }
        duo.right_folder.accept();

        duo.left_sink.refuse();
        let local = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &name,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
        .await?;
        if !matches!(local, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refusing fetch sink answered {local:?}"));
        }
        let left_acts: Vec<Act> = duo
            .left_runner
            .machine
            .audit()
            .entries()
            .map(|entries| entries.into_iter().map(|entry| entry.act).collect())
            .map_err(|error| error.to_string())?;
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
        let write = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    source_refused,
                    Arc::new(RefusingSource),
                    5,
                    digest_of(b"bytes"),
                )
                .await
        })
        .await?;
        if !matches!(write, Err(FolderError::RefusedByProduct)) {
            return Err(format!("a refusing write source answered {write:?}"));
        }
        let left_acts: Vec<Act> = duo
            .left_runner
            .machine
            .audit()
            .entries()
            .map(|entries| entries.into_iter().map(|entry| entry.act).collect())
            .map_err(|error| error.to_string())?;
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
        let mid_fetch = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    &big,
                    &landing(),
                    OnStale::Refuse,
                )
                .await
        })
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
        let panicked_listing = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folder(&duo.right.fingerprint(), &folder_name())
                .await
        })
        .await?;
        if !matches!(panicked_listing, Err(FolderError::RefusedByProduct)) {
            return Err(format!(
                "a panicking folder refusal answered {panicked_listing:?}"
            ));
        }
        duo.right_folder.panic_refuses(false);

        gate.panic_refuses(true);
        let panicked_names = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .list_folders(&duo.right.fingerprint())
                .await
        })
        .await?;
        if !matches!(panicked_names, Err(FolderError::RefusedByProduct)) {
            return Err(format!(
                "a panicking listings refusal answered {panicked_names:?}"
            ));
        }
        gate.panic_refuses(false);

        duo.right_streams.panic_refuses(true);
        let panicked_stream = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?;
        if !matches!(panicked_stream, Err(StreamError::RefusedByProduct)) {
            return Err(format!(
                "a panicking stream refusal answered {panicked_stream:?}"
            ));
        }
        duo.right_streams.panic_refuses(false);

        duo.right_streams.refuse(left);
        let stream = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?;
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
        let opened = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .stream(&duo.right.fingerprint(), Capability::TAKE_FILES)
                .await
        })
        .await?;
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
        let write = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .write_file(
                    &duo.right.fingerprint(),
                    &folder_name(),
                    pushed,
                    BytesSource::new(b"bytes".to_vec()),
                    5,
                    digest_of(b"bytes"),
                )
                .await
        })
        .await?;
        if !matches!(write, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking write answered {write:?}"));
        }

        duo.right_folder.panic_operations(true, false, false);
        let read = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .read_file(&duo.right.fingerprint(), &folder_name(), &name, 0, 5)
                .await
        })
        .await?;
        if !matches!(read, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking read answered {read:?}"));
        }

        duo.right_folder.panic_operations(false, false, true);
        let delete = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &name)
                .await
        })
        .await?;
        if !matches!(delete, Err(FolderError::StoreFailed)) {
            return Err(format!("a panicking delete answered {delete:?}"));
        }
        let rename = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(&duo.right.fingerprint(), &folder_name(), &name, &target)
                .await
        })
        .await?;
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
        let delete = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .delete_file(&duo.right.fingerprint(), &folder_name(), &name)
                .await
        })
        .await?;
        if !matches!(delete, Err(FolderError::StoreFailed)) {
            return Err(format!("a failing delete answered {delete:?}"));
        }
        let rename = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .rename_file(&duo.right.fingerprint(), &folder_name(), &name, &target)
                .await
        })
        .await?;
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
