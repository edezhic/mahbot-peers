//! Folder, fetch, watch and byte-stream cases through the seam.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mahbot_peers::internals::net::MAX_STREAM_BYTES;
use mahbot_peers::peer::{
    Act, Capability, ChangeKind, Folder, FolderChange, FolderError, FolderPath, FolderPathError,
    FolderSink, MAX_FILE_READ_BYTES, MAX_TRANSFER_BYTES, OnStale, Pair, PersonName, Step,
    StreamError, StreamHandler, TransferOutcome,
};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::folders::{BytesSource, MemoryFolder, MemorySink, digest_of, generated};
use crate::machine::Machine;
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT};
use crate::runner::{Runner, Supplies};
use crate::sim::{Sim, within};
use crate::streams::Accepted;

use super::peer::Shown;

const BUDGET: Duration = Duration::from_secs(120);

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
        let scaffold = pairing::scaffold()?;
        let left_folder = MemoryFolder::new();
        let right_folder = MemoryFolder::new();
        let left_sink = MemorySink::new();
        let right_sink = MemorySink::new();
        let left_streams = Arc::new(Accepted::new());
        let right_streams = Arc::new(Accepted::new());
        let left_supplies = Supplies {
            folder: Some(Arc::clone(&left_folder) as Arc<dyn Folder>),
            fetch_sink: left_sink_supplied.then(|| Arc::clone(&left_sink) as Arc<dyn FolderSink>),
            streams: Some(Arc::clone(&left_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            folder: expose_folder.then(|| Arc::clone(&right_folder) as Arc<dyn Folder>),
            fetch_sink: Some(Arc::clone(&right_sink) as Arc<dyn FolderSink>),
            streams: serve_streams.then(|| Arc::clone(&right_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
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
                .list_folder(&duo.right.fingerprint())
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
                .read_file(&duo.right.fingerprint(), &name, 1, 2)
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
                .read_file(&duo.right.fingerprint(), &name, 0, 64)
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
                .read_file(&duo.right.fingerprint(), &absent, 0, 64)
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
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FolderListed { .. }))
        {
            return Err("the listing left no audit row".to_owned());
        }
        if !acts.iter().any(|act| matches!(act, Act::FileRead { .. })) {
            return Err("the read left no audit row".to_owned());
        }
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FileWritten { .. }))
        {
            return Err("the write left no audit row".to_owned());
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
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FileReplaced { .. }))
        {
            return Err("the replacement left no audit row".to_owned());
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
                .delete_file(&duo.right.fingerprint(), &gone)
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
                .delete_file(&duo.right.fingerprint(), &gone)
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
                .rename_file(&duo.right.fingerprint(), &from, &to)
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
                .rename_file(&duo.right.fingerprint(), &to, &taken)
                .await
        })
        .await?;
        if !matches!(conflict, Err(FolderError::Conflict)) {
            return Err(format!("a rename over a file answered {conflict:?}"));
        }
        let acts = duo.acts()?;
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FileDeleted { .. }))
        {
            return Err("the delete left no audit row".to_owned());
        }
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FileRenamed { .. }))
        {
            return Err("the rename left no audit row".to_owned());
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
                .list_folder(&duo.right.fingerprint())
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
                .fetch(&duo.right.fingerprint(), &name, OnStale::Refuse)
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
                .watch_folder(&duo.right.fingerprint())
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
                .list_folder(&duo.right.fingerprint())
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
                .delete_file(&duo.right.fingerprint(), &name)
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
                .read_file(&duo.right.fingerprint(), &name, 0, MAX_FILE_READ_BYTES + 1)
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
                .fetch(&duo.right.fingerprint(), &name, OnStale::Refuse)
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
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FileFetched { .. }))
        {
            return Err("the fetch left no audit row".to_owned());
        }
        duo.right_folder.put("empty.bin", b"")?;
        let empty_name = path("empty.bin")?;
        let empty = within(&duo.sim, BUDGET, async {
            duo.left_runner
                .machine
                .fetch(&duo.right.fingerprint(), &empty_name, OnStale::Refuse)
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
                .fetch(&duo.right.fingerprint(), &name, OnStale::Refuse)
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
                .fetch(&duo.right.fingerprint(), &name, OnStale::Restart)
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
                .fetch(&duo.right.fingerprint(), &name, OnStale::Refuse)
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
                .watch_folder(&duo.right.fingerprint())
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        let name = path("a.txt")?;
        duo.right_runner.machine.folder_changed(FolderChange {
            name: name.clone(),
            kind: ChangeKind::Changed,
        });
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
                .watch_folder(&duo.right.fingerprint())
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
        if !acts
            .iter()
            .any(|act| matches!(act, Act::FolderWatched { .. }))
        {
            return Err("the watch left no audit row".to_owned());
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
                .fetch(&duo.right.fingerprint(), &name, OnStale::Refuse)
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
                .watch_folder(&duo.right.fingerprint())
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
