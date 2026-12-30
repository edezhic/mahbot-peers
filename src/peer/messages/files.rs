//! The sender's attachment files and the receiver's attachments folder: partial files, their
//! digest state, whole-file verification, recorded-copy reuse and collision-free publishing.
//!
//! Hidden attachment names are derived from the peer, the message identifier and the attachment
//! index, assuming one machine process per attachments directory: two processes working the same
//! directory concurrently could collide on them and are not supported.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{Context, SHA256};

use crate::durable::{FileIdentity, open_no_follow, ordinary_metadata};
use crate::hex;
use crate::identity::Fingerprint;
use crate::identity::access::create_private_file;
use crate::peer::file::{Digest, FILE_CHUNK, MAX_FILE_BYTES};
use crate::peer::messages::EnvelopeId;
use crate::peer::messages::document::Attachment;
use crate::private::{PrivateFileError, open_private, repair_private};

/// The durable state file a resumed partial carries: magic, version byte and the digest the
/// partial's completed bytes must have.
const STATE_MAGIC: &[u8] = b"mahbot-attachment-state";
const STATE_VERSION: u8 = 1;
const STATE_BYTES: usize = STATE_MAGIC.len() + 1 + 32;

const PUBLISHED_MAGIC: &str = "mahbot-attachment-published";
const PUBLISHED_VERSION: u8 = 1;
/// The identity field of a marker written on a filesystem that cannot name its files.
const NO_IDENTITY: &str = "-";

const PART_PREFIX: &str = ".mahbot-attachment-";
const PART_SUFFIX: &str = ".partial";
const STATE_SUFFIX: &str = ".state";
const COPY_SUFFIX: &str = ".copy";
/// Records the original name, the chosen destination, the copy's file identity and the digest it
/// was verified against; a retry also requires the plan's size to match, so it reuses only that
/// exact copy instead of adopting another file.
const PUBLISHED_SUFFIX: &str = ".published";
const MAX_MARKER_BYTES: usize = 1024;

const MAX_NAME_BYTES: usize = 255;
const MAX_SUFFIX_ATTEMPTS: u32 = 10_000;

/// One sender file validated at delivery time: its path and size as the document recorded them.
pub(crate) struct SenderFile {
    pub(crate) path: PathBuf,
    pub(crate) size: u64,
}

/// Validate every attachment the product named at send time against the sender's disk as it is
/// now: each must be an ordinary file of the recorded size and the total at most one gibibyte.
/// Answers the index of the first file that fails.
pub(crate) fn validate_sender(attachments: &[Attachment]) -> Result<Vec<SenderFile>, usize> {
    let mut total = 0u64;
    let mut files = Vec::with_capacity(attachments.len());
    for (index, attachment) in attachments.iter().enumerate() {
        let path = Path::new(&attachment.path);
        if !path.is_absolute() {
            return Err(index);
        }
        let handle = open_no_follow(path).map_err(|_| index)?;
        let metadata = ordinary_metadata(&handle).ok_or(index)?;
        let size = metadata.len();
        if size != attachment.size {
            return Err(index);
        }
        let next = total.checked_add(size).ok_or(index)?;
        if next > MAX_FILE_BYTES {
            return Err(index);
        }
        total = next;
        files.push(SenderFile {
            path: path.to_owned(),
            size,
        });
    }
    Ok(files)
}

/// Hash one validated sender file now, after the receiver asked for its attachments.
pub(crate) fn digest_file(file: &SenderFile) -> io::Result<Digest> {
    let mut handle = open_no_follow(&file.path)?;
    let metadata = ordinary_metadata(&handle)
        .ok_or_else(|| io::Error::other("the attachment changed before it was sent"))?;
    if metadata.len() != file.size {
        return Err(io::Error::other(
            "the attachment changed before it was sent",
        ));
    }
    hash_sized(&mut handle, file.size)
}

/// The hidden files one attachment attempt uses in the attachments folder.
pub struct AttachmentPlace {
    pub partial: PathBuf,
    pub state: PathBuf,
    pub copy: PathBuf,
    pub published: PathBuf,
}

/// One attachment being received, describing its hidden files and the offset a previous attempt
/// left off; the file itself is opened only while bytes move, so many attachments hold no
/// descriptors between chunks.
pub(crate) struct Partial {
    place: AttachmentPlace,
    pub(crate) offset: u64,
    pub(crate) size: u64,
    digest: Digest,
}

/// One file published into the attachments folder for one message: its path and name, its size and
/// digest, whether this attempt created it or reused an earlier attempt's copy, and the file
/// identity it was written under. Removal checks the recorded identity and size when one is known,
/// or the recorded bytes otherwise.
pub(crate) struct Published {
    pub(crate) path: PathBuf,
    pub(crate) name: String,
    file: Option<FileIdentity>,
    pub(crate) size: u64,
    pub(crate) digest: Digest,
    created: bool,
}

impl Published {
    pub(crate) fn remove(&self) -> io::Result<()> {
        remove_owned(&self.path, self.file, self.size, &self.digest)
    }

    pub(crate) fn remove_created(&self) -> io::Result<()> {
        if self.created { self.remove() } else { Ok(()) }
    }
}

/// Remove `path` when it is still the file created with `file` identity and the recorded size, or
/// holds the recorded bytes when no identity is known.
fn remove_owned(
    path: &Path,
    file: Option<FileIdentity>,
    size: u64,
    digest: &Digest,
) -> io::Result<()> {
    if matches_file(path, file, digest, size, false) {
        remove_path(path)
    } else {
        Ok(())
    }
}

/// What copying a partial to one candidate name did.
enum Copied {
    Published(Option<FileIdentity>),
    NameTaken,
}

/// Open one attachment-side file through the private-file rule: an existing private file is
/// emptied when `truncate` asks, and a missing one is created private from its first instant.
fn open_private_file(path: &Path, truncate: bool) -> io::Result<File> {
    match repair_private(path) {
        Ok(Some(mut file)) => {
            if truncate {
                file.set_len(0)?;
                file.seek(SeekFrom::Start(0))?;
            }
            Ok(file)
        }
        Ok(None) => create_private_file(path),
        Err(PrivateFileError::Io(source)) => Err(source),
        Err(PrivateFileError::Insecure(reason)) => Err(io::Error::other(reason.to_string())),
    }
}

/// The four hidden files one attachment attempt uses in `dir`.
pub(crate) fn attachment_place(
    dir: &Path,
    peer: &Fingerprint,
    id: EnvelopeId,
    index: usize,
) -> AttachmentPlace {
    let key = partial_key(peer, id, index);
    AttachmentPlace {
        partial: dir.join(format!("{PART_PREFIX}{key}{PART_SUFFIX}")),
        state: dir.join(format!("{PART_PREFIX}{key}{STATE_SUFFIX}")),
        copy: dir.join(format!("{PART_PREFIX}{key}{COPY_SUFFIX}")),
        published: dir.join(format!("{PART_PREFIX}{key}{PUBLISHED_SUFFIX}")),
    }
}

/// Open the partial for one attachment, resuming when the state file names the same digest and
/// the partial is not longer than the file; otherwise start over at zero.
pub(crate) fn open_partial(
    dir: &Path,
    peer: &Fingerprint,
    id: EnvelopeId,
    index: usize,
    digest: Digest,
    size: u64,
) -> io::Result<Partial> {
    let place = attachment_place(dir, peer, id, index);
    let resume = match read_state(&place.state) {
        Some(saved) if saved == digest => open_no_follow(&place.partial)
            .ok()
            .and_then(|handle| ordinary_metadata(&handle))
            .map(|metadata| metadata.len())
            .filter(|length| *length <= size),
        _ => None,
    };
    let offset = if let Some(offset) = resume {
        drop(open_private_file(&place.partial, false)?);
        offset
    } else {
        // The partial is reset; any recorded destination is left for the reuse check to verify by
        // identity, size and digest, because a crash after the product took the message may leave
        // the product owning it. The partial is truncated before its state is written, so a crash
        // between the two leaves no matching state over stale bytes.
        remove_path(&place.state)?;
        let partial = open_private_file(&place.partial, true)?;
        partial.sync_all()?;
        drop(partial);
        write_state(&place.state, &digest)?;
        0
    };
    Ok(Partial {
        place,
        offset,
        size,
        digest,
    })
}

impl Partial {
    /// Open the partial at its current offset for the next received chunk.
    pub(crate) fn open_for_write(&self) -> io::Result<File> {
        let mut file = open_private_file(&self.place.partial, false)?;
        file.seek(SeekFrom::Start(self.offset))?;
        Ok(file)
    }

    pub(crate) fn write(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)?;
        self.offset += u64::try_from(bytes.len()).expect("a chunk fits a u64");
        Ok(())
    }

    /// Whether the whole partial has the expected length and digest.
    pub(crate) fn verify(&self) -> bool {
        matches_file(&self.place.partial, None, &self.digest, self.size, true)
    }

    /// The copy an earlier attempt of this attachment published, when its marker names the same
    /// original and digest, the destination is still that exact file of the recorded size and
    /// identity (when the marker names one), and its bytes still hash to the expected digest.
    pub(crate) fn reuse(&self, dir: &Path, original: &str) -> Option<Published> {
        let record = read_published(&self.place.published)?;
        if record.original != original {
            return None;
        }
        let path = dir.join(&record.name);
        if record.digest != self.digest
            || !matches_file(&path, record.file, &self.digest, self.size, true)
        {
            return None;
        }
        Some(Published {
            path,
            name: record.name,
            file: record.file,
            size: self.size,
            digest: self.digest,
            created: false,
        })
    }

    /// Publish the partial into `dir` under its original name or the first free suffixed name.
    /// Every publish copies the partial into a private temporary beside the destination, re-checks
    /// the copy's length and digest, and then publishes that copy without replacing an existing
    /// name (by a no-replace rename where the filesystem supports one, or a hard link and unlink of
    /// the copy), so a published file is never a link to the partial. An existing file is never
    /// adopted: an earlier attempt's copy is reused only through [`Partial::reuse`], before this
    /// call. Names the crate reserves for its own unfinished files are renamed past the reserved
    /// prefix.
    pub(crate) fn publish(&self, dir: &Path, original: &str) -> io::Result<Published> {
        remove_path(&self.place.published)?;
        // A reserved-looking name is moved past the prefix, so neither the base nor any candidate
        // derived from it can carry the reserved prefix.
        let base = if internal_name(original) {
            reserved_base(original)
        } else {
            original.to_owned()
        };
        for attempt in 0..MAX_SUFFIX_ATTEMPTS {
            let name = candidate(&base, attempt);
            let path = dir.join(&name);
            if fs::symlink_metadata(&path).is_ok() {
                continue;
            }
            match self.copy_publish(&path, original, &name) {
                Ok(Copied::Published(file)) => {
                    if let Err(error) = crate::durable::sync_parent(&path) {
                        let _ = remove_owned(&path, file, self.size, &self.digest);
                        let _ = remove_path(&self.place.published);
                        return Err(error);
                    }
                    return Ok(Published {
                        path,
                        name,
                        file,
                        size: self.size,
                        digest: self.digest,
                        created: true,
                    });
                }
                Ok(Copied::NameTaken) => {}
                Err(error) => {
                    let _ = remove_path(&self.place.published);
                    return Err(error);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free attachment name",
        ))
    }

    /// Copy the partial into a private temporary beside the destination, check the copy's length
    /// and digest, and publish it without replacing an existing name; the copy's identity and
    /// digest are recorded first so a crash before the publish lets the next attempt recognise the
    /// copy it made. Answers `NameTaken` when another file took the name meanwhile.
    fn copy_publish(&self, path: &Path, original: &str, name: &str) -> io::Result<Copied> {
        let mut source = match repair_private(&self.place.partial) {
            Ok(Some(file)) => file,
            Ok(None) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "the attachment partial is missing",
                ));
            }
            Err(PrivateFileError::Io(source)) => return Err(source),
            Err(PrivateFileError::Insecure(reason)) => {
                return Err(io::Error::other(reason.to_string()));
            }
        };
        let file = open_private_file(&self.place.copy, true)?;
        let mut temp = tempfile::NamedTempFile::from_parts(
            file,
            tempfile::TempPath::try_from_path(self.place.copy.clone())?,
        );
        let copied = io::copy(&mut source, temp.as_file_mut())?;
        temp.as_file_mut().seek(SeekFrom::Start(0))?;
        if copied != self.size || hash_sized(temp.as_file_mut(), self.size)? != self.digest {
            return Err(io::Error::other(
                "the attachment partial changed before it was published",
            ));
        }
        temp.as_file().sync_all()?;
        let identity = FileIdentity::of(temp.as_file());
        if let Err(error) = write_private_bytes(
            &self.place.published,
            published_record(original, name, identity, &self.digest).as_bytes(),
        ) {
            let _ = remove_path(&self.place.published);
            return Err(error);
        }
        match temp.persist_noclobber(path) {
            Ok(_) => Ok(Copied::Published(identity)),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                let _ = remove_path(&self.place.published);
                Ok(Copied::NameTaken)
            }
            Err(error) => {
                let _ = remove_path(&self.place.published);
                Err(error.error)
            }
        }
    }

    /// Remove the partial and its state, copy and publish-marker files, ignoring what is gone.
    pub(crate) fn remove(&self) -> io::Result<()> {
        remove_place(&self.place)
    }
}

/// Remove every hidden file of one attachment attempt, ignoring what is gone.
pub(crate) fn remove_place(place: &AttachmentPlace) -> io::Result<()> {
    remove_files(&[&place.partial, &place.state, &place.copy, &place.published])
}

fn remove_files(paths: &[&Path]) -> io::Result<()> {
    let mut first = None;
    for path in paths {
        if let Err(error) = remove_path(path)
            && first.is_none()
        {
            first = Some(error);
        }
    }
    first.map_or(Ok(()), Err)
}

/// Remove one file and flush its directory entry; a file already gone is not an error.
fn remove_path(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => crate::durable::sync_parent(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn path_text(path: &Path) -> Option<String> {
    path.to_str().map(str::to_owned)
}

fn partial_key(peer: &Fingerprint, id: EnvelopeId, index: usize) -> String {
    let mut context = Context::new(&SHA256);
    context.update(b"mahbot-attachment-partial");
    context.update(peer.as_bytes());
    context.update(id.as_bytes());
    context.update(&u32::try_from(index).unwrap_or(u32::MAX).to_be_bytes());
    hex::encode(context.finish().as_ref())
}

/// Whether `name` is one of the files the crate keeps in the attachments folder for an unfinished
/// attachment: the reserved prefix, a 64-hex key and a non-empty suffix. The prefix and the hex
/// key are compared ignoring ASCII case so a case-insensitive folder cannot alias one.
pub(crate) fn internal_name(name: &str) -> bool {
    let Some(prefix) = name.as_bytes().get(..PART_PREFIX.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(PART_PREFIX.as_bytes()) {
        return false;
    }
    let Some(rest) = name.get(PART_PREFIX.len()..) else {
        return false;
    };
    let Some((key, suffix)) = rest.split_once('.') else {
        return false;
    };
    !suffix.is_empty() && key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn read_state(path: &Path) -> Option<Digest> {
    let mut file = open_private(path).ok().flatten()?;
    if file.metadata().ok()?.len() != STATE_BYTES as u64 {
        return None;
    }
    let mut bytes = [0u8; STATE_BYTES];
    file.read_exact(&mut bytes).ok()?;
    if !bytes.starts_with(STATE_MAGIC) || bytes[STATE_MAGIC.len()] != STATE_VERSION {
        return None;
    }
    Digest::from_slice(&bytes[STATE_MAGIC.len() + 1..])
}

pub(crate) fn write_state(path: &Path, digest: &Digest) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(STATE_BYTES);
    bytes.extend_from_slice(STATE_MAGIC);
    bytes.push(STATE_VERSION);
    bytes.extend_from_slice(digest.as_bytes());
    write_private_bytes(path, &bytes)
}

/// Write one small private file and flush its directory entry.
pub(crate) fn write_private_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_private_file(path, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    crate::durable::sync_parent(path)
}

/// The publish's record: the format's magic and version, the document's original name, the
/// destination it chose, the copy's file identity (or `-` when the platform names none) and the
/// digest it was verified against.
pub(crate) fn published_record(
    original: &str,
    name: &str,
    identity: Option<FileIdentity>,
    digest: &Digest,
) -> String {
    let identity = identity.map_or_else(|| NO_IDENTITY.to_owned(), |file| file.encode());
    format!(
        "{PUBLISHED_MAGIC}\n{PUBLISHED_VERSION}\n{original}\n{name}\n{identity}\n{}",
        crate::hex::encode(digest.as_bytes())
    )
}

struct PublishedRecord {
    original: String,
    name: String,
    file: Option<FileIdentity>,
    digest: Digest,
}

/// The recorded publish, when its marker is a private ordinary file of bounded size, carries this
/// format's magic and version, and its names are bare with the destination not one of the crate's
/// own names.
fn read_published(path: &Path) -> Option<PublishedRecord> {
    let file = repair_private(path).ok().flatten()?;
    let mut bytes = Vec::new();
    file.take(MAX_MARKER_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_MARKER_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let mut parts = text.split('\n');
    if parts.next()? != PUBLISHED_MAGIC || parts.next()? != PUBLISHED_VERSION.to_string() {
        return None;
    }
    let original = parts.next()?;
    let name = parts.next()?;
    let identity = parts.next()?;
    let digest = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !super::document::bare_name(original)
        || !super::document::bare_name(name)
        || internal_name(name)
    {
        return None;
    }
    let file = if identity == NO_IDENTITY {
        None
    } else {
        Some(FileIdentity::decode(identity)?)
    };
    let digest = Digest::from_slice(&crate::hex::decode(digest)?)?;
    Some(PublishedRecord {
        original: original.to_owned(),
        name: name.to_owned(),
        file,
        digest,
    })
}

/// Whether `path` is the ordinary file `expected` (when named) holding `size` bytes; its content
/// must also hash to `digest` when `require_digest` asks or no identity is named. Checked on one
/// no-follow handle.
fn matches_file(
    path: &Path,
    expected: Option<FileIdentity>,
    digest: &Digest,
    size: u64,
    require_digest: bool,
) -> bool {
    let Ok(mut file) = open_no_follow(path) else {
        return false;
    };
    let Some(metadata) = ordinary_metadata(&file) else {
        return false;
    };
    if metadata.len() != size {
        return false;
    }
    if let Some(expected) = expected
        && FileIdentity::of(&file) != Some(expected)
    {
        return false;
    }
    if require_digest || expected.is_none() {
        hash_sized(&mut file, size).is_ok_and(|found| found == *digest)
    } else {
        true
    }
}

/// A reserved-looking sender name moved past the reserved prefix, fitted to one component.
fn reserved_base(original: &str) -> String {
    let mut base = truncate(&format!("_{original}"), MAX_NAME_BYTES);
    while base.ends_with('.') || base.ends_with(' ') {
        base.pop();
    }
    base
}

/// Hash exactly `size` bytes from `file`'s current position, refusing a file that ends early or
/// grew past them, so a file changing while it is read cannot make hashing unbounded or fold bytes
/// outside the recorded size into the digest.
fn hash_sized(file: &mut File, size: u64) -> io::Result<Digest> {
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0u8; FILE_CHUNK];
    let mut remaining = size;
    while remaining > 0 {
        let room = usize::try_from(remaining)
            .unwrap_or(FILE_CHUNK)
            .min(FILE_CHUNK);
        let count = file.read(&mut buffer[..room])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the file ended before its recorded size",
            ));
        }
        context.update(&buffer[..count]);
        remaining -= u64::try_from(count).expect("a chunk fits a u64");
    }
    if file.read(&mut buffer[..1])? != 0 {
        return Err(io::Error::other("the file grew past its recorded size"));
    }
    Digest::from_slice(context.finish().as_ref())
        .ok_or_else(|| io::Error::other("a SHA-256 digest is 32 bytes"))
}

/// The original name first, then the same stem with `-1`, `-2`, ... before its extension. The
/// result never ends in a dot or a space and never carries the reserved prefix.
fn candidate(original: &str, attempt: u32) -> String {
    if attempt == 0 {
        return original.to_owned();
    }
    let (stem, extension) = match original.rfind('.') {
        Some(dot) if dot > 0 => (&original[..dot], &original[dot..]),
        _ => (original, ""),
    };
    let suffix = format!("-{attempt}");
    let extension = truncate(extension, MAX_NAME_BYTES.saturating_sub(suffix.len() + 1));
    let room = MAX_NAME_BYTES.saturating_sub(extension.len() + suffix.len());
    let mut stem = truncate(stem, room);
    while stem.ends_with('.') || stem.ends_with(' ') {
        stem.pop();
    }
    if stem.is_empty() {
        stem = truncate("attachment", room);
    }
    let mut name = format!("{stem}{suffix}{extension}");
    while name.ends_with('.') || name.ends_with(' ') {
        name.pop();
    }
    name
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}
