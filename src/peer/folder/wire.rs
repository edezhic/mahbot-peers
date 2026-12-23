//! Request `mahbot-peer-folder-request`, answer `mahbot-peer-folder-answer`, event
//! `mahbot-peer-folder-event`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]` fields.
//! Request tags `0x01` op, `0x02` name, `0x03` to, `0x04` offset, `0x05` length, `0x06` digest,
//! `0x07` want, `0x08` folder; ops are a closed set from `1` list to `10` list-folders.
//! Answer tags `0x01` status, `0x02` step, `0x03` retry seconds, `0x04` one listing entry
//! (`0x01` name, `0x02` size, `0x03` digest), `0x05` raw bytes, `0x06` eof, `0x07` offset,
//! `0x08` length, `0x09` digest, `0x0a` one folder name; statuses are a closed set from `1`
//! allowed to `20` refused-by-product.
//! Event tags `0x01` kind (`1` change, `2` end), `0x02` name, `0x03` change (`1` changed,
//! `2` removed, `3` renamed), `0x04` to, `0x05` reason, `0x06` moment in whole seconds.
//! A tag, op, status or reason this build does not write is refused, never guessed.
//! A read's bytes and a listing's entries repeat their field: one `[tag][len u16]` field cannot
//! hold a read's bound, so the reader joins repeated byte fields and repeated entry fields.

use std::time::Duration;

use crate::peer::FORM;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::record::Timestamp;
use crate::peer::refusal::Step;
use crate::peer::tlv;
use crate::peer::transfer::Digest;

use super::{
    ChangeKind, FOLDER_THROTTLE_CAP, FolderChange, FolderEntry, FolderName, FolderPath,
    MAX_FILE_READ_BYTES, MAX_FOLDER_ENTRIES, MAX_FOLDER_LISTING_BYTES, MAX_FOLDERS,
};

/// What the inbox tells a folder request from a message, an action, a listing, a transfer, a view
/// or a byte stream.
pub(crate) const REQUEST_MAGIC: &[u8] = b"mahbot-peer-folder-request";

pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-folder-answer";

pub(super) const EVENT_MAGIC: &[u8] = b"mahbot-peer-folder-event";

// A request's magic must fit whole in the `stream::PREFIX_BYTES` prefix the inbox reads.
const _: () = assert!(REQUEST_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);

pub(super) const REQUEST_HEADER_BYTES: usize = REQUEST_MAGIC.len() + 1 + 4;

pub(super) const EVENT_HEADER_BYTES: usize = EVENT_MAGIC.len() + 1 + 4;

/// The most bytes one request frame may have: two bounded paths and every small field.
pub(super) const REQUEST_CAP: usize = 4096;

/// The most bytes a small answer frame may have.
pub(super) const ANSWER_CAP: usize = 256;

/// The most bytes a read answer may have: the read's bound plus framing.
pub(super) const READ_ANSWER_CAP: usize = MAX_FILE_READ_BYTES + 1024;

/// The most bytes a listing answer may have: the listing's bound plus framing.
pub(super) const LISTING_ANSWER_CAP: usize = MAX_FOLDER_LISTING_BYTES + 1024;

/// The most bytes a folder-names answer may have: every name at its bound plus framing.
pub(super) const FOLDERS_ANSWER_CAP: usize = ANSWER_MAGIC.len()
    + 1
    + 4
    + MAX_FOLDERS * (tlv::HEADER_BYTES + super::MAX_FOLDER_NAME_BYTES)
    + tlv::HEADER_BYTES
    + 1;

/// The most bytes one event frame may have: a rename names two paths at their bound.
pub(super) const EVENT_CAP: usize = 4096;

// A field's length is a `u16`, and a path travels as one field.
const _: () = assert!(super::MAX_FOLDER_PATH_BYTES <= u16::MAX as usize);
// A request holds every field at its largest: a folder name, two paths, three eight-byte numbers,
// a digest, an op and a want.
const _: () = assert!(
    REQUEST_HEADER_BYTES
        + 8 * tlv::HEADER_BYTES
        + 1
        + super::MAX_FOLDER_NAME_BYTES
        + 2 * super::MAX_FOLDER_PATH_BYTES
        + 8
        + 8
        + 32
        + 4
        <= REQUEST_CAP
);
// A rename event holds two paths at their largest and every small field.
const _: () = assert!(
    EVENT_HEADER_BYTES + 6 * tlv::HEADER_BYTES + 2 + 2 * super::MAX_FOLDER_PATH_BYTES + 8
        <= EVENT_CAP
);

mod request_tag {
    pub const OP: u8 = 0x01;
    pub const NAME: u8 = 0x02;
    pub const TO: u8 = 0x03;
    pub const OFFSET: u8 = 0x04;
    pub const LENGTH: u8 = 0x05;
    pub const DIGEST: u8 = 0x06;
    pub const WANT: u8 = 0x07;
    pub const FOLDER: u8 = 0x08;
}

mod entry_tag {
    pub const NAME: u8 = 0x01;
    pub const SIZE: u8 = 0x02;
    pub const DIGEST: u8 = 0x03;
}

mod op {
    pub const LIST: u8 = 1;
    pub const READ: u8 = 2;
    pub const WRITE: u8 = 3;
    pub const REPLACE: u8 = 4;
    pub const DELETE: u8 = 5;
    pub const RENAME: u8 = 6;
    pub const FETCH: u8 = 7;
    pub const WATCH: u8 = 8;
    pub const FETCH_START: u8 = 9;
    pub const LIST_FOLDERS: u8 = 10;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const STEP: u8 = 0x02;
    pub const RETRY_AFTER: u8 = 0x03;
    pub const ENTRIES: u8 = 0x04;
    pub const BYTES: u8 = 0x05;
    pub const EOF: u8 = 0x06;
    pub const OFFSET: u8 = 0x07;
    pub const LENGTH: u8 = 0x08;
    pub const DIGEST: u8 = 0x09;
    pub const FOLDERS: u8 = 0x0a;
}

/// Closed set: a status this build does not write is refused, never guessed.
mod status {
    pub const ALLOWED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const LISTING: u8 = 3;
    pub const READ: u8 = 4;
    pub const RESUME: u8 = 5;
    pub const COMPLETE: u8 = 6;
    pub const CONFLICT: u8 = 7;
    pub const MISSING: u8 = 8;
    pub const DIGEST_MISMATCH: u8 = 9;
    pub const STORE_FAILED: u8 = 10;
    pub const TOO_LARGE: u8 = 11;
    pub const MALFORMED: u8 = 12;
    pub const SLOW_DOWN: u8 = 13;
    pub const FILE: u8 = 14;
    pub const LIMIT: u8 = 15;
    pub const UNAUTHORISED: u8 = 16;
    pub const TOO_MANY_ENTRIES: u8 = 17;
    pub const FOLDERS: u8 = 18;
    pub const UNKNOWN_FOLDER: u8 = 19;
    pub const PRODUCT_REFUSED: u8 = 20;
}

mod event_tag {
    pub const KIND: u8 = 0x01;
    pub const NAME: u8 = 0x02;
    pub const CHANGE: u8 = 0x03;
    pub const TO: u8 = 0x04;
    pub const REASON: u8 = 0x05;
    pub const AT: u8 = 0x06;
}

mod event_kind {
    pub const CHANGE: u8 = 1;
    pub const END: u8 = 2;
}

mod change {
    pub const CHANGED: u8 = 1;
    pub const REMOVED: u8 = 2;
    pub const RENAMED: u8 = 3;
}

/// Closed set: an end reason this build does not write is refused, never guessed.
mod reason {
    pub const RIGHT_WITHDRAWN: u8 = 1;
    pub const RIGHT_ENDED: u8 = 2;
    pub const REBOUND: u8 = 3;
    pub const PAIR_GONE: u8 = 4;
    pub const TOO_MANY: u8 = 5;
    pub const UNAUTHORISED: u8 = 6;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Request {
    List {
        folder: FolderName,
    },
    ListFolders,
    Read {
        folder: FolderName,
        name: FolderPath,
        offset: u64,
        want: u32,
    },
    Write {
        folder: FolderName,
        name: FolderPath,
        length: u64,
        digest: Digest,
        replace: bool,
    },
    Delete {
        folder: FolderName,
        name: FolderPath,
    },
    Rename {
        folder: FolderName,
        from: FolderPath,
        to: FolderPath,
    },
    Fetch {
        folder: FolderName,
        name: FolderPath,
    },
    Watch {
        folder: FolderName,
    },
    FetchStart {
        offset: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    Allowed,
    Refused { step: Step },
    RefusedByProduct,
    Read { bytes: Vec<u8>, eof: bool },
    Resume { have: u64 },
    Complete,
    Conflict,
    Missing,
    DigestMismatch,
    StoreFailed,
    TooLarge,
    TooManyEntries,
    UnknownFolder,
    Malformed,
    SlowDown { retry_after: Duration },
    File { length: u64, digest: Digest },
    Limit { retry_after: Option<Duration> },
    Unauthorised,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Reply {
    Answer(Answer),
    Listing(Vec<FolderEntry>),
    Folders(Vec<FolderName>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Change(FolderChange),
    End(EndReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EndReason {
    RightWithdrawn { at: Timestamp },
    RightEnded { at: Timestamp },
    Rebound,
    PairGone,
    TooMany,
    Unauthorised,
}

pub(super) fn encode_request(request: &Request) -> Vec<u8> {
    let mut body = Vec::new();
    match request {
        Request::List { folder } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::LIST]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
        }
        Request::ListFolders => tlv::put_short(&mut body, request_tag::OP, &[op::LIST_FOLDERS]),
        Request::Read {
            folder,
            name,
            offset,
            want,
        } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::READ]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
            tlv::put_short(&mut body, request_tag::NAME, name.as_bytes());
            tlv::put_short(&mut body, request_tag::OFFSET, &offset.to_be_bytes());
            tlv::put_short(&mut body, request_tag::WANT, &want.to_be_bytes());
        }
        Request::Write {
            folder,
            name,
            length,
            digest,
            replace,
        } => {
            let which = if *replace { op::REPLACE } else { op::WRITE };
            tlv::put_short(&mut body, request_tag::OP, &[which]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
            tlv::put_short(&mut body, request_tag::NAME, name.as_bytes());
            tlv::put_short(&mut body, request_tag::LENGTH, &length.to_be_bytes());
            tlv::put_short(&mut body, request_tag::DIGEST, digest.as_bytes());
        }
        Request::Delete { folder, name } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::DELETE]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
            tlv::put_short(&mut body, request_tag::NAME, name.as_bytes());
        }
        Request::Rename { folder, from, to } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::RENAME]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
            tlv::put_short(&mut body, request_tag::NAME, from.as_bytes());
            tlv::put_short(&mut body, request_tag::TO, to.as_bytes());
        }
        Request::Fetch { folder, name } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::FETCH]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
            tlv::put_short(&mut body, request_tag::NAME, name.as_bytes());
        }
        Request::Watch { folder } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::WATCH]);
            tlv::put_short(&mut body, request_tag::FOLDER, folder.as_bytes());
        }
        Request::FetchStart { offset } => {
            tlv::put_short(&mut body, request_tag::OP, &[op::FETCH_START]);
            tlv::put_short(&mut body, request_tag::OFFSET, &offset.to_be_bytes());
        }
    }
    frame(REQUEST_MAGIC, &body)
}

/// The whole request from its frame bytes, or `None` when the frame is not one this build reads.
/// A name goes through [`FolderPath::new`] first, so an ordinary path this build refuses is
/// malformed before it is used.
#[expect(
    clippy::too_many_lines,
    reason = "every op names exactly the tags it carries, and one table of those checks is \
              clearer than seven helpers"
)]
pub(super) fn decode_request(bytes: &[u8]) -> Option<Request> {
    let body = frame_body(bytes, REQUEST_MAGIC)?;
    let mut which = None;
    let mut folder = None;
    let mut name = None;
    let mut to = None;
    let mut offset = None;
    let mut length = None;
    let mut digest = None;
    let mut want = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        if !seen.first(tag) {
            return None;
        }
        match tag {
            request_tag::OP => which = Some(one_byte(body)?),
            request_tag::FOLDER => {
                folder = Some(FolderName::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            request_tag::NAME => {
                name = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            request_tag::TO => {
                to = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            request_tag::OFFSET => offset = Some(tlv::u64_of(tag, body).ok()?),
            request_tag::LENGTH => length = Some(tlv::u64_of(tag, body).ok()?),
            request_tag::DIGEST => digest = Some(Digest::from_slice(body)?),
            request_tag::WANT => {
                let bytes: [u8; 4] = body.try_into().ok()?;
                want = Some(u32::from_be_bytes(bytes));
            }
            _ => return None,
        }
    }
    let which = which?;
    match which {
        op::LIST => {
            if name.is_some()
                || to.is_some()
                || offset.is_some()
                || length.is_some()
                || digest.is_some()
                || want.is_some()
            {
                return None;
            }
            Some(Request::List { folder: folder? })
        }
        op::LIST_FOLDERS => {
            if folder.is_some()
                || name.is_some()
                || to.is_some()
                || offset.is_some()
                || length.is_some()
                || digest.is_some()
                || want.is_some()
            {
                return None;
            }
            Some(Request::ListFolders)
        }
        op::READ => {
            if to.is_some() || length.is_some() || digest.is_some() {
                return None;
            }
            Some(Request::Read {
                folder: folder?,
                name: name?,
                offset: offset?,
                want: want?,
            })
        }
        op::WRITE | op::REPLACE => {
            if to.is_some() || offset.is_some() || want.is_some() {
                return None;
            }
            Some(Request::Write {
                folder: folder?,
                name: name?,
                length: length?,
                digest: digest?,
                replace: which == op::REPLACE,
            })
        }
        op::DELETE => {
            if to.is_some()
                || offset.is_some()
                || length.is_some()
                || digest.is_some()
                || want.is_some()
            {
                return None;
            }
            Some(Request::Delete {
                folder: folder?,
                name: name?,
            })
        }
        op::RENAME => {
            if offset.is_some() || length.is_some() || digest.is_some() || want.is_some() {
                return None;
            }
            Some(Request::Rename {
                folder: folder?,
                from: name?,
                to: to?,
            })
        }
        op::FETCH => {
            if to.is_some()
                || offset.is_some()
                || length.is_some()
                || digest.is_some()
                || want.is_some()
            {
                return None;
            }
            Some(Request::Fetch {
                folder: folder?,
                name: name?,
            })
        }
        op::WATCH => {
            if name.is_some()
                || to.is_some()
                || offset.is_some()
                || length.is_some()
                || digest.is_some()
                || want.is_some()
            {
                return None;
            }
            Some(Request::Watch { folder: folder? })
        }
        op::FETCH_START => {
            if folder.is_some()
                || name.is_some()
                || to.is_some()
                || length.is_some()
                || digest.is_some()
                || want.is_some()
            {
                return None;
            }
            Some(Request::FetchStart { offset: offset? })
        }
        _ => None,
    }
}

/// Encode one answer.
pub(super) fn encode_answer(answer: &Answer) -> Vec<u8> {
    let mut body = Vec::new();
    let status = match answer {
        Answer::Allowed => status::ALLOWED,
        Answer::Refused { step } => {
            tlv::put_short(&mut body, answer_tag::STEP, &[step.as_byte()]);
            status::REFUSED
        }
        Answer::RefusedByProduct => status::PRODUCT_REFUSED,
        Answer::Read { bytes, eof } => {
            for chunk in bytes.chunks(usize::from(u16::MAX)) {
                tlv::put_short(&mut body, answer_tag::BYTES, chunk);
            }
            tlv::put_short(&mut body, answer_tag::EOF, &[u8::from(*eof)]);
            status::READ
        }
        Answer::Resume { have } => {
            tlv::put_short(&mut body, answer_tag::OFFSET, &have.to_be_bytes());
            status::RESUME
        }
        Answer::Complete => status::COMPLETE,
        Answer::Conflict => status::CONFLICT,
        Answer::Missing => status::MISSING,
        Answer::DigestMismatch => status::DIGEST_MISMATCH,
        Answer::StoreFailed => status::STORE_FAILED,
        Answer::TooLarge => status::TOO_LARGE,
        Answer::TooManyEntries => status::TOO_MANY_ENTRIES,
        Answer::UnknownFolder => status::UNKNOWN_FOLDER,
        Answer::Malformed => status::MALFORMED,
        Answer::SlowDown { retry_after } => {
            put_retry_after(&mut body, *retry_after);
            status::SLOW_DOWN
        }
        Answer::File { length, digest } => {
            tlv::put_short(&mut body, answer_tag::LENGTH, &length.to_be_bytes());
            tlv::put_short(&mut body, answer_tag::DIGEST, digest.as_bytes());
            status::FILE
        }
        Answer::Limit { retry_after } => {
            if let Some(after) = retry_after {
                put_retry_after(&mut body, *after);
            }
            status::LIMIT
        }
        Answer::Unauthorised => status::UNAUTHORISED,
    };
    tlv::put_short(&mut body, answer_tag::STATUS, &[status]);
    frame(ANSWER_MAGIC, &body)
}

/// Frame a listing whose fields were already encoded by [`encode_listing`], so a listing is
/// encoded once.
pub(super) fn encode_listing_answer(listing: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(listing.len() + tlv::HEADER_BYTES + 1);
    body.extend_from_slice(listing);
    tlv::put_short(&mut body, answer_tag::STATUS, &[status::LISTING]);
    frame(ANSWER_MAGIC, &body)
}

/// Frame a listing of folder names.
pub(super) fn encode_folders_answer(names: &[FolderName]) -> Vec<u8> {
    let mut body = Vec::new();
    for name in names {
        tlv::put_short(&mut body, answer_tag::FOLDERS, name.as_bytes());
    }
    tlv::put_short(&mut body, answer_tag::STATUS, &[status::FOLDERS]);
    frame(ANSWER_MAGIC, &body)
}

fn put_retry_after(body: &mut Vec<u8>, after: Duration) {
    let after = after.clamp(MIN_THROTTLE_WAIT, FOLDER_THROTTLE_CAP);
    let seconds = u32::try_from(after.as_secs()).unwrap_or(u32::MAX);
    tlv::put_short(body, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
}

pub(super) fn decode_reply(bytes: &[u8]) -> Option<Reply> {
    let body = frame_body(bytes, ANSWER_MAGIC)?;
    let mut status = None;
    let mut step = None;
    let mut retry_after = None;
    let mut entries = Vec::new();
    let mut folders = Vec::new();
    let mut bytes_field: Option<Vec<u8>> = None;
    let mut eof = None;
    let mut offset = None;
    let mut length = None;
    let mut digest = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        if !matches!(
            tag,
            answer_tag::ENTRIES | answer_tag::BYTES | answer_tag::FOLDERS
        ) && !seen.first(tag)
        {
            return None;
        }
        match tag {
            answer_tag::STATUS => status = Some(one_byte(body)?),
            answer_tag::STEP => step = Some(Step::from_byte(one_byte(body)?)?),
            answer_tag::RETRY_AFTER => {
                let seconds: [u8; 4] = body.try_into().ok()?;
                retry_after = Some(Duration::from_secs(u64::from(u32::from_be_bytes(seconds))));
            }
            answer_tag::ENTRIES => entries.push(decode_entry(body)?),
            answer_tag::FOLDERS => {
                folders.push(FolderName::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            answer_tag::BYTES => {
                bytes_field
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(body);
            }
            answer_tag::EOF => {
                let byte = one_byte(body)?;
                eof = Some(match byte {
                    0 => false,
                    1 => true,
                    _ => return None,
                });
            }
            answer_tag::OFFSET => offset = Some(tlv::u64_of(tag, body).ok()?),
            answer_tag::LENGTH => length = Some(tlv::u64_of(tag, body).ok()?),
            answer_tag::DIGEST => digest = Some(Digest::from_slice(body)?),
            _ => return None,
        }
    }
    let bounded = |after: Duration| after.clamp(MIN_THROTTLE_WAIT, FOLDER_THROTTLE_CAP);
    Some(match status? {
        status::LISTING => Reply::Listing(entries),
        status::FOLDERS => {
            if folders.len() > MAX_FOLDERS {
                return None;
            }
            Reply::Folders(folders)
        }
        status::ALLOWED => Reply::Answer(Answer::Allowed),
        status::REFUSED => Reply::Answer(Answer::Refused { step: step? }),
        status::READ => Reply::Answer(Answer::Read {
            bytes: bytes_field.unwrap_or_default(),
            eof: eof?,
        }),
        status::RESUME => Reply::Answer(Answer::Resume { have: offset? }),
        status::COMPLETE => Reply::Answer(Answer::Complete),
        status::CONFLICT => Reply::Answer(Answer::Conflict),
        status::MISSING => Reply::Answer(Answer::Missing),
        status::DIGEST_MISMATCH => Reply::Answer(Answer::DigestMismatch),
        status::STORE_FAILED => Reply::Answer(Answer::StoreFailed),
        status::TOO_LARGE => Reply::Answer(Answer::TooLarge),
        status::TOO_MANY_ENTRIES => Reply::Answer(Answer::TooManyEntries),
        status::UNKNOWN_FOLDER => Reply::Answer(Answer::UnknownFolder),
        status::MALFORMED => Reply::Answer(Answer::Malformed),
        status::SLOW_DOWN => Reply::Answer(Answer::SlowDown {
            retry_after: bounded(retry_after?),
        }),
        status::FILE => Reply::Answer(Answer::File {
            length: length?,
            digest: digest?,
        }),
        status::LIMIT => Reply::Answer(Answer::Limit {
            retry_after: retry_after.map(bounded),
        }),
        status::PRODUCT_REFUSED => Reply::Answer(Answer::RefusedByProduct),
        status::UNAUTHORISED => Reply::Answer(Answer::Unauthorised),
        _ => return None,
    })
}

/// The encoded listing fields, one `ENTRIES` field per entry, or `Err` when the listing is over
/// its count or byte bound.
pub(super) fn encode_listing(entries: &[FolderEntry]) -> Result<Vec<u8>, ()> {
    if entries.len() > MAX_FOLDER_ENTRIES {
        return Err(());
    }
    let mut bytes = Vec::new();
    for entry in entries {
        let mut one = Vec::new();
        tlv::put(&mut one, entry_tag::NAME, entry.name.as_bytes()).map_err(|_| ())?;
        tlv::put_short(&mut one, entry_tag::SIZE, &entry.size.to_be_bytes());
        tlv::put_short(&mut one, entry_tag::DIGEST, entry.digest.as_bytes());
        if bytes.len() + tlv::HEADER_BYTES + one.len() > MAX_FOLDER_LISTING_BYTES {
            return Err(());
        }
        tlv::put_short(&mut bytes, answer_tag::ENTRIES, &one);
    }
    Ok(bytes)
}

fn decode_entry(bytes: &[u8]) -> Option<FolderEntry> {
    let mut name = None;
    let mut size = None;
    let mut digest = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(bytes) {
        let (tag, body) = field.ok()?;
        if !seen.first(tag) {
            return None;
        }
        match tag {
            entry_tag::NAME => {
                name = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            entry_tag::SIZE => size = Some(tlv::u64_of(tag, body).ok()?),
            entry_tag::DIGEST => digest = Some(Digest::from_slice(body)?),
            _ => return None,
        }
    }
    Some(FolderEntry {
        name: name?,
        size: size?,
        digest: digest?,
    })
}

pub(super) fn encode_event(event: &Event) -> Vec<u8> {
    let mut body = Vec::new();
    match event {
        Event::Change(change) => {
            tlv::put_short(&mut body, event_tag::KIND, &[event_kind::CHANGE]);
            tlv::put_short(&mut body, event_tag::NAME, change.name.as_bytes());
            match &change.kind {
                ChangeKind::Changed => {
                    tlv::put_short(&mut body, event_tag::CHANGE, &[change::CHANGED]);
                }
                ChangeKind::Removed => {
                    tlv::put_short(&mut body, event_tag::CHANGE, &[change::REMOVED]);
                }
                ChangeKind::Renamed { to } => {
                    tlv::put_short(&mut body, event_tag::CHANGE, &[change::RENAMED]);
                    tlv::put_short(&mut body, event_tag::TO, to.as_bytes());
                }
            }
        }
        Event::End(ending) => {
            tlv::put_short(&mut body, event_tag::KIND, &[event_kind::END]);
            let (code, at) = match ending {
                EndReason::RightWithdrawn { at } => (reason::RIGHT_WITHDRAWN, Some(*at)),
                EndReason::RightEnded { at } => (reason::RIGHT_ENDED, Some(*at)),
                EndReason::Rebound => (reason::REBOUND, None),
                EndReason::PairGone => (reason::PAIR_GONE, None),
                EndReason::TooMany => (reason::TOO_MANY, None),
                EndReason::Unauthorised => (reason::UNAUTHORISED, None),
            };
            tlv::put_short(&mut body, event_tag::REASON, &[code]);
            if let Some(at) = at {
                tlv::put_short(&mut body, event_tag::AT, &at.unix_seconds().to_be_bytes());
            }
        }
    }
    frame(EVENT_MAGIC, &body)
}

pub(super) fn decode_event(bytes: &[u8]) -> Option<Event> {
    let body = frame_body(bytes, EVENT_MAGIC)?;
    let mut kind = None;
    let mut name = None;
    let mut change = None;
    let mut to = None;
    let mut reason = None;
    let mut at = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        if !seen.first(tag) {
            return None;
        }
        match tag {
            event_tag::KIND => kind = Some(one_byte(body)?),
            event_tag::NAME => {
                name = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            event_tag::CHANGE => change = Some(one_byte(body)?),
            event_tag::TO => {
                to = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            event_tag::REASON => reason = Some(one_byte(body)?),
            event_tag::AT => {
                at = Some(Timestamp::from_unix_seconds(tlv::u64_of(tag, body).ok()?));
            }
            _ => return None,
        }
    }
    match kind? {
        event_kind::CHANGE => {
            if reason.is_some() || at.is_some() {
                return None;
            }
            let name = name?;
            let kind = match change? {
                change::CHANGED => {
                    if to.is_some() {
                        return None;
                    }
                    ChangeKind::Changed
                }
                change::REMOVED => {
                    if to.is_some() {
                        return None;
                    }
                    ChangeKind::Removed
                }
                change::RENAMED => ChangeKind::Renamed { to: to? },
                _ => return None,
            };
            Some(Event::Change(FolderChange { name, kind }))
        }
        event_kind::END => {
            if name.is_some() || change.is_some() || to.is_some() {
                return None;
            }
            let ending = match reason? {
                reason::RIGHT_WITHDRAWN => EndReason::RightWithdrawn { at: at? },
                reason::RIGHT_ENDED => EndReason::RightEnded { at: at? },
                reason::REBOUND => EndReason::Rebound,
                reason::PAIR_GONE => EndReason::PairGone,
                reason::TOO_MANY => EndReason::TooMany,
                reason::UNAUTHORISED => EndReason::Unauthorised,
                _ => return None,
            };
            Some(Event::End(ending))
        }
        _ => None,
    }
}

fn frame(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).expect("a folder frame is far below four gibibytes");
    let mut bytes = Vec::with_capacity(magic.len() + 5 + body.len());
    bytes.extend_from_slice(magic);
    bytes.push(FORM);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn frame_body<'a>(bytes: &'a [u8], magic: &[u8]) -> Option<&'a [u8]> {
    let rest = bytes.strip_prefix(magic)?;
    let (&form, rest) = rest.split_first()?;
    if form != FORM {
        return None;
    }
    let length = u32::from_be_bytes(<[u8; 4]>::try_from(rest.get(..4)?).ok()?);
    let length = usize::try_from(length).ok()?;
    let body = rest.get(4..)?;
    (body.len() == length).then_some(body)
}

fn one_byte(body: &[u8]) -> Option<u8> {
    let [byte] = body else {
        return None;
    };
    Some(*byte)
}
