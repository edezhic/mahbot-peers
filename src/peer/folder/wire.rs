//! Request `mahbot-peer-folder-request`, answer `mahbot-peer-folder-answer`, event
//! `mahbot-peer-folder-event`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]` fields.
//! Request tags `0x01` op, `0x02` name, `0x03` to, `0x04` offset, `0x05` length, `0x06` digest,
//! `0x07` want, `0x08` folder; ops are a closed set from `1` list to `10` list-folders.
//! Answer tags `0x01` status, `0x02` step, `0x03` retry seconds, `0x04` one listing entry
//! (`0x01` name, `0x02` size, `0x03` digest), `0x05` raw bytes, `0x06` eof, `0x07` offset,
//! `0x08` length, `0x09` digest, `0x0a` one folder name, `0x0b` retry (a refusal carries both
//! `0x02` step and `0x0b` retry, and an unauthorised answer carries `0x0b`); statuses are a
//! closed set from `1` allowed to `20` refused-by-product.
//! Event tags `0x01` kind (`1` change, `2` end), `0x02` name, `0x03` change (`1` changed,
//! `2` removed, `3` renamed), `0x04` to, `0x05` reason, `0x06` moment in whole seconds, `0x07`
//! retry (an unauthorised end carries it).
//! A tag, op, status or reason this build does not write is refused, never guessed.
//! A read's bytes, a listing's entries and a folder-name list repeat their field: one
//! `[tag][len u16]` field cannot hold a read's bound, so the reader joins repeated byte fields
//! and collects repeated entry and folder-name fields.

use std::time::Duration;

use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::record::Timestamp;
use crate::peer::refusal::Step;
use crate::peer::stream::FRAME_HEADER_BYTES;
use crate::peer::tlv;
use crate::peer::transfer::Digest;
use crate::retry::Retry;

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

pub(super) const EVENT_HEADER_BYTES: usize = EVENT_MAGIC.len() + FRAME_HEADER_BYTES;

/// The most bytes one request frame may have: two bounded paths and every small field.
pub(super) const REQUEST_CAP: usize = 4096;

/// The most bytes a small answer frame may have.
pub(super) const ANSWER_CAP: usize = 256;

/// The most bytes a read answer may have: the read's bound plus framing.
pub(super) const READ_ANSWER_CAP: usize = MAX_FILE_READ_BYTES + 1024;

/// The most bytes a listing answer may have: the listing's bound plus framing. A full listing
/// answer is a little larger than one stream's window (`crate::net::MAX_STREAM_BYTES`), so it
/// crosses the stream's credit as its reader consumes it.
pub(super) const LISTING_ANSWER_CAP: usize = MAX_FOLDER_LISTING_BYTES + 1024;

/// The wire bytes one listing entry adds: its `ENTRIES` field around the name, size and digest.
const fn entry_bytes(name: usize) -> usize {
    4 * tlv::HEADER_BYTES + name + 8 + 32
}

/// The most bytes a folder-names answer may have: every name at its bound plus framing.
pub(super) const FOLDERS_ANSWER_CAP: usize = ANSWER_MAGIC.len()
    + FRAME_HEADER_BYTES
    + MAX_FOLDERS * (tlv::HEADER_BYTES + super::MAX_FOLDER_NAME_BYTES)
    + tlv::HEADER_BYTES
    + 1;

/// The most bytes one event frame may have: a rename names two paths at their bound.
pub(super) const EVENT_CAP: usize = 4096;

// A field's length is a `u16`, and a path travels as one field.
const _: () = assert!(super::MAX_FOLDER_PATH_BYTES <= u16::MAX as usize);
// A request holds every field at its largest: a folder name, two paths, two eight-byte numbers,
// a digest, an op and a want.
const _: () = assert!(
    REQUEST_MAGIC.len()
        + FRAME_HEADER_BYTES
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
// An event holds at most a rename's two paths and every small field.
const _: () = assert!(
    EVENT_HEADER_BYTES + 6 * tlv::HEADER_BYTES + 2 + 2 * super::MAX_FOLDER_PATH_BYTES + 8
        <= EVENT_CAP
);
// A full listing answer is its magic, header, status field and the listing's own bytes.
const _: () = assert!(
    ANSWER_MAGIC.len() + FRAME_HEADER_BYTES + MAX_FOLDER_LISTING_BYTES + tlv::HEADER_BYTES + 1
        < LISTING_ANSWER_CAP
);
// A full listing answer is the one frame larger than one stream's window; it crosses the stream's
// credit as its reader consumes it, and still fits the connection's window.
const _: () = assert!(LISTING_ANSWER_CAP > crate::net::MAX_STREAM_BYTES);
const _: () = assert!(LISTING_ANSWER_CAP <= crate::net::MAX_BUFFERED_BYTES);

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

mod field_bit {
    pub const NONE: u16 = 0;
    pub const FOLDER: u16 = 1 << 0;
    pub const NAME: u16 = 1 << 1;
    pub const TO: u16 = 1 << 2;
    pub const OFFSET: u16 = 1 << 3;
    pub const LENGTH: u16 = 1 << 4;
    pub const DIGEST: u16 = 1 << 5;
    pub const WANT: u16 = 1 << 6;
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
    pub const RETRY: u8 = 0x0b;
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
    pub const RETRY: u8 = 0x07;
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
    Refused { step: Step, retry: Retry },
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
    Unauthorised { retry: Retry },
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
    Unauthorised { retry: Retry },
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
            tlv::put_short(&mut body, request_tag::WANT, &(*want).to_be_bytes());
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
    tlv::framed(REQUEST_MAGIC, &body)
}

/// The whole request from its frame bytes, or `None` when the frame is not one this build reads.
/// A name goes through [`FolderPath::new`] first, so an ordinary path this build refuses is
/// malformed before it is used.
#[expect(
    clippy::too_many_lines,
    reason = "every op lists its allowed tags in one table, and one match is clearer than seven \
              helpers"
)]
pub(super) fn decode_request(bytes: &[u8]) -> Option<Request> {
    let body = tlv::open_fields(bytes, REQUEST_MAGIC).ok()?;
    let mut which = None;
    let mut folder = None;
    let mut name = None;
    let mut to = None;
    let mut offset = None;
    let mut length = None;
    let mut digest = None;
    let mut want = None;
    let mut present = field_bit::NONE;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        seen.once(tag)?;
        match tag {
            request_tag::OP => which = Some(tlv::one_byte(body)?),
            request_tag::FOLDER => {
                folder = Some(FolderName::new(std::str::from_utf8(body).ok()?).ok()?);
                present |= field_bit::FOLDER;
            }
            request_tag::NAME => {
                name = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
                present |= field_bit::NAME;
            }
            request_tag::TO => {
                to = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
                present |= field_bit::TO;
            }
            request_tag::OFFSET => {
                offset = Some(tlv::u64_of(tag, body).ok()?);
                present |= field_bit::OFFSET;
            }
            request_tag::LENGTH => {
                length = Some(tlv::u64_of(tag, body).ok()?);
                present |= field_bit::LENGTH;
            }
            request_tag::DIGEST => {
                digest = Some(Digest::from_slice(body)?);
                present |= field_bit::DIGEST;
            }
            request_tag::WANT => {
                want = Some(tlv::u32_of(tag, body).ok()?);
                present |= field_bit::WANT;
            }
            _ => return None,
        }
    }
    let which = which?;
    match which {
        op::LIST => {
            only(present, field_bit::FOLDER)?;
            Some(Request::List { folder: folder? })
        }
        op::LIST_FOLDERS => {
            only(present, field_bit::NONE)?;
            Some(Request::ListFolders)
        }
        op::READ => {
            only(
                present,
                field_bit::FOLDER | field_bit::NAME | field_bit::OFFSET | field_bit::WANT,
            )?;
            Some(Request::Read {
                folder: folder?,
                name: name?,
                offset: offset?,
                want: want?,
            })
        }
        op::WRITE | op::REPLACE => {
            only(
                present,
                field_bit::FOLDER | field_bit::NAME | field_bit::LENGTH | field_bit::DIGEST,
            )?;
            Some(Request::Write {
                folder: folder?,
                name: name?,
                length: length?,
                digest: digest?,
                replace: which == op::REPLACE,
            })
        }
        op::DELETE => {
            only(present, field_bit::FOLDER | field_bit::NAME)?;
            Some(Request::Delete {
                folder: folder?,
                name: name?,
            })
        }
        op::RENAME => {
            only(present, field_bit::FOLDER | field_bit::NAME | field_bit::TO)?;
            Some(Request::Rename {
                folder: folder?,
                from: name?,
                to: to?,
            })
        }
        op::FETCH => {
            only(present, field_bit::FOLDER | field_bit::NAME)?;
            Some(Request::Fetch {
                folder: folder?,
                name: name?,
            })
        }
        op::WATCH => {
            only(present, field_bit::FOLDER)?;
            Some(Request::Watch { folder: folder? })
        }
        op::FETCH_START => {
            only(present, field_bit::OFFSET)?;
            Some(Request::FetchStart { offset: offset? })
        }
        _ => None,
    }
}

fn only(present: u16, allowed: u16) -> Option<()> {
    (present & !allowed == 0).then_some(())
}

/// Encode one answer.
pub(super) fn encode_answer(answer: &Answer) -> Vec<u8> {
    let mut body = Vec::new();
    let status = match answer {
        Answer::Allowed => status::ALLOWED,
        Answer::Refused { step, retry } => {
            tlv::put_short(&mut body, answer_tag::STEP, &[step.as_byte()]);
            tlv::put_short(&mut body, answer_tag::RETRY, &retry.wire_bytes());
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
        Answer::Unauthorised { retry } => {
            tlv::put_short(&mut body, answer_tag::RETRY, &retry.wire_bytes());
            status::UNAUTHORISED
        }
    };
    tlv::put_short(&mut body, answer_tag::STATUS, &[status]);
    tlv::framed(ANSWER_MAGIC, &body)
}

/// The frame size a listing of `entries` encodes into, or `Err` when the listing is over its
/// byte bound.
pub(super) fn listing_answer_size(entries: &[FolderEntry]) -> Result<usize, ()> {
    let listing = entries
        .iter()
        .try_fold(0usize, |sum, entry| {
            sum.checked_add(entry_bytes(entry.name.as_bytes().len()))
        })
        .ok_or(())?;
    if listing > MAX_FOLDER_LISTING_BYTES {
        return Err(());
    }
    Ok(ANSWER_MAGIC.len() + FRAME_HEADER_BYTES + listing + tlv::HEADER_BYTES + 1)
}

/// Frame a listing of `size` bytes in one allocation.
pub(super) fn encode_listing_answer(entries: &[FolderEntry], size: usize) -> Result<Vec<u8>, ()> {
    let mut bytes = Vec::with_capacity(size);
    tlv::open_frame(&mut bytes, ANSWER_MAGIC);
    let mut one = Vec::new();
    for entry in entries {
        one.clear();
        tlv::put(&mut one, entry_tag::NAME, entry.name.as_bytes()).map_err(|_| ())?;
        tlv::put_short(&mut one, entry_tag::SIZE, &entry.size.to_be_bytes());
        tlv::put_short(&mut one, entry_tag::DIGEST, entry.digest.as_bytes());
        tlv::put_short(&mut bytes, answer_tag::ENTRIES, &one);
    }
    tlv::put_short(&mut bytes, answer_tag::STATUS, &[status::LISTING]);
    tlv::close_frame(&mut bytes, ANSWER_MAGIC);
    debug_assert_eq!(bytes.len(), size);
    Ok(bytes)
}

/// Frame a listing of folder names.
pub(super) fn encode_folders_answer(names: &[FolderName]) -> Vec<u8> {
    let mut body = Vec::new();
    for name in names {
        tlv::put_short(&mut body, answer_tag::FOLDERS, name.as_bytes());
    }
    tlv::put_short(&mut body, answer_tag::STATUS, &[status::FOLDERS]);
    tlv::framed(ANSWER_MAGIC, &body)
}

fn put_retry_after(body: &mut Vec<u8>, after: Duration) {
    let seconds = u32::try_from(after.as_secs()).unwrap_or(u32::MAX);
    tlv::put_short(body, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
}

pub(super) fn decode_reply(bytes: &[u8]) -> Option<Reply> {
    let body = tlv::open_fields(bytes, ANSWER_MAGIC).ok()?;
    let mut status = None;
    let mut step = None;
    let mut retry = None;
    let mut retry_after = None;
    let mut entries = Vec::new();
    let mut listing_bytes = 0usize;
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
        ) {
            seen.once(tag)?;
        }
        match tag {
            answer_tag::STATUS => status = Some(tlv::one_byte(body)?),
            answer_tag::STEP => step = Some(Step::from_byte(tlv::one_byte(body)?)?),
            answer_tag::RETRY => retry = Some(Retry::from_wire(body)?),
            answer_tag::RETRY_AFTER => retry_after = Some(tlv::duration_of(tag, body).ok()?),
            answer_tag::ENTRIES => {
                listing_bytes = listing_bytes.saturating_add(tlv::HEADER_BYTES + body.len());
                if entries.len() >= MAX_FOLDER_ENTRIES || listing_bytes > MAX_FOLDER_LISTING_BYTES {
                    return None;
                }
                entries.push(decode_entry(body)?);
            }
            answer_tag::FOLDERS => {
                folders.push(FolderName::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            answer_tag::BYTES => {
                bytes_field.get_or_insert_default().extend_from_slice(body);
            }
            answer_tag::EOF => {
                let byte = tlv::one_byte(body)?;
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
        status::REFUSED => Reply::Answer(Answer::Refused {
            step: step?,
            retry: retry?,
        }),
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
        status::UNAUTHORISED => Reply::Answer(Answer::Unauthorised { retry: retry? }),
        _ => return None,
    })
}

fn decode_entry(bytes: &[u8]) -> Option<FolderEntry> {
    let mut name = None;
    let mut size = None;
    let mut digest = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(bytes) {
        let (tag, body) = field.ok()?;
        seen.once(tag)?;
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
            let (code, at, retry) = match ending {
                EndReason::RightWithdrawn { at } => (reason::RIGHT_WITHDRAWN, Some(*at), None),
                EndReason::RightEnded { at } => (reason::RIGHT_ENDED, Some(*at), None),
                EndReason::Rebound => (reason::REBOUND, None, None),
                EndReason::PairGone => (reason::PAIR_GONE, None, None),
                EndReason::TooMany => (reason::TOO_MANY, None, None),
                EndReason::Unauthorised { retry } => (reason::UNAUTHORISED, None, Some(*retry)),
            };
            tlv::put_short(&mut body, event_tag::REASON, &[code]);
            if let Some(at) = at {
                tlv::put_short(&mut body, event_tag::AT, &at.unix_seconds().to_be_bytes());
            }
            if let Some(retry) = retry {
                tlv::put_short(&mut body, event_tag::RETRY, &retry.wire_bytes());
            }
        }
    }
    tlv::framed(EVENT_MAGIC, &body)
}

pub(super) fn decode_event(bytes: &[u8]) -> Option<Event> {
    let body = tlv::open_fields(bytes, EVENT_MAGIC).ok()?;
    let mut kind = None;
    let mut name = None;
    let mut change = None;
    let mut to = None;
    let mut reason = None;
    let mut at = None;
    let mut retry = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        seen.once(tag)?;
        match tag {
            event_tag::KIND => kind = Some(tlv::one_byte(body)?),
            event_tag::NAME => {
                name = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            event_tag::CHANGE => change = Some(tlv::one_byte(body)?),
            event_tag::TO => {
                to = Some(FolderPath::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            event_tag::REASON => reason = Some(tlv::one_byte(body)?),
            event_tag::AT => {
                at = Some(Timestamp::from_unix_seconds(tlv::u64_of(tag, body).ok()?));
            }
            event_tag::RETRY => retry = Some(Retry::from_wire(body)?),
            _ => return None,
        }
    }
    match kind? {
        event_kind::CHANGE => {
            if reason.is_some() || at.is_some() || retry.is_some() {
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
                reason::UNAUTHORISED => EndReason::Unauthorised { retry: retry? },
                _ => return None,
            };
            if retry.is_some() && !matches!(ending, EndReason::Unauthorised { .. }) {
                return None;
            }
            Some(Event::End(ending))
        }
        _ => None,
    }
}
