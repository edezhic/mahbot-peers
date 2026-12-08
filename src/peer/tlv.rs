//! `[tag][len u16 big-endian][body]`: the one framing every peer file and frame shares.
//!
//! Every format this crate writes spells it — every durable file's fields, and every wire
//! frame's body except a frame of picture, which is the product's own bytes — and each reader
//! must refuse a length that runs past the end the same way.

use std::fmt;

/// A body longer than the `u16` length a field can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TooLong {
    /// The body's length, so a caller can name the file's size in its own error.
    pub len: usize,
}

/// The bytes one field adds to its body: a tag and a `u16` length.
pub(crate) const HEADER_BYTES: usize = 3;

/// Append one field.
pub(crate) fn put(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), TooLong> {
    let length = u16::try_from(body.len()).map_err(|_| TooLong { len: body.len() })?;
    bytes.push(tag);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(())
}

/// Append one field whose body its caller has already bounded, so the framing cannot refuse.
///
/// Every caller caps what it passes: a frame's variable fields by the layer's own caps, and every
/// fixed field is small — one byte for a status, a step, a kind, a limit or an end's reason, four
/// for a delay, eight for a moment or a length, sixteen for an action's identifier, thirty-two for
/// a digest.
pub(crate) fn put_short(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    put(bytes, tag, body).expect("a short field fits its frame");
}

/// One field's body as a `u64`, or the field's frame fault.
pub(crate) fn u64_of(tag: u8, body: &[u8]) -> Result<u64, FieldError> {
    let bytes: [u8; 8] = body.try_into().map_err(|_| FieldError {
        tag,
        detail: "is not eight bytes",
    })?;
    Ok(u64::from_be_bytes(bytes))
}

/// One field's body as the sixteen bytes an envelope identifier is spelled in.
pub(crate) fn id_of(tag: u8, body: &[u8]) -> Result<[u8; 16], FieldError> {
    body.try_into().map_err(|_| FieldError {
        tag,
        detail: "is not 16 bytes",
    })
}

/// What is wrong with one field's frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FieldError {
    /// The field's tag, which the caller names in its own error.
    pub tag: u8,
    /// The frame's fault, in words the caller prefixes with its own field name.
    pub detail: &'static str,
}

/// The fields of `bytes`, in order. The walk stops at the first malformed frame.
pub(crate) struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    /// Walk `bytes`.
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u8, &'a [u8]), FieldError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (&tag, after) = self.rest.split_first()?;
        let Some((length, after)) = after.split_first_chunk::<2>() else {
            self.rest = &[];
            return Some(Err(FieldError {
                tag,
                detail: "has no length",
            }));
        };
        let length = usize::from(u16::from_be_bytes(*length));
        let Some((body, after)) = after.split_at_checked(length) else {
            self.rest = &[];
            return Some(Err(FieldError {
                tag,
                detail: "runs past the end",
            }));
        };
        self.rest = after;
        Some(Ok((tag, body)))
    }
}

/// The tags one field list has already carried.
///
/// A field this build writes at most once is refused when it appears twice, and a field it writes
/// as a list may repeat: a reader that took the last of a repeated scalar would accept a shape this
/// build never writes. This is that rule, stated once for every reader of a stored file.
#[derive(Default)]
pub(crate) struct Seen(Vec<u8>);

impl Seen {
    /// Note `tag`, answering whether this is its first appearance.
    pub(crate) fn first(&mut self, tag: u8) -> bool {
        if self.0.contains(&tag) {
            false
        } else {
            self.0.push(tag);
            true
        }
    }

    /// Whether `tag` has appeared at all.
    pub(crate) fn has(&self, tag: u8) -> bool {
        self.0.contains(&tag)
    }
}

/// What is wrong with the framing of a layer's bytes.
///
/// A frame is magic, form and fields, so the faults a frame produces are [`Self::Magic`],
/// [`Self::Truncated`] and [`Self::Field`]; [`Self::Version`] is a stored file's fault, because a
/// file's bytes carry their version where a frame carries its form. The four are one vocabulary so
/// that a layer words both sides with one type: a frame's reader never produces [`Self::Version`],
/// and a file's own refusal adds the faults only a file can have beside it.
///
/// Who can mend one is the carrier's question, not the fault's: a frame's bytes arrived on a
/// connection and only the peer's build changes them, while a stored file is this machine's own
/// state — cleared or repaired on the machine a person runs — so a layer answers
/// `person_can_help` for its own carrier rather than here.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FramingFault {
    /// The bytes do not open with the magic and form this layer writes.
    Magic,
    /// The bytes open with the magic and stop before the byte that follows it.
    Truncated,
    /// A stored file's version byte is not the one this build writes.
    Version { found: u8, spoken: u8 },
    /// A known field has the wrong shape or length.
    Field { tag: u8, detail: String },
}

impl FramingFault {
    /// The fault of a field this build writes at most once, found twice.
    pub(crate) fn twice(tag: u8) -> Self {
        Self::Field {
            tag,
            detail: "appears twice".to_owned(),
        }
    }
}

impl fmt::Display for FramingFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Magic => {
                f.write_str("it does not begin with the magic and form this build writes")
            }
            Self::Truncated => f.write_str("it stops before the byte that follows the magic"),
            Self::Version { found, spoken } => {
                write!(f, "the version byte is {found}; this build writes {spoken}")
            }
            Self::Field { tag, detail } => write!(f, "its field {tag:#04x} {detail}"),
        }
    }
}
