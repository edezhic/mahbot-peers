//! Fields as `[tag][len u16 big-endian][body]` (four-byte lengths on the message request and both
//! action frames) inside the `[magic][form][u32 body length]` frame most peer services share. The
//! tools request and answer and the message answer omit the body length, carrying their form and
//! fields directly, and are read through `open_form`. A frame whose body length does not match the
//! rest is `FramingFault::Truncated`; a field whose length runs past the frame's end is refused by
//! `Fields` as "runs past the end".

use std::fmt;
use std::time::Duration;

use crate::peer::FORM;
use crate::peer::stream::FRAME_HEADER_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TooLong {
    pub len: usize,
}

/// The bytes one field adds to its body: a tag and a `u16` length.
pub(crate) const HEADER_BYTES: usize = 3;

/// The bytes one wide field adds to its body: a tag and a `u32` length.
pub(crate) const WIDE_HEADER_BYTES: usize = 1 + 4;

pub(crate) fn put(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), TooLong> {
    let length = u16::try_from(body.len()).map_err(|_| TooLong { len: body.len() })?;
    bytes.push(tag);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(())
}

/// Append one field whose body its caller has already bounded, so the framing cannot refuse.
pub(crate) fn put_short(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    put(bytes, tag, body).expect("a short field fits its frame");
}

/// Append one field whose length is four bytes wide, as the message request and both action frames
/// carry it.
pub(crate) fn put_wide(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    let length = u32::try_from(body.len()).expect("a wide field fits a u32");
    bytes.push(tag);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
}

/// Begin a frame with its magic, form and a placeholder body length.
pub(crate) fn open_frame(bytes: &mut Vec<u8>, magic: &[u8]) {
    bytes.extend_from_slice(magic);
    bytes.push(FORM);
    bytes.extend_from_slice(&[0u8; 4]);
}

/// Fill in the body length once the fields are written.
pub(crate) fn close_frame(bytes: &mut [u8], magic: &[u8]) {
    let body = bytes.len() - (magic.len() + FRAME_HEADER_BYTES);
    set_frame_length(bytes, magic, body);
}

/// One frame's header: its magic, form and body length.
pub(crate) fn frame_header(magic: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(magic.len() + FRAME_HEADER_BYTES);
    open_frame(&mut bytes, magic);
    set_frame_length(&mut bytes, magic, length);
    bytes
}

/// One whole frame in a single allocation.
pub(crate) fn framed(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(magic.len() + FRAME_HEADER_BYTES + body.len());
    open_frame(&mut bytes, magic);
    bytes.extend_from_slice(body);
    close_frame(&mut bytes, magic);
    bytes
}

fn set_frame_length(bytes: &mut [u8], magic: &[u8], body: usize) {
    let length = u32::try_from(body).expect("a frame fits a u32");
    let at = magic.len() + 1;
    bytes[at..at + 4].copy_from_slice(&length.to_be_bytes());
}

/// The bytes after a frame's magic and form.
pub(crate) fn open_form<'a>(bytes: &'a [u8], magic: &[u8]) -> Result<&'a [u8], FramingFault> {
    let rest = bytes.strip_prefix(magic).ok_or(FramingFault::Magic)?;
    let (&form, rest) = rest.split_first().ok_or(FramingFault::Truncated)?;
    if form != FORM {
        return Err(FramingFault::Magic);
    }
    Ok(rest)
}

/// The frame's fields after its magic, form and body length, which must name exactly the rest.
pub(crate) fn open_fields<'a>(bytes: &'a [u8], magic: &[u8]) -> Result<&'a [u8], FramingFault> {
    let rest = open_form(bytes, magic)?;
    let Some((length, rest)) = rest.split_first_chunk::<4>() else {
        return Err(FramingFault::Truncated);
    };
    let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
    if rest.len() != length {
        return Err(FramingFault::Truncated);
    }
    Ok(rest)
}

/// A field body that is exactly one byte.
pub(crate) fn one_byte(body: &[u8]) -> Option<u8> {
    match body {
        [only] => Some(*only),
        _ => None,
    }
}

fn fixed<const N: usize>(
    tag: u8,
    body: &[u8],
    detail: &'static str,
) -> Result<[u8; N], FieldError> {
    body.try_into().map_err(|_| FieldError { tag, detail })
}

pub(crate) fn u64_of(tag: u8, body: &[u8]) -> Result<u64, FieldError> {
    fixed(tag, body, "is not eight bytes").map(u64::from_be_bytes)
}

pub(crate) fn u32_of(tag: u8, body: &[u8]) -> Result<u32, FieldError> {
    fixed(tag, body, "is not four bytes").map(u32::from_be_bytes)
}

/// A wait in whole seconds; screen intervals are milliseconds and do not come through here.
pub(crate) fn duration_of(tag: u8, body: &[u8]) -> Result<Duration, FieldError> {
    u32_of(tag, body).map(|seconds| Duration::from_secs(u64::from(seconds)))
}

pub(crate) fn id_of(tag: u8, body: &[u8]) -> Result<[u8; 16], FieldError> {
    fixed(tag, body, "is not 16 bytes")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FieldError {
    pub tag: u8,
    pub detail: &'static str,
}

/// Iterates a frame's fields in order and does not track duplicates; a decoder that refuses
/// repeats does so itself using `Seen`.
pub(crate) struct Fields<'a> {
    rest: &'a [u8],
    wide: bool,
}

impl<'a> Fields<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            wide: false,
        }
    }

    /// Fields whose lengths are four bytes wide, as the message request and both action frames
    /// carry them.
    pub(crate) const fn wide(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            wide: true,
        }
    }
}

fn take_length(wide: bool, bytes: &[u8]) -> Option<(usize, &[u8])> {
    if wide {
        let (length, after) = bytes.split_first_chunk::<4>()?;
        Some((
            usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX),
            after,
        ))
    } else {
        let (length, after) = bytes.split_first_chunk::<2>()?;
        Some((usize::from(u16::from_be_bytes(*length)), after))
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u8, &'a [u8]), FieldError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (&tag, after) = self.rest.split_first()?;
        let Some((length, after)) = take_length(self.wide, after) else {
            self.rest = &[];
            return Some(Err(FieldError {
                tag,
                detail: "has no length",
            }));
        };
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

/// Tracks which tags a decoder has read so the caller can refuse a second occurrence itself.
/// Opt-in per decoder: `first` reports whether the tag is new and `once` turns that into an
/// `Option` for decoders that answer `None`; the caller performs the refusal and skips list tags
/// before calling either. Decoders that do not track repeats let a repeated field keep its last
/// value; a malformed body is still refused at once.
#[derive(Default)]
pub(crate) struct Seen(Vec<u8>);

impl Seen {
    pub(crate) fn first(&mut self, tag: u8) -> bool {
        if self.0.contains(&tag) {
            false
        } else {
            self.0.push(tag);
            true
        }
    }

    pub(crate) fn once(&mut self, tag: u8) -> Option<()> {
        self.first(tag).then_some(())
    }

    pub(crate) fn has(&self, tag: u8) -> bool {
        self.0.contains(&tag)
    }
}

/// `Version` is a stored file's fault, not a frame's: a frame's reader never produces it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FramingFault {
    Magic,
    Truncated,
    Version { found: u8, spoken: u8 },
    Field { tag: u8, detail: String },
}

impl FramingFault {
    pub(crate) fn field(tag: u8, detail: impl Into<String>) -> Self {
        Self::Field {
            tag,
            detail: detail.into(),
        }
    }

    pub(crate) fn twice(tag: u8) -> Self {
        Self::field(tag, "appears twice")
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
