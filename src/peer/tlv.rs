//! `[tag][len u16 big-endian][body]`: the one framing every peer file and frame shares, with the
//! action wire's four-byte lengths read by `Fields::wide`. Every reader refuses a length that runs
//! past the end the same way.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TooLong {
    pub len: usize,
}

/// The bytes one field adds to its body: a tag and a `u16` length.
pub(crate) const HEADER_BYTES: usize = 3;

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

pub(crate) fn u64_of(tag: u8, body: &[u8]) -> Result<u64, FieldError> {
    let bytes: [u8; 8] = body.try_into().map_err(|_| FieldError {
        tag,
        detail: "is not eight bytes",
    })?;
    Ok(u64::from_be_bytes(bytes))
}

pub(crate) fn id_of(tag: u8, body: &[u8]) -> Result<[u8; 16], FieldError> {
    body.try_into().map_err(|_| FieldError {
        tag,
        detail: "is not 16 bytes",
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FieldError {
    pub tag: u8,
    pub detail: &'static str,
}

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

    /// Fields whose lengths are four bytes wide, as the action wire carries them.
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

/// A field this build writes at most once is refused when it appears twice; one it writes
/// as a list may repeat.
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
