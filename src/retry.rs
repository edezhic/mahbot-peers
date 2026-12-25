//! The one retry vocabulary: whether trying the same operation again later, with nobody changing
//! anything, may succeed, and the shortest relative wait the library knows. Shared by the identity
//! and peer layers; the public path is `peer::Retry`.

use std::io;
use std::time::Duration;

/// Whether trying the same operation again later, with nobody changing anything, may succeed, and
/// the shortest relative wait the library knows before it can.
///
/// This is a different question from whether a person's act can change the failure: a full queue a
/// person can clear and a busy file answer both yes, and a right withdrawn until a person restores
/// it answers no to a retry and yes to a person's act.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    /// Trying again now may succeed.
    Now,
    /// Trying again may succeed after at least this relative wait.
    After(Duration),
    /// Trying again may succeed; the library knows no wait to name.
    Later,
    /// Trying again, with nobody changing anything, will not succeed.
    Never,
}

impl Retry {
    /// Whether trying again can help at all.
    #[must_use]
    pub const fn possible(self) -> bool {
        !matches!(self, Self::Never)
    }

    /// The shortest relative wait the library knows before a retry can help: zero for [`Self::Now`],
    /// the named wait for [`Self::After`], and `None` when no wait is known or a retry cannot help.
    #[must_use]
    pub const fn wait(self) -> Option<Duration> {
        match self {
            Self::Now => Some(Duration::ZERO),
            Self::After(wait) => Some(wait),
            Self::Later | Self::Never => None,
        }
    }

    /// The five bytes an answer frame carries: a code and whole seconds for [`Self::After`].
    pub(crate) fn wire_bytes(self) -> [u8; 5] {
        let (code, seconds) = match self {
            Self::Never => (0, 0),
            Self::Now => (1, 0),
            Self::Later => (2, 0),
            Self::After(wait) => {
                let seconds = wait
                    .as_secs()
                    .saturating_add(u64::from(wait.subsec_nanos() > 0));
                (3, u32::try_from(seconds).unwrap_or(u32::MAX))
            }
        };
        let [a, b, c, d] = seconds.to_be_bytes();
        [code, a, b, c, d]
    }

    /// Read the five bytes back; a code or length this build does not write is refused.
    pub(crate) fn from_wire(bytes: &[u8]) -> Option<Self> {
        let [code, a, b, c, d] = bytes else {
            return None;
        };
        let seconds = u32::from_be_bytes([*a, *b, *c, *d]);
        match (*code, seconds) {
            (0, 0) => Some(Self::Never),
            (1, 0) => Some(Self::Now),
            (2, 0) => Some(Self::Later),
            (3, seconds) => Some(Self::After(Duration::from_secs(u64::from(seconds)))),
            _ => None,
        }
    }

    /// Two faults reported together wait for both: `Never` when either cannot pass, `Later` when
    /// either names no wait, the longer wait when both name one, and `Now` when both may pass now.
    pub(crate) fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Never, _) | (_, Self::Never) => Self::Never,
            (Self::Later, _) | (_, Self::Later) => Self::Later,
            (Self::After(left), Self::After(right)) => {
                Self::After(if left >= right { left } else { right })
            }
            (Self::After(wait), _) | (_, Self::After(wait)) => Self::After(wait),
            (Self::Now, Self::Now) => Self::Now,
        }
    }
}

/// A permission refusal, a read-only filesystem, a full disk and a path of the wrong kind will not
/// pass until a person acts; a busy or temporarily unavailable file may pass on a retry.
pub(crate) fn io_retry(source: &io::Error) -> Retry {
    use io::ErrorKind;
    match source.kind() {
        ErrorKind::PermissionDenied
        | ErrorKind::ReadOnlyFilesystem
        | ErrorKind::StorageFull
        | ErrorKind::QuotaExceeded
        | ErrorKind::FileTooLarge
        | ErrorKind::IsADirectory
        | ErrorKind::NotADirectory
        | ErrorKind::DirectoryNotEmpty
        | ErrorKind::AlreadyExists
        | ErrorKind::InvalidInput
        | ErrorKind::InvalidData
        | ErrorKind::Unsupported
        | ErrorKind::CrossesDevices
        | ErrorKind::TooManyLinks
        | ErrorKind::InvalidFilename
        | ErrorKind::ArgumentListTooLong
        | ErrorKind::NotSeekable => Retry::Never,
        _ => Retry::Now,
    }
}
