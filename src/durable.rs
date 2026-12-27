//! The one way a directory entry this crate has acknowledged is made durable: after a create,
//! rename or removal, the directory holding the entry is flushed with the platform's
//! own directory flush. A file's own sync does not make its directory entry durable — on macOS
//! with a full sync it does not either — so a change is reported only once its entry is.
//!
//! On unix the directory is opened read-only with `O_DIRECTORY`; Windows has no directory flush
//! without write access, so the directory is opened with `FILE_FLAG_BACKUP_SEMANTICS` and write
//! access before `FlushFileBuffers`. Both flush through `File::sync_all`.
//!
//! A rename from a temporary staged in another directory is durable only when both directories
//! are flushed; `same_filesystem` answers whether one rename can publish across two resolved
//! directories at all, and `FileIdentity` names one file's incarnation so a retried publish
//! recognises its own earlier copy.

use std::fs::{File, Metadata};
use std::io;
use std::path::Path;

/// The identity of one file's incarnation: its device and inode on unix, its volume serial and
/// file index on Windows. A file replaced by a rename has a new identity; an append keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    first: u64,
    second: u64,
}

impl FileIdentity {
    /// The identity of an open file, or `None` when the platform cannot name it.
    pub(crate) fn of(file: &File) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata().ok()?;
            // A filesystem reporting a zero inode cannot distinguish files, so name none.
            if metadata.ino() == 0 {
                return None;
            }
            Some(Self {
                first: metadata.dev(),
                second: metadata.ino(),
            })
        }
        #[cfg(windows)]
        {
            let (volume, index) = identity_of_handle(file).ok()?;
            if volume == 0 && index == 0 {
                return None;
            }
            Some(Self {
                first: u64::from(volume),
                second: index,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            None
        }
    }

    /// The identity as 32 lowercase hex characters, for a durable record.
    pub(crate) fn encode(&self) -> String {
        format!("{:016x}{:016x}", self.first, self.second)
    }

    /// Decode what [`FileIdentity::encode`] wrote: exactly 32 lowercase hex characters.
    pub(crate) fn decode(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 32
            || !bytes
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let first = u64::from_str_radix(&text[..16], 16).ok()?;
        let second = u64::from_str_radix(&text[16..], 16).ok()?;
        Some(Self { first, second })
    }
}

/// Open a file read-only without following a symbolic link and without waiting on a special file
/// such as a fifo; callers check the handle is an ordinary file.
pub(crate) fn open_no_follow(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        File::open(path)
    }
}

/// The metadata of an open handle when it is an ordinary file: not a link, directory or Windows
/// reparse point.
pub(crate) fn ordinary_metadata(file: &File) -> Option<Metadata> {
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
    }
    Some(metadata)
}

/// Flush the directory holding `path`, so the entry just created, renamed or removed there is
/// durable before the call that made it returns.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => sync_dir(dir),
        Some(_) => sync_dir(Path::new(".")),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path has no directory",
        )),
    }
}

/// Whether two directories are on the same filesystem, so one rename can publish between them.
#[cfg(unix)]
pub(crate) fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let a = std::fs::metadata(a)?;
    let b = std::fs::metadata(b)?;
    Ok(a.dev() == b.dev())
}

/// Whether two directories are on the same filesystem, so one rename can publish between them.
#[cfg(windows)]
pub(crate) fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(directory_identity(a)?.0 == directory_identity(b)?.0)
}

/// The volume serial number and file index of the directory at `path`.
#[cfg(windows)]
fn directory_identity(path: &Path) -> io::Result<(u32, u64)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    identity_of_handle(&file)
}

/// The volume serial number and file index of an open file handle.
#[cfg(windows)]
fn identity_of_handle(file: &File) -> io::Result<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}

/// Flush `dir`, so every entry it holds is durable.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).custom_flags(libc::O_DIRECTORY);
        options.open(dir)?.sync_all()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?
            .sync_all()
    }
}
