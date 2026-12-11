//! The unix reader and writer: mode bits and ownership, the extended access list on macOS, and
//! the mode every file and directory this crate creates is born with — 0600 in the one `open`,
//! 0700 in the one `mkdir`, so nothing it creates is reachable by another account for an instant.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use super::{Cause, Insecurity, Object, Opening, unix_refusal};

pub(super) fn open(path: &Path, options: &mut OpenOptions) -> io::Result<Opening> {
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    match options.open(path) {
        Ok(file) => Ok(Opening::File(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Opening::Absent),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            Ok(Opening::Refused(Insecurity::of(&Cause::Link)))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn make_private(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

pub(super) fn make_directory_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    options
        .open(dir)?
        .set_permissions(std::fs::Permissions::from_mode(0o700))
}

/// The kernel sets the mode in the one `open`, so the file never exists with a wider one.
pub(super) fn create_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    options.write(true);
    options.create_new(true);
    options.mode(0o600);
    let file = options.open(path)?;
    make_private(&file)?;
    Ok(file)
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new().mode(0o700).create(path)?;
    make_directory_private(path)
}

pub(super) fn check(file: &File) -> io::Result<Option<Insecurity>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(Some(Insecurity::of(&Cause::NotRegularFile)));
    }
    let me = me();
    if let Some(reason) = unix_refusal(metadata.mode() & 0o1777, metadata.uid(), me, Object::File) {
        return Ok(Some(reason));
    }
    #[cfg(target_os = "macos")]
    {
        extended_entries(file, me, Object::File)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

/// A write bit lets another account delete a record, a silent un-pairing; a read bit takes nothing.
pub(super) fn check_dir(dir: &Path) -> io::Result<Option<Insecurity>> {
    if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Ok(Some(Insecurity::of(&Cause::Link)));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    let file = match options.open(dir) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Ok(Some(Insecurity::of(&Cause::Link)));
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Ok(Some(Insecurity::of(&Cause::NotDirectory)));
    }
    let me = me();
    if let Some(reason) = unix_refusal(
        metadata.mode() & 0o1777,
        metadata.uid(),
        me,
        Object::Directory,
    ) {
        return Ok(Some(reason));
    }
    #[cfg(target_os = "macos")]
    {
        extended_entries(&file, me, Object::Directory)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

/// A product's storage root may legitimately be a link, so the target is judged, not refused.
pub(super) fn check_following(path: &Path, object: Object) -> io::Result<Option<Insecurity>> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_dir() {
        return Ok(Some(Insecurity::of(&Cause::NotDirectory)));
    }
    let me = me();
    if let Some(reason) = unix_refusal(metadata.mode() & 0o1777, metadata.uid(), me, object) {
        return Ok(Some(reason));
    }
    #[cfg(target_os = "macos")]
    {
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(libc::O_DIRECTORY);
        extended_entries(&options.open(path)?, me, object)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

fn me() -> u32 {
    // SAFETY: `geteuid` reads one process property and touches no memory.
    unsafe { libc::geteuid() }
}

/// Only a refusal reads this, to spell `nobody` rather than its number; a deleted account has none.
pub(super) fn account_name(uid: u32) -> Option<String> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = [0u8; 1024];
    let mut answer: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `answer` receives a pointer into `entry` or is set to null; `buffer` is its storage.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &raw mut answer,
        )
    };
    if status != 0 || answer.is_null() {
        return None;
    }
    // SAFETY: a non-null answer points at the entry the call just filled.
    let entry = unsafe { entry.assume_init() };
    if entry.pw_name.is_null() {
        return None;
    }
    // SAFETY: `pw_name` is that entry's null-terminated login name.
    let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
    name.to_str().ok().map(str::to_owned)
}

#[cfg(target_os = "macos")]
fn extended_entries(file: &File, me: u32, object: Object) -> io::Result<Option<Insecurity>> {
    use std::os::fd::AsRawFd;

    // `sys/acl.h` defines `ACL_MAX_ENTRIES` as 128; this ceiling sits above it.
    const MAX_ENTRIES: usize = 169;
    const EXTENDED_ALLOW: u32 = 1;

    let acl = ffi::get_fd(file.as_raw_fd());
    if acl.is_null() {
        let error = io::Error::last_os_error();
        // No extended entries is `ENOENT` on Darwin; no ACL support is `ENOTSUP`/`EOPNOTSUPP`.
        return match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP) => Ok(None),
            _ => Err(error),
        };
    }
    let mut entries = Vec::new();
    let mut read = Ok(());
    for index in 0..MAX_ENTRIES {
        match ffi::entry(acl, index == 0, me) {
            Ok(Some((tag, owner, writes))) => entries.push(super::Entry {
                allows: tag == EXTENDED_ALLOW,
                owner,
                writes,
            }),
            Ok(None) => break,
            Err(error) => {
                read = Err(error);
                break;
            }
        }
    }
    ffi::free(acl);
    read?;
    Ok(super::acl_refusal(&entries, object))
}

#[cfg(target_os = "macos")]
mod ffi {
    use std::ffi::{c_int, c_void};

    const ACL_TYPE_EXTENDED: u32 = 0x100;

    #[repr(C)]
    pub(super) struct Acl {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct AclEntry {
        _private: [u8; 0],
    }

    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, acl_type: u32) -> *mut Acl;
        fn acl_get_entry(acl: *mut Acl, entry_id: c_int, entry: *mut *mut AclEntry) -> c_int;
        fn acl_get_tag_type(entry: *mut AclEntry, tag: *mut u32) -> c_int;
        fn acl_get_permset(entry: *mut AclEntry, permset: *mut *mut c_void) -> c_int;
        fn acl_get_perm_np(permset: *mut c_void, perm: c_int) -> c_int;
        fn acl_get_qualifier(entry: *mut AclEntry) -> *mut c_void;
        fn acl_free(object: *mut c_void) -> c_int;
        fn mbr_uuid_to_id(uuid: *const c_void, id: *mut u32, id_type: *mut c_int) -> c_int;
    }

    pub(super) fn get_fd(fd: std::os::fd::RawFd) -> *mut Acl {
        // SAFETY: a live descriptor; the result is either null or an ACL this module frees once.
        unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) }
    }

    /// Darwin's `acl_get_entry` answers 0 for an entry and -1 otherwise, not the 1/0 POSIX.1e
    /// describes; an entry that is there and unreadable is a refusal, never a shorter list.
    pub(super) fn entry(
        acl: *mut Acl,
        first: bool,
        me: u32,
    ) -> std::io::Result<Option<(u32, bool, bool)>> {
        let mut entry = std::ptr::null_mut();
        let id = if first { 0 } else { -1 };
        // SAFETY: `acl` is held by the caller until the loop ends; the entry belongs to that ACL.
        unsafe {
            if acl_get_entry(acl, id, &raw mut entry) != 0 || entry.is_null() {
                return Ok(None);
            }
            let mut tag = 0u32;
            if acl_get_tag_type(entry, &raw mut tag) != 0 {
                return Err(std::io::Error::other(
                    "an extended access entry's tag could not be read",
                ));
            }
            Ok(Some((tag, names_owner(entry, me), writes(entry))))
        }
    }

    /// An entry whose rights cannot be read is answered as a write grant, costing one `chmod -N`.
    fn writes(entry: *mut AclEntry) -> bool {
        const WRITE: [c_int; 8] = [
            1 << 2,  // ACL_WRITE_DATA / ACL_ADD_FILE
            1 << 4,  // ACL_DELETE
            1 << 5,  // ACL_APPEND_DATA / ACL_ADD_SUBDIRECTORY
            1 << 6,  // ACL_DELETE_CHILD
            1 << 8,  // ACL_WRITE_ATTRIBUTES
            1 << 10, // ACL_WRITE_EXTATTRIBUTES
            1 << 12, // ACL_WRITE_SECURITY
            1 << 13, // ACL_CHANGE_OWNER
        ];
        let mut permset = std::ptr::null_mut();
        // SAFETY: `entry` is live and owned by an ACL the caller holds; the permset belongs to it.
        unsafe {
            if acl_get_permset(entry, &raw mut permset) != 0 || permset.is_null() {
                return true;
            }
            WRITE
                .into_iter()
                .any(|perm| acl_get_perm_np(permset, perm) == 1)
        }
    }

    fn names_owner(entry: *mut AclEntry, me: u32) -> bool {
        const ID_TYPE_UID: c_int = 0;
        // SAFETY: `entry` is live and owned by an ACL the caller still holds.
        unsafe {
            let qualifier = acl_get_qualifier(entry);
            if qualifier.is_null() {
                return false;
            }
            let mut id = 0u32;
            let mut kind = -1;
            let mapped = mbr_uuid_to_id(qualifier, &raw mut id, &raw mut kind);
            acl_free(qualifier);
            mapped == 0 && kind == ID_TYPE_UID && id == me
        }
    }

    pub(super) fn free(acl: *mut Acl) {
        // SAFETY: `acl` came from `get_fd` and is freed once.
        unsafe {
            acl_free(acl.cast::<c_void>());
        }
    }
}
