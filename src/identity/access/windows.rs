//! The Windows reader and writer: the DACL from the handle, and the one a new file is born with.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{addr_of_mut, null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation,
    AddAccessAllowedAce, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetAclInformation, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    InitializeAcl, LookupAccountSidW, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SYSTEM_ALARM_ACE_TYPE, SYSTEM_AUDIT_ACE_TYPE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

use super::{Account, Cause, Dacl, DaclEntry, Insecurity, Opening};

const SID_BUFFER: usize = SECURITY_MAX_SID_SIZE as usize;

/// The link check is by path: a handle does not report a reparse point; the DACL is read on it.
pub(super) fn open(path: &Path, options: &mut OpenOptions) -> io::Result<Opening> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Opening::Absent),
        Err(error) => return Err(error),
    };
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Ok(Opening::Refused(Insecurity::of(&Cause::Link)));
    }
    if !file_type.is_file() {
        return Ok(Opening::Refused(Insecurity::of(&Cause::NotRegularFile)));
    }
    Ok(Opening::File(options.open(path)?))
}

pub(super) fn check_dir(dir: &Path) -> io::Result<Option<Insecurity>> {
    let metadata = std::fs::symlink_metadata(dir)?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Ok(Some(Insecurity::of(&Cause::Link)));
    }
    if !file_type.is_dir() {
        return Ok(Some(Insecurity::of(&Cause::NotDirectory)));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    read_dacl(&file).map(|dacl| super::dacl_writes_refusal(super::Object::Directory, &dacl))
}

pub(super) fn check_following(
    path: &Path,
    object: super::Object,
) -> io::Result<Option<Insecurity>> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_dir() {
        return Ok(Some(Insecurity::of(&Cause::NotDirectory)));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    read_dacl(&file).map(|dacl| match object {
        #[cfg(any(unix, feature = "internals"))]
        super::Object::File => super::dacl_refusal(&dacl),
        super::Object::Directory | super::Object::Holder => {
            super::dacl_writes_refusal(object, &dacl)
        }
    })
}

pub(super) fn check(file: &File) -> io::Result<Option<Insecurity>> {
    read_dacl(file).map(|dacl| super::dacl_refusal(&dacl))
}

fn read_dacl(file: &File) -> io::Result<Dacl> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open for the whole call; `sd` is the one allocation, freed below.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    if status != 0 {
        // The call answers with the code itself, so `last_os_error` would report a stale one.
        return Err(win32_error(status));
    }
    let answer = dacl_of(owner, dacl, sd);
    // SAFETY: `sd` is the descriptor `GetSecurityInfo` returned, and this is its only free.
    unsafe {
        LocalFree(sd);
    }
    answer
}

/// `D:P` is a DACL with inheritance off; the entries grant full access to `OW`, `SY` and `BA`.
const SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

struct Private {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl Private {
    fn new() -> io::Result<Self> {
        let sddl: Vec<u16> = SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let mut length = 0u32;
        // SAFETY: `sddl` is NUL-terminated and alive; `descriptor` receives the one allocation.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                &raw mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            descriptor,
            attributes: SECURITY_ATTRIBUTES {
                nLength: count(size_of::<SECURITY_ATTRIBUTES>()),
                lpSecurityDescriptor: descriptor.cast(),
                bInheritHandle: 0,
            },
        })
    }

    fn free(self) {
        // SAFETY: `descriptor` is the allocation `new` received, and this is its only free.
        unsafe {
            LocalFree(self.descriptor.cast());
        }
    }
}

/// The descriptor is given in the creating call, so the file never inherits its directory's list.
pub(super) fn create_file(path: &Path) -> io::Result<File> {
    let name = wide(path)?;
    let private = Private::new()?;
    // SAFETY: `name` is NUL-terminated and alive; `private.attributes` is live until `free`.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &raw const private.attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    private.free();
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is this frame's and no other owner exists, so `File` closes it once.
    let file = unsafe { File::from_raw_handle(handle) };
    make_private(path)?;
    Ok(file)
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let name = wide(path)?;
    let private = Private::new()?;
    // SAFETY: `name` is NUL-terminated and alive; `private.attributes` is live until `free`.
    let status = unsafe { CreateDirectoryW(name.as_ptr(), &raw const private.attributes) };
    private.free();
    if status == 0 {
        return Err(io::Error::last_os_error());
    }
    make_private(path)
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{}` contains a null", path.display()),
        ));
    }
    name.push(0);
    Ok(name)
}

/// A token does not always choose itself as the owner of what it creates, so the owner is pinned.
pub(super) fn make_private(path: &Path) -> io::Result<()> {
    let owner = me()?;
    let system = well_known(WinLocalSystemSid)?;
    let administrators = well_known(WinBuiltinAdministratorsSid)?;
    let sids = [sid_ptr(&owner), sid_ptr(&system), sid_ptr(&administrators)];
    let acl_length = size_of::<ACL>() + sids.iter().copied().map(ace_length).sum::<usize>();
    let mut block = vec![0usize; acl_length.div_ceil(size_of::<usize>())];
    let acl = block.as_mut_ptr().cast::<ACL>();
    // SAFETY: `acl` is `acl_length` bytes of `block`, an ACL header and one ACE per SID.
    if unsafe { InitializeAcl(acl, count(acl_length), ACL_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }
    for sid in sids {
        // SAFETY: `acl_length` counted one ACE per SID, so each write fits.
        if unsafe { AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let name = wide(path)?;
    // SAFETY: `name` is null-terminated and alive; `acl`'s ACEs point at SIDs alive for the call.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    if status != 0 {
        return Err(win32_error(status));
    }
    // SAFETY: `name` is null-terminated and alive; `owner` is a whole SID, and no DACL is passed.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            sid_ptr(&owner),
            null_mut(),
            null(),
            null(),
        )
    };
    if status != 0 {
        return Err(win32_error(status));
    }
    Ok(())
}

fn dacl_of(owner: PSID, dacl: *const ACL, sd: PSECURITY_DESCRIPTOR) -> io::Result<Dacl> {
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `sd` is live for the caller's whole function, which frees it after this returns.
    if unsafe { GetSecurityDescriptorControl(sd, &raw mut control, &raw mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let protected = control & SE_DACL_PROTECTED != 0;
    let accounts = Accounts::read()?;
    // An owner may rewrite the list, so somebody else's file is theirs to open however it reads.
    let owner = if owner.is_null() {
        None
    } else {
        Some(
            accounts
                .of(owner)
                .ok_or_else(|| io::Error::other("the owner of the file cannot be named"))?,
        )
    };
    if dacl.is_null() {
        return Ok(Dacl {
            owner,
            present: false,
            protected,
            entries: Vec::new(),
        });
    }
    let mut size = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is the ACL inside `sd`; `size` is the structure `AclSizeInformation` fills.
    let read = unsafe {
        GetAclInformation(
            dacl,
            addr_of_mut!(size).cast::<c_void>(),
            count(size_of::<ACL_SIZE_INFORMATION>()),
            AclSizeInformation,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut entries = Vec::with_capacity(size.AceCount as usize);
    for index in 0..size.AceCount {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: `dacl` is live, and `index` is below the count just read.
        if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every ACE begins with its type byte.
        let kind = unsafe { ace.cast::<u8>().read() };
        let allows = match u32::from(kind) {
            ACCESS_ALLOWED_ACE_TYPE => true,
            ACCESS_DENIED_ACE_TYPE => false,
            SYSTEM_AUDIT_ACE_TYPE | SYSTEM_ALARM_ACE_TYPE => continue,
            // Anything else counts as an allowance carrying every right: reading past it could
            // hide a grant.
            _ => {
                entries.push(DaclEntry {
                    allows: true,
                    mask: u32::MAX,
                    account: None,
                });
                continue;
            }
        };
        // SAFETY: allow and deny ACEs differ only in type and flags; the mask and SID sit alike.
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        let mask = unsafe { addr_of_mut!((*ace).Mask).read() };
        let sid = unsafe { addr_of_mut!((*ace).SidStart).cast::<c_void>() };
        entries.push(DaclEntry {
            allows,
            mask,
            account: accounts.of(sid),
        });
    }
    Ok(Dacl {
        owner,
        present: true,
        protected,
        entries,
    })
}

struct Accounts {
    me: [u8; SID_BUFFER],
    system: [u8; SID_BUFFER],
    administrators: [u8; SID_BUFFER],
}

impl Accounts {
    fn read() -> io::Result<Self> {
        Ok(Self {
            me: me()?,
            system: well_known(WinLocalSystemSid)?,
            administrators: well_known(WinBuiltinAdministratorsSid)?,
        })
    }

    fn of(&self, sid: PSID) -> Option<Account> {
        if equal(sid, &self.me) {
            return Some(Account::Owner);
        }
        if equal(sid, &self.system) {
            return Some(Account::System);
        }
        if equal(sid, &self.administrators) {
            return Some(Account::Administrators);
        }
        name(sid).map(Account::Other)
    }
}

fn equal(sid: PSID, buffer: &[u8; SID_BUFFER]) -> bool {
    // SAFETY: both arguments point at whole SIDs, and `EqualSid` only reads them.
    unsafe { EqualSid(sid, sid_ptr(buffer)) != 0 }
}

fn sid_ptr(buffer: &[u8; SID_BUFFER]) -> PSID {
    buffer.as_ptr().cast::<c_void>().cast_mut()
}

fn me() -> io::Result<[u8; SID_BUFFER]> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo-handle is always open; `token` receives an owned handle, closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid = token_user(token);
    // SAFETY: the handle just opened, closed once; a failed close cannot make a SID read wrong.
    unsafe { CloseHandle(token) };
    sid
}

fn token_user(token: HANDLE) -> io::Result<[u8; SID_BUFFER]> {
    let mut length = 0u32;
    // SAFETY: a null buffer and zero length are the documented way to ask for the size.
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &raw mut length) };
    let mut buffer = vec![0u8; length as usize];
    // SAFETY: `buffer` is `length` bytes, and receives a `TOKEN_USER` and the SID it points at.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            length,
            &raw mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above filled `buffer` with a `TOKEN_USER` whose `Sid` points into it.
    let user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read_unaligned() };
    let mut sid = [0u8; SID_BUFFER];
    // SAFETY: `sid` is the most a SID can take, and `user.User.Sid` is a whole SID in `buffer`.
    if unsafe {
        CopySid(
            SECURITY_MAX_SID_SIZE,
            sid.as_mut_ptr().cast::<c_void>(),
            user.User.Sid,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(sid)
}

fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u8; SID_BUFFER]> {
    let mut sid = [0u8; SID_BUFFER];
    let mut length = SECURITY_MAX_SID_SIZE;
    // SAFETY: `sid` is `SECURITY_MAX_SID_SIZE` bytes and `length` says so; nothing is allocated.
    if unsafe {
        CreateWellKnownSid(
            kind,
            null_mut(),
            sid.as_mut_ptr().cast::<c_void>(),
            &raw mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(sid)
}

fn ace_length(sid: PSID) -> usize {
    size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid_length(sid) as usize
}

fn sid_length(sid: PSID) -> u32 {
    // SAFETY: `sid` points at a whole SID, from an ACE or from a buffer this module filled.
    unsafe { GetLengthSid(sid) }
}

fn name(sid: PSID) -> Option<String> {
    const CHARS: u32 = 128;
    let mut account = [0u16; CHARS as usize];
    let mut domain = [0u16; CHARS as usize];
    let mut account_length = CHARS;
    let mut domain_length = CHARS;
    let mut kind = 0;
    // SAFETY: both buffers are `CHARS` wide characters and their lengths say so; no overrun.
    let found = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            account.as_mut_ptr(),
            &raw mut account_length,
            domain.as_mut_ptr(),
            &raw mut domain_length,
            &raw mut kind,
        )
    };
    if found == 0 {
        return sddl(sid);
    }
    let account = String::from_utf16_lossy(&account[..account_length as usize]);
    if domain_length == 0 {
        return Some(account);
    }
    let domain = String::from_utf16_lossy(&domain[..domain_length as usize]);
    Some(format!("{domain}\\{account}"))
}

/// The platform's own `S-1-5-21-…` spelling, which `icacls` takes with a leading `*`.
fn sddl(sid: PSID) -> Option<String> {
    let mut text: PWSTR = null_mut();
    // SAFETY: `sid` is a whole SID; `text` receives the one allocation this call makes.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
        return None;
    }
    // SAFETY: the call answered with a NUL-terminated UTF-16 string in `text`.
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: those `length` units belong to that string, which is alive until the free.
    let spelled = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: `text` is the allocation this call made, and this is its only free.
    unsafe {
        LocalFree(text.cast());
    }
    Some(spelled)
}

#[allow(clippy::cast_possible_truncation)]
fn count(bytes: usize) -> u32 {
    bytes as u32
}

fn win32_error(status: u32) -> io::Error {
    // A Win32 error is 32 bits and `from_raw_os_error` takes `i32`, so the wrap is intended.
    #[allow(clippy::cast_possible_wrap)]
    let code = status as i32;
    io::Error::from_raw_os_error(code)
}
