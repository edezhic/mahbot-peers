//! Who may reach the key file, and who may change what a directory holds.
//!
//! The rule is one sentence — nobody but the owner, and on Windows the two system
//! accounts a backup needs — but the facts that decide it come from three different
//! places: unix mode bits and ownership, a macOS extended access list, a Windows
//! DACL. Each platform reader gathers facts and a pure rule answers, so the decision
//! itself is compiled and witnessed on every host — every platform's rule in the rig's
//! build, its own in a consumer's — and only the reading is bound to its platform.
//!
//! The same module owns the rule for a directory, and the storage root is one: no
//! account but the owner may create, remove or rename anything inside it. A root
//! another account can write is a root where that account can delete the key — a new
//! identity, and every pair gone — or a record, which is a silent un-pairing. The
//! rule judges the root (`judge_root`) and the directory that holds it, and it is
//! the one `create_private_file` and `create_private_directory` carry into the
//! creating call itself, so nothing this crate creates is ever reachable by another
//! account for an instant.
//!
//! # What a refusal says
//!
//! A refusal is a [`crate::identity::KeyFileError`]. An insecure
//! file's message prints the path, then `is not private:`, then the fact, then, where
//! the rule appends one, a command with the same path, quoted for the shell that
//! platform's tool takes. The command is therefore runnable as printed, and names the
//! object the message is about.
//!
//! The rule appends a command only where one command, built from the path — and, on
//! Windows, `%USERNAME%` — restores exactly the state the rule requires of the fact
//! the message names: a unix mode, a Windows ownership fact — an owner that is not
//! this process's account, or no owner at all — the macOS extended entry and the
//! inherited Windows list. Every other cause has a repair that exists and is not
//! appended; the bullets below give one per cause — the link, the non-regular file and
//! the non-directory share one, because the repair is the same — and each says what its
//! repair depends on and why the rule does not append it. A bullet may still spell the
//! repair out as a command: it is not one the rule can build from the path and, on Windows,
//! `%USERNAME%` — it needs an argument the fact does not carry, such as the `*` form of the
//! account a Windows message names, or the account the product is meant to run as, which is the
//! operator's choice rather than this process's; or the repair is two calls where one
//! would not restore the state.
//!
//! The fact is [`Insecurity`](crate::identity::access::Insecurity)'s text, worded in one place —
//! the cause's `Display`. The table below names each cause and the command it appends, and
//! `Insecurity`'s `fact()` is the exact wording. `'<path>'` is a POSIX-quoted path and `"<path>"`
//! a `cmd.exe` one.
//!
//! An account is written as one token in every operator command. On Windows that
//! token is quoted, because `icacls` takes the account as one argument and a name may
//! hold a space, and every account but the one the product runs as is written by its
//! SID, in the platform's own SDDL spelling as `"*S-1-…"` — the `*` first inside the
//! quotes, which is how `icacls` takes a SID — so the token reads the same whatever the
//! display language; the account the product runs as is `%USERNAME%`, a cmd.exe
//! expansion of it, so the Windows commands are run in a command prompt of that
//! account. Where a command carries a permission suffix, it follows the account
//! outside the quotes, as `"*S-1-5-18":F` does. A SID comes from
//! `ConvertSidToStringSidW`, and the two built-in accounts are always `S-1-5-18` and
//! `S-1-5-32-544`; the message names those two `SYSTEM` and `Administrators`, and any
//! other account as the platform names it, or by its bare SID when the platform has no
//! name for it. On unix the token is a login name, which the message also gives with
//! the number the platform assigns it.
//!
//! `0644`, `nobody`, the account the product runs as and `Everyone` stand for the mode,
//! the accounts and the entry a message finds. Each of those is the platform's own —
//! `nobody` is 4294967294 on macOS and 65534 on Linux, a login's number is whatever that
//! machine gave it — so the message prints the shape and the platform fills it in.
//!
//! | `Cause` | Platform | What it appends |
//! | --- | --- | --- |
//! | `FileMode` | unix | `chmod 600 '<path>'` |
//! | `DirectoryMode` | unix | `chmod 700 '<path>'` |
//! | `DirectoryUnreadable` | unix | `chmod 700 '<path>'` |
//! | `HolderMode` | unix | `chmod go-w '<path>'` |
//! | `ForeignOwner` | unix | nothing; the hand-back is in the bullets below |
//! | `ForeignWindowsOwner` | Windows | `icacls "<path>" /setowner "%USERNAME%"` |
//! | `NoOwner` | Windows | `icacls "<path>" /setowner "%USERNAME%"` |
//! | `Link` | unix, Windows | nothing; the object is replaced, as the bullets below say |
//! | `NotRegularFile` | unix, Windows | nothing; the object is replaced, as the bullets below say |
//! | `NotDirectory` | unix, Windows | nothing; the object is replaced, as the bullets below say |
//! | `ExtendedEntry`, `ExtendedWrite` | macOS | `chmod -N '<path>'` |
//! | `UnreadableAccess` | unix, Windows | nothing; the account that runs the product must be able to read it |
//! | `InheritedList`, `InheritedWriteList` | Windows | `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F` |
//! | `NoAccessList` | Windows | nothing; the bullets below give the two calls |
//! | `NamedStranger`, `NamedStrangerWrite` | Windows | nothing; the bullets below give the call |
//! | `UnattributableEntry`, `UnattributableWriteEntry` | Windows | nothing; the bullets below give the two calls |
//!
//! The four Windows access-list shapes and the macOS one each have their own wording.
//! A directory's list is judged by
//! [`dacl_writes_refusal`](crate::identity::access::dacl_writes_refusal) rather than by
//! [`dacl_refusal`](crate::identity::access::dacl_refusal), and a macOS directory by
//! [`acl_refusal`](crate::identity::access::acl_refusal) with the object it is judging, so both
//! speak the same shapes
//! with the write words: an inherited list that lets another account write in the directory
//! is refused with the same `icacls` call, a named account is refused only when its entry
//! carries write access, and an unattributable entry only when it does. A list that grants
//! another account read and nothing else is accepted there: reading takes no pair away.
//! A list the process cannot read at all is refused rather than accepted, by either rule: a
//! list it cannot see may be the one that lets another account in.
//! The repairs the rule does not append are given once below, each with what it
//! depends on:
//!
//! - ownership: `chown <account> '<path>'`, run by root, with the account the product
//!   runs as in place of `<account>`; `sudo chown "$(id -un)" '<path>'` does it when
//!   you are already that account and are not root. It is not appended because the
//!   fact names the account this process runs as, which may be root, and the account
//!   the product is meant to run as is the operator's choice.
//! - no list: `icacls "<path>" /reset`, then the protected list of the inherited row.
//!   Two calls, not one: `/reset` alone leaves the list inherited from the directory,
//!   which is refused as it stands.
//! - fourth account: `icacls "<path>" /remove:g "<account>"`, with that account's SID
//!   in place of `<account>`, written `"*S-1-…"` as above — `"*S-1-1-0"` for
//!   `Everyone`, the account the fact names. It is not appended because the message
//!   names one stranger and one `/remove:g` need not restore the state when the list
//!   names another, and because the token that reads the same in every display language
//!   is the SID, which the fact carries only when the platform has no name for it.
//! - unattributable entry: `icacls "<path>" /reset`, then the protected list of the
//!   inherited row. Two calls, because the entry names no account this reader can
//!   resolve — its type is one this reader does not parse, or its SID can be neither
//!   named nor spelled — so no command built from the path can take it away, and
//!   `/reset` alone leaves the inherited list, which is refused as it stands.
//! - link, non-regular file or non-directory: the object at the path is removed, so the next
//!   create mints a key file where a regular file belongs. It is not appended because what is
//!   there is not the key, and deleting it is the operator's decision.
//!
//! A storage root is judged before anything is created in it, by `judge_root`, and
//! refused with [`RootRefusal`]: `the storage root <path> is not private: `, or
//! `the directory that holds the storage root <path> is not private: ` when the holder is
//! the one at fault, then the fact, then the command the fact has, where it has one. A
//! directory whose access list the platform would not read has no finding to word, so its
//! message says `could not be judged:` in place of `is not private:`, and the fact names the
//! read that failed. The root is judged as an [`Object::Directory`] and the directory that holds
//! it as an [`Object::Holder`], so the mode, holder and access-list rows of the table above are
//! the ones its message can carry. A root that is a symbolic link is resolved first, because a
//! product's root may legitimately be a link and the target is the directory a key file is
//! created in. A refusal about the directory that holds the root names that directory,
//! because it is the one the command has to change; one about the root names the root as
//! it was given.
//!
//! A root that gives a *new key file* an access the file's own mode cannot override is
//! refused later, by the create itself, with the message of
//! `KeyFileError::RootNotPrivate`: `the storage root <root> gives a new key file an
//! access that `, the fault the cause states — `is not private`, or `could not be judged`
//! where the platform would not let the rule look — then the same fact, then `; no key was
//! written`, and, when the rule has a finding to repair, `, and the directory or its owner
//! is what has to change`. Only two causes have a command that message appends: a macOS
//! entry and an inherited Windows list, each with the same call the file's message carries.
//! The other causes name what has to change instead, because no single command built from
//! the root restores the state the rule requires of the fact: a mode is repaired by
//! `chmod 600`, which on a directory would strip the traverse bit — and the new key file's
//! own mode is pinned before it is read back, so a mode that reached past the owner came
//! from the filesystem under it, and what has to change is that. An owner is a fact about
//! the account a new file belongs to rather than about the directory's list, so no command
//! on the root changes it: what has to change is the account the product runs as, or the
//! filesystem that assigns the owner. An absent or unattributable list is repaired by
//! the two calls in the bullets above. A rule that could not look has no finding, so its
//! message names no repair at all.
//!
//! A unix refusal about another account names two: the owner and the one the process
//! runs as, each as the platform spells it, and by number alone where it has no name
//! for that number. The Windows fact names the owning account alone, and the command
//! carries `%USERNAME%` for the account that runs the product.
//!
//! Refusing too much is the safe direction — a key file that only its owner can read
//! is accepted, and so is one that is stricter still. A directory is judged in a
//! different direction: what it must not have is a group or other *write* bit, because
//! a write bit is what lets another account create, remove or rename what is inside,
//! and what it must keep is the owner's read and search bits, because without them its
//! records cannot be listed at all. Reading by others is not a refusal: it takes no
//! pair away. So a directory is judged by
//! [`Object::Directory`](crate::identity::access::Object) rather than as a file,
//! and the directory that holds a storage root by
//! [`Object::Holder`](crate::identity::access::Object), which additionally
//! accepts a sticky directory: in a sticky directory only an entry's own owner may
//! remove or rename it, so a scratch root under `/tmp` (mode 1777) is safe to hold a
//! root. The allowance never reaches the root itself — another account could still
//! create an entry inside a sticky root. The holder also need not belong to the account
//! the machine runs as: a `/tmp` owned by root is the normal case, and what the holder
//! owes is that no other account may write in it, not that this account owns it.
//!
//! The rules — [`unix_refusal`](crate::identity::access::unix_refusal),
//! [`acl_refusal`](crate::identity::access::acl_refusal),
//! [`dacl_refusal`](crate::identity::access::dacl_refusal),
//! [`dacl_writes_refusal`](crate::identity::access::dacl_writes_refusal) and the plain
//! types they take — are crate-internal: the harness decides them as data on every host through
//! the non-default `internals` feature, so a rule bound to a platform nothing here runs is still
//! witnessed where it can be. What a host is shown is [`Insecurity`], [`Remedy`] and
//! [`RootRefusal`].

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Why the key file, or a directory this crate owns, is reachable by an account the rule does not
/// allow: the fact in words, and the repair where the rule can build one.
///
/// The representation is not a host's to match: what a host shows is the fact [`Self::fact`]
/// returns, and what it offers is [`Remedy`]. `Display` prints the fact alone; the command that
/// repairs it is built when the message is printed, because it needs the path, and
/// [`crate::identity::KeyFileError`] and [`RootRefusal`] print the two together — the module
/// documentation names the cause behind each and the command it appends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insecurity {
    fact: String,
    repair: Option<Repair>,
    /// What the fact says about the object, which is what the message and the answer both read.
    verdict: Verdict,
}

/// What a fact says about the object: the rule found another account able to reach it, or the
/// platform refused to let the rule judge it at all.
///
/// It is the cause's own distinction, stated once: every cause is a finding of the rule except an
/// access list the platform would not read, which has none. [`Insecurity::fault`] words it and the
/// answer follows: a finding is a person's to repair, and a rule that could not look is the
/// moment's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// The rule's finding: another account can reach the object.
    Reachable,
    /// The platform would not read the access list, so the rule has no finding.
    Unjudged,
}

impl Insecurity {
    /// The fact a cause states, with the repair the rule can build for it.
    pub(crate) fn of(cause: &Cause) -> Self {
        Self {
            fact: cause.to_string(),
            repair: cause.repair(),
            verdict: cause.verdict(),
        }
    }

    /// The fact, in the platform's own words.
    #[must_use]
    pub fn fact(&self) -> &str {
        &self.fact
    }

    /// Whether a person's act can change this: a fact the rule found is the person's to repair,
    /// and a rule the platform would not let look is the moment's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        matches!(self.verdict, Verdict::Reachable)
    }

    /// What the fact says about the object, in the words every message about it uses: the rule
    /// found another account able to reach it, or the platform would not let the rule look.
    pub(crate) const fn fault(&self) -> &'static str {
        match self.verdict {
            Verdict::Reachable => "is not private",
            Verdict::Unjudged => "could not be judged",
        }
    }

    /// What has to change, when the rule has a finding to repair: a root that gives a new key file
    /// an access that is not private names the directory or its owner, because no command built
    /// from the root restores what the file needs.
    ///
    /// A rule the platform would not let look has no finding, so it names nothing: nothing has to
    /// change where nothing was found, and a repair sentence would send an operator after a fault
    /// that is the moment's.
    pub(crate) const fn change(&self) -> Option<&'static str> {
        match self.verdict {
            Verdict::Reachable => Some("the directory or its owner is what has to change"),
            Verdict::Unjudged => None,
        }
    }

    /// The repair kind this refusal was made with: the one accessor for it, so the command built
    /// from it and the key-file refusal that decides whether a root's message may name one cannot
    /// disagree. That refusal's call sites are compiled per platform, so a reader that reached past
    /// this accessor to the field would leave it unread where they are compiled out.
    pub(crate) const fn repair(&self) -> Option<Repair> {
        self.repair
    }

    /// The command that fixes this refusal, where one exists, for the file or directory at
    /// `path`.
    ///
    /// The quoting is the shell of the platform that produced the refusal, decided by the cause
    /// rather than by the host: `chmod` takes a POSIX argument and `icacls` a `cmd.exe` one on
    /// every host. The unix ownership cause has no command appended — the module documentation
    /// gives the form for the account the product runs as; on Windows the owner is a name, so
    /// `icacls /setowner` is the command.
    ///
    /// A host reading an [`Insecurity`] out of a refusal such as
    /// [`KeyFileError::Insecure`](crate::identity::KeyFileError) has the path that refusal carries
    /// and passes it here; where the rule builds no command the answer is `None`.
    #[must_use]
    pub fn remedy(&self, path: &Path) -> Option<Remedy> {
        self.repair().map(|repair| repair.command(path))
    }
}

/// The fact alone. [`crate::identity::KeyFileError`] prints the path and, when the cause has one,
/// the command: a command without the path it applies to is not a command an operator can run.
impl fmt::Display for Insecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.fact)
    }
}

/// Why an object is reachable by an account the rule does not allow, as the data a fact needs: the
/// one place each fact is worded.
///
/// A reader supplies only what it found — a mode, an account number, an error — and this type
/// words the fact and names the repair, so two sites cannot say the same thing differently. It is
/// crate-internal: no host can name or match a cause, and the fact [`Insecurity`] renders is what a
/// host is shown. The workspace's rig reaches the causes it decides as data through `internals`,
/// which builds the [`Insecurity`] a cause is answered with rather than carrying the type out.
///
/// A variant that only one platform's reader constructs is gated with that platform, so a
/// consumer build compiles its own platform's causes and the `internals` build compiles them all.
pub(crate) enum Cause {
    /// A unix mode whose group or other permission bits are set on a file.
    #[cfg(any(unix, feature = "internals"))]
    FileMode { bits: u32 },
    /// A unix mode that lets another account write in a directory this crate keeps records in.
    #[cfg(any(unix, feature = "internals"))]
    DirectoryMode { bits: u32 },
    /// A unix mode that leaves a directory's owner unable to read and search it.
    #[cfg(any(unix, feature = "internals"))]
    DirectoryUnreadable { bits: u32 },
    /// A unix mode that lets another account write in the directory that holds a storage root.
    #[cfg(any(unix, feature = "internals"))]
    HolderMode { bits: u32 },
    /// An object that belongs to another account, by number: the fact names both accounts.
    #[cfg(any(unix, feature = "internals"))]
    ForeignOwner { owner: u32, me: u32 },
    /// A symbolic link, which the rule never follows.
    Link,
    /// A key file's slot that holds something that is not a regular file.
    NotRegularFile,
    /// A directory's slot that holds something that is not a directory.
    NotDirectory,
    /// An access list the platform refused to read.
    UnreadableAccess { error: std::io::Error },
    /// A macOS extended access list that allows an account other than the owner.
    #[cfg(any(target_os = "macos", feature = "internals"))]
    ExtendedEntry,
    /// A macOS extended access list that lets an account other than the owner write in a
    /// directory.
    #[cfg(any(target_os = "macos", feature = "internals"))]
    ExtendedWrite,
    /// A Windows object no account owns.
    #[cfg(any(windows, feature = "internals"))]
    NoOwner,
    /// A Windows object owned by an account that may rewrite the list, as the platform names it.
    #[cfg(any(windows, feature = "internals"))]
    ForeignWindowsOwner { owner: String },
    /// A Windows object that carries no access list at all.
    #[cfg(any(windows, feature = "internals"))]
    NoAccessList,
    /// A Windows access list still inherited from the directory.
    #[cfg(any(windows, feature = "internals"))]
    InheritedList,
    /// A Windows access list still inherited from the directory that lets another account write
    /// in it.
    #[cfg(any(windows, feature = "internals"))]
    InheritedWriteList,
    /// A Windows allow entry for an account that is not the owner, `SYSTEM` or `Administrators`.
    #[cfg(any(windows, feature = "internals"))]
    NamedStranger { name: String },
    /// A Windows allow entry for such an account that carries write access.
    #[cfg(any(windows, feature = "internals"))]
    NamedStrangerWrite { name: String },
    /// A Windows allow entry this reader cannot attribute to an account.
    #[cfg(any(windows, feature = "internals"))]
    UnattributableEntry,
    /// A Windows allow entry this reader cannot attribute to an account, carrying write access.
    #[cfg(any(windows, feature = "internals"))]
    UnattributableWriteEntry,
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::FileMode { bits } => {
                write!(
                    f,
                    "group or other permission bits are set (mode {bits:04o})"
                )
            }
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryMode { bits } => write!(
                f,
                "group or other permission bits let another account write in it (mode {bits:04o})"
            ),
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryUnreadable { bits } => {
                write!(f, "its owner cannot read and search it (mode {bits:04o})")
            }
            #[cfg(any(unix, feature = "internals"))]
            Self::HolderMode { bits } => write!(
                f,
                "an account other than its owner may create, remove or rename what is inside it \
                 (mode {bits:04o})"
            ),
            #[cfg(any(unix, feature = "internals"))]
            Self::ForeignOwner { owner, me } => write!(
                f,
                "it belongs to account {}, not to account {}",
                account(*owner),
                account(*me)
            ),
            Self::Link => f.write_str("it is a symbolic link, which is never followed"),
            Self::NotRegularFile => f.write_str("it is not a regular file"),
            Self::NotDirectory => f.write_str("it is not a directory"),
            Self::UnreadableAccess { error } => write!(f, "its access could not be read: {error}"),
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ExtendedEntry => {
                f.write_str("extended access entries allow an account other than the owner")
            }
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ExtendedWrite => f.write_str(
                "extended access entries let an account other than the owner write in the \
                 directory",
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::NoOwner => {
                f.write_str("it has no owner at all, so no account can be named as owning it")
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::ForeignWindowsOwner { owner } => {
                write!(f, "it belongs to `{owner}`, which may rewrite the list")
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::NoAccessList => {
                f.write_str("it carries no access list at all, so every account is allowed")
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::InheritedList => f.write_str("its access list is inherited from the directory"),
            #[cfg(any(windows, feature = "internals"))]
            Self::InheritedWriteList => f.write_str(
                "its access list is inherited from the directory and lets an account other than \
                 the owner, SYSTEM or Administrators write in it",
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::NamedStranger { name } => write!(
                f,
                "it allows `{name}`, which is not the owner, SYSTEM or Administrators"
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::NamedStrangerWrite { name } => write!(
                f,
                "it allows `{name}`, which is not the owner, SYSTEM or Administrators, to write \
                 in it"
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::UnattributableEntry => f.write_str(
                "it has an access entry this reader cannot attribute to an account, which may \
                 allow an account that is not the owner, SYSTEM or Administrators",
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::UnattributableWriteEntry => f.write_str(
                "it has an access entry this reader cannot attribute to an account, which may let \
                 an account that is not the owner, SYSTEM or Administrators write in it",
            ),
        }
    }
}

impl Cause {
    /// What the cause says about the object: every cause is a finding of the rule except an
    /// access list the platform refused to read.
    fn verdict(&self) -> Verdict {
        match self {
            Self::UnreadableAccess { .. } => Verdict::Unjudged,
            _ => Verdict::Reachable,
        }
    }

    /// The repair the rule can build for this cause, where it can build one.
    ///
    /// A cause with no repair — a link, an object that is not what the slot wants, a list that
    /// names an account no command can be built for — falls through to `None`.
    fn repair(&self) -> Option<Repair> {
        match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::FileMode { .. } => Some(Repair::FileMode),
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryMode { .. } | Self::DirectoryUnreadable { .. } => {
                Some(Repair::DirectoryMode)
            }
            #[cfg(any(unix, feature = "internals"))]
            Self::HolderMode { .. } => Some(Repair::RemoveOthersWrite),
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ExtendedEntry | Self::ExtendedWrite => Some(Repair::ClearExtendedEntries),
            #[cfg(any(windows, feature = "internals"))]
            Self::NoOwner | Self::ForeignWindowsOwner { .. } => Some(Repair::SetOwner),
            #[cfg(any(windows, feature = "internals"))]
            Self::InheritedList | Self::InheritedWriteList => Some(Repair::ProtectWindowsList),
            _ => None,
        }
    }
}

/// The one command that repairs an access refusal, with the path it applies to already in it: the
/// value a host displays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remedy {
    command: String,
}

impl Remedy {
    /// The command, exactly as the operator runs it.
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }
}

impl fmt::Display for Remedy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.command)
    }
}

/// The repair kind an [`Insecurity`] was made with: crate-internal, because the command is what a
/// host acts on and the kind is this module's business.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Repair {
    /// `chmod 600`: a file's group and other bits.
    #[cfg(any(unix, feature = "internals"))]
    FileMode,
    /// `chmod 700`: a directory's group and other bits, keeping the search bit.
    #[cfg(any(unix, feature = "internals"))]
    DirectoryMode,
    /// `chmod go-w`: the group and other write bits of the directory that holds a root.
    #[cfg(any(unix, feature = "internals"))]
    RemoveOthersWrite,
    /// `chmod -N`: every extended access entry of a macOS file.
    #[cfg(any(target_os = "macos", feature = "internals"))]
    ClearExtendedEntries,
    /// `icacls /inheritance:r /grant:r`: a protected Windows list for this account.
    #[cfg(any(windows, feature = "internals"))]
    ProtectWindowsList,
    /// `icacls /setowner`: hand a Windows file back to this account.
    #[cfg(any(windows, feature = "internals"))]
    SetOwner,
}

/// The shell a refusal's command is written for.
///
/// A Windows refusal is decided as data on every host (the rule is compiled and witnessed
/// everywhere), so the quoting follows the platform that produced the refusal rather than the one
/// that prints it: otherwise `icacls` would be handed a single-quoted path on a unix host, which
/// is not the command Windows prints.
#[derive(Clone, Copy)]
enum Shell {
    /// A POSIX shell: single quotes, with an embedded quote written `'\''`.
    #[cfg(any(unix, feature = "internals"))]
    Posix,
    /// `cmd.exe`: double quotes, which is what `icacls` expects around a path with spaces. A
    /// Windows path cannot contain a double quote.
    #[cfg(any(windows, feature = "internals"))]
    Cmd,
}

impl Shell {
    fn quote(self, path: &Path) -> String {
        let text = path.display().to_string();
        match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::Posix => format!("'{}'", text.replace('\'', r"'\''")),
            #[cfg(any(windows, feature = "internals"))]
            Self::Cmd => format!("\"{text}\""),
        }
    }
}

impl Repair {
    fn command(self, path: &Path) -> Remedy {
        #[cfg(any(unix, feature = "internals"))]
        let posix = Shell::Posix.quote(path);
        let command = match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::FileMode => format!("chmod 600 {posix}"),
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryMode => format!("chmod 700 {posix}"),
            #[cfg(any(unix, feature = "internals"))]
            Self::RemoveOthersWrite => format!("chmod go-w {posix}"),
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ClearExtendedEntries => format!("chmod -N {posix}"),
            #[cfg(any(windows, feature = "internals"))]
            Self::ProtectWindowsList => {
                format!(
                    r#"icacls {} /inheritance:r /grant:r "%USERNAME%":F"#,
                    Shell::Cmd.quote(path)
                )
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::SetOwner => {
                format!(
                    r#"icacls {} /setowner "%USERNAME%""#,
                    Shell::Cmd.quote(path)
                )
            }
        };
        Remedy { command }
    }
}

/// An account as a message names it: its login name and number when the platform
/// resolves the number, the number alone when it does not.
///
/// Names are read here rather than in the rule because the rule is decided as data
/// on every host, and a host that is not unix has no account directory to read.
#[cfg(any(unix, feature = "internals"))]
fn account(uid: u32) -> String {
    #[cfg(unix)]
    {
        if let Some(name) = unix::account_name(uid) {
            return format!("`{name}` ({uid})");
        }
    }
    format!("`{uid}`")
}

/// What opening the key file found.
pub(crate) enum Opening {
    /// The file is there, and this descriptor is what a key must be read from:
    /// the facts checked and the bytes read describe the same file.
    File(File),
    /// Nothing is at that path.
    Absent,
    /// Something is at that path that must not be read as a key.
    Refused(Insecurity),
}

/// Open a private file through the rule's descriptor: the caller says what the
/// descriptor is for, the rule says how it is opened — never through a link, and
/// never waiting on something that is not a regular file.
pub(crate) fn open(path: &Path, options: &mut std::fs::OpenOptions) -> std::io::Result<Opening> {
    #[cfg(unix)]
    {
        unix::open(path, options)
    }
    #[cfg(windows)]
    {
        windows::open(path, options)
    }
}

/// Check the open key file, and answer with the reason it is reachable by
/// an account the rule does not allow.
///
/// The facts are read from the descriptor, not from the path: what is checked and
/// what is read are then the same file, whatever a link or a rename did in
/// between.
pub(crate) fn check(file: &File) -> std::io::Result<Option<Insecurity>> {
    #[cfg(unix)]
    {
        unix::check(file)
    }
    #[cfg(windows)]
    {
        windows::check(file)
    }
}

/// Check a directory the crate owns — the peer-record and message directories — with the
/// directory rule.
///
/// On unix the mode, the owner and (on macOS) the extended list are read from a
/// descriptor opened without following a link; on Windows the directory's access
/// list and owner are read from a handle opened for a directory, with the Windows
/// allowed set included. What is refused is a group or other write bit, or a Windows
/// list that lets another account write: such a directory lets that account delete a
/// record, which is a silent un-pairing. A symbolic link is refused as a link, because
/// a directory this crate creates must be the directory it thinks it is.
pub(crate) fn check_directory(dir: &Path) -> std::io::Result<Option<Insecurity>> {
    #[cfg(unix)]
    {
        unix::check_dir(dir)
    }
    #[cfg(windows)]
    {
        windows::check_dir(dir)
    }
}

/// Check a directory the caller names, following a symbolic link to its target.
///
/// This is [`check_directory`]'s rule without the link refusal: a product's storage root
/// may legitimately be a link, so the target is what is judged. `object` says which
/// directory rule applies — [`Object::Directory`] for the root itself,
/// [`Object::Holder`] for the directory that holds it.
fn check_following(path: &Path, object: Object) -> std::io::Result<Option<Insecurity>> {
    #[cfg(unix)]
    {
        unix::check_following(path, object)
    }
    #[cfg(windows)]
    {
        windows::check_following(path, object)
    }
}

/// The storage root — or the directory that holds it — is one an account other than the owner
/// can write in, or, for the root itself, one that does not belong to the account the machine
/// runs as — or the platform refused to let the rule read the access list at all.
///
/// `path` is the directory the fact is about — the storage root as it was given, or the
/// directory that holds it — and the message says which of the two it is. The message names the
/// path, so the command the fact has is one an operator can run as printed, and it says whether
/// the rule found the directory reachable or could not judge it: only the first is a privacy
/// fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRefusal {
    path: PathBuf,
    holder: bool,
    reason: Insecurity,
}

impl RootRefusal {
    /// The directory the refusal is about.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What is wrong with it.
    #[must_use]
    pub fn reason(&self) -> &Insecurity {
        &self.reason
    }

    /// The command that repairs it, where one exists.
    #[must_use]
    pub fn remedy(&self) -> Option<Remedy> {
        self.reason.remedy(&self.path)
    }

    /// Whether a person's act can change it: a person repairs the root's access, unless the
    /// platform refused to read the access list at all — a rule that could not look is the
    /// moment's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        self.reason.person_can_help()
    }

    pub(crate) fn new(path: PathBuf, holder: bool, reason: Insecurity) -> Self {
        Self {
            path,
            holder,
            reason,
        }
    }
}

impl fmt::Display for RootRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = if self.holder {
            "the directory that holds the storage root"
        } else {
            "the storage root"
        };
        write!(
            f,
            "{what} {} {}: {}",
            self.path.display(),
            self.reason.fault(),
            self.reason
        )?;
        match self.remedy() {
            Some(command) => write!(f, "; {command}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for RootRefusal {}

/// Judge the storage root, and the directory that holds it, before anything is created in
/// either.
///
/// The rule is [`unix_refusal`]'s, or [`dacl_writes_refusal`]'s on Windows: no account but
/// the owner may create, remove or rename anything inside, and the owner must be the
/// account this process runs as. A root another account can write is a root where that
/// account can delete the key — a new identity, and every pair gone — or a record, which is
/// a silent un-pairing. Being readable by others is not a refusal.
///
/// The root is judged as [`Object::Directory`] and the directory that holds it as
/// [`Object::Holder`], which accepts a sticky directory and does not require the holder to
/// belong to this account: a scratch root under `/tmp` is held by a directory another account can
/// write in but not take an entry out of, and is owned by root.
///
/// A product's root may legitimately be a symbolic link, so the root is resolved first and
/// the target is judged. The directory that holds the root is the target's directory: an account
/// that can create, remove or rename an entry there can replace the root itself — with a directory
/// of its own, or with nothing — so the holder is judged as well. A directory this crate creates is
/// judged by [`check_directory`] instead, which refuses a link.
///
/// A root that does not exist, or is not a directory, is not a refusal about access: it is
/// `KeyFileError::RootMissing`, and the caller that needs the root reports it. A directory this
/// process cannot inspect is a refusal, as [`check_directory`] answers one: nothing can be said
/// about who it lets in.
///
/// # Errors
///
/// [`RootRefusal`] naming the directory and the fact.
pub(crate) fn judge_root(root: &Path) -> Result<(), RootRefusal> {
    // Resolved first: a link is somebody's choice of directory, and the target is what is judged.
    let Ok(target) = std::fs::canonicalize(root) else {
        return Ok(());
    };
    if !target.is_dir() {
        return Ok(());
    }
    if let Some(reason) = judged(&target, Object::Directory) {
        return Err(RootRefusal::new(root.to_owned(), false, reason));
    }
    if let Some(holder) = target.parent()
        && let Some(reason) = judged(holder, Object::Holder)
    {
        return Err(RootRefusal::new(holder.to_owned(), true, reason));
    }
    Ok(())
}

/// The refusal for the directory at `path` judged as `object`, or `None` when it passes.
///
/// A directory this process cannot inspect is refused rather than accepted: a list it cannot read
/// may be the one that lets another account in, and [`check_directory`] answers the same way about
/// the directories this crate creates.
fn judged(path: &Path, object: Object) -> Option<Insecurity> {
    match check_following(path, object) {
        Ok(reason) => reason,
        Err(error) => Some(Insecurity::of(&Cause::UnreadableAccess { error })),
    }
}

/// Create a file with the rule's protection already on it, from its first instant.
///
/// This is the one way this crate creates a file. Unix asks for mode 0600 in the creating
/// call and pins it on the descriptor again; Windows creates the file with a protected
/// access list naming the owner, `SYSTEM` and `Administrators` in the creating call itself,
/// because a file created with the directory's inherited list and hardened afterwards is
/// reachable by whatever that list allows in between — the window a fourth account reads
/// the seed through. The caller checks what was created with [`check`], which is the rule's
/// own verdict on it.
///
/// # Errors
///
/// The operating system's refusal, or an error reading the account the file belongs to.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        unix::create_file(path)
    }
    #[cfg(windows)]
    {
        windows::create_file(path)
    }
}

/// Create a directory with the rule's protection already on it, from its first instant.
///
/// The directory counterpart of [`create_private_file`]: mode 0700 in the creating call on
/// unix, and a protected access list in the creating call on Windows. The caller checks it
/// with [`check_directory`], which would otherwise refuse what a fresh directory inherits.
///
/// # Errors
///
/// The operating system's refusal, or an error reading the account the directory belongs to.
pub(crate) fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        unix::create_directory(path)
    }
    #[cfg(windows)]
    {
        windows::create_directory(path)
    }
}

/// What the rule is judging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// A file: owner read and write, nothing for group or other. Only the unix reader judges
    /// one, so a consumer build that is not unix has no file rule to name.
    #[cfg(any(unix, feature = "internals"))]
    File,
    /// A directory this crate keeps records in, or a storage root: no group or other write
    /// bit, and the owner's read and search bits. The search bit is required as well as the
    /// read bit, because a directory without it cannot be listed or traversed even by its
    /// owner. Reading by others is not a refusal.
    Directory,
    /// The directory that holds a storage root. The rule is a directory's, with two
    /// allowances: a sticky directory is accepted, because only an entry's own owner may
    /// remove or rename it there, and the holder need not belong to this account, because
    /// what it owes is that no other account may write in it. The allowance never reaches
    /// the root itself, which is [`Self::Directory`]: another account can still create an
    /// entry inside a sticky root.
    Holder,
}

/// Whether unix mode bits and ownership keep the object to its owner.
///
/// For a file, owner read and write is the intended state; owner-only execute or a
/// read-only file is stricter and accepted, and any group or other bit is refused: a mode
/// is a summary of many accounts, and the key is one machine's.
///
/// A directory is judged by what another account could *do* to it, not by what it could
/// read: a group or other write bit lets that account create, remove or rename an entry,
/// which deletes a record or replaces the key, while a read bit takes nothing away. The
/// owner must also be able to read and search it, or the records inside cannot be listed
/// at all. The directory that holds a storage root is the same rule with the sticky bit
/// accepted and its ownership ignored, since in a sticky directory only an entry's own
/// owner may remove or rename it — a scratch root under `/tmp` is exactly that, and `/tmp`
/// belongs to root.
///
/// An object that belongs to another account is an ownership fact, which names
/// both accounts when the platform printing the message can resolve them. The one
/// exception is the directory that holds a storage root ([`Object::Holder`]): it owes
/// only that no other account may write in it, since the root inside is what the
/// machine has to keep, so who owns the holder does not matter.
///
/// This rule takes numbers because it is decided as data on every host; the login names are
/// added by the message, where this host can read them.
///
/// `mode` is the object's permission bits including the sticky bit (`0o1777`), which the
/// holder's rule reads; the fact a refusal prints is `0o777`-masked.
#[must_use]
// The mask is the rule: group and other bits, and nothing else.
#[allow(clippy::verbose_bit_mask)]
#[cfg(any(unix, feature = "internals"))]
pub fn unix_refusal(mode: u32, owner: u32, me: u32, object: Object) -> Option<Insecurity> {
    let reachable = match object {
        Object::File => mode & 0o077 != 0,
        Object::Directory => mode & 0o022 != 0,
        // Sticky: the write bits let another account create an entry, but only the entry's
        // own owner may remove or rename one, so the root itself cannot be taken away.
        Object::Holder => mode & 0o022 != 0 && mode & 0o1000 == 0,
    };
    // Owner read and search: without both, `read_dir` fails even for the owner.
    let unusable = object != Object::File && mode & 0o500 != 0o500;
    if reachable {
        let bits = mode & 0o777;
        let cause = match object {
            Object::File => Cause::FileMode { bits },
            Object::Directory => Cause::DirectoryMode { bits },
            Object::Holder => Cause::HolderMode { bits },
        };
        return Some(Insecurity::of(&cause));
    }
    if unusable {
        return Some(Insecurity::of(&Cause::DirectoryUnreadable {
            bits: mode & 0o777,
        }));
    }
    if object != Object::Holder && owner != me {
        return Some(Insecurity::of(&Cause::ForeignOwner { owner, me }));
    }
    None
}

/// One entry of a macOS extended access list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(any(target_os = "macos", feature = "internals"))]
pub struct Entry {
    /// Whether the entry allows or denies.
    pub allows: bool,
    /// Whether the entry names the account this process runs as.
    pub owner: bool,
    /// Whether the entry grants a right that can change what the object holds: on a directory,
    /// create, remove or rename an entry, or rewrite the list that decides both.
    pub writes: bool,
}

/// Whether an extended access list keeps the object to its owner.
///
/// A deny entry only narrows access and is accepted. An allow entry that names the
/// account this process runs as is that account's own right and is accepted. Any
/// other allow entry is refused for a file: the reader maps an entry's UUID to a directory
/// account and compares it with the effective account, so an entry naming a
/// different account counts, and so does one it cannot attribute — an entry with no
/// qualifier, or one whose UUID the mapping does not know — since a refusal here costs
/// an operator one `chmod -N`.
///
/// A directory is judged by what another account could *do* to it, as [`unix_refusal`] and
/// [`dacl_writes_refusal`] judge one: only an allow entry that grants write is refused, because
/// reading what is inside takes no pair away. [`Object::Holder`] is judged the same way.
///
/// The remedy it reports is macOS's, and this rule is decided on every host as
/// data; only the macOS reader feeds it in production, so no other host's message
/// ever advises `chmod -N` about a file.
#[must_use]
#[cfg(any(target_os = "macos", feature = "internals"))]
pub fn acl_refusal(entries: &[Entry], object: Object) -> Option<Insecurity> {
    let reaches = entries
        .iter()
        .any(|entry| entry.allows && !entry.owner && (object == Object::File || entry.writes));
    reaches.then(|| {
        Insecurity::of(&if object == Object::File {
            Cause::ExtendedEntry
        } else {
            Cause::ExtendedWrite
        })
    })
}

/// An account a Windows DACL names.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(windows, feature = "internals"))]
pub enum Account {
    /// The account this process runs as. As a file's owner it is the only ownership
    /// accepted; as an entry, a permission the product already has.
    Owner,
    /// `NT AUTHORITY\SYSTEM`.
    System,
    /// `BUILTIN\Administrators`.
    Administrators,
    /// Any other account, as the platform printed it: its name when the platform has
    /// one, or its SID in `S-1-…` form when it has none — a spelling the platform
    /// produces, and which `icacls` takes with a leading `*`.
    Other(String),
}

/// One entry of a Windows DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(windows, feature = "internals"))]
pub struct DaclEntry {
    /// Whether the entry allows or denies. An entry whose type the reader does not
    /// parse is recorded as allowing, because reading past it would be the one way a
    /// grant could be hidden.
    pub allows: bool,
    /// The access rights the entry grants or denies, as the platform's access mask: the
    /// `FILE_*` and `GENERIC_*` rights, which say whether the entry carries write access.
    /// An entry whose type the reader does not parse carries every right, since where its
    /// mask sits is exactly what this reader does not know.
    pub mask: u32,
    /// The account the entry names, or `None` when the reader cannot attribute it: its
    /// type is one this reader does not parse, or its SID can be neither named nor
    /// spelled, so no account can be named.
    pub account: Option<Account>,
}

/// A Windows DACL as the platform reader found it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(windows, feature = "internals"))]
pub struct Dacl {
    /// The account the object belongs to, which may rewrite the list whatever it
    /// says, or `None` when the object has no owner at all.
    pub owner: Option<Account>,
    /// `false` when the object carries no DACL at all, which grants everything to
    /// everyone.
    pub present: bool,
    /// Whether inheritance from the parent directory is switched off.
    pub protected: bool,
    /// The entries, in the order the object lists them.
    pub entries: Vec<DaclEntry>,
}

/// Whether a DACL keeps the file to the owner and the two accounts a backup needs.
///
/// The allowed *entries* are the owner, `SYSTEM` and `Administrators`: enforcing
/// that a real installation lists literally one entry would break the key file the
/// first time a backup or an antivirus tool touched it, and would teach operators to
/// loosen the check instead of keeping it. Anything else — an absent or inherited
/// list, a fourth account, or an entry this reader cannot attribute to an account — is
/// a refusal.
///
/// The *owner* must be the account the product runs as, which is a different
/// question from the entries: an owner may rewrite the list of what it owns, so a key
/// file owned by an administrator or by `SYSTEM` is a key that account can read by
/// changing permissions. The Windows writer gives a new key file this process's
/// account as owner, so first creation works whatever token created it; a backup or a
/// restore that changes the owner afterwards is refused as
/// a Windows ownership fact, and one that leaves the file with no owner at all as
/// an unowned file, rather than accepted as a file another account may open.
///
/// A refusal carries the command the rule emits for it, and only an inherited list has
/// one: `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F` protects the file and
/// grants it back to the account running the product in one call — removing inheritance
/// alone can leave a list that grants that account nothing, empty when every entry was
/// inherited. The absent list, a fourth
/// account and an unattributable entry carry none; the module documentation gives the
/// repair of each, and none of them is a command the path and this process's account
/// are enough to build.
#[must_use]
#[cfg(any(windows, feature = "internals"))]
pub fn dacl_refusal(dacl: &Dacl) -> Option<Insecurity> {
    let owner = match &dacl.owner {
        None => return Some(Insecurity::of(&Cause::NoOwner)),
        Some(Account::Owner) => None,
        Some(Account::System) => Some("SYSTEM".to_owned()),
        Some(Account::Administrators) => Some("Administrators".to_owned()),
        Some(Account::Other(name)) => Some(name.clone()),
    };
    if let Some(owner) = owner {
        return Some(Insecurity::of(&Cause::ForeignWindowsOwner { owner }));
    }
    if !dacl.present {
        return Some(Insecurity::of(&Cause::NoAccessList));
    }
    if !dacl.protected {
        // Removing inheritance alone can leave an empty list: the rule accepts it, but
        // it grants the owner nothing, so the repair writes the owner's entry in the
        // same call.
        return Some(Insecurity::of(&Cause::InheritedList));
    }
    // A named stranger first: it is the shape an operator can act on with a single
    // `/remove:g`, and naming it is more useful than reporting an entry beside it.
    if let Some(name) = dacl
        .entries
        .iter()
        .filter(|entry| entry.allows)
        .find_map(|entry| match &entry.account {
            Some(Account::Other(name)) => Some(name),
            _ => None,
        })
    {
        return Some(Insecurity::of(&Cause::NamedStranger { name: name.clone() }));
    }
    if dacl
        .entries
        .iter()
        .any(|entry| entry.allows && entry.account.is_none())
    {
        return Some(Insecurity::of(&Cause::UnattributableEntry));
    }
    None
}

/// The access rights that let an account change what a directory holds: create an entry,
/// remove or rename one, or change the list that decides both.
///
/// The numbers are Windows's own access rights, written out rather than taken from
/// `windows-sys`, because [`dacl_writes_refusal`] is decided as data on every host and a
/// host that is not Windows does not compile that crate. `FILE_WRITE_DATA` and
/// `FILE_APPEND_DATA` are also `FILE_ADD_FILE` and `FILE_ADD_SUBDIRECTORY`, which is what
/// they mean on a directory.
#[cfg(any(windows, feature = "internals"))]
const WRITE_RIGHTS: u32 = 0x0000_0002  // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Whether a DACL keeps the accounts that may write in a directory to the owner and the two
/// accounts a backup needs.
///
/// A directory is judged by a different rule from a file, and the difference is the point:
/// another account that can *read* what is inside is not a refusal — a record is this
/// machine's, but a directory readable by others is not a directory another account can
/// delete a pair from — while a write right is exactly that power. So what is refused is:
///
/// - an absent list, which allows every account everything;
/// - a list still inherited from the parent when it grants write past the owner, `SYSTEM`
///   and `Administrators` — an inherited list that grants nobody write is not refused,
///   because the rule is about what another account can do;
/// - any allow entry for another account that carries write access, and any allow entry
///   this reader cannot attribute that carries it.
///
/// The owner must still be the account this process runs as, for the reason the file's rule
/// gives: an owner may rewrite the list of what it owns. The one exception is the directory
/// that holds a storage root ([`Object::Holder`]): it owes only that no other account may write
/// in it, since the root inside is what the machine has to keep, not the holder.
///
/// A refusal carries the command the rule emits for it, and only an inherited list has one:
/// `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F`, the same call the file's
/// inherited-list refusal carries. The other shapes carry none, and the module
/// documentation gives the repair of each.
#[must_use]
#[cfg(any(windows, feature = "internals"))]
pub fn dacl_writes_refusal(object: Object, dacl: &Dacl) -> Option<Insecurity> {
    let owner = match &dacl.owner {
        None => return Some(Insecurity::of(&Cause::NoOwner)),
        Some(Account::Owner) => None,
        Some(Account::System) => Some("SYSTEM".to_owned()),
        Some(Account::Administrators) => Some("Administrators".to_owned()),
        Some(Account::Other(name)) => Some(name.clone()),
    };
    // A holder owes only that no other account may write in it; the root inside is what the
    // machine has to keep, so who owns the holder does not matter.
    if let Some(owner) = owner
        && object != Object::Holder
    {
        return Some(Insecurity::of(&Cause::ForeignWindowsOwner { owner }));
    }
    if !dacl.present {
        return Some(Insecurity::of(&Cause::NoAccessList));
    }
    let writes = |entry: &DaclEntry| entry.allows && entry.mask & WRITE_RIGHTS != 0;
    let allowed = |entry: &DaclEntry| {
        matches!(
            entry.account,
            Some(Account::Owner | Account::System | Account::Administrators)
        )
    };
    if !dacl.protected
        && dacl
            .entries
            .iter()
            .filter(|entry| writes(entry))
            .any(|entry| !allowed(entry))
    {
        return Some(Insecurity::of(&Cause::InheritedWriteList));
    }
    // A named stranger first: it is the shape an operator can act on with a single
    // `/remove:g`, and naming it is more useful than reporting an entry beside it.
    if let Some(name) = dacl
        .entries
        .iter()
        .filter(|entry| writes(entry))
        .find_map(|entry| match &entry.account {
            Some(Account::Other(name)) => Some(name),
            _ => None,
        })
    {
        return Some(Insecurity::of(&Cause::NamedStrangerWrite {
            name: name.clone(),
        }));
    }
    if dacl
        .entries
        .iter()
        .any(|entry| writes(entry) && entry.account.is_none())
    {
        return Some(Insecurity::of(&Cause::UnattributableWriteEntry));
    }
    None
}
