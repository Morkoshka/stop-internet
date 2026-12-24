//! Security descriptors: who owns and may change the data folder of the
//! service, and who may use its named pipe.
//!
//! The service runs as LocalSystem and trusts the configuration in its data
//! folder. `C:\ProgramData` lets every program create folders, so the folder
//! may have been made by somebody else before the installation. Permissions
//! alone do not take it over: the owner of a file may always change them
//! back. So the folder and everything in it also get administrators as the
//! owner.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SHARING_VIOLATION, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SetKernelObjectSecurity,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use crate::adapter::Win32Error;
use crate::privilege::{BACKUP, Privileges, RESTORE};
use crate::wide::{WideString, from_wide};

/// Who owns a folder and who may do what in it, in the terms of SDDL.
struct Access {
    /// Owner of the folder and of everything in it.
    owner: String,
    /// Accounts with their rights.
    rights: Vec<(String, &'static str)>,
    /// Owners that a file may have had before without arousing suspicion.
    trusted: Vec<String>,
}

/// Where a file or folder is, which decides how it gets its permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The folder itself. It inherits nothing: `C:\ProgramData` lets Users
    /// create files.
    Top,
    /// A folder in it, with the permissions inherited from there.
    Folder,
    /// A file in it, likewise.
    File,
}

impl Access {
    /// Administrators own it. Full control for SYSTEM and Administrators,
    /// read and execute for Users.
    fn admins() -> Self {
        Self {
            owner: "BA".into(),
            rights: vec![
                ("SY".into(), "FA"),
                ("BA".into(), "FA"),
                ("BU".into(), "FRFX"),
            ],
            // SYSTEM, Administrators and the installer of Windows.
            trusted: vec!["SY".into(), "BA".into(), TRUSTED_INSTALLER.into()],
        }
    }

    fn sddl(&self, place: Place) -> String {
        // P: nothing is inherited. AR and AI: takes part in inheritance, or
        // Windows would not mark what new files get from here as inherited.
        // ID: inherited. OI, CI: files and folders inside inherit it.
        let (kind, flags) = match place {
            Place::Top => ("PARAI", "OICI"),
            Place::Folder => ("ARAI", "OICIID"),
            Place::File => ("ARAI", "ID"),
        };
        let entries: String = self
            .rights
            .iter()
            .map(|(account, rights)| format!("(A;{flags};{rights};;;{account})"))
            .collect();
        format!("O:{}D:{kind}{entries}", self.owner)
    }

    fn descriptor(&self, place: Place) -> Result<LocalDescriptor, Win32Error> {
        LocalDescriptor::from_sddl(&self.sddl(place))
    }
}

/// SID of the service `TrustedInstaller`.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Why a folder could not be taken over.
#[derive(Debug)]
pub enum TakeOverError {
    /// It is not a real folder or has a link in it, which would lead the
    /// service to files elsewhere.
    Link(PathBuf),
    /// Another program holds it open and could go on changing it.
    InUse(PathBuf),
    /// A Windows call failed.
    Windows(PathBuf, Win32Error),
    /// The file system reported an error.
    Io(PathBuf, io::Error),
}

impl fmt::Display for TakeOverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link(path) => write!(
                f,
                "{} is a link to another place. Delete the link and run this again",
                path.display()
            ),
            Self::InUse(path) => write!(
                f,
                "{} belonged to another account, and a program holds it open. Close that \
                 program or restart Windows, and run this again",
                path.display()
            ),
            Self::Windows(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Io(path, error) => write!(f, "{}: {error}", path.display()),
        }
    }
}

impl std::error::Error for TakeOverError {}

/// Creates a folder that only administrators can write to, from its first
/// moment on. Returns whether it is new; one that exists stays as it is.
pub fn create_admin_folder(folder: &Path) -> Result<bool, Win32Error> {
    create_folder(folder, &Access::admins())
}

fn create_folder(folder: &Path, access: &Access) -> Result<bool, Win32Error> {
    let descriptor = access.descriptor(Place::Top)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let path = WideString::from_os(folder.as_os_str());
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor it
    // points to outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } != 0 {
        return Ok(true);
    }
    match Win32Error::last("CreateDirectoryW") {
        error if error.code == ERROR_ALREADY_EXISTS => Ok(false),
        error => Err(error),
    }
}

/// Makes administrators the owner of a folder and of everything in it, and
/// lets only them write there. Returns what belonged to somebody else, the
/// folder first: such files may hold what an ordinary program has put there.
///
/// Links are not followed but reported as an error, since whoever made them
/// decides what the service reads or writes through them.
pub fn restrict_to_admins(folder: &Path) -> Result<Vec<PathBuf>, TakeOverError> {
    // Whoever owned a file may have denied administrators every access.
    let _privileges = Privileges::enable(&[BACKUP, RESTORE]);
    take_over(folder, &Access::admins())
}

/// What belonged to somebody else, and to whom.
struct Foreign {
    path: PathBuf,
    /// Stays open: by the time the owner is put back, another file may be at
    /// the path, or a link on the way to it.
    file: File,
    owner: String,
}

impl Foreign {
    /// Changes only the owner.
    fn give_back(&self) -> Result<(), TakeOverError> {
        let descriptor = LocalDescriptor::from_sddl(&format!("O:{}", self.owner))
            .map_err(|error| windows(&self.path, error))?;
        set_security(&self.file, OWNER_SECURITY_INFORMATION, &descriptor)
            .map_err(|error| windows(&self.path, error))
    }
}

fn take_over(folder: &Path, access: &Access) -> Result<Vec<PathBuf>, TakeOverError> {
    let mut foreign = Vec::new();
    let result = secure_all(folder, access, &mut foreign);
    if result.is_err() {
        // Only the owners show what others could change. Without them the
        // next try would find nothing and trust everything.
        for entry in foreign.iter().rev() {
            let _ = entry.give_back();
        }
    }
    result.map(|()| foreign.into_iter().map(|entry| entry.path).collect())
}

fn secure_all(
    folder: &Path,
    access: &Access,
    foreign: &mut Vec<Foreign>,
) -> Result<(), TakeOverError> {
    let top = Entry::open(folder)?;
    if !top.is_folder {
        return Err(TakeOverError::Link(folder.into()));
    }
    top.secure(access, Place::Top, foreign)?;
    // From here on nobody else can put anything into the folder.
    let place = top.location()?;
    secure_content(folder, &place, access, foreign)
}

/// `location` is where the folder really is.
fn secure_content(
    folder: &Path,
    location: &Path,
    access: &Access,
    foreign: &mut Vec<Foreign>,
) -> Result<(), TakeOverError> {
    let failed = |error| TakeOverError::Io(folder.into(), error);
    for entry in fs::read_dir(folder).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        let path = folder.join(&name);
        let entry = Entry::open(&path)?;
        // A folder on the way may have become a link since it was looked at.
        let location = location.join(&name);
        if entry.location()? != location {
            return Err(TakeOverError::Link(path));
        }
        if entry.is_folder {
            entry.secure(access, Place::Folder, foreign)?;
            secure_content(&path, &location, access, foreign)?;
        } else {
            entry.secure(access, Place::File, foreign)?;
        }
    }
    Ok(())
}

/// A file or folder that is open, so that nobody can put another one in its
/// place, and that is not a link.
struct Entry<'a> {
    path: &'a Path,
    file: File,
    is_folder: bool,
}

impl<'a> Entry<'a> {
    fn open(path: &'a Path) -> Result<Self, TakeOverError> {
        let failed = |error| TakeOverError::Io(path.into(), error);
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER)
            // The link itself, not where it leads; folders too.
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .map_err(failed)?;
        let kind = file.metadata().map_err(failed)?.file_type();
        let is_folder = kind.is_dir();
        // A second name of a file elsewhere: its permissions are the same
        // ones, so they must not be changed from here.
        let is_hard_link = !is_folder && names(&file).map_err(|e| windows(path, e))? > 1;
        if kind.is_symlink() || is_hard_link {
            return Err(TakeOverError::Link(path.into()));
        }
        Ok(Self {
            path,
            file,
            is_folder,
        })
    }

    /// Its path without links.
    fn location(&self) -> Result<PathBuf, TakeOverError> {
        // The longest path Windows knows.
        let mut path = vec![0u16; 32_768];
        // SAFETY: the handle is open; `path` has room for as many characters
        // as given.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                self.file.as_raw_handle(),
                path.as_mut_ptr(),
                path.len() as u32,
                0,
            )
        };
        if length == 0 || length as usize >= path.len() {
            let error = Win32Error::last("GetFinalPathNameByHandleW");
            return Err(windows(self.path, error));
        }
        Ok(from_wide(&path).into())
    }

    /// Sets the owner and the permissions. Adds the path to `foreign` if it
    /// had another owner.
    fn secure(
        &self,
        access: &Access,
        place: Place,
        foreign: &mut Vec<Foreign>,
    ) -> Result<(), TakeOverError> {
        let failed = |error| windows(self.path, error);
        let owner = owner(&self.file).map_err(failed)?;
        let descriptor = access.descriptor(place).map_err(failed)?;
        let is_foreign = !access.trusted.contains(&owner);
        if is_foreign {
            let file = self.file.try_clone();
            foreign.push(Foreign {
                path: self.path.into(),
                file: file.map_err(|error| TakeOverError::Io(self.path.into(), error))?,
                owner,
            });
        }
        set_security(
            &self.file,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &descriptor,
        )
        .map_err(failed)?;
        if is_foreign {
            self.expect_unused()?;
        }
        Ok(())
    }

    /// New permissions do not close what is open already. Fails if a program
    /// could still write to the file, or move the folder away.
    fn expect_unused(&self) -> Result<(), TakeOverError> {
        let others_may = if self.is_folder {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        } else {
            FILE_SHARE_READ
        };
        match OpenOptions::new()
            .access_mode(FILE_READ_DATA)
            .share_mode(others_may)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(self.path)
        {
            Ok(_) => Ok(()),
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {
                Err(TakeOverError::InUse(self.path.into()))
            }
            Err(error) => Err(TakeOverError::Io(self.path.into(), error)),
        }
    }
}

fn windows(path: &Path, error: Win32Error) -> TakeOverError {
    TakeOverError::Windows(path.into(), error)
}

/// Sets the given parts of the security descriptor of a file that is open
/// with the rights for that.
fn set_security(file: &File, parts: u32, descriptor: &LocalDescriptor) -> Result<(), Win32Error> {
    // SAFETY: the handle is open; the descriptor is valid and outlives the
    // call.
    if unsafe { SetKernelObjectSecurity(file.as_raw_handle(), parts, descriptor.as_ptr()) } == 0 {
        return Err(Win32Error::last("SetKernelObjectSecurity"));
    }
    Ok(())
}

/// Number of names (hard links) of an open file.
fn names(file: &File) -> Result<u32, Win32Error> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, `information` is a valid out pointer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(Win32Error::last("GetFileInformationByHandle"));
    }
    Ok(information.nNumberOfLinks)
}

/// The owner of an open file as SDDL writes it: two letters for an account
/// that Windows knows by them, otherwise its SID.
fn owner(file: &File) -> Result<String, Win32Error> {
    let sddl = describe(file, OWNER_SECURITY_INFORMATION)?;
    Ok(sddl.trim_start_matches("O:").to_owned())
}

/// The parts of the security descriptor of an open file, as SDDL.
fn describe(file: &File, parts: u32) -> Result<String, Win32Error> {
    let mut size = 0;
    // SAFETY: without a buffer the call only reports the size needed.
    unsafe { GetKernelObjectSecurity(file.as_raw_handle(), parts, ptr::null_mut(), 0, &mut size) };
    // Descriptors have to be aligned like a `u32`.
    let mut descriptor = vec![0u32; (size as usize).div_ceil(size_of::<u32>())];
    // SAFETY: the handle is open with the right to read the descriptor, and
    // the buffer has the size given.
    let read = unsafe {
        GetKernelObjectSecurity(
            file.as_raw_handle(),
            parts,
            descriptor.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if read == 0 {
        return Err(Win32Error::last("GetKernelObjectSecurity"));
    }

    let mut text = ptr::null_mut();
    let mut length = 0;
    // SAFETY: `descriptor` holds a valid descriptor; the out pointers are
    // valid.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            parts,
            &mut text,
            &mut length,
        )
    };
    if converted == 0 {
        return Err(Win32Error::last(
            "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        ));
    }
    // SAFETY: on success `text` points to `length` characters.
    let sddl = from_wide(unsafe { std::slice::from_raw_parts(text, length as usize) });
    // SAFETY: allocated by the call above and freed once, after the last use.
    unsafe { LocalFree(text.cast()) };
    Ok(sddl)
}

/// Security descriptor allocated by Windows, freed with `LocalFree`.
pub(crate) struct LocalDescriptor(PSECURITY_DESCRIPTOR);

impl LocalDescriptor {
    /// Builds a self-relative security descriptor from SDDL text.
    pub(crate) fn from_sddl(sddl: &str) -> Result<Self, Win32Error> {
        let sddl = WideString::new(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call;
        // `descriptor` is a valid out pointer and the size pointer may be
        // null.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(Win32Error::last(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        Ok(Self(descriptor))
    }

    /// The descriptor, valid while `self` lives.
    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated with `LocalAlloc` by
        // `ConvertStringSecurityDescriptorToSecurityDescriptorW` and is freed
        // once.
        unsafe { LocalFree(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty folder that goes away with the test.
    struct TestFolder(PathBuf);

    impl TestFolder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("stopinet-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestFolder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn read(path: &Path, parts: u32) -> String {
        describe(&Entry::open(path).unwrap().file, parts).unwrap()
    }

    fn descriptor(path: &Path) -> String {
        read(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
    }

    /// As if `path` had belonged to `owner`.
    fn owned_by(owner: &str, path: &Path) -> Foreign {
        Foreign {
            path: path.into(),
            file: Entry::open(path).unwrap().file,
            owner: owner.into(),
        }
    }

    /// Without administrator rights only the own account can be the owner,
    /// so it takes the place of the administrators.
    fn own(folder: &TestFolder) -> Access {
        let own = owner(&Entry::open(&folder.0).unwrap().file).unwrap();
        Access {
            rights: vec![(own.clone(), "FA"), ("BU".into(), "FR")],
            trusted: vec![own.clone()],
            owner: own,
        }
    }

    #[test]
    fn administrators_own_the_folder_and_only_they_write() {
        let access = Access::admins();
        assert_eq!(
            access.sddl(Place::Top),
            "O:BAD:PARAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
        );
        assert_eq!(
            access.sddl(Place::Folder),
            "O:BAD:ARAI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FRFX;;;BU)"
        );
        assert_eq!(
            access.sddl(Place::File),
            "O:BAD:ARAI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FRFX;;;BU)"
        );
        for place in [Place::Top, Place::Folder, Place::File] {
            access.descriptor(place).unwrap();
        }
    }

    #[test]
    fn everything_in_the_folder_gets_the_permissions_of_the_folder() {
        let folder = TestFolder::new("security");
        let access = own(&folder);
        let inner = folder.0.join("inner");
        fs::create_dir(&inner).unwrap();
        let files = [folder.0.join("config.toml"), inner.join("deep.txt")];
        for file in &files {
            fs::write(file, "text").unwrap();
        }
        // Permissions of their own go away too.
        Entry::open(&files[0])
            .unwrap()
            .secure(&access, Place::Top, &mut Vec::new())
            .unwrap();

        assert_eq!(take_over(&folder.0, &access).unwrap(), [] as [PathBuf; 0]);
        let own = &access.owner;
        assert_eq!(
            descriptor(&folder.0),
            format!("O:{own}D:PAI(A;OICI;FA;;;{own})(A;OICI;FR;;;BU)")
        );
        assert_eq!(
            descriptor(&inner),
            format!("O:{own}D:AI(A;OICIID;FA;;;{own})(A;OICIID;FR;;;BU)")
        );
        // What Windows itself gives to a new file.
        let new = folder.0.join("new.txt");
        fs::write(&new, "text").unwrap();
        for file in files.iter().chain([&new]) {
            assert_eq!(
                descriptor(file),
                format!("O:{own}D:AI(A;ID;FA;;;{own})(A;ID;FR;;;BU)"),
                "{}",
                file.display()
            );
        }
        // Again: nothing changes.
        take_over(&folder.0, &access).unwrap();
        assert_eq!(fs::read_to_string(&files[1]).unwrap(), "text");
    }

    #[test]
    fn files_of_other_owners_are_named() {
        let folder = TestFolder::new("security-foreign");
        let config = folder.0.join("config.toml");
        fs::write(&config, "text").unwrap();
        let access = Access {
            trusted: vec!["SY".into()],
            ..own(&folder)
        };
        assert_eq!(
            take_over(&folder.0, &access).unwrap(),
            [folder.0.clone(), config.clone()]
        );

        // Whoever holds such a file open could go on writing.
        let held = OpenOptions::new().append(true).open(&config).unwrap();
        let error = take_over(&folder.0, &access).unwrap_err();
        assert!(
            matches!(&error, TakeOverError::InUse(path) if *path == config),
            "{error}"
        );
        drop(held);
        take_over(&folder.0, &access).unwrap();
        // The log of the running service is open too, but it is trusted.
        let _held = OpenOptions::new().append(true).open(&config).unwrap();
        take_over(&folder.0, &own(&folder)).unwrap();
    }

    #[test]
    fn a_failed_try_keeps_the_owners_for_the_next_one() {
        let folder = TestFolder::new("security-again");
        // The folder comes first in the list, so it has a new owner when the
        // file turns out to be in use.
        let [inner, last] = ["inner", "last.toml"].map(|name| folder.0.join(name));
        fs::create_dir(&inner).unwrap();
        fs::write(&last, "text").unwrap();
        let access = own(&folder);
        // Windows lets only administrators give files away.
        let _privileges = Privileges::enable(&[BACKUP, RESTORE]);
        for path in [&inner, &last] {
            if owned_by("BU", path).give_back().is_err() {
                return;
            }
        }

        let held = OpenOptions::new().append(true).open(&last).unwrap();
        for _ in 0..2 {
            let error = take_over(&folder.0, &access).unwrap_err();
            assert!(matches!(error, TakeOverError::InUse(_)), "{error}");
            for path in [&inner, &last] {
                assert_eq!(read(path, OWNER_SECURITY_INFORMATION), "O:BU");
            }
        }
        drop(held);
        assert_eq!(take_over(&folder.0, &access).unwrap(), [inner, last]);
        assert_eq!(take_over(&folder.0, &access).unwrap(), [] as [PathBuf; 0]);
    }

    #[test]
    fn only_the_owner_changes_when_a_file_is_given_back() {
        let folder = TestFolder::new("security-owner");
        let access = own(&folder);
        take_over(&folder.0, &access).unwrap();
        let before = descriptor(&folder.0);
        owned_by(&access.owner, &folder.0).give_back().unwrap();
        assert_eq!(descriptor(&folder.0), before);
    }

    #[test]
    fn links_are_not_followed() {
        let folder = TestFolder::new("security-links");
        let elsewhere = TestFolder::new("security-elsewhere");
        let access = own(&folder);
        let target = elsewhere.0.join("target.txt");
        fs::write(&target, "text").unwrap();
        let before = descriptor(&target);

        let link = folder.0.join("config.toml");
        fs::hard_link(&target, &link).unwrap();
        let error = take_over(&folder.0, &access).unwrap_err();
        assert!(
            matches!(&error, TakeOverError::Link(path) if *path == link),
            "{error}"
        );
        fs::remove_file(&link).unwrap();

        // Windows lets only administrators and developers create these.
        let link = folder.0.join("inner");
        if std::os::windows::fs::symlink_dir(&elsewhere.0, &link).is_ok() {
            for path in [&folder.0, &link] {
                let error = take_over(path, &access).unwrap_err();
                assert!(
                    matches!(&error, TakeOverError::Link(path) if *path == link),
                    "{error}"
                );
            }
        }
        assert_eq!(descriptor(&target), before);

        let error = take_over(&target, &access).unwrap_err();
        assert!(matches!(error, TakeOverError::Link(_)), "{error}");
    }

    #[test]
    fn a_new_folder_has_its_permissions_from_the_start() {
        let folder = TestFolder::new("security-create");
        let access = own(&folder);
        let new = folder.0.join("data");
        assert!(create_folder(&new, &access).unwrap());
        let own = &access.owner;
        // Windows does not keep the mark AI here. The rights are the same,
        // and the next installation sets it.
        let expected = format!("O:{own}D:P(A;OICI;FA;;;{own})(A;OICI;FR;;;BU)");
        assert_eq!(descriptor(&new), expected);
        assert!(!create_folder(&new, &access).unwrap());
        assert!(create_folder(&folder.0.join("missing").join("data"), &access).is_err());
    }
}
