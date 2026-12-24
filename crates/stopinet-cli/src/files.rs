//! Replaces installed files in a way that can be taken back.
//!
//! The slow part, which can fail for want of space or rights, comes before
//! anything changes: [`Replacement::prepare`] puts the new files and copies
//! of the present ones next to their targets. [`Replacement::swap`] then only
//! renames, so that at any moment, also after a power cut, every target is
//! either the old file or the new one, never a part of one.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Endings of the files that wait next to a target. They name the installer,
/// so that a `config.toml.old` that somebody made is not taken for ours.
const NEW: &str = ".install-new";
const OLD: &str = ".install-old";

/// How long a file may be in use: by a process that is just ending or by a
/// virus scanner that looks at a new program.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 5 });
const POLL: Duration = Duration::from_millis(100);

/// What a target gets.
#[derive(Debug, Clone)]
pub(crate) enum Content {
    /// The bytes of another file.
    Copy(PathBuf),
    /// This text.
    Text(String),
}

#[derive(Debug)]
struct Item {
    target: PathBuf,
    /// Whether there was a file before.
    existed: bool,
    swapped: bool,
}

/// Files that are replaced together.
#[derive(Debug, Default)]
pub(crate) struct Replacement {
    items: Vec<Item>,
}

impl Replacement {
    /// Puts the new files and copies of the present ones next to the
    /// targets, whose folders must exist. After an error nothing is left.
    pub(crate) fn prepare(
        files: impl IntoIterator<Item = (Content, PathBuf)>,
    ) -> Result<Self, String> {
        let mut replacement = Self::default();
        for (content, target) in files {
            // Listed first, so that a half-written file is removed too.
            replacement.items.push(Item {
                existed: false,
                swapped: false,
                target,
            });
            let item = replacement.items.last_mut().expect("just pushed");
            if let Err(error) = item.prepare(&content) {
                replacement.clean_up();
                return Err(error);
            }
        }
        Ok(replacement)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Whether every file is there already and only gets new content.
    pub(crate) fn all_existed(&self) -> bool {
        self.items.iter().all(|item| item.existed)
    }

    /// Puts the new files in place. After an error it can be called again or
    /// taken back with [`undo`](Self::undo).
    pub(crate) fn swap(&mut self) -> Result<(), String> {
        for item in self.items.iter_mut().filter(|item| !item.swapped) {
            rename(&beside(&item.target, NEW), &item.target)
                .map_err(|e| format!("cannot replace {}: {e}", item.target.display()))?;
            item.swapped = true;
        }
        Ok(())
    }

    /// Puts the files back as they were and returns what did not work. The
    /// copy of a file that could not be put back stays.
    pub(crate) fn undo(&mut self) -> Vec<String> {
        let mut problems = Vec::new();
        for item in &mut self.items {
            if item.swapped {
                let undone = if item.existed {
                    rename(&beside(&item.target, OLD), &item.target).map_err(|e| {
                        format!(
                            "cannot put back {}: {e}. The earlier file is {}",
                            item.target.display(),
                            beside(&item.target, OLD).display()
                        )
                    })
                } else {
                    remove(&item.target)
                        .map_err(|e| format!("cannot delete {}: {e}", item.target.display()))
                };
                match undone {
                    Ok(()) => item.swapped = false,
                    Err(problem) => problems.push(problem),
                }
            }
        }
        self.items.retain(|item| !item.swapped);
        self.clean_up();
        problems
    }

    /// Puts back the files that were there, as [`undo`](Self::undo) does, and
    /// puts in place the new ones of those that were missing.
    pub(crate) fn undo_and_complete(&mut self) -> Vec<String> {
        let (existed, missing) = self.items.drain(..).partition(|item| item.existed);
        let mut missing = Self { items: missing };
        self.items = existed;
        let mut problems = self.undo();
        problems.extend(missing.swap().err());
        missing.finish();
        problems
    }

    /// Removes the copies of the earlier files.
    pub(crate) fn finish(mut self) {
        self.clean_up();
    }

    fn clean_up(&mut self) {
        for item in self.items.drain(..) {
            remove_leftovers(&item.target);
        }
    }
}

impl Item {
    fn prepare(&mut self, content: &Content) -> Result<(), String> {
        let new = beside(&self.target, NEW);
        let old = beside(&self.target, OLD);
        remove_leftovers(&self.target);
        self.existed = self
            .target
            .try_exists()
            .map_err(|e| format!("cannot read {}: {e}", self.target.display()))?;
        if self.existed {
            copy(&self.target, &old)?;
        }
        match content {
            Content::Copy(source) => copy(source, &new),
            Content::Text(text) => {
                fs::write(&new, text)
                    .map_err(|e| format!("cannot write {}: {e}", new.display()))?;
                flush(&new);
                Ok(())
            }
        }
    }
}

/// Deletes what an interrupted installation left next to `target`.
pub(crate) fn remove_leftovers(target: &Path) {
    for ending in [NEW, OLD] {
        // Without them nothing is missing, and the next installation tries
        // again.
        let _ = remove(&beside(target, ending));
    }
}

/// Deletes a file, which may be missing. Waits for a program that has just
/// ended.
pub(crate) fn remove(path: &Path) -> io::Result<()> {
    patiently(|| match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    })
}

fn beside(target: &Path, ending: &str) -> PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

fn copy(source: &Path, target: &Path) -> Result<(), String> {
    fs::copy(source, target).map_err(|e| {
        format!(
            "cannot copy {} to {}: {e}",
            source.display(),
            target.display()
        )
    })?;
    flush(target);
    Ok(())
}

/// Has Windows write the file to the disk now, so that a power cut after the
/// swap does not leave an empty one. The file is complete without it.
fn flush(path: &Path) {
    // The tests write thousands of files and survive no power cut.
    if cfg!(test) {
        return;
    }
    let _ = OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.sync_all());
}

/// Renames a file over another one, in one step.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    patiently(|| fs::rename(from, to))
}

/// Tries again while the file is in use.
fn patiently(mut action: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match action() {
            // Windows answers "access denied" for a program that is running.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::ResourceBusy
                ) || error.raw_os_error() == Some(crate::manage::ERROR_SHARING_VIOLATION) =>
            {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                thread::sleep(POLL);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    /// An empty folder that goes away with the test.
    pub(crate) struct TestFolder(PathBuf);

    impl TestFolder {
        pub(crate) fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("stopinet-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub(crate) fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        pub(crate) fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.file(name);
            fs::write(&path, text).unwrap();
            path
        }

        /// Names and contents, sorted.
        pub(crate) fn list(&self) -> Vec<(String, String)> {
            let mut files: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (
                        entry.file_name().into_string().unwrap(),
                        fs::read_to_string(entry.path()).unwrap(),
                    )
                })
                .collect();
            files.sort();
            files
        }
    }

    impl Drop for TestFolder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn files(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|&(name, text)| (name.into(), text.into()))
            .collect()
    }

    fn text(text: &str) -> Content {
        Content::Text(text.into())
    }

    #[test]
    fn new_files_take_the_place_of_the_old_ones() {
        let folder = TestFolder::new("files-swap");
        folder.write("a.exe", "old a");
        let source = folder.write("source", "new a");
        let mut replacement = Replacement::prepare([
            (Content::Copy(source.clone()), folder.file("a.exe")),
            (text("new b"), folder.file("b.toml")),
        ])
        .unwrap();
        assert_eq!(fs::read_to_string(folder.file("a.exe")).unwrap(), "old a");
        assert!(!folder.file("b.toml").exists());

        replacement.swap().unwrap();
        replacement.finish();
        assert_eq!(
            folder.list(),
            files(&[("a.exe", "new a"), ("b.toml", "new b"), ("source", "new a")])
        );
    }

    #[test]
    fn everything_comes_back() {
        let folder = TestFolder::new("files-undo");
        folder.write("a.exe", "old a");
        for swap in [false, true] {
            let mut replacement = Replacement::prepare([
                (text("new a"), folder.file("a.exe")),
                (text("new b"), folder.file("b.exe")),
            ])
            .unwrap();
            if swap {
                replacement.swap().unwrap();
            }
            assert_eq!(replacement.undo(), Vec::<String>::new());
            assert_eq!(folder.list(), files(&[("a.exe", "old a")]), "{swap}");
        }
    }

    #[test]
    fn files_that_were_missing_can_stay() {
        let folder = TestFolder::new("files-complete");
        folder.write("a.exe", "old a");
        for swap in [false, true] {
            let _ = fs::remove_file(folder.file("b.exe"));
            let mut replacement = Replacement::prepare([
                (text("new a"), folder.file("a.exe")),
                (text("new b"), folder.file("b.exe")),
            ])
            .unwrap();
            assert!(!replacement.all_existed());
            if swap {
                replacement.swap().unwrap();
            }
            assert_eq!(replacement.undo_and_complete(), Vec::<String>::new());
            assert_eq!(
                folder.list(),
                files(&[("a.exe", "old a"), ("b.exe", "new b")]),
                "{swap}"
            );
        }
    }

    #[test]
    fn a_file_in_use_stops_the_swap_and_the_others_come_back() {
        let folder = TestFolder::new("files-in-use");
        folder.write("a.exe", "old a");
        let busy = folder.write("b.exe", "old b");
        let mut replacement = Replacement::prepare([
            (text("new a"), folder.file("a.exe")),
            (text("new b"), busy.clone()),
        ])
        .unwrap();

        // Reading is allowed, replacing is not, as with a running program.
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&busy)
            .unwrap();
        let error = replacement.swap().unwrap_err();
        assert!(error.contains("b.exe"), "{error}");
        drop(held);

        // The second try goes on where the first one stopped.
        replacement.swap().unwrap();
        assert_eq!(fs::read_to_string(&busy).unwrap(), "new b");

        // What cannot be put back is named, and its earlier file stays.
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&busy)
            .unwrap();
        let problems = replacement.undo();
        drop(held);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("b.exe.install-old"), "{problems:?}");
        assert_eq!(
            folder.list(),
            files(&[
                ("a.exe", "old a"),
                ("b.exe", "new b"),
                ("b.exe.install-old", "old b"),
            ])
        );
    }

    #[test]
    fn a_failed_preparation_leaves_nothing() {
        let folder = TestFolder::new("files-prepare");
        folder.write("a.exe", "old a");
        let error = Replacement::prepare([
            (text("new a"), folder.file("a.exe")),
            (Content::Copy(folder.file("missing")), folder.file("b.exe")),
        ])
        .unwrap_err();
        assert!(error.contains("missing"), "{error}");
        assert_eq!(folder.list(), files(&[("a.exe", "old a")]));
    }

    #[test]
    fn leftovers_of_an_interrupted_installation_go_away() {
        let folder = TestFolder::new("files-leftovers");
        let target = folder.write("a.exe", "present");
        folder.write("a.exe.install-new", "half");
        folder.write("a.exe.install-old", "older");
        folder.write("a.exe.old", "of the user");
        let mut replacement = Replacement::prepare([(text("new"), target)]).unwrap();
        replacement.undo();
        assert_eq!(
            folder.list(),
            files(&[("a.exe", "present"), ("a.exe.old", "of the user")])
        );
    }
}
