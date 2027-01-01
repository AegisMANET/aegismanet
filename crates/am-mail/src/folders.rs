//! What a person's mail program keeps here besides the messages of the mesh: which ones
//! are read or deleted, and folders of their own, such as `Drafts` and `Trash`.
//!
//! `INBOX` and `Sent` show the node's messages. Deleting one there only hides it from this
//! person's mail program. Every other folder holds copies, which never leave the node.
//! It is all in `mail/<identity id>` in the node's state folder.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use am_host::util::{hex, now_ms};
use am_host::Principal;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// `\Seen`
pub const SEEN: u8 = 1;
/// `\Answered`
pub const ANSWERED: u8 = 2;
/// `\Flagged`
pub const FLAGGED: u8 = 4;
/// `\Deleted`
pub const DELETED: u8 = 8;
/// `\Draft`
pub const DRAFT: u8 = 16;
/// Expunged from `INBOX` or `Sent`, which IMAP has no flag for.
pub const GONE: u8 = 128;

/// The folders everyone has, and what IMAP calls their use (RFC 6154).
pub const DEFAULTS: [(&str, &str); 4] = [
    ("Drafts", "\\Drafts"),
    ("Archive", "\\Archive"),
    ("Junk", "\\Junk"),
    ("Trash", "\\Trash"),
];

/// All copies of one person together. Beyond it, the oldest mail in `Trash` goes.
const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FOLDERS: usize = 100;
const MAX_NAME: usize = 200;
const INDEX: &str = "index.json";

/// A mail in one of a person's own folders.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kept {
    /// Unique in the folder.
    pub uid: u64,
    /// Flag bits.
    pub flags: u8,
    /// When the message was made, ms since the Unix epoch.
    pub date_ms: u64,
    size: u64,
    /// The message of the mesh that this is a copy of: see [`mesh_key`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
}

impl Kept {
    /// A mail to put into a folder with [`Book::add`].
    #[must_use]
    pub const fn new(flags: u8, date_ms: u64, of: Option<String>) -> Self {
        Self {
            uid: 0,
            flags,
            date_ms,
            size: 0,
            of,
        }
    }
}

/// One of a person's own folders.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    /// UIDVALIDITY; never the same for two folders.
    pub validity: u32,
    /// The next uid.
    pub next: u64,
    /// By uid.
    pub mail: Vec<Kept>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Index {
    /// Flags of messages of the mesh, by [`mesh_key`]. Without an entry they are as new.
    flags: BTreeMap<String, u8>,
    /// How often deleted messages came back to `INBOX` or `Sent`: each time the folder's
    /// UIDVALIDITY changes, as a mail program would not look for an old uid.
    restored: BTreeMap<String, u32>,
    folders: BTreeMap<String, Folder>,
}

/// What is kept about one message of the mesh in `INBOX` or `Sent`.
#[must_use]
pub fn mesh_key(folder: &str, id: &str) -> String {
    format!("{folder}/{id}")
}

/// One person's folders.
pub struct Book {
    /// Without one, everything is in memory.
    dir: Option<PathBuf>,
    index: Index,
    texts: HashMap<(u32, u64), Vec<u8>>,
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)
}

fn refused(why: &str) -> io::Error {
    io::Error::other(why)
}

impl Book {
    fn open(dir: Option<PathBuf>) -> Self {
        let index = dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join(INDEX)).ok())
            .and_then(|b| {
                serde_json::from_slice(&b)
                    .map_err(
                        |e| tracing::warn!(error = %e, "mail folders unreadable, starting anew"),
                    )
                    .ok()
            })
            .unwrap_or_default();
        let mut b = Self {
            dir,
            index,
            texts: HashMap::new(),
        };
        for (name, _) in DEFAULTS {
            b.add_folder(name);
        }
        b
    }

    fn save(&self) -> io::Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        std::fs::create_dir_all(dir)?;
        write_private(&dir.join(INDEX), &serde_json::to_vec(&self.index)?)
    }

    fn add_folder(&mut self, name: &str) {
        if self.index.folders.contains_key(name) {
            return;
        }
        let now = u32::try_from(now_ms() / 1000).unwrap_or(1);
        let taken = self.index.folders.values().map(|f| f.validity).max();
        self.index.folders.insert(
            name.into(),
            Folder {
                validity: now.max(taken.unwrap_or(0) + 1),
                next: 1,
                mail: Vec::new(),
            },
        );
    }

    fn path(&self, validity: u32, uid: u64) -> Option<PathBuf> {
        Some(self.dir.as_ref()?.join(format!("{validity}-{uid}.eml")))
    }

    /// The person's own folders.
    #[must_use]
    pub const fn folders(&self) -> &BTreeMap<String, Folder> {
        &self.index.folders
    }

    /// The real name of a folder, which may be asked for in other capitals.
    #[must_use]
    pub fn folder_name(&self, name: &str) -> Option<String> {
        let mut names = self.index.folders.keys();
        names.find(|k| k.eq_ignore_ascii_case(name)).cloned()
    }

    /// Flags of a message of the mesh, if they ever changed.
    #[must_use]
    pub fn mesh_flags(&self, key: &str) -> Option<u8> {
        self.index.flags.get(key).copied()
    }

    /// How often messages came back to `INBOX` or `Sent`.
    #[must_use]
    pub fn restored(&self, folder: &str) -> u32 {
        self.index.restored.get(folder).copied().unwrap_or(0)
    }

    /// Set flags of messages of the mesh.
    ///
    /// # Errors
    /// They can't be saved.
    pub fn set_mesh_flags(&mut self, set: Vec<(String, u8)>) -> io::Result<()> {
        self.index.flags.extend(set);
        self.save()
    }

    /// Show deleted messages of the mesh in their folder again.
    ///
    /// # Errors
    /// It can't be saved.
    pub fn restore(&mut self, folder: &str, keys: &[String]) -> io::Result<()> {
        for k in keys {
            if let Some(f) = self.index.flags.get_mut(k) {
                *f &= !(GONE | DELETED);
            }
        }
        *self.index.restored.entry(folder.into()).or_default() += 1;
        self.save()
    }

    /// Forget the flags of messages that the node no longer has; `has` says which.
    pub fn prune(&mut self, folder: &str, has: impl Fn(&str) -> bool) {
        let prefix = mesh_key(folder, "");
        self.index
            .flags
            .retain(|k, _| k.strip_prefix(&prefix).is_none_or(&has));
    }

    /// Flags that are kept for messages of `INBOX` or `Sent`.
    #[must_use]
    pub fn kept_flags(&self, folder: &str) -> usize {
        let prefix = mesh_key(folder, "");
        let flags = self.index.flags.keys();
        flags.filter(|k| k.starts_with(&prefix)).count()
    }

    /// Set flags in one of the person's own folders.
    ///
    /// # Errors
    /// They can't be saved.
    pub fn set_flags(&mut self, folder: &str, set: &[(u64, u8)]) -> io::Result<()> {
        if let Some(f) = self.index.folders.get_mut(folder) {
            for m in &mut f.mail {
                if let Some((_, flags)) = set.iter().find(|(u, _)| *u == m.uid) {
                    m.flags = *flags;
                }
            }
        }
        self.save()
    }

    /// The text of a copy.
    #[must_use]
    pub fn text(&self, folder: &str, uid: u64) -> Option<Vec<u8>> {
        let v = self.index.folders.get(folder)?.validity;
        match self.path(v, uid) {
            Some(p) => std::fs::read(p).ok(),
            None => self.texts.get(&(v, uid)).cloned(),
        }
    }

    /// Put copies into a folder. Returns their uids.
    ///
    /// # Errors
    /// There is no room, or they can't be saved.
    pub fn add(&mut self, folder: &str, mail: Vec<(Vec<u8>, Kept)>) -> io::Result<Vec<u64>> {
        let new: u64 = mail.iter().map(|(t, _)| t.len() as u64).sum();
        self.make_room(new)?;
        if let Some(d) = &self.dir {
            std::fs::create_dir_all(d)?;
        }
        let mut uids = Vec::new();
        for (text, mut m) in mail {
            let f = self.index.folders.get_mut(folder);
            let f = f.ok_or_else(|| refused("no such folder"))?;
            (m.uid, m.size) = (f.next, text.len() as u64);
            let v = f.validity;
            f.next += 1;
            let uid = m.uid;
            // Before the entry, so that none is without its text.
            match self.path(v, uid) {
                Some(p) => write_private(&p, &text)?,
                None => {
                    self.texts.insert((v, uid), text);
                }
            }
            if let Some(f) = self.index.folders.get_mut(folder) {
                f.mail.push(m);
            }
            uids.push(uid);
        }
        self.save()?;
        Ok(uids)
    }

    fn make_room(&mut self, new: u64) -> io::Result<()> {
        loop {
            let all = self.index.folders.values().flat_map(|f| &f.mail);
            if all.map(|m| m.size).sum::<u64>() + new <= MAX_BYTES {
                return Ok(());
            }
            let trash = self.index.folders.get("Trash");
            let Some(oldest) = trash.and_then(|f| f.mail.first()).map(|m| m.uid) else {
                return Err(refused("your mail folders are full, delete some mail"));
            };
            self.remove("Trash", &[oldest])?;
        }
    }

    /// Remove copies for good.
    ///
    /// # Errors
    /// It can't be saved.
    pub fn remove(&mut self, folder: &str, uids: &[u64]) -> io::Result<()> {
        let Some(f) = self.index.folders.get_mut(folder) else {
            return Ok(());
        };
        let v = f.validity;
        f.mail.retain(|m| !uids.contains(&m.uid));
        self.save()?;
        self.drop_texts(v, uids);
        Ok(())
    }

    fn drop_texts(&mut self, validity: u32, uids: &[u64]) {
        for uid in uids {
            match self.path(validity, *uid) {
                Some(p) => drop(std::fs::remove_file(p)),
                None => drop(self.texts.remove(&(validity, *uid))),
            }
        }
    }

    /// Make a folder.
    ///
    /// # Errors
    /// It can't be made; the text says why.
    pub fn create(&mut self, name: &str) -> io::Result<()> {
        let bad = |c: char| c.is_control() || matches!(c, '*' | '%');
        if name.is_empty() || name.len() > MAX_NAME || name.contains(bad) {
            return Err(refused("not a name for a folder"));
        }
        if self.index.folders.len() >= MAX_FOLDERS {
            return Err(refused("too many folders"));
        }
        self.add_folder(name);
        self.save()
    }

    /// Delete a folder and what is in it.
    ///
    /// # Errors
    /// It can't be deleted; the text says why.
    pub fn delete(&mut self, name: &str) -> io::Result<()> {
        if DEFAULTS.iter().any(|(d, _)| *d == name) {
            return Err(refused("this folder is always there"));
        }
        let Some(f) = self.index.folders.remove(name) else {
            return Err(refused("no such folder"));
        };
        self.save()?;
        let uids: Vec<u64> = f.mail.iter().map(|m| m.uid).collect();
        self.drop_texts(f.validity, &uids);
        Ok(())
    }

    /// Rename a folder and those in it.
    ///
    /// # Errors
    /// It can't be renamed; the text says why.
    pub fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        if DEFAULTS.iter().any(|(d, _)| *d == from) {
            return Err(refused("this folder is always there"));
        }
        self.create(to)?;
        let inside = format!("{from}/");
        let old: Vec<String> = self.index.folders.keys().cloned().collect();
        for name in old {
            let new = if name == from {
                to.to_string()
            } else if let Some(rest) = name.strip_prefix(&inside) {
                format!("{to}/{rest}")
            } else {
                continue;
            };
            if let Some(f) = self.index.folders.remove(&name) {
                self.index.folders.insert(new, f);
            }
        }
        self.save()
    }
}

/// Everyone's folders at this node.
pub struct Books {
    dir: Option<PathBuf>,
    open: Mutex<HashMap<String, Arc<Mutex<Book>>>>,
    /// Counts changes, so that a person's other connections look again.
    pub changed: watch::Sender<u64>,
}

impl Books {
    /// `dir` is the `mail` folder; without one, nothing outlives the node.
    #[must_use]
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            open: Mutex::default(),
            changed: watch::Sender::new(0),
        }
    }

    /// The folders of a person.
    #[must_use]
    pub fn of(&self, p: &Principal) -> Arc<Mutex<Book>> {
        let key = p
            .person
            .as_ref()
            .map_or_else(|| hex(p.name.as_bytes()), |x| x.identity_id.clone());
        let dir = self.dir.as_ref().map(|d| d.join(&key));
        let mut open = self.open.lock().expect("lock");
        // An admin may have forgotten the person since.
        if dir.as_ref().is_some_and(|d| !d.join(INDEX).exists()) {
            open.remove(&key);
        }
        open.entry(key)
            .or_insert_with(|| {
                let b = Book::open(dir);
                if let Err(e) = b.save() {
                    tracing::warn!(error = %e, "mail folders can't be saved");
                }
                Arc::new(Mutex::new(b))
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_outlive_a_restart_and_make_room_from_the_trash() {
        let dir = std::env::temp_dir().join(format!(
            "am-folders-{}",
            hex(&am_host::util::random_bytes::<8>())
        ));
        let mut b = Book::open(Some(dir.clone()));
        b.create("Water/2027").unwrap();
        b.rename("Water/2027", "Wells").unwrap();
        b.add("Drafts", vec![(b"one".to_vec(), Kept::new(0, 1, None))])
            .unwrap();
        b.set_mesh_flags(vec![(mesh_key("INBOX", "ab"), SEEN | GONE)])
            .unwrap();
        let mut b = Book::open(Some(dir.clone()));
        assert!(b.folders().contains_key("Wells") && !b.folders().contains_key("Water/2027"));
        assert_eq!(b.text("Drafts", 1).as_deref(), Some(&b"one"[..]));
        assert_eq!(b.mesh_flags("INBOX/ab"), Some(SEEN | GONE));
        b.restore("INBOX", &["INBOX/ab".into()]).unwrap();
        assert_eq!(
            (b.mesh_flags("INBOX/ab"), b.restored("INBOX")),
            (Some(SEEN), 1)
        );
        assert!(b.delete("Trash").is_err() && b.delete("Wells").is_ok());

        let half = usize::try_from(MAX_BYTES / 2).unwrap();
        b.add("Trash", vec![(vec![b'x'; half], Kept::new(0, 1, None))])
            .unwrap();
        b.add("Archive", vec![(vec![b'x'; half], Kept::new(0, 2, None))])
            .unwrap();
        assert!(b.folders()["Trash"].mail.is_empty());
        assert!(b
            .add("Archive", vec![(vec![b'x'; half], Kept::new(0, 3, None))])
            .is_err());
        assert_eq!(b.folders()["Drafts"].mail.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
