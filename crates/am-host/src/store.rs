//! Message storage for the host: what users sent and what arrived for them. This is the
//! application-facing store; the bundle store used for forwarding belongs to the
//! forwarder (`dtn-core` has its own).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::auth::Principal;
use crate::error::HostError;
use crate::message::{Flow, Lifecycle, MessageId, MessageRecord};

/// Which messages to list.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// Only this direction.
    pub flow: Option<Flow>,
    /// Only messages sent by this local user.
    pub owner: Option<String>,
    /// The inbox view of a node: inbound messages plus local ones addressed to it.
    pub inbox_of: Option<String>,
    /// Leave out mail for persons that this principal neither wrote nor is the recipient
    /// of; from an inbox, all that is not for them.
    pub reader: Option<Principal>,
    /// Only messages with `seq` greater than this.
    pub after_seq: Option<u64>,
    /// At most this many, newest kept (0 = no limit).
    pub limit: usize,
}

impl Query {
    fn matches(&self, r: &MessageRecord) -> bool {
        self.flow.is_none_or(|f| f == r.flow)
            && self
                .owner
                .as_ref()
                .is_none_or(|o| r.owner.as_ref() == Some(o))
            && self.inbox_of.as_ref().is_none_or(|n| {
                // Mail written here for a person who came here since is theirs to read too.
                r.flow == Flow::Inbound
                    || (r.state == Lifecycle::Delivered && (r.is_for_node(n) || r.is_personal()))
            })
            && self.after_seq.is_none_or(|s| r.seq > s)
            && self.reader.as_ref().is_none_or(|p| {
                !r.is_personal()
                    || r.is_for_person(p)
                    || (self.inbox_of.is_none() && r.owner.as_deref() == Some(&p.name))
            })
    }
}

/// Keeps messages.
pub trait MessageStore: Send + Sync {
    /// Short name.
    fn kind(&self) -> &'static str;

    /// Insert a message, assigning `seq`. Returns `false` if the id already exists.
    ///
    /// # Errors
    /// Storage failure.
    fn put(&self, rec: MessageRecord) -> Result<bool, HostError>;

    /// Look up a message.
    fn get(&self, id: &MessageId) -> Option<MessageRecord>;

    /// Change a message's state.
    ///
    /// # Errors
    /// [`HostError::NotFound`], or storage failure.
    fn set_state(
        &self,
        id: &MessageId,
        state: Lifecycle,
        now_ms: u64,
    ) -> Result<MessageRecord, HostError>;

    /// Matching messages, oldest first.
    fn list(&self, q: &Query) -> Vec<MessageRecord>;
}

/// Messages in memory; lost on restart.
#[derive(Debug, Default)]
pub struct MemoryStore {
    inner: RwLock<(u64, BTreeMap<MessageId, MessageRecord>)>,
}

impl MemoryStore {
    fn insert_loaded(&self, rec: MessageRecord) {
        let mut g = self.inner.write().expect("lock");
        g.0 = g.0.max(rec.seq);
        g.1.insert(rec.id, rec);
    }

    fn put_inner(&self, mut rec: MessageRecord) -> Option<MessageRecord> {
        let mut g = self.inner.write().expect("lock");
        if g.1.contains_key(&rec.id) {
            return None;
        }
        g.0 += 1;
        rec.seq = g.0;
        g.1.insert(rec.id, rec.clone());
        Some(rec)
    }
}

impl MessageStore for MemoryStore {
    fn kind(&self) -> &'static str {
        "memory"
    }

    fn put(&self, rec: MessageRecord) -> Result<bool, HostError> {
        Ok(self.put_inner(rec).is_some())
    }

    fn get(&self, id: &MessageId) -> Option<MessageRecord> {
        self.inner.read().expect("lock").1.get(id).cloned()
    }

    fn set_state(
        &self,
        id: &MessageId,
        state: Lifecycle,
        now_ms: u64,
    ) -> Result<MessageRecord, HostError> {
        let mut g = self.inner.write().expect("lock");
        let r =
            g.1.get_mut(id)
                .ok_or_else(|| HostError::NotFound(format!("message {id}")))?;
        r.state = state;
        r.updated_ms = now_ms;
        Ok(r.clone())
    }

    fn list(&self, q: &Query) -> Vec<MessageRecord> {
        let g = self.inner.read().expect("lock");
        let mut v: Vec<_> = g.1.values().filter(|r| q.matches(r)).cloned().collect();
        v.sort_by_key(|r| r.seq);
        if q.limit > 0 && v.len() > q.limit {
            v.drain(..v.len() - q.limit);
        }
        v
    }
}

/// Messages as one JSON file each under `<state_dir>/messages`, cached in memory.
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
    mem: MemoryStore,
}

impl FileStore {
    /// Open (and load) a store directory.
    ///
    /// # Errors
    /// I/O failure. Unreadable files are skipped with a warning.
    pub fn open(dir: &Path) -> Result<Self, HostError> {
        std::fs::create_dir_all(dir)?;
        let mem = MemoryStore::default();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                match std::fs::read(&path).map(|b| serde_json::from_slice::<MessageRecord>(&b)) {
                    Ok(Ok(rec)) => mem.insert_loaded(rec),
                    _ => tracing::warn!(path = %path.display(), "skipping unreadable message file"),
                }
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            mem,
        })
    }

    fn write(&self, rec: &MessageRecord) -> Result<(), HostError> {
        let path = self.dir.join(format!("{}.json", rec.id));
        let tmp = path.with_extension("tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(rec).map_err(|e| HostError::Config(e.to_string()))?,
        )?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }
}

impl MessageStore for FileStore {
    fn kind(&self) -> &'static str {
        "file"
    }

    fn put(&self, rec: MessageRecord) -> Result<bool, HostError> {
        match self.mem.put_inner(rec) {
            Some(stored) => self.write(&stored).map(|()| true),
            None => Ok(false),
        }
    }

    fn get(&self, id: &MessageId) -> Option<MessageRecord> {
        self.mem.get(id)
    }

    fn set_state(
        &self,
        id: &MessageId,
        state: Lifecycle,
        now_ms: u64,
    ) -> Result<MessageRecord, HostError> {
        let r = self.mem.set_state(id, state, now_ms)?;
        self.write(&r)?;
        Ok(r)
    }

    fn list(&self, q: &Query) -> Vec<MessageRecord> {
        self.mem.list(q)
    }
}
