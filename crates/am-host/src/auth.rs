//! Who is calling: bearer tokens for REST and the web UI, and username plus token for
//! SMTP and IMAP. Pluggable so a deployment can bring its own scheme (for example
//! responder credentials issued by an agency).

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::util;

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// User name; also the mailbox name.
    pub name: String,
    /// The person's full name, for people to read. Optional; not unique.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub full_name: String,
    /// May change configuration, drivers, profiles and components.
    pub admin: bool,
    /// Holds a responder credential (may send responder-only classes).
    pub responder: bool,
    /// For a signed-in person: who they are. `None` for local accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<crate::persons::PersonRef>,
}

impl Principal {
    /// An ordinary user.
    #[must_use]
    pub fn user(name: &str) -> Self {
        Self {
            name: name.into(),
            full_name: String::new(),
            admin: false,
            responder: false,
            person: None,
        }
    }
}

/// Checks credentials.
pub trait Authenticator: Send + Sync {
    /// Short name of the implementation.
    fn kind(&self) -> &'static str;

    /// Look up a bearer token.
    fn by_token(&self, token: &str) -> Option<Principal>;

    /// Check a user name and password (for mail clients the password is the user's token).
    fn by_password(&self, user: &str, password: &str) -> Option<Principal> {
        self.by_token(password).filter(|p| p.name == user)
    }

    /// Users, without secrets.
    fn users(&self) -> Vec<Principal>;

    /// Create a user and return their new token.
    ///
    /// # Errors
    /// [`HostError::Unsupported`] if this authenticator has a fixed user list.
    fn add_user(&self, _user: Principal) -> Result<String, HostError> {
        Err(HostError::Unsupported(format!(
            "{} cannot add users",
            self.kind()
        )))
    }

    /// Change a user's full name and roles (promote or demote). The token stays the same.
    ///
    /// # Errors
    /// [`HostError::Unsupported`] if this authenticator has a fixed user list.
    fn update_user(&self, _user: Principal) -> Result<(), HostError> {
        Err(HostError::Unsupported(format!(
            "{} cannot change users",
            self.kind()
        )))
    }

    /// Give a user a new token (also their mail password); the old one stops working.
    ///
    /// # Errors
    /// [`HostError::Unsupported`] if this authenticator has a fixed user list.
    fn new_token(&self, _name: &str) -> Result<String, HostError> {
        Err(HostError::Unsupported(format!(
            "{} cannot issue tokens",
            self.kind()
        )))
    }

    /// Remove a user.
    ///
    /// # Errors
    /// [`HostError::Unsupported`] if this authenticator has a fixed user list.
    fn remove_user(&self, _name: &str) -> Result<(), HostError> {
        Err(HostError::Unsupported(format!(
            "{} cannot remove users",
            self.kind()
        )))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserEntry {
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    full_name: String,
    token: String,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    responder: bool,
}

impl UserEntry {
    fn principal(&self) -> Principal {
        Principal {
            name: self.name.clone(),
            full_name: self.full_name.clone(),
            admin: self.admin,
            responder: self.responder,
            person: None,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UserFile {
    #[serde(default)]
    user: Vec<UserEntry>,
}

/// Users and tokens in a TOML file (`users.toml` in the state directory). The first run
/// creates an `admin` user with a random token.
#[derive(Debug)]
pub struct TokenFileAuth {
    path: Option<PathBuf>,
    users: RwLock<Vec<UserEntry>>,
}

/// A new random token.
#[must_use]
pub fn new_token() -> String {
    util::hex(&util::random_bytes::<24>())
}

impl TokenFileAuth {
    /// Load `path`, creating it with an admin user if it does not exist. Returns the
    /// authenticator and, on first run, the new admin token.
    ///
    /// # Errors
    /// I/O or parse errors.
    pub fn open(path: &Path) -> Result<(Self, Option<String>), HostError> {
        let (users, created) = if path.exists() {
            let f: UserFile = toml::from_str(&std::fs::read_to_string(path)?)?;
            (f.user, None)
        } else {
            let token = new_token();
            let admin = UserEntry {
                full_name: String::new(),
                name: "admin".into(),
                token: token.clone(),
                admin: true,
                responder: false,
            };
            (vec![admin], Some(token))
        };
        let me = Self {
            path: Some(path.to_path_buf()),
            users: RwLock::new(users),
        };
        if created.is_some() {
            me.save()?;
        }
        Ok((me, created))
    }

    /// An in-memory user list, for tests. Each entry is (name, token, admin, responder).
    #[must_use]
    pub fn in_memory(users: &[(&str, &str, bool, bool)]) -> Self {
        let users = users
            .iter()
            .map(|(n, t, a, r)| UserEntry {
                full_name: String::new(),
                name: (*n).into(),
                token: (*t).into(),
                admin: *a,
                responder: *r,
            })
            .collect();
        Self {
            path: None,
            users: RwLock::new(users),
        }
    }

    /// Admin names and tokens, for the operator's console (`am-node token`).
    #[must_use]
    pub fn admin_tokens(&self) -> Vec<(String, String)> {
        self.users
            .read()
            .expect("lock")
            .iter()
            .filter(|u| u.admin)
            .map(|u| (u.name.clone(), u.token.clone()))
            .collect()
    }

    fn save(&self) -> Result<(), HostError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = UserFile {
            user: self.users.read().expect("lock").clone(),
        };
        let text = toml::to_string(&file).map_err(|e| HostError::Config(e.to_string()))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        write_private(path, &text)
    }
}

/// A full name as stored: trimmed, at most 100 characters, no control characters.
fn clean_full_name(s: &str) -> Result<String, HostError> {
    let s = s.trim();
    if s.chars().count() > 100 || s.chars().any(char::is_control) {
        return Err(HostError::Refused(
            "a full name is at most 100 characters, on one line".into(),
        ));
    }
    Ok(s.to_string())
}

/// Write a file readable only by its owner where the platform supports it.
pub(crate) fn write_private(path: &Path, text: &str) -> Result<(), HostError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl Authenticator for TokenFileAuth {
    fn kind(&self) -> &'static str {
        "token-file"
    }

    fn by_token(&self, token: &str) -> Option<Principal> {
        let users = self.users.read().expect("lock");
        // Check every entry so timing does not reveal which one matched.
        let mut found = None;
        for u in users.iter() {
            if util::ct_eq(u.token.as_bytes(), token.as_bytes()) {
                found = Some(u.principal());
            }
        }
        found
    }

    fn users(&self) -> Vec<Principal> {
        self.users
            .read()
            .expect("lock")
            .iter()
            .map(UserEntry::principal)
            .collect()
    }

    fn add_user(&self, user: Principal) -> Result<String, HostError> {
        let valid = !user.name.is_empty()
            && user.name.len() <= 64
            && user
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if !valid {
            return Err(HostError::Refused(
                "user names are 1-64 of a-z, 0-9, '-', '_', '.'".into(),
            ));
        }
        let token = new_token();
        {
            let mut users = self.users.write().expect("lock");
            if users.iter().any(|u| u.name == user.name) {
                return Err(HostError::Conflict(format!("user {} exists", user.name)));
            }
            users.push(UserEntry {
                name: user.name,
                full_name: clean_full_name(&user.full_name)?,
                token: token.clone(),
                admin: user.admin,
                responder: user.responder,
            });
        }
        self.save()?;
        Ok(token)
    }

    fn update_user(&self, user: Principal) -> Result<(), HostError> {
        {
            let mut users = self.users.write().expect("lock");
            if !user.admin && !users.iter().any(|u| u.admin && u.name != user.name) {
                return Err(HostError::Refused("cannot demote the last admin".into()));
            }
            let entry = users
                .iter_mut()
                .find(|u| u.name == user.name)
                .ok_or_else(|| HostError::NotFound(format!("user {}", user.name)))?;
            entry.full_name = clean_full_name(&user.full_name)?;
            entry.admin = user.admin;
            entry.responder = user.responder;
        }
        self.save()
    }

    fn new_token(&self, name: &str) -> Result<String, HostError> {
        let token = new_token();
        {
            let mut users = self.users.write().expect("lock");
            let entry = users
                .iter_mut()
                .find(|u| u.name == name)
                .ok_or_else(|| HostError::NotFound(format!("user {name}")))?;
            entry.token.clone_from(&token);
        }
        self.save()?;
        Ok(token)
    }

    fn remove_user(&self, name: &str) -> Result<(), HostError> {
        {
            let mut users = self.users.write().expect("lock");
            if !users.iter().any(|u| u.name == name) {
                return Err(HostError::NotFound(format!("user {name}")));
            }
            if !users.iter().any(|u| u.admin && u.name != name) {
                return Err(HostError::Refused("cannot remove the last admin".into()));
            }
            users.retain(|u| u.name != name);
        }
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_run_creates_admin() {
        let dir =
            std::env::temp_dir().join(format!("am-auth-{}", util::hex(&util::random_bytes::<6>())));
        let path = dir.join("users.toml");
        let (auth, token) = TokenFileAuth::open(&path).unwrap();
        let token = token.unwrap();
        assert!(auth.by_token(&token).unwrap().admin);
        let t2 = auth.add_user(Principal::user("bob")).unwrap();
        let (again, none) = TokenFileAuth::open(&path).unwrap();
        assert!(none.is_none());
        assert_eq!(again.by_password("bob", &t2).unwrap().name, "bob");
        assert!(again.by_password("admin", &t2).is_none());
        assert!(again.remove_user("admin").is_err());
        let mut bob = Principal::user("bob");
        bob.admin = true;
        bob.responder = true;
        again.update_user(bob).unwrap();
        let (third, _) = TokenFileAuth::open(&path).unwrap();
        let b = third.by_password("bob", &t2).unwrap();
        assert!(b.admin && b.responder);
        third.update_user(Principal::user("admin")).unwrap();
        assert!(third.update_user(Principal::user("bob")).is_err());
        assert!(third.update_user(Principal::user("nobody")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
