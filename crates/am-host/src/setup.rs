//! Setting a new node up in the browser.
//!
//! An installed node starts by itself, before anyone has named it or can sign in. Until
//! its owner has done that, the file `first-run` is in the state folder, and
//! [`crate::Node::set_up`] makes the first person, who gets admin rights, for whoever
//! gives a one-time code. `am-node open` makes the code: it puts only the code's hash in
//! that file, for which it needs the rights of the computer's administrator, and opens
//! the page with the code in the address. So another user of the computer cannot claim
//! the node first, and nobody has to read or type a secret.

use std::io::Write as _;
use std::path::Path;

use crate::error::HostError;
use crate::util;

const FILE: &str = "first-run";
/// Codes that work at the same time: someone may open the page more than once.
const CODES: usize = 8;

/// Mark the node in `state_dir` as new.
///
/// # Errors
/// The file cannot be written.
pub fn begin(state_dir: &Path) -> Result<(), HostError> {
    std::fs::create_dir_all(state_dir)?;
    crate::vault::write_private(&state_dir.join(FILE), b"")
}

/// Whether the node in `state_dir` is new: nobody has set it up yet.
#[must_use]
pub fn pending(state_dir: &Path) -> bool {
    state_dir.join(FILE).exists()
}

/// A new one-time code, and the hash to give to [`allow`].
#[must_use]
pub fn new_code() -> (String, String) {
    let code = crate::auth::new_token();
    let hash = hash(&code);
    (code, hash)
}

fn hash(code: &str) -> String {
    blake3::hash(code.as_bytes()).to_hex().to_string()
}

/// Let whoever has the code with this hash set the node up.
///
/// # Errors
/// Not a hash, the node is set up already ([`HostError::Conflict`]), or the file cannot
/// be written: [`HostError::Io`] with `PermissionDenied` for a user without the right.
pub fn allow(state_dir: &Path, hash: &str) -> Result<(), HostError> {
    if util::unhex::<32>(hash).is_none() {
        return Err(HostError::Refused("not the hash of a code".into()));
    }
    let path = state_dir.join(FILE);
    // Add to the file instead of replacing it: an administrator runs this, and the file
    // must stay the node's own. It is never a link unless someone tampered with it.
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(HostError::Refused(format!(
                "{} is not an ordinary file",
                path.display()
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(HostError::Conflict("this node is set up already".into()))
        }
        Err(e) => return Err(e.into()),
    }
    let mut f = std::fs::OpenOptions::new().append(true).open(&path)?;
    writeln!(f, "{}", hash.to_ascii_lowercase())?;
    Ok(())
}

/// Whether `code` may set the node up.
pub(crate) fn allowed(state_dir: &Path, code: &str) -> bool {
    let given = hash(code);
    std::fs::read_to_string(state_dir.join(FILE)).is_ok_and(|s| {
        s.lines()
            .rev()
            .take(CODES)
            .any(|l| util::ct_eq(l.trim().as_bytes(), given.as_bytes()))
    })
}

/// The node is set up: no code works any more.
pub(crate) fn finish(state_dir: &Path) -> Result<(), HostError> {
    Ok(std::fs::remove_file(state_dir.join(FILE))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_works_from_when_it_is_allowed_until_the_node_is_set_up() {
        let dir = std::env::temp_dir().join(format!(
            "am-setup-{}",
            util::hex(&util::random_bytes::<6>())
        ));
        let (code, hash) = new_code();
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!pending(&dir));
        assert!(matches!(allow(&dir, &hash), Err(HostError::Conflict(_))));

        begin(&dir).unwrap();
        assert!(pending(&dir));
        assert!(!allowed(&dir, &code) && !allowed(&dir, ""));
        assert!(allow(&dir, "abc").is_err());
        allow(&dir, &hash).unwrap();
        let (second, hash) = new_code();
        allow(&dir, &hash).unwrap();
        assert!(allowed(&dir, &code) && allowed(&dir, &second));
        assert!(!allowed(&dir, &hash));

        finish(&dir).unwrap();
        assert!(!pending(&dir) && !allowed(&dir, &code));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
