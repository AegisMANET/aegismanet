//! `am-cli trust`: root keys, issuer keys and credential chains.
//!
//! - A **root** is an organisation's key, split into threshold shares (FROST, RFC 9591)
//!   so that no single device or person holds it. `root-keygen` makes one, `reshare`
//!   moves it to a new set of share holders, and `issue --share ... --share ...` signs
//!   with enough shares on one offline machine. The signature is a plain Ed25519
//!   signature: nodes check it like any other.
//! - An **issuer** (intermediate) is a single Ed25519 key held by a branch, a hospital
//!   or a coordinator team, made with `keygen`, certified by its root with a
//!   `credential.issue` credential, and used to issue field credentials.
//! - A **chain** is a text file of hex: the leaf credential first, then its issuers'
//!   credentials up to the one the root signed. Nodes take chains in that form, for
//!   example as a gateway's `gateway-credential` file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use am_geo::Cell;
use am_trust::{
    verify_chain, Credential, CredentialBody, Request, Revocations, Role, RoleSet, Root,
    TrustConfig,
};
use clap::{Args, Subcommand};
use ed25519_dalek::{Signer as _, SigningKey};
use frost_ed25519 as frost;
use frost_ed25519::rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

type R<T> = Result<T, String>;

/// `am-cli trust` subcommands.
#[derive(Subcommand)]
pub enum Cmd {
    /// Make a threshold root key and write one share file per holder. Offline only.
    RootKeygen {
        /// Who the root is, for people ("AegisMANET mesh coordinators").
        #[arg(long)]
        name: String,
        /// Shares needed to sign.
        #[arg(long)]
        threshold: u16,
        /// Shares made.
        #[arg(long)]
        shares: u16,
        /// Directory for `root-public.json` and `share-<n>.json`.
        #[arg(long)]
        out: PathBuf,
    },
    /// Move a root to new share holders (new threshold or count), same public key.
    /// Brings the whole key together for a moment: offline only.
    Reshare {
        /// Share files, at least the threshold.
        #[arg(long = "share", required = true)]
        shares_in: Vec<PathBuf>,
        /// Shares needed to sign from now on.
        #[arg(long)]
        threshold: u16,
        /// Shares made.
        #[arg(long)]
        shares: u16,
        /// Directory for the new files.
        #[arg(long)]
        out: PathBuf,
    },
    /// Make a single Ed25519 key for an issuer (intermediate).
    Keygen {
        /// Who holds it ("AegisMANET coordinators, Spain").
        #[arg(long)]
        name: String,
        /// Key file to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Issue a credential, signed by a root's shares or an issuer's key.
    Issue(Issue),
    /// Print a chain.
    Show {
        /// Chain file.
        chain: PathBuf,
    },
    /// Check a chain against roots, as a node would.
    Verify {
        /// Chain file.
        chain: PathBuf,
        /// A root, as `<key hex>=<role>,<role>`; repeat for several.
        #[arg(long = "root", required = true)]
        roots: Vec<String>,
        /// The role to check for.
        #[arg(long)]
        role: String,
        /// A place it must cover: an H3 cell in hex, or `lat,lng`.
        #[arg(long)]
        at: Option<String>,
    },
    /// Print the `[[trust.roots]]` entry for a node's configuration.
    RootEntry {
        /// `root-public.json`.
        root: PathBuf,
        /// Roles this deployment accepts from the root.
        #[arg(long, value_delimiter = ',', required = true)]
        roles: Vec<String>,
    },
}

/// `am-cli trust issue`.
#[derive(Args)]
pub struct Issue {
    /// Key the roles are given to (64 hex digits), or a key file made by `keygen`.
    #[arg(long)]
    subject: String,
    /// Roles, comma separated (`gateway.operate,credential.issue`).
    #[arg(long, value_delimiter = ',', required = true)]
    roles: Vec<String>,
    /// Organisation lineage tag, 4 ASCII characters (`AMNT`). Set below the root and
    /// kept by every credential under it.
    #[arg(long)]
    org: Option<String>,
    /// Where it is valid: H3 cells in hex, or `lat,lng,res`. None: the issuer's scope.
    #[arg(long = "cell")]
    cells: Vec<String>,
    /// Days of validity.
    #[arg(long, default_value_t = 3)]
    days: u32,
    /// Further delegations allowed below it.
    #[arg(long, default_value_t = 0)]
    depth: u8,
    /// Incident id (16 hex digits), for field credentials.
    #[arg(long)]
    incident: Option<String>,
    /// The issuer's own chain (for credentials not signed by a root).
    #[arg(long)]
    parent: Option<PathBuf>,
    /// Root share files (signing as a root): at least the threshold.
    #[arg(long = "share")]
    shares: Vec<PathBuf>,
    /// Issuer key file (signing as an issuer).
    #[arg(long)]
    key: Option<PathBuf>,
    /// Chain file to write.
    #[arg(long)]
    out: PathBuf,
}

/// Run one subcommand.
///
/// # Errors
/// What went wrong, for the operator.
pub fn run(cmd: Cmd) -> R<()> {
    match cmd {
        Cmd::RootKeygen {
            name,
            threshold,
            shares,
            out,
        } => {
            let (secret, pubkeys) = frost::keys::generate_with_dealer(
                shares,
                threshold,
                frost::keys::IdentifierList::Default,
                OsRng,
            )
            .map_err(|e| format!("key generation: {e}"))?;
            let key = write_root(&out, &name, threshold, shares, &secret, &pubkeys)?;
            println!("root key {key}");
            println!("wrote {} share files to {}", shares, out.display());
            Ok(())
        }
        Cmd::Reshare {
            shares_in,
            threshold,
            shares,
            out,
        } => {
            let held = load_shares(&shares_in)?;
            let packages: Vec<frost::keys::KeyPackage> =
                held.iter().map(|h| h.package.clone()).collect();
            let whole = frost::keys::reconstruct(&packages)
                .map_err(|e| format!("not enough shares to rebuild the root: {e}"))?;
            let (secret, pubkeys) = frost::keys::split(
                &whole,
                shares,
                threshold,
                frost::keys::IdentifierList::Default,
                &mut OsRng,
            )
            .map_err(|e| format!("splitting: {e}"))?;
            let key = write_root(
                &out,
                &held[0].file.name,
                threshold,
                shares,
                &secret,
                &pubkeys,
            )?;
            if key != held[0].file.root {
                return Err("the new shares do not make the same root key".into());
            }
            println!("root key {key} (unchanged)");
            println!(
                "wrote {shares} share files to {}; destroy the old ones",
                out.display()
            );
            Ok(())
        }
        Cmd::Keygen { name, out } => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
            let sk = SigningKey::from_bytes(&seed);
            let f = IssuerKey {
                kind: ISSUER_KIND.into(),
                name,
                key: hex(&sk.verifying_key().to_bytes()),
                secret: hex(&seed),
            };
            write_new(&out, &json(&f)?)?;
            println!("issuer key {}", f.key);
            Ok(())
        }
        Cmd::Issue(i) => issue(i),
        Cmd::Show { chain } => {
            for (n, c) in read_chain(&chain)?.iter().enumerate() {
                println!("[{n}] {}", describe(c));
            }
            Ok(())
        }
        Cmd::Verify {
            chain,
            roots,
            role,
            at,
        } => {
            let chain = read_chain(&chain)?;
            let mut cfg = TrustConfig::default();
            for r in &roots {
                let (k, roles) = r
                    .split_once('=')
                    .ok_or_else(|| format!("root '{r}' is not <key>=<roles>"))?;
                let roles: Vec<String> = roles.split(',').map(str::to_owned).collect();
                cfg.roots.push(Root {
                    key: unhex32(k)?,
                    roles: role_set(&roles)?,
                });
            }
            let req = Request {
                role: parse_role(&role)?,
                cell: at
                    .as_deref()
                    .map(|a| parse_cell(a, Cell::AREA_RES))
                    .transpose()?,
                incident: None,
                now: now_min(),
            };
            let v = verify_chain(&cfg, &chain, &req, &Revocations::default())
                .map_err(|e| format!("refused: {e}"))?;
            println!(
                "valid: {} may act as {role} (organisation {}) until {}",
                hex(&v.subject),
                String::from_utf8_lossy(&v.org),
                minutes_text(v.not_after)
            );
            Ok(())
        }
        Cmd::RootEntry { root, roles } => {
            let f: RootPublic = read_json(&root, ROOT_KIND)?;
            role_set(&roles)?;
            println!("[[trust.roots]]");
            println!("name = {:?}", f.name);
            println!("key = \"{}\"", f.root);
            println!(
                "roles = [{}]",
                roles
                    .iter()
                    .map(|r| format!("{r:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(())
        }
    }
}

fn issue(i: Issue) -> R<()> {
    let parent = i.parent.as_deref().map(read_chain).transpose()?;
    let parent_top = parent.as_ref().and_then(|c| c.first());
    let subject = match unhex32(&i.subject) {
        Ok(k) => k,
        Err(_) => {
            let f: IssuerKey = read_json(Path::new(&i.subject), ISSUER_KIND)?;
            unhex32(&f.key)?
        }
    };
    let org = match (&i.org, parent_top) {
        (Some(o), _) => {
            let b = o.as_bytes();
            if b.len() != 4 || !o.is_ascii() {
                return Err("--org must be 4 ASCII characters".into());
            }
            [b[0], b[1], b[2], b[3]]
        }
        (None, Some(p)) => p.org,
        (None, None) => return Err("--org is needed for a credential a root signs".into()),
    };
    let now = now_min();
    let mut not_after = now.saturating_add(i.days.saturating_mul(24 * 60));
    let mut not_before = now.saturating_sub(5);
    if let Some(p) = parent_top {
        not_after = not_after.min(p.not_after);
        not_before = not_before.max(p.not_before);
    }
    let mut serial = [0u8; 8];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
    let cells = i
        .cells
        .iter()
        .map(|c| parse_cell(c, Cell::REGION_RES))
        .collect::<R<Vec<_>>>()?;
    let incident = i
        .incident
        .as_deref()
        .map(|s| {
            let v = unhex(s)?;
            <[u8; 8]>::try_from(v.as_slice())
                .map_err(|_| "--incident must be 16 hex digits".to_owned())
        })
        .transpose()?;
    let signer = signer_from(&i.shares, i.key.as_deref())?;
    let issuer = signer.public()?;
    match (parent_top, &signer) {
        (Some(p), _) if p.subject != issuer => {
            return Err("the parent chain does not name this signer as its subject".into())
        }
        (None, Signer::Key(_)) => {
            return Err("an issuer key needs --parent, its own chain from the root".into())
        }
        (Some(_), Signer::Root(_)) => {
            return Err("a root signs at the top of a chain: no --parent".into())
        }
        _ => {}
    }
    let body = CredentialBody {
        serial,
        issuer,
        subject,
        subject_x25519: None,
        roles: role_set(&i.roles)?,
        incident,
        cells,
        not_before,
        not_after,
        depth: i.depth,
        org,
    };
    let mut err = None;
    let cred = body
        .sign(|m| match signer.sign(m) {
            Ok(s) => s,
            Err(e) => {
                err = Some(e);
                [0; 64]
            }
        })
        .map_err(|e| {
            err.clone()
                .unwrap_or_else(|| format!("credential refused: {e:?}"))
        })?;
    let mut chain = vec![cred];
    chain.extend(parent.unwrap_or_default());
    write_new(
        &i.out,
        &format!("{}\n", hex(&Credential::encode_chain(&chain))),
    )?;
    println!("[0] {}", describe(&chain[0]));
    println!("wrote a chain of {} to {}", chain.len(), i.out.display());
    Ok(())
}

/// The signer named by `--share` files (a root) or `--key` (an issuer key file).
///
/// # Errors
/// Neither or both given, or a file that does not read.
pub(crate) fn signer_from(shares: &[PathBuf], key: Option<&Path>) -> R<Signer> {
    match (shares.is_empty(), key) {
        (false, None) => Ok(Signer::Root(load_shares(shares)?)),
        (true, Some(k)) => {
            let f: IssuerKey = read_json(k, ISSUER_KIND)?;
            Ok(Signer::Key(SigningKey::from_bytes(&unhex32(&f.secret)?)))
        }
        _ => Err("sign with either --share files (a root) or --key (an issuer)".into()),
    }
}

pub(crate) enum Signer {
    Root(Vec<Held>),
    Key(SigningKey),
}

impl Signer {
    pub(crate) fn public(&self) -> R<[u8; 32]> {
        match self {
            Self::Key(k) => Ok(k.verifying_key().to_bytes()),
            Self::Root(h) => unhex32(&h[0].file.root),
        }
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> R<[u8; 64]> {
        match self {
            Self::Key(k) => Ok(k.sign(msg).to_bytes()),
            Self::Root(held) => threshold_sign(held, msg),
        }
    }
}

/// Both FROST rounds in one process, for share holders who meet at one offline
/// machine.
fn threshold_sign(held: &[Held], msg: &[u8]) -> R<[u8; 64]> {
    let pubkeys = frost::keys::PublicKeyPackage::deserialize(&unhex(&held[0].file.public)?)
        .map_err(|e| format!("public key package: {e}"))?;
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for h in held {
        let (n, c) = frost::round1::commit(h.package.signing_share(), &mut OsRng);
        nonces.insert(*h.package.identifier(), n);
        commitments.insert(*h.package.identifier(), c);
    }
    let package = frost::SigningPackage::new(commitments, msg);
    let mut sig_shares = BTreeMap::new();
    for h in held {
        let n = &nonces[h.package.identifier()];
        let s = frost::round2::sign(&package, n, &h.package)
            .map_err(|e| format!("signing with share {}: {e}", h.file.index))?;
        sig_shares.insert(*h.package.identifier(), s);
    }
    let sig = frost::aggregate(&package, &sig_shares, &pubkeys)
        .map_err(|e| format!("combining signatures: {e}"))?;
    let bytes = sig.serialize().map_err(|e| e.to_string())?;
    <[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| "signature is not 64 bytes".into())
}

const ROOT_KIND: &str = "aegis-root-public";
const SHARE_KIND: &str = "aegis-root-share";
const ISSUER_KIND: &str = "aegis-issuer-key";

/// `root-public.json`: safe to publish.
#[derive(Serialize, Deserialize)]
struct RootPublic {
    kind: String,
    name: String,
    /// The root's Ed25519 public key: what nodes configure.
    root: String,
    threshold: u16,
    shares: u16,
    /// FROST public key package (hex).
    public: String,
}

/// `share-<n>.json`: one holder's secret share. Keep offline.
#[derive(Serialize, Deserialize)]
struct ShareFile {
    kind: String,
    name: String,
    root: String,
    threshold: u16,
    shares: u16,
    index: u16,
    /// FROST key package (hex): the secret share.
    share: String,
    /// FROST public key package (hex), so that holders can sign with no other file.
    public: String,
}

/// An issuer's key file. Keep offline or on the issuing machine only.
#[derive(Serialize, Deserialize)]
struct IssuerKey {
    kind: String,
    name: String,
    key: String,
    secret: String,
}

pub(crate) struct Held {
    file: ShareFile,
    package: frost::keys::KeyPackage,
}

fn write_root(
    out: &Path,
    name: &str,
    threshold: u16,
    shares: u16,
    secret: &BTreeMap<frost::Identifier, frost::keys::SecretShare>,
    pubkeys: &frost::keys::PublicKeyPackage,
) -> R<String> {
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let vk = pubkeys
        .verifying_key()
        .serialize()
        .map_err(|e| e.to_string())?;
    let root = hex(&vk);
    let public = hex(&pubkeys.serialize().map_err(|e| e.to_string())?);
    let pubf = RootPublic {
        kind: ROOT_KIND.into(),
        name: name.into(),
        root: root.clone(),
        threshold,
        shares,
        public: public.clone(),
    };
    write_new(&out.join("root-public.json"), &json(&pubf)?)?;
    for (n, (_, s)) in secret.iter().enumerate() {
        let kp = frost::keys::KeyPackage::try_from(s.clone()).map_err(|e| e.to_string())?;
        let index = u16::try_from(n + 1).map_err(|e| e.to_string())?;
        let f = ShareFile {
            kind: SHARE_KIND.into(),
            name: name.into(),
            root: root.clone(),
            threshold,
            shares,
            index,
            share: hex(&kp.serialize().map_err(|e| e.to_string())?),
            public: public.clone(),
        };
        write_new(&out.join(format!("share-{index}.json")), &json(&f)?)?;
    }
    Ok(root)
}

fn load_shares(paths: &[PathBuf]) -> R<Vec<Held>> {
    let mut held: Vec<Held> = Vec::new();
    for p in paths {
        let file: ShareFile = read_json(p, SHARE_KIND)?;
        let package = frost::keys::KeyPackage::deserialize(&unhex(&file.share)?)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        if let Some(first) = held.first() {
            if first.file.root != file.root {
                return Err(format!("{} is a share of another root", p.display()));
            }
        }
        if held.iter().any(|h| h.file.index == file.index) {
            return Err(format!("{}: share {} given twice", p.display(), file.index));
        }
        held.push(Held { file, package });
    }
    let first = held.first().ok_or("no share files")?;
    if held.len() < usize::from(first.file.threshold) {
        return Err(format!(
            "{} shares given, {} needed",
            held.len(),
            first.file.threshold
        ));
    }
    Ok(held)
}

fn describe(c: &Credential) -> String {
    let roles: Vec<&str> = Role::ALL
        .iter()
        .filter(|r| c.roles.has(**r))
        .map(|r| r.name())
        .collect();
    let cells: Vec<String> = c
        .cells
        .iter()
        .map(|x| format!("{:x}", x.to_u64()))
        .collect();
    format!(
        "subject {} issuer {} roles [{}] org {} cells [{}] depth {} valid {} to {}{}",
        hex(&c.subject),
        hex(&c.issuer),
        roles.join(","),
        String::from_utf8_lossy(&c.org),
        cells.join(","),
        c.depth,
        minutes_text(c.not_before),
        minutes_text(c.not_after),
        c.incident
            .map(|i| format!(" incident {}", hex(&i)))
            .unwrap_or_default()
    )
}

fn read_chain(p: &Path) -> R<Vec<Credential>> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let b = unhex(text.trim())?;
    Credential::decode_chain(&b).map_err(|e| format!("{}: {e:?}", p.display()))
}

fn parse_role(s: &str) -> R<Role> {
    Role::ALL
        .into_iter()
        .find(|r| r.name() == s.trim())
        .ok_or_else(|| format!("unknown role '{s}'"))
}

fn role_set(names: &[String]) -> R<RoleSet> {
    let roles = names.iter().map(|n| parse_role(n)).collect::<R<Vec<_>>>()?;
    Ok(RoleSet::of(&roles))
}

/// An H3 cell in hex, or `lat,lng` (at `default_res`) or `lat,lng,res`.
fn parse_cell(s: &str, default_res: u8) -> R<Cell> {
    if s.contains(',') {
        let p: Vec<&str> = s.split(',').map(str::trim).collect();
        let num = |x: &str| {
            x.parse::<f64>()
                .map_err(|_| format!("'{s}' is not lat,lng[,res]"))
        };
        let res = match p.get(2) {
            Some(r) => r
                .parse::<u8>()
                .map_err(|_| format!("bad resolution in '{s}'"))?,
            None => default_res,
        };
        if p.len() < 2 || p.len() > 3 {
            return Err(format!("'{s}' is not lat,lng[,res]"));
        }
        return Cell::from_lat_lng(num(p[0])?, num(p[1])?, res).map_err(|e| format!("{e:?}"));
    }
    let v = u64::from_str_radix(s.trim(), 16).map_err(|_| format!("'{s}' is not an H3 cell"))?;
    Cell::from_u64(v).map_err(|e| format!("{e:?}"))
}

pub(crate) fn now_min() -> u32 {
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u32::try_from(s / 60).unwrap_or(u32::MAX)
}

/// Unix minutes as a UTC date and time.
pub(crate) fn minutes_text(m: u32) -> String {
    let days = i64::from(m / 1440);
    let (hh, mm) = ((m % 1440) / 60, m % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02} {hh:02}:{mm:02}Z")
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn unhex(s: &str) -> R<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd number of hex digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "not hex".to_owned()))
        .collect()
}

pub(crate) fn unhex32(s: &str) -> R<[u8; 32]> {
    <[u8; 32]>::try_from(unhex(s)?.as_slice()).map_err(|_| format!("'{s}' is not 64 hex digits"))
}

fn json<T: Serialize>(v: &T) -> R<String> {
    serde_json::to_string_pretty(v)
        .map(|s| s + "\n")
        .map_err(|e| e.to_string())
}

fn read_json<T: for<'a> Deserialize<'a>>(p: &Path, kind: &str) -> R<T> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    if v.get("kind").and_then(serde_json::Value::as_str) != Some(kind) {
        return Err(format!("{} is not a {kind} file", p.display()));
    }
    serde_json::from_value(v).map_err(|e| format!("{}: {e}", p.display()))
}

/// Write a file that must not exist yet (keys and credentials are never overwritten),
/// readable by the owner only on Unix.
pub(crate) fn write_new(p: &Path, text: &str) -> R<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// The operating system's random numbers, for FROST (which takes `rand_core` 0.6).
struct OsRng;

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("operating system random numbers");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), frost::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for OsRng {}

#[cfg(test)]
mod tests;
