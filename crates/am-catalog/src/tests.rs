use alloc::vec;
use alloc::vec::Vec;

use am_geo::Cell;
use am_trust::{Credential, CredentialBody, Role, RoleSet, Root, TrustConfig};
use am_types::Protection;
use ed25519_dalek::{Signer as _, SigningKey};

use super::*;

const NOW: Minutes = 1_000_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pk(n: u8) -> PublicKey {
    key(n).verifying_key().to_bytes()
}

// Valencia and Zaragoza: different regions, about 250 km apart.
const VLC: (f64, f64) = (39.4699, -0.3763);
const ZGZ: (f64, f64) = (41.6488, -0.8891);

fn home(at: (f64, f64)) -> Cell {
    Cell::from_lat_lng(at.0, at.1, Cell::AREA_RES).unwrap()
}

fn region(at: (f64, f64)) -> Cell {
    Cell::from_lat_lng(at.0, at.1, Cell::REGION_RES).unwrap()
}

fn body(n: u8, at: (f64, f64), seq: u64) -> RecordBody {
    RecordBody {
        key: pk(n),
        seq,
        issued: NOW,
        expires: NOW + DEFAULT_TTL,
        home: home(at),
        regions: vec![region(at)],
        egress: Egress::LICENCE_FREE.with(Egress::AMATEUR),
        reach: Reach::UNKNOWN,
        endpoints: vec![b"192.0.2.1:4717".to_vec()],
        credential: Vec::new(),
    }
}

fn rec(n: u8, at: (f64, f64), seq: u64) -> Record {
    body(n, at, seq)
        .sign(|m| key(n).sign(m).to_bytes())
        .unwrap()
}

const ROOT: u8 = 200;

fn credential(n: u8, cell: Cell, org: [u8; 4]) -> Vec<Credential> {
    let b = CredentialBody {
        serial: [n, 0, 0, 0, 0, 0, 0, 1],
        issuer: pk(ROOT),
        subject: pk(n),
        subject_x25519: None,
        roles: RoleSet::of(&[Role::GatewayOperate]),
        incident: None,
        cells: vec![cell],
        not_before: 0,
        not_after: NOW + 100_000,
        depth: 0,
        org,
    };
    vec![b.sign(|m| key(ROOT).sign(m).to_bytes()).unwrap()]
}

fn policy(require: bool) -> Policy {
    Policy {
        require_credential: require,
        trust: TrustConfig {
            roots: vec![Root {
                key: pk(ROOT),
                roles: RoleSet::of(&[Role::GatewayOperate]),
            }],
        },
        max_skew: 5,
        max_ttl: 120,
        ..Policy::default()
    }
}

#[test]
fn records_round_trip_and_resist_tampering() {
    let r = rec(1, VLC, 7);
    let b = r.encode();
    assert_eq!(Record::decode(&b).unwrap(), r);
    let mut bad = b.clone();
    bad[35] ^= 1; // inside `seq`
    assert_eq!(Record::decode(&bad), Err(RecordError::BadSignature));
    assert_eq!(
        Record::decode(&b[..b.len() - 1]),
        Err(RecordError::Malformed)
    );
    // Signing with the wrong key fails.
    assert_eq!(
        body(1, VLC, 1).sign(|m| key(2).sign(m).to_bytes()),
        Err(RecordError::BadSignature)
    );
    let mut b = body(1, VLC, 1);
    b.regions.clear();
    assert_eq!(
        b.sign(|m| key(1).sign(m).to_bytes()),
        Err(RecordError::Malformed)
    );
    // With a credential.
    let mut b = body(1, VLC, 1);
    b.credential = credential(1, region(VLC), *b"ORG1");
    let r = b.sign(|m| key(1).sign(m).to_bytes()).unwrap();
    assert_eq!(Record::decode(&r.encode()).unwrap(), r);
}

#[test]
fn a_record_of_a_later_version_is_read_and_passed_on_unchanged() {
    let sealed = |mut b: Vec<u8>| {
        let msg = [&b"aegis-gateway-v1"[..], &b].concat();
        b.extend_from_slice(&key(1).sign(&msg).to_bytes());
        b
    };
    let signed = |r: &Record| {
        let b = r.encode();
        b[..b.len() - 64].to_vec()
    };
    let plain = rec(1, VLC, 7);
    // Fields after those we know.
    let mut b = signed(&plain);
    b.extend_from_slice(b"later");
    let b = sealed(b);
    let r = Record::decode(&b).unwrap();
    assert_eq!(r.body(), plain.body());
    assert_eq!(r.encode(), b);
    let mut c = Catalog::new(policy(false));
    assert_eq!(c.insert(r, NOW), Ok(()));
    // A credential we cannot read: the gateway is there, without one.
    let mut b = signed(&plain);
    let n = b.len();
    b[n - 2..].copy_from_slice(&3u16.to_be_bytes());
    b.extend_from_slice(b"new");
    let b = sealed(b);
    let r = Record::decode(&b).unwrap();
    assert!(r.credential.is_empty());
    assert_eq!(r.encode(), b);
    // Nobody but the gateway adds anything, and not without end.
    let mut bad = signed(&plain);
    bad.push(0);
    bad.extend_from_slice(plain.sig());
    assert_eq!(Record::decode(&bad), Err(RecordError::BadSignature));
    let mut long = signed(&plain);
    long.resize(MAX_RECORD_LEN, 0);
    assert_eq!(Record::decode(&sealed(long)), Err(RecordError::Malformed));
}

#[test]
fn admission_rules() {
    let mut c = Catalog::new(policy(false));
    assert_eq!(c.insert(rec(1, VLC, 2), NOW), Ok(()));
    assert_eq!(c.insert(rec(1, VLC, 2), NOW), Err(Refused::Stale));
    assert_eq!(c.insert(rec(1, VLC, 1), NOW), Err(Refused::Stale));
    assert_eq!(c.insert(rec(1, VLC, 3), NOW), Ok(()));
    assert_eq!(
        c.insert(rec(2, VLC, 1), NOW + DEFAULT_TTL),
        Err(Refused::Time)
    );
    assert_eq!(c.insert(rec(2, VLC, 1), NOW - 6), Err(Refused::Time));

    let sign = |b: RecordBody, n: u8| b.sign(|m| key(n).sign(m).to_bytes()).unwrap();
    let mut b = body(3, VLC, 1);
    b.expires = NOW + 121;
    assert_eq!(c.insert(sign(b, 3), NOW), Err(Refused::TooLong));
    let mut b = body(3, VLC, 1);
    b.regions = vec![region(ZGZ)];
    assert_eq!(c.insert(sign(b, 3), NOW), Err(Refused::Regions));
    let mut b = body(3, VLC, 1);
    b.regions = vec![home(VLC)];
    assert_eq!(c.insert(sign(b, 3), NOW), Err(Refused::Regions));
    let mut b = body(3, VLC, 1);
    b.home = region(VLC);
    assert_eq!(c.insert(sign(b, 3), NOW), Err(Refused::Home));
    // The ring around home is allowed.
    let mut b = body(3, VLC, 1);
    b.regions = region(VLC).disk(1);
    assert_eq!(c.insert(sign(b, 3), NOW), Ok(()));

    // Credentials. A strict replica stores what a lax one stores (so both hold one
    // catalog), and differs only in which gateways it uses as exits.
    let mut strict = Catalog::new(policy(true));
    assert_eq!(strict.insert(rec(4, VLC, 1), NOW), Ok(()));
    assert_eq!(strict.get(&pk(4)).unwrap().org, None);
    let mut b = body(5, VLC, 1);
    b.credential = credential(5, region(VLC), *b"ORG1");
    assert_eq!(strict.insert(sign(b, 5), NOW), Ok(()));
    assert_eq!(strict.get(&pk(5)).unwrap().org, Some(*b"ORG1"));
    // A credential for another place does not cover this home.
    let mut b = body(6, VLC, 1);
    b.credential = credential(6, region(ZGZ), *b"ORG1");
    assert_eq!(strict.insert(sign(b, 6), NOW), Ok(()));
    assert_eq!(strict.get(&pk(6)).unwrap().org, None);
    // Someone else's credential does not help.
    let mut b = body(7, VLC, 1);
    b.credential = credential(5, region(VLC), *b"ORG1");
    assert_eq!(strict.insert(sign(b, 7), NOW), Ok(()));
    assert_eq!(strict.get(&pk(7)).unwrap().org, None);
    let me = pk(99);
    let used: Vec<PublicKey> = strict
        .exits(region(VLC), Protection::SignedOnly, false, 6, &me, NOW)
        .iter()
        .map(|e| e.record.key)
        .collect();
    assert_eq!(used, vec![pk(5)]);
    // A replica with a strict policy still passes uncredentialed records on in sync.
    let mut lax = Catalog::new(policy(false));
    reconcile(&mut strict, &mut lax);
    assert_eq!(lax.len(), strict.len());

    // Once the held record lapses, a lower sequence number is accepted again.
    let mut b = body(1, VLC, 1);
    b.issued = NOW + DEFAULT_TTL;
    b.expires = NOW + 2 * DEFAULT_TTL;
    assert_eq!(c.insert(sign(b, 1), NOW + DEFAULT_TTL), Ok(()));
    let n = c
        .iter()
        .filter(|e| e.record.expires <= NOW + DEFAULT_TTL)
        .count();
    assert_eq!(c.expire(NOW + DEFAULT_TTL), n);
    assert_eq!(c.len(), 1);
    assert_eq!(c.get(&pk(1)).unwrap().record.seq, 1);
}

#[test]
fn exits_follow_region_law_and_trust() {
    let mut c = Catalog::new(policy(false));
    let sign = |b: RecordBody, n: u8| b.sign(|m| key(n).sign(m).to_bytes()).unwrap();
    // 1, 2: Zaragoza, credentialed, same organisation. 3: Zaragoza, other organisation.
    // 4: Zaragoza, amateur only. 5: Valencia. 6: Zaragoza, no credential.
    for (n, org) in [(1, *b"ORG1"), (2, *b"ORG1"), (3, *b"ORG2")] {
        let mut b = body(n, ZGZ, 1);
        b.credential = credential(n, region(ZGZ), org);
        c.insert(sign(b, n), NOW).unwrap();
    }
    let mut b = body(4, ZGZ, 1);
    b.egress = Egress::AMATEUR;
    b.credential = credential(4, region(ZGZ), *b"ORG3");
    c.insert(sign(b, 4), NOW).unwrap();
    c.insert(rec(5, VLC, 1), NOW).unwrap();
    c.insert(rec(6, ZGZ, 1), NOW).unwrap();

    let keys = |v: Vec<&Entry>| v.iter().map(|e| e.record.key).collect::<Vec<_>>();
    let me = pk(99);
    // End-to-end: licence-free only, two organisations before a second of one.
    let e = keys(c.exits(region(ZGZ), Protection::EndToEnd, false, 2, &me, NOW));
    assert_eq!(e.len(), 2);
    assert!(e.contains(&pk(3)));
    assert!(!e.contains(&pk(4)));
    // Signed-only may use the amateur-only exit.
    let e = keys(c.exits(region(ZGZ), Protection::SignedOnly, false, 6, &me, NOW));
    assert!(e.contains(&pk(4)));
    // Credentialed exits come before the uncredentialed one, which comes before
    // Valencia's gateway (another region).
    assert_eq!(e[4], pk(6));
    assert_eq!(e[5], pk(5));
    // Never itself.
    assert!(
        !keys(c.exits(region(ZGZ), Protection::SignedOnly, false, 6, &pk(3), NOW)).contains(&pk(3))
    );
    // For Valencia, credentialed gateways elsewhere still rank first; among the
    // uncredentialed, the one serving Valencia comes before the one in Zaragoza.
    let e = keys(c.exits(region(VLC), Protection::SignedOnly, false, 6, &me, NOW));
    assert_eq!(&e[4..], &[pk(5), pk(6)]);
    // Responder traffic does not rely on uncredentialed gateways alone.
    assert!(c
        .exits(region(VLC), Protection::SignedOnly, true, 2, &me, NOW)
        .iter()
        .any(|e| e.org.is_some()));
    let mut only = Catalog::new(policy(false));
    only.insert(rec(5, VLC, 1), NOW).unwrap();
    assert!(only
        .exits(region(VLC), Protection::SignedOnly, true, 2, &me, NOW)
        .is_empty());
    // Expired records are not exits.
    assert!(c
        .exits(
            region(ZGZ),
            Protection::SignedOnly,
            false,
            6,
            &me,
            NOW + DEFAULT_TTL
        )
        .is_empty());
}

/// Run a session between two replicas, moving records as asked. Returns the number of
/// messages and their total size.
fn reconcile(a: &mut Catalog, b: &mut Catalog) -> (usize, usize) {
    let mut msg = a.sync_start();
    let (mut msgs, mut bytes) = (1, msg.wire_len());
    let mut turn_b = true;
    loop {
        let (me, peer) = if turn_b {
            (&mut *b, &mut *a)
        } else {
            (&mut *a, &mut *b)
        };
        let step = me.sync_step(&msg);
        for k in &step.send {
            let r = me.get(k).unwrap().record.clone();
            bytes += r.encode().len();
            let _ = peer.insert(r, NOW);
        }
        match step.reply {
            Some(m) => {
                msgs += 1;
                bytes += m.wire_len();
                msg = m;
                turn_b = !turn_b;
            }
            None => return (msgs, bytes),
        }
    }
}

fn spot(i: u32) -> (f64, f64) {
    (
        38.0 + f64::from(i % 40) * 0.1,
        -4.0 + f64::from(i / 40) * 0.1,
    )
}

#[test]
fn replicas_converge() {
    let mut a = Catalog::new(policy(false));
    let mut b = Catalog::new(policy(false));
    for n in 1..=60u8 {
        let r = rec(n, spot(u32::from(n)), 1);
        a.insert(r.clone(), NOW).unwrap();
        b.insert(r, NOW).unwrap();
    }
    // Agreeing replicas: one fingerprint, one empty answer.
    let (msgs, bytes) = reconcile(&mut a, &mut b);
    assert_eq!(msgs, 1);
    assert!(bytes < 40, "{bytes}");

    for n in 61..=70u8 {
        a.insert(rec(n, spot(u32::from(n)), 1), NOW).unwrap();
    }
    for n in 71..=77u8 {
        b.insert(rec(n, spot(u32::from(n)), 1), NOW).unwrap();
    }
    for n in [3u8, 17, 29, 41, 55] {
        b.insert(rec(n, spot(u32::from(n)), 2), NOW).unwrap();
    }
    let (msgs, _) = reconcile(&mut a, &mut b);
    assert!(msgs <= 8, "{msgs}");
    assert_eq!(a.items().collect::<Vec<_>>(), b.items().collect::<Vec<_>>());
    assert_eq!(a.len(), 77);
    assert_eq!(a.get(&pk(29)).unwrap().record.seq, 2);

    // Small replicas list their items straight away.
    let mut c = Catalog::new(policy(false));
    c.insert(rec(90, spot(90), 1), NOW).unwrap();
    let (_, _) = reconcile(&mut c, &mut a);
    assert_eq!(c.len(), 78);
    assert_eq!(a.len(), 78);
}

#[test]
fn fingerprints_ignore_order() {
    let x = [(pk(1), 1), (pk(2), 5)];
    let y = [(pk(2), 5), (pk(1), 1)];
    assert_eq!(sync::fingerprint(&x), sync::fingerprint(&y));
    assert_ne!(
        sync::fingerprint(&x),
        sync::fingerprint(&[(pk(1), 1), (pk(2), 6)])
    );
    assert_ne!(sync::fingerprint(&x[..1]), sync::fingerprint(&x));
}

#[test]
fn endpoints_parse_and_order() {
    let raw: Vec<Vec<u8>> = [
        "relay:https://relay.example.org",
        "203.0.113.5:7400",
        "[2001:db8::7]:7400",
        "nonsense",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let e = endpoints(&raw);
    assert_eq!(e.len(), 3);
    assert!(matches!(e[0], Endpoint::Direct(a) if a.is_ipv6()));
    assert!(matches!(e[1], Endpoint::Direct(a) if a.is_ipv4()));
    assert_eq!(e[2], Endpoint::Relay("https://relay.example.org".into()));
    for x in &e {
        assert_eq!(Endpoint::parse(&x.to_bytes()).as_ref(), Ok(x));
    }
    for bad in [
        "relay:http://relay.example.org",
        "relay:https://",
        "[::1]:7400",
        "[fe80::1]:7400",
        "127.0.0.1:7400",
        "0.0.0.0:7400",
        "203.0.113.5:0",
        "[ff02::1]:7400",
    ] {
        assert_eq!(Endpoint::parse(bad.as_bytes()), Err(BadEndpoint), "{bad}");
    }
}

#[test]
fn reach_is_signed_and_round_trips() {
    let mut b = body(1, VLC, 1);
    b.reach = Reach::V6_FIREWALLED.with(Reach::RELAY);
    let r = b.sign(|m| key(1).sign(m).to_bytes()).unwrap();
    let back = Record::decode(&r.encode()).unwrap();
    assert_eq!(back.reach, r.reach);
    // Changing the reach byte breaks the signature.
    let mut bytes = r.encode();
    // key, seq, issued, expires, home, one region, egress, then reach.
    let at = 32 + 8 + 4 + 4 + 8 + 1 + 8 + 1;
    assert_eq!(bytes[at], r.reach.0);
    bytes[at] = Reach::V6_OPEN.0;
    assert_eq!(Record::decode(&bytes), Err(RecordError::BadSignature));
}

#[test]
fn reachable_exits_rank_first() {
    let mut c = Catalog::new(Policy::default());
    let mut b = body(1, VLC, 1);
    b.reach = Reach::V4_NAT;
    c.insert(b.sign(|m| key(1).sign(m).to_bytes()).unwrap(), NOW)
        .unwrap();
    let mut b = body(2, VLC, 1);
    b.reach = Reach::RELAY;
    c.insert(b.sign(|m| key(2).sign(m).to_bytes()).unwrap(), NOW)
        .unwrap();
    let mut b = body(3, VLC, 1);
    b.reach = Reach::V6_OPEN;
    c.insert(b.sign(|m| key(3).sign(m).to_bytes()).unwrap(), NOW)
        .unwrap();
    let ex = c.exits(region(VLC), Protection::SignedOnly, false, 3, &pk(9), NOW);
    let keys: Vec<_> = ex.iter().map(|e| e.record.key).collect();
    assert_eq!(keys, vec![pk(3), pk(2), pk(1)]);
}

#[test]
fn sync_messages_round_trip() {
    use crate::sync::{Message, Payload, Range};
    let m = Message {
        ranges: vec![
            Range {
                upper: Some(pk(3)),
                payload: Payload::Items(vec![(pk(1), 5), (pk(2), 9)]),
            },
            Range {
                upper: Some(pk(4)),
                payload: Payload::Fingerprint([7; 16]),
            },
            Range {
                upper: None,
                payload: Payload::Skip,
            },
        ],
        want: vec![pk(8)],
    };
    let b = m.encode();
    assert_eq!(Message::decode(&b), Ok(m));
    assert!(Message::decode(&b[..b.len() - 1]).is_err());
}

#[test]
fn the_default_policy_allows_a_few_minutes_of_clock_difference() {
    let mut c = Catalog::new(Policy::default());
    // The receiver's clock is 4 minutes behind the issuer's: taken.
    assert_eq!(c.insert(rec(1, VLC, 1), NOW - DEFAULT_MAX_SKEW + 1), Ok(()));
    // 6 minutes behind: refused until its clock catches up.
    assert_eq!(
        c.insert(rec(2, VLC, 1), NOW - DEFAULT_MAX_SKEW - 1),
        Err(Refused::Time)
    );
}
