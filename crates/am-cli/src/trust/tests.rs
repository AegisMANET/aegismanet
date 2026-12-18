use super::*;

fn tmp() -> PathBuf {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).unwrap();
    let d = std::env::temp_dir().join(format!("am-cli-trust-{}", hex(&r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn issue_args(subject: &str, roles: &[&str], out: PathBuf) -> Issue {
    Issue {
        subject: subject.into(),
        roles: roles.iter().map(|s| (*s).to_owned()).collect(),
        org: None,
        cells: Vec::new(),
        days: 3,
        depth: 0,
        incident: None,
        parent: None,
        shares: Vec::new(),
        key: None,
        out,
    }
}

#[test]
fn a_root_an_issuer_and_a_gateway_credential() {
    let d = tmp();
    let root_dir = d.join("root");
    run(Cmd::RootKeygen {
        name: "Test mesh coordinators".into(),
        threshold: 2,
        shares: 3,
        out: root_dir.clone(),
    })
    .unwrap();
    let root: RootPublic = read_json(&root_dir.join("root-public.json"), ROOT_KIND).unwrap();

    // The root certifies an issuer, signed by shares 1 and 3.
    run(Cmd::Keygen {
        name: "Test coordinators, Spain".into(),
        out: d.join("issuer.json"),
    })
    .unwrap();
    let mut a = issue_args(
        d.join("issuer.json").to_str().unwrap(),
        &["credential.issue", "gateway.operate", "time.anchor"],
        d.join("issuer.chain"),
    );
    a.org = Some("TEST".into());
    a.days = 365;
    a.depth = 1;
    a.cells = vec!["39.47,-0.38,1".into()];
    a.shares = vec![root_dir.join("share-1.json"), root_dir.join("share-3.json")];
    run(Cmd::Issue(a)).unwrap();

    // One share is not enough.
    let mut a = issue_args(&"ab".repeat(32), &["gateway.operate"], d.join("x.chain"));
    a.org = Some("TEST".into());
    a.shares = vec![root_dir.join("share-2.json")];
    assert!(run(Cmd::Issue(a)).unwrap_err().contains("needed"));

    // The issuer gives a gateway node key `gateway.operate` near Valencia.
    let gw = "cd".repeat(32);
    let mut a = issue_args(&gw, &["gateway.operate"], d.join("gw.chain"));
    a.cells = vec!["39.47,-0.38,3".into()];
    a.parent = Some(d.join("issuer.chain"));
    a.key = Some(d.join("issuer.json"));
    run(Cmd::Issue(a)).unwrap();

    let chain = read_chain(&d.join("gw.chain")).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1].issuer, unhex32(&root.root).unwrap());
    assert_eq!(chain[0].org, *b"TEST");
    let root_arg = format!("{}=gateway.operate,time.anchor", root.root);
    run(Cmd::Verify {
        chain: d.join("gw.chain"),
        roots: vec![root_arg.clone()],
        role: "gateway.operate".into(),
        at: Some("39.47,-0.38".into()),
    })
    .unwrap();
    // Not valid outside its cells, nor for a role it lacks, nor under another root.
    assert!(run(Cmd::Verify {
        chain: d.join("gw.chain"),
        roots: vec![root_arg.clone()],
        role: "gateway.operate".into(),
        at: Some("52.52,13.40".into()),
    })
    .is_err());
    assert!(run(Cmd::Verify {
        chain: d.join("gw.chain"),
        roots: vec![root_arg],
        role: "time.anchor".into(),
        at: None,
    })
    .is_err());
    assert!(run(Cmd::Verify {
        chain: d.join("gw.chain"),
        roots: vec![format!("{}=gateway.operate", "ef".repeat(32))],
        role: "gateway.operate".into(),
        at: None,
    })
    .is_err());
    // Files are never overwritten.
    run(Cmd::Keygen {
        name: "again".into(),
        out: d.join("issuer.json"),
    })
    .unwrap_err();
}

#[test]
fn resharing_keeps_the_root_key() {
    let d = tmp();
    run(Cmd::RootKeygen {
        name: "Test root".into(),
        threshold: 2,
        shares: 3,
        out: d.join("old"),
    })
    .unwrap();
    run(Cmd::Reshare {
        shares_in: vec![d.join("old/share-2.json"), d.join("old/share-3.json")],
        threshold: 3,
        shares: 5,
        out: d.join("new"),
    })
    .unwrap();
    let old: RootPublic = read_json(&d.join("old/root-public.json"), ROOT_KIND).unwrap();
    let new: RootPublic = read_json(&d.join("new/root-public.json"), ROOT_KIND).unwrap();
    assert_eq!(old.root, new.root);
    assert_eq!(new.threshold, 3);
    // Three new shares sign; their signature verifies as plain Ed25519 under the root.
    let held = load_shares(&[
        d.join("new/share-1.json"),
        d.join("new/share-4.json"),
        d.join("new/share-5.json"),
    ])
    .unwrap();
    let sig = threshold_sign(&held, b"hello").unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&unhex32(&new.root).unwrap()).unwrap();
    vk.verify_strict(b"hello", &ed25519_dalek::Signature::from_bytes(&sig))
        .unwrap();
}

#[test]
fn dates_print_in_utc() {
    // 2026-12-18 16:30 UTC.
    assert_eq!(minutes_text(29_960_190), "2026-12-18 16:30Z");
}
