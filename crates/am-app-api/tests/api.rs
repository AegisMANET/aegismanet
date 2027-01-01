//! REST API over real HTTP: auth, admin gating, Host check, submission rules.

use std::sync::Arc;

use am_host::config::{ComponentRef, NodeConfig};
#[allow(unused_imports)]
use am_host::NodeConfig as _;
use am_host::{Node, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A running node, with its admin and an ordinary person (Ana) signed in.
struct T {
    port: u16,
    admin: String,
    user: String,
    node: Node,
    admin_password: String,
}

async fn start() -> T {
    start_with(Registry::with_builtins()).await
}

async fn start_with(registry: Registry) -> T {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-api-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let node = Node::start(cfg, registry, None).await.unwrap();
    let n = node.clone();
    let (admin, admin_password, user) = tokio::task::spawn_blocking(move || {
        let login = n.ensure_admin().unwrap();
        let pw = login.password.unwrap();
        let admin = n.sign_in_name("admin", &pw, None).unwrap().token;
        let (c, _) = Contents::create("ana", 0).unwrap();
        let a = archive::seal(&c, b"ana password", false, KdfParams::LOW_MEMORY).unwrap();
        let user = n
            .sign_in(&am_host::SignIn {
                archive: &a,
                password: b"ana password",
                card: None,
                list_in_directory: true,
                keep: true,
            })
            .unwrap()
            .token;
        (admin, pw, user)
    })
    .await
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let st = am_app_api::AppState::new(
        node.clone(),
        Arc::new(|| serde_json::json!({})),
        addr,
        false,
    );
    tokio::spawn(async move { axum::serve(l, am_app_api::router(st)).await });
    T {
        port: addr.port(),
        admin,
        user,
        node,
        admin_password,
    }
}

async fn req(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let body = body.unwrap_or("");
    let r = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(r.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let code = out[9..12].parse().unwrap();
    (code, out)
}

#[tokio::test]
async fn auth_host_and_rules() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    assert_eq!(req(p, "GET", "/api/v1/status", &h, None, None).await.0, 401);
    assert_eq!(
        req(p, "GET", "/api/v1/status", &h, Some("nope"), None)
            .await
            .0,
        401
    );
    assert_eq!(
        req(
            p,
            "GET",
            "/api/v1/status",
            "attacker.example",
            Some(&t.admin),
            None
        )
        .await
        .0,
        421
    );
    assert_eq!(
        req(
            p,
            "GET",
            "/api/v1/status",
            &format!("localhost:{p}"),
            Some(&t.user),
            None
        )
        .await
        .0,
        200
    );
    let drv = r#"{"name":"s","kind":"sim","config":{}}"#;
    assert_eq!(
        req(p, "POST", "/api/v1/drivers", &h, Some(&t.user), Some(drv))
            .await
            .0,
        403
    );
    assert_eq!(
        req(p, "POST", "/api/v1/drivers", &h, Some(&t.admin), Some(drv))
            .await
            .0,
        200
    );
    let ok = r#"{"class":"chat","destination":{"kind":"channel","name":"v"},"body":"hi"}"#;
    let (c, body) = req(p, "POST", "/api/v1/messages", &h, Some(&t.user), Some(ok)).await;
    assert_eq!(c, 200, "{body}");
    let big = format!(
        r#"{{"class":"sos","destination":{{"kind":"neighbourhood","hops":2}},"body":"{}"}}"#,
        "x".repeat(300)
    );
    assert_eq!(
        req(p, "POST", "/api/v1/messages", &h, Some(&t.user), Some(&big))
            .await
            .0,
        422
    );
    let bulletin = r#"{"class":"bulletin","destination":{"kind":"area","cell":"8539540bfffffff"},"body":"water"}"#;
    assert_eq!(
        req(
            p,
            "POST",
            "/api/v1/messages",
            &h,
            Some(&t.user),
            Some(bulletin)
        )
        .await
        .0,
        422
    );
    let (c, sent) = req(
        p,
        "GET",
        "/api/v1/messages?view=sent",
        &h,
        Some(&t.user),
        None,
    )
    .await;
    assert_eq!(c, 200);
    assert!(sent.contains("\"body\":\"hi\""));
    assert_eq!(
        req(
            p,
            "GET",
            "/api/v1/messages?view=all",
            &h,
            Some(&t.user),
            None
        )
        .await
        .0,
        400
    );
    let (c, page) = req(p, "GET", "/", &h, None, None).await;
    assert_eq!(c, 200);
    assert!(page.contains("content-security-policy"));
    assert!(page.contains("base-uri 'none'"));
    // API answers (archives, recovery codes, messages) are never cached.
    let (c, out) = req(p, "GET", "/api/v1/whoami", &h, Some(&t.user), None).await;
    assert_eq!(c, 200);
    assert!(
        out.to_ascii_lowercase().contains("cache-control: no-store"),
        "{out}"
    );
}

#[tokio::test]
async fn detect_is_admin_only() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let get = |tok| req(p, "GET", "/api/v1/drivers/detect", &h, Some(tok), None);
    assert_eq!(get(&t.user).await.0, 403);
    let (c, body) = get(&t.admin).await;
    assert_eq!(c, 200, "{body}");
    assert!(body.contains("\r\n\r\n["), "{body}");
}

#[tokio::test]
async fn admin_renames_the_node() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let put = |tok, body| req(p, "PUT", "/api/v1/node/name", &h, Some(tok), Some(body));
    assert_eq!(put(&t.user, r#"{"name":"Mine now"}"#).await.0, 403);
    let (c, body) = put(&t.admin, r#"{"name":" Clinic  north "}"#).await;
    assert_eq!(c, 200, "{body}");
    assert!(body.contains(r#""name":"Clinic north""#), "{body}");
    assert_eq!(t.node.status().name, "Clinic north");
    let (c, body) = put(&t.admin, r#"{"name":"far too long for a node name"}"#).await;
    assert!(c >= 400, "{body}");
    assert_eq!(t.node.status().name, "Clinic north");
}

#[tokio::test]
async fn person_signs_in_with_archive() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    use base64::Engine as _;
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let (c, _) = Contents::create("jane", 0).unwrap();
    // The smallest parameters the node accepts.
    let a = archive::seal(&c, b"correct horse", false, KdfParams::LOW_MEMORY).unwrap();
    let a = base64::engine::general_purpose::STANDARD.encode(a);
    let body = |pw: &str| format!(r#"{{"archive":"{a}","password":"{pw}"}}"#);
    let (code, _) = req(
        p,
        "POST",
        "/api/v1/persons/sign-in",
        &h,
        None,
        Some(&body("wrong")),
    )
    .await;
    assert_eq!(code, 401);
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/persons/sign-in",
        &h,
        None,
        Some(&body("correct horse")),
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let json: serde_json::Value =
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let token = json["token"].as_str().unwrap().to_string();
    let handle = c.identity.handle().as_str();
    assert_eq!(json["principal"]["name"], handle);
    assert_eq!(json["principal"]["responder"], false);

    // The session token works like any other.
    let (code, me) = req(p, "GET", "/api/v1/whoami", &h, Some(&token), None).await;
    assert_eq!(code, 200);
    assert!(me.contains("@user.aegis.mesh"), "{me}");
    let (code, doc) = req(
        p,
        "GET",
        "/api/v1/persons/me/identity",
        &h,
        Some(&token),
        None,
    )
    .await;
    assert_eq!(code, 200, "{doc}");
    assert!(doc.contains("\"document\""));
    // Only admins list who is signed in.
    assert_eq!(
        req(p, "GET", "/api/v1/persons", &h, Some(&token), None)
            .await
            .0,
        403
    );
    let (_, list) = req(p, "GET", "/api/v1/persons", &h, Some(&t.admin), None).await;
    assert!(list.contains(handle), "{list}");

    assert_eq!(
        req(
            p,
            "POST",
            "/api/v1/persons/sign-out",
            &h,
            Some(&token),
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&token), None)
            .await
            .0,
        401
    );
}

#[tokio::test]
async fn address_is_shown_and_found_by_name() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    use base64::Engine as _;
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let body_of = |s: &str| -> serde_json::Value {
        serde_json::from_str(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let sign_in = |c: &Contents, extra: &'static str| {
        let a = archive::seal(c, b"pw", false, KdfParams::LOW_MEMORY).unwrap();
        let a = base64::engine::general_purpose::STANDARD.encode(a);
        let h = h.clone();
        async move {
            let (code, out) = req(
                p,
                "POST",
                "/api/v1/persons/sign-in",
                &h,
                None,
                Some(&format!(r#"{{"archive":"{a}","password":"pw"{extra}}}"#)),
            )
            .await;
            assert_eq!(code, 200, "{out}");
            body_of(&out)["token"].as_str().unwrap().to_string()
        }
    };
    // Two people chose the name "jane"; a third chose not to be listed.
    let (c1, _) = Contents::create("jane", 0).unwrap();
    let (c2, _) = Contents::create("jane", 0).unwrap();
    let (c3, _) = Contents::create("jane", 0).unwrap();
    let t1 = sign_in(&c1, "").await;
    let t2 = sign_in(&c2, "").await;
    sign_in(&c3, r#","list_in_directory":false"#).await;

    // The profile shows the full address, a QR code of it, and the listing choice.
    let (_, me) = req(p, "GET", "/api/v1/persons/me/identity", &h, Some(&t1), None).await;
    let me = body_of(&me);
    let addr1 = c1.identity.handle().address();
    assert_eq!(me["address"], addr1.as_str());
    assert_eq!(me["listed"], true);
    let size = me["address_qr"]["size"].as_u64().unwrap();
    assert_eq!(
        me["address_qr"]["rows"].as_array().unwrap().len() as u64,
        size
    );

    // Anyone signed in here finds both listed janes by name, with fingerprints.
    let find = |q: &'static str| {
        let h = h.clone();
        let user = t.user.clone();
        async move {
            let (code, out) = req(
                p,
                "GET",
                &format!("/api/v1/directory?q={q}"),
                &h,
                Some(&user),
                None,
            )
            .await;
            assert_eq!(code, 200, "{out}");
            body_of(&out)
        }
    };
    let found = find("Jane").await;
    let addrs: Vec<&str> = found
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["address"].as_str().unwrap())
        .collect();
    assert_eq!(addrs.len(), 2, "{found}");
    assert!(addrs.contains(&addr1.as_str()));
    assert!(addrs.contains(&c2.identity.handle().address().as_str()));
    assert!(!addrs.contains(&c3.identity.handle().address().as_str()));
    assert!(found[0]["fingerprint"].as_str().unwrap().contains('-'));
    assert!(found[0].get("identity_id").is_none());
    // Lookups need a token.
    assert_eq!(
        req(p, "GET", "/api/v1/directory?q=jane", &h, None, None)
            .await
            .0,
        401
    );

    // Jane 2 takes herself off the list.
    let (code, _) = req(
        p,
        "PUT",
        "/api/v1/persons/me/directory",
        &h,
        Some(&t2),
        Some(r#"{"listed":false}"#),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(find("jane").await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn desk_creates_a_person_and_admins_can_override_listing() {
    use base64::Engine as _;
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let body = |s: String| -> serde_json::Value {
        serde_json::from_str(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let create = r#"{"full_name":"Martin  Calsyn","name":"mcalsyn","password":"long enough"}"#;
    // Only admins create people.
    assert_eq!(
        req(
            p,
            "POST",
            "/api/v1/persons",
            &h,
            Some(&t.user),
            Some(create)
        )
        .await
        .0,
        403
    );
    let (code, _) = req(
        p,
        "POST",
        "/api/v1/persons",
        &h,
        Some(&t.admin),
        Some(r#"{"name":"mcalsyn","password":"short"}"#),
    )
    .await;
    assert_eq!(code, 422);
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/persons",
        &h,
        Some(&t.admin),
        Some(create),
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let made = body(out);
    let addr = made["address"].as_str().unwrap().to_string();
    let id = made["identity_id"].as_str().unwrap().to_string();
    assert!(addr.starts_with("mcalsyn-") && addr.ends_with("@user.aegis.mesh"));
    assert_eq!(made["recovery_code"].as_str().unwrap().len(), 52 + 12);
    assert!(made["file_name"].as_str().unwrap().ends_with(".aegis"));

    // Found by handle name and by full name, with the full name shown.
    let find = |q: &'static str| {
        let h = h.clone();
        let user = t.user.clone();
        async move {
            body(
                req(
                    p,
                    "GET",
                    &format!("/api/v1/directory?q={q}"),
                    &h,
                    Some(&user),
                    None,
                )
                .await
                .1,
            )
        }
    };
    let found = find("mcalsyn").await;
    assert_eq!(found[0]["address"], addr.as_str());
    assert_eq!(found[0]["full_name"], "Martin Calsyn");
    assert_eq!(find("martin%20calsyn").await.as_array().unwrap().len(), 1);

    // The archive opens with the password: the person can sign in with it.
    let a = made["archive"].as_str().unwrap();
    base64::engine::general_purpose::STANDARD.decode(a).unwrap();
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/persons/sign-in",
        &h,
        None,
        Some(&format!(r#"{{"archive":"{a}","password":"long enough"}}"#)),
    )
    .await;
    assert_eq!(code, 200, "{out}");

    // An admin unlists and renames the entry, then lists it again; users cannot.
    let path = format!("/api/v1/directory/entries/{id}");
    assert_eq!(
        req(
            p,
            "PUT",
            &path,
            &h,
            Some(&t.user),
            Some(r#"{"listed":false}"#)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        req(
            p,
            "PUT",
            &path,
            &h,
            Some(&t.admin),
            Some(r#"{"listed":false,"full_name":"M. Calsyn"}"#)
        )
        .await
        .0,
        200
    );
    assert!(find("mcalsyn").await.as_array().unwrap().is_empty());
    let (_, all) = req(
        p,
        "GET",
        "/api/v1/directory/entries",
        &h,
        Some(&t.admin),
        None,
    )
    .await;
    let all = body(all);
    let e = all
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["identity_id"] == id.as_str())
        .unwrap();
    assert_eq!(
        (e["listed"].as_bool(), e["full_name"].as_str()),
        (Some(false), Some("M. Calsyn"))
    );
    assert_eq!(
        req(
            p,
            "PUT",
            &path,
            &h,
            Some(&t.admin),
            Some(r#"{"listed":true}"#)
        )
        .await
        .0,
        200
    );
    assert_eq!(find("mcalsyn").await.as_array().unwrap().len(), 1);
    assert_eq!(
        req(p, "DELETE", &path, &h, Some(&t.admin), None).await.0,
        200
    );
    assert!(find("mcalsyn").await.as_array().unwrap().is_empty());
    assert_eq!(
        req(p, "DELETE", &path, &h, Some(&t.admin), None).await.0,
        404
    );
}

#[tokio::test]
async fn everyone_is_a_person_and_admin_rights_are_local() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let json = |s: &str| -> serde_json::Value {
        serde_json::from_str(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    // The node admin is a person with a node address.
    let (_, me) = req(p, "GET", "/api/v1/whoami", &h, Some(&t.admin), None).await;
    let me = json(&me);
    assert_eq!(me["name"], "admin");
    assert_eq!(me["admin"], true);
    let addr = format!("admin@{}.aegis.mesh", t.node.node_id());
    assert_eq!(me["person"]["address"], addr.as_str());

    // People, for admins only: the node admin first, then Ana.
    assert_eq!(
        req(p, "GET", "/api/v1/people", &h, Some(&t.user), None)
            .await
            .0,
        403
    );
    let (c, people) = req(p, "GET", "/api/v1/people", &h, Some(&t.admin), None).await;
    assert_eq!(c, 200, "{people}");
    let people = json(&people);
    assert_eq!(people[0]["node_admin"], true);
    assert_eq!(people[0]["address"], addr.as_str());
    let ana = people
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["address"].as_str().unwrap().starts_with("ana-"))
        .unwrap()
        .clone();
    assert_eq!(
        (ana["admin"].as_bool(), ana["kept"].as_bool()),
        (Some(false), Some(true))
    );
    let ana_id = ana["identity_id"].as_str().unwrap().to_string();
    let admin_id = people[0]["identity_id"].as_str().unwrap().to_string();

    // Admin rights given and taken at once; the node admin keeps theirs.
    let put = |id: &str, tok: &str, admin: bool| {
        let (path, body, h, tok) = (
            format!("/api/v1/people/{id}"),
            format!(r#"{{"admin":{admin}}}"#),
            h.clone(),
            tok.to_string(),
        );
        async move { req(p, "PUT", &path, &h, Some(&tok), Some(&body)).await.0 }
    };
    assert_eq!(put(&ana_id, &t.user, true).await, 403);
    assert_eq!(put(&ana_id, &t.admin, true).await, 200);
    let (_, me) = req(p, "GET", "/api/v1/whoami", &h, Some(&t.user), None).await;
    assert_eq!(json(&me)["admin"], true);
    assert_eq!(put(&ana_id, &t.user, false).await, 422, "not your own");
    assert_eq!(
        put(&admin_id, &t.user, false).await,
        422,
        "not the node admin"
    );
    assert_eq!(put(&ana_id, &t.admin, false).await, 200);
    let (_, me) = req(p, "GET", "/api/v1/whoami", &h, Some(&t.user), None).await;
    assert_eq!(json(&me)["admin"], false);
    // The node admin is never listed.
    assert_eq!(
        req(
            p,
            "PUT",
            "/api/v1/persons/me/directory",
            &h,
            Some(&t.admin),
            Some(r#"{"listed":true}"#)
        )
        .await
        .0,
        422
    );

    // Ana signs in again by name and password, from the archive kept here.
    let by_name = |name: &str, pw: &str| {
        let body = format!(r#"{{"name":"{name}","password":"{pw}"}}"#);
        let h = h.clone();
        async move { req(p, "POST", "/api/v1/persons/sign-in", &h, None, Some(&body)).await }
    };
    let ana_handle = ana["address"]
        .as_str()
        .unwrap()
        .split('@')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(by_name(&ana_handle, "wrong").await.0, 401);
    let (c, out) = by_name(&ana_handle, "ana password").await;
    assert_eq!(c, 200, "{out}");
    assert_eq!(by_name("nobody-000000", "ana password").await.0, 401);
    // Mail clients: the archive password while the session lasts.
    assert!(t.node.log_in(&ana_handle, "ana password").is_some());

    // The admin changes their password: the generated one is no longer kept.
    let body = format!(
        r#"{{"old":"{}","new":"a new admin password"}}"#,
        t.admin_password
    );
    let (c, out) = req(
        p,
        "POST",
        "/api/v1/persons/me/password",
        &h,
        Some(&t.admin),
        Some(&body),
    )
    .await;
    assert_eq!(c, 200, "{out}");
    // The archive comes back under the new password, to replace the file carried.
    let changed = json(&out);
    assert!(changed["file_name"].as_str().unwrap().starts_with("admin-"));
    let file = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(changed["archive"].as_str().unwrap())
            .unwrap()
    };
    let policy = am_host::am_identity::archive::ReadPolicy::default();
    assert!(
        am_host::am_identity::archive::open(&file, b"a new admin password", None, &policy).is_ok()
    );
    assert!(
        am_host::am_identity::archive::open(&file, t.admin_password.as_bytes(), None, &policy)
            .is_err()
    );
    assert!(t.node.ensure_admin().unwrap().password.is_none());
    assert_eq!(by_name("admin", &t.admin_password).await.0, 401);
    let (c, out) = by_name("admin", "a new admin password").await;
    assert_eq!(c, 200, "{out}");
    // Signing in again replaced the admin's earlier session.
    let admin = json(&out)["token"].as_str().unwrap().to_string();
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&t.admin), None)
            .await
            .0,
        401
    );

    // Archives handed to the node: Ana keeps hers again from the Me page (only hers),
    // and an admin keeps Bea's for her at the desk (she types her password).
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    use base64::Engine as _;
    let (bea, _) = Contents::create("bea", 0).unwrap();
    let bea_file = base64::engine::general_purpose::STANDARD
        .encode(archive::seal(&bea, b"bea password", false, KdfParams::LOW_MEMORY).unwrap());
    let keep = |path: &str, tok: &str, pw: &str| {
        let (path, h, tok) = (path.to_string(), h.clone(), tok.to_string());
        let body = format!(r#"{{"archive":"{bea_file}","password":"{pw}"}}"#);
        async move { req(p, "POST", &path, &h, Some(&tok), Some(&body)).await }
    };
    assert_eq!(
        keep("/api/v1/persons/me/archive", &admin, "bea password")
            .await
            .0,
        422,
        "not theirs"
    );
    let (_, out) = by_name(&ana_handle, "ana password").await;
    let ana_tok = json(&out)["token"].as_str().unwrap().to_string();
    assert_eq!(
        keep("/api/v1/people/archive", &ana_tok, "bea password")
            .await
            .0,
        403
    );
    assert_eq!(keep("/api/v1/people/archive", &admin, "wrong").await.0, 401);
    let (c, out) = keep("/api/v1/people/archive", &admin, "bea password").await;
    assert_eq!(c, 200, "{out}");
    let bea_handle = bea.identity.handle().as_str().to_string();
    assert_eq!(json(&out)["address"], bea.identity.handle().address());
    assert_eq!(by_name(&bea_handle, "bea password").await.0, 200);

    // Forgetting Ana here ends her session and her sign-in by name.
    let path = format!("/api/v1/people/{ana_id}");
    assert_eq!(req(p, "DELETE", &path, &h, Some(&admin), None).await.0, 200);
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&t.user), None)
            .await
            .0,
        401
    );
    assert_eq!(by_name(&ana_handle, "ana password").await.0, 401);
    let path = format!("/api/v1/people/{admin_id}");
    assert_eq!(req(p, "DELETE", &path, &h, Some(&admin), None).await.0, 422);
}

#[tokio::test]
async fn person_signs_in_with_a_boarding_pass() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    use am_host::am_identity::pass;
    use base64::Engine as _;
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let now = u32::try_from(am_host::util::now_ms() / 60_000).unwrap();
    let (mut c, _) = Contents::create("pia", now - 10).unwrap();
    let ps = pass::issue(
        &mut c,
        b"tulip-ferry-orbit",
        now - 5,
        60,
        KdfParams::LOW_MEMORY,
    )
    .unwrap();
    let text = ps.to_text();
    let sign_in = |body: String| {
        let h = h.clone();
        async move { req(p, "POST", "/api/v1/persons/sign-in", &h, None, Some(&body)).await }
    };

    // Wrong password; then right, by the pass field and by the name field (a USB
    // scanner types into whichever field has focus).
    let (code, _) = sign_in(format!(r#"{{"pass":"{text}","password":"nope"}}"#)).await;
    assert_eq!(code, 401);
    let (code, out) = sign_in(format!(
        r#"{{"pass":"{text}","password":"tulip-ferry-orbit"}}"#
    ))
    .await;
    assert_eq!(code, 200, "{out}");
    let (code, out) = sign_in(format!(
        r#"{{"name":"{}","password":"tulip-ferry-orbit"}}"#,
        text.to_lowercase()
    ))
    .await;
    assert_eq!(code, 200, "{out}");
    let json: serde_json::Value =
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let token = json["token"].as_str().unwrap().to_string();
    assert_eq!(json["principal"]["name"], c.identity.handle().as_str());
    assert_eq!(json["principal"]["responder"], false);
    // A pass session lasts hours, not the pass's lifetime.
    let expires = json["principal"]["person"]["expires_min"].as_u64().unwrap();
    assert!(expires <= u64::from(now) + 8 * 60, "{expires}");
    let (code, doc) = req(
        p,
        "GET",
        "/api/v1/persons/me/identity",
        &h,
        Some(&token),
        None,
    )
    .await;
    assert_eq!(code, 200, "{doc}");
    assert!(doc.contains(&am_host::am_identity::fingerprint(
        &c.identity.identity_id()
    )));

    // The person revokes the pass and signs in with their archive: the node now holds
    // the newer document, and the pass no longer works here.
    assert_eq!(pass::revoke(&mut c, now - 4, None).unwrap(), 1);
    let a = archive::seal(&c, b"archive pw", false, KdfParams::LOW_MEMORY).unwrap();
    let a = base64::engine::general_purpose::STANDARD.encode(a);
    let (code, out) = sign_in(format!(r#"{{"archive":"{a}","password":"archive pw"}}"#)).await;
    assert_eq!(code, 200, "{out}");
    let (code, out) = sign_in(format!(
        r#"{{"pass":"{text}","password":"tulip-ferry-orbit"}}"#
    ))
    .await;
    assert!((400..500).contains(&code) && code != 401, "{code} {out}");
    assert!(out.contains("revoked"), "{out}");

    // Not a pass at all.
    let (code, _) = sign_in(r#"{"pass":"AMPASS:XYZ","password":"x"}"#.to_string()).await;
    assert!((400..500).contains(&code));
}

#[tokio::test]
async fn kept_archive_downloads_and_lost_archive_recovers() {
    use am_host::am_identity::archive::{self, Contents};
    use base64::Engine as _;
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let body = |s: &str| -> serde_json::Value {
        serde_json::from_str(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let b64 = |v: &serde_json::Value| {
        base64::engine::general_purpose::STANDARD
            .decode(v.as_str().unwrap())
            .unwrap()
    };

    // Ana's archive is kept here: a wrong password is refused without ending her
    // session, the right one downloads the file, still sealed.
    let dl = "/api/v1/persons/me/archive/download";
    let (code, _) = req(
        p,
        "POST",
        dl,
        &h,
        Some(&t.user),
        Some(r#"{"password":"nope"}"#),
    )
    .await;
    assert_eq!(code, 422);
    let (code, out) = req(
        p,
        "POST",
        dl,
        &h,
        Some(&t.user),
        Some(r#"{"password":"ana password"}"#),
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let got = body(&out);
    assert!(got["file_name"].as_str().unwrap().starts_with("ana-"));
    archive::header_info(&b64(&got["archive"])).unwrap();
    assert_eq!(
        req(p, "POST", dl, &h, None, Some(r#"{"password":"x"}"#))
            .await
            .0,
        401
    );

    // A person made at the desk loses the archive, and recovers with the card.
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/persons",
        &h,
        Some(&t.admin),
        Some(r#"{"name":"lou","password":"old password"}"#),
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let made = body(&out);
    let address = made["address"].as_str().unwrap().to_string();
    let code_text = made["recovery_code"].as_str().unwrap().to_string();
    let handle = address.split('@').next().unwrap().to_string();
    let sign_in = |pw: &'static str| {
        let h = h.clone();
        let handle = handle.clone();
        async move {
            req(
                p,
                "POST",
                "/api/v1/persons/sign-in",
                &h,
                None,
                Some(&format!(r#"{{"name":"{handle}","password":"{pw}"}}"#)),
            )
            .await
        }
    };
    let (code, out) = sign_in("old password").await;
    assert_eq!(code, 200, "{out}");
    let old_token = body(&out)["token"].as_str().unwrap().to_string();

    let recover = |b: String| {
        let h = h.clone();
        async move { req(p, "POST", "/api/v1/persons/recover", &h, None, Some(&b)).await }
    };
    // A code that does not read, a different address, a short password: refused.
    let bad = recover(r#"{"code":"AAAA","password":"new password"}"#.into()).await;
    assert_eq!(bad.0, 422);
    let wrong = recover(format!(
        r#"{{"code":"{code_text}","address":"someone-123456@user.aegis.mesh","password":"new password"}}"#
    ))
    .await;
    assert_eq!(wrong.0, 422, "{}", wrong.1);
    assert!(wrong.1.contains("belongs to"));
    let short = recover(format!(r#"{{"code":"{code_text}","password":"short"}}"#)).await;
    assert_eq!(short.0, 422);

    let (code, out) = recover(format!(
        r#"{{"code":"{code_text}","password":"new password"}}"#
    ))
    .await;
    assert_eq!(code, 200, "{out}");
    let rec = body(&out);
    assert_eq!(rec["address"], address.as_str());
    assert_eq!(rec["identity_id"], made["identity_id"]);
    assert!(rec["version"].as_u64().unwrap() > 1);
    let new = archive::open(
        &b64(&rec["archive"]),
        b"new password",
        None,
        &archive::ReadPolicy::default(),
    )
    .unwrap();
    assert!(new.identity.devices().is_empty());
    assert_eq!(new.identity.handle().address(), address);

    // The old session ended; the old password no longer opens the kept copy; the new
    // one does.
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&old_token), None)
            .await
            .0,
        401
    );
    assert_eq!(sign_in("old password").await.0, 401);
    assert_eq!(sign_in("new password").await.0, 200);

    // Someone this node never saw needs to give their address.
    let (c, card) = Contents::create("zoe", 0).unwrap();
    let zoe = c.identity.handle().address();
    let code_text = card.code().to_string();
    let none = recover(format!(
        r#"{{"code":"{code_text}","password":"new password"}}"#
    ))
    .await;
    assert_eq!(none.0, 422);
    assert!(none.1.contains("give your address"));
    let (code, out) = recover(format!(
        r#"{{"code":"{code_text}","address":"{zoe}","password":"new password","keep":false}}"#
    ))
    .await;
    assert_eq!(code, 200, "{out}");
    assert_eq!(body(&out)["address"], zoe.as_str());
}

#[tokio::test]
async fn an_archive_that_needs_its_card_says_so() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let body = |s: &str| -> serde_json::Value {
        serde_json::from_str(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/persons",
        &h,
        Some(&t.admin),
        Some(r#"{"name":"cara","password":"long enough","card_factor":true}"#),
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let made = body(&out);
    let handle = made["address"]
        .as_str()
        .unwrap()
        .split('@')
        .next()
        .unwrap()
        .to_string();
    let card = made["recovery_code"].as_str().unwrap().to_string();
    let sign_in = |extra: String| {
        let h = h.clone();
        let handle = handle.clone();
        async move {
            req(
                p,
                "POST",
                "/api/v1/persons/sign-in",
                &h,
                None,
                Some(&format!(
                    r#"{{"name":"{handle}","password":"long enough"{extra}}}"#
                )),
            )
            .await
        }
    };
    // Without the code: refused, and the answer says the code is what is missing.
    let (code, out) = sign_in(String::new()).await;
    assert_eq!(code, 422, "{out}");
    assert_eq!(body(&out)["needs_card"], true);
    // With it: in. Ana's archive needs no code, so her errors never ask for one.
    let (code, out) = sign_in(format!(r#","card":"{card}""#)).await;
    assert_eq!(code, 200, "{out}");
    let token = body(&out)["token"].as_str().unwrap().to_string();
    let dl = "/api/v1/persons/me/archive/download";
    let (code, out) = req(
        p,
        "POST",
        dl,
        &h,
        Some(&token),
        Some(r#"{"password":"long enough"}"#),
    )
    .await;
    assert_eq!(code, 422);
    assert_eq!(body(&out)["needs_card"], true);
    let (code, out) = req(
        p,
        "POST",
        dl,
        &h,
        Some(&t.user),
        Some(r#"{"password":"nope"}"#),
    )
    .await;
    assert_eq!(code, 422);
    assert!(body(&out).get("needs_card").is_none());
    // A wrong current password in a password change keeps the session.
    let (code, _) = req(
        p,
        "POST",
        "/api/v1/persons/me/password",
        &h,
        Some(&t.user),
        Some(r#"{"old":"nope","new":"a new password"}"#),
    )
    .await;
    assert_eq!(code, 422);
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&t.user), None)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn forms_are_listed_and_sent_as_typed_messages() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let (c, body) = req(p, "GET", "/api/v1/forms", &h, Some(&t.user), None).await;
    assert_eq!(c, 200, "{body}");
    assert!(
        body.contains(r#""kind":"ics213""#) && body.contains(r#""kind":"welfare""#),
        "{body}"
    );
    assert!(body.contains(r#""choices":["safe","injured""#), "{body}");

    let welfare = r#"{"class":"reunification","destination":{"kind":"channel","name":"v"},"body":"",
        "form":{"kind":"welfare","fields":{"name":"Ana Garcia","status":"Safe","time":"now","with":2,"location":""}}}"#;
    let (c, body) = req(
        p,
        "POST",
        "/api/v1/messages",
        &h,
        Some(&t.user),
        Some(welfare),
    )
    .await;
    assert_eq!(c, 200, "{body}");
    assert!(body.contains("text/vnd.aegis.form"), "{body}");
    assert!(
        body.contains(r#"WELFARE REPORT\nName: Ana Garcia\nStatus: safe\n"#),
        "{body}"
    );

    let missing = r#"{"class":"reunification","destination":{"kind":"channel","name":"v"},"body":"",
        "form":{"kind":"welfare","fields":{"name":"Ana"}}}"#;
    let (c, body) = req(
        p,
        "POST",
        "/api/v1/messages",
        &h,
        Some(&t.user),
        Some(missing),
    )
    .await;
    assert_eq!(c, 422, "{body}");
    assert!(body.contains("status"), "{body}");
    let bad = r#"{"class":"chat","destination":{"kind":"channel","name":"v"},"body":"",
        "form":{"kind":"welfare","fields":{"status":"fine"}}}"#;
    assert_eq!(
        req(p, "POST", "/api/v1/messages", &h, Some(&t.user), Some(bad))
            .await
            .0,
        400
    );
}

#[tokio::test]
async fn messages_without_a_usable_address_are_refused() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    for (dest, why) in [
        (r#"{"kind":"node","id":""}"#, "no node id"),
        (r#"{"kind":"node","id":"abc"}"#, "not a node id"),
        (r#"{"kind":"channel","name":"  "}"#, "no channel name"),
        (r#"{"kind":"role","role":""}"#, "no role"),
        (r#"{"kind":"area","cell":"zz"}"#, "not a H3 cell index"),
        (r#"{"kind":"neighbourhood","hops":0}"#, "at least 1 hop"),
    ] {
        // A typed form, as the emergency composer sends it, and a plain message.
        for msg in [
            format!(
                r#"{{"class":"reunification","destination":{dest},"body":"",
                "form":{{"kind":"welfare","fields":{{"name":"Ana","status":"safe","time":"now"}}}}}}"#
            ),
            format!(r#"{{"class":"chat","destination":{dest},"body":"hi"}}"#),
        ] {
            let (c, body) = req(p, "POST", "/api/v1/messages", &h, Some(&t.user), Some(&msg)).await;
            assert_eq!(c, 422, "{dest}: {body}");
            assert!(body.contains(why), "{dest}: {body}");
        }
    }
    let (_, body) = req(
        p,
        "GET",
        "/api/v1/messages?view=sent",
        &h,
        Some(&t.user),
        None,
    )
    .await;
    assert!(!body.contains(r#""body":"hi""#), "nothing queued: {body}");
    let ok = r#"{"class":"chat","destination":{"kind":"node","id":" 00112233445566778899AABBCCDDEEFF "},"body":"hi"}"#;
    let (c, body) = req(p, "POST", "/api/v1/messages", &h, Some(&t.user), Some(ok)).await;
    assert_eq!(c, 200, "{body}");
    assert!(
        body.contains(r#""id":"00112233445566778899aabbccddeeff""#),
        "{body}"
    );
}

#[tokio::test]
async fn geo_cell_gives_area_and_region() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let path = "/api/v1/geo/cell?lat=39.47&lng=-0.38";
    assert_eq!(req(p, "GET", path, &h, None, None).await.0, 401);
    let (code, out) = req(p, "GET", path, &h, Some(&t.user), None).await;
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let area = v["area"]["cell"].as_str().unwrap();
    assert_eq!(area.len(), 15);
    assert!(area.starts_with("85"), "resolution 5: {area}");
    assert!(v["region"]["cell"].as_str().unwrap().starts_with("83"));
    assert_eq!(v["area"]["outline"].as_array().unwrap().len(), 6);
    assert_eq!(v["maidenhead"], "IM99tl");
    let bad = "/api/v1/geo/cell?lat=95&lng=0";
    assert_eq!(req(p, "GET", bad, &h, Some(&t.user), None).await.0, 400);
}

fn json_body(r: &str) -> serde_json::Value {
    serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// The Radio Policy and Frequencies pages: anyone signed in reads, only an admin
/// changes, and a bad table changes nothing.
#[tokio::test]
async fn frequencies_and_unattended_choice() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let put = |path: &'static str, token: &str, body: &'static str| {
        let (h, token) = (h.clone(), token.to_string());
        async move { req(p, "PUT", path, &h, Some(&token), Some(body)).await.0 }
    };
    let table = |id: &'static str| {
        let (h, token) = (h.clone(), t.user.clone());
        async move {
            let r = req(p, "GET", "/api/v1/frequencies", &h, Some(&token), None).await;
            assert_eq!(r.0, 200);
            let v = json_body(&r.1);
            let ps = v["profiles"].as_array().unwrap();
            let x = ps.iter().find(|x| x["id"] == id).unwrap();
            x["rows"].as_array().unwrap().clone()
        }
    };
    assert!(table("unlicensed")
        .await
        .iter()
        .all(|r| r["carrier"] == "licence-free" && r["source"] == "aegis"));

    let one = r#"{"aegis":{"am-20m":false},"user":[{"name":"mine","carrier":"amateur","low_hz":146000000,"high_hz":148000000}]}"#;
    let path = "/api/v1/frequencies/licensed";
    assert_eq!(put(path, &t.user, one).await, 403);
    assert_eq!(put(path, &t.admin, one).await, 200);
    assert_ne!(put("/api/v1/frequencies/nope", &t.admin, one).await, 200);
    let bad = r#"{"user":[{"name":"mine","carrier":"amateur","low_hz":2,"high_hz":1}]}"#;
    assert_ne!(put(path, &t.admin, bad).await, 200);
    let rows = table("licensed").await;
    let am20 = rows.iter().find(|r| r["id"] == "am-20m").unwrap();
    assert_eq!(am20["enabled"], false);
    assert_eq!(rows.last().unwrap()["source"], "user");
    assert!(table("licensed-emergency")
        .await
        .iter()
        .all(|r| r["source"] == "aegis"));

    // Channels: the operator's own fit their range; the plan's are only switched.
    let path = "/api/v1/frequencies/licensed";
    let with = r#"{"aegis_channels":{"am-2m-gfsk":false},"user":[{"name":"mine","carrier":"amateur","low_hz":146000000,"high_hz":148000000,
        "channels":[{"name":"c","center_hz":146500000,"modulation":"AFSK","bandwidth_hz":16000}]}]}"#;
    assert_eq!(put(path, &t.admin, with).await, 200);
    let rows = table("licensed").await;
    let two = rows.iter().find(|r| r["id"] == "am-2m").unwrap()["channels"].clone();
    let gfsk = two
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "am-2m-gfsk")
        .unwrap()
        .clone();
    assert_eq!(
        (&gfsk["enabled"], &gfsk["center_hz"]),
        (&false.into(), &144_912_500.into())
    );
    assert_eq!(rows.last().unwrap()["channels"][0]["name"], "c");
    let outside = r#"{"user":[{"name":"mine","carrier":"amateur","low_hz":146000000,"high_hz":148000000,
        "channels":[{"name":"c","center_hz":146000000,"modulation":"AFSK","bandwidth_hz":16000}]}]}"#;
    assert_ne!(put(path, &t.admin, outside).await, 200);

    let eu = |rows: Vec<serde_json::Value>| {
        rows.iter().find(|r| r["id"] == "lf-eu-869p").unwrap()["enabled"] == true
    };
    assert!(!eu(table("unlicensed").await), "no region chosen");
    let path = "/api/v1/region";
    assert_eq!(put(path, &t.user, r#"{"region":"cept"}"#).await, 403);
    assert_eq!(put(path, &t.admin, r#"{"region":"cept"}"#).await, 200);
    assert!(eu(table("unlicensed").await) && eu(table("licensed").await));
    assert_ne!(put(path, &t.admin, r#"{"region":"mars"}"#).await, 200);
    assert_eq!(put(path, &t.admin, r#"{"region":null}"#).await, 200);
    assert!(!eu(table("unlicensed").await));

    let path = "/api/v1/operator/unattended";
    assert_eq!(put(path, &t.user, r#"{"mode":"full"}"#).await, 403);
    assert_eq!(put(path, &t.admin, r#"{"mode":"full"}"#).await, 200);
    assert_ne!(
        put(path, &t.admin, r#"{"link":"none","mode":"full"}"#).await,
        200
    );
    let r = req(p, "GET", "/api/v1/operator", &h, Some(&t.user), None).await;
    let v = json_body(&r.1);
    assert_eq!(
        (&v["unattended"], &v["attended"]),
        (&"full".into(), &false.into())
    );

    let path = "/api/v1/operator/third-party";
    assert_eq!(v["third_party"], "emergency", "the default");
    assert_eq!(put(path, &t.user, r#"{"carry":"always"}"#).await, 403);
    assert_eq!(put(path, &t.admin, r#"{"carry":"always"}"#).await, 200);
    assert_ne!(put(path, &t.admin, r#"{"carry":"maybe"}"#).await, 200);
    let r = req(p, "GET", "/api/v1/operator", &h, Some(&t.user), None).await;
    assert_eq!(json_body(&r.1)["third_party"], "always");
    t.node.shutdown();
}

/// A person declares their own callsign, and only that labels what they write.
#[tokio::test]
async fn a_callsign_labels_the_persons_messages() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let call = |method: &'static str, path: &'static str, token: &str, body: &'static str| {
        let (h, token) = (h.clone(), token.to_string());
        async move {
            let r = req(p, method, path, &h, Some(&token), Some(body)).await;
            (r.0, json_body(&r.1))
        }
    };
    // A label in the request is not taken over.
    let chat = r#"{"class":"chat","destination":{"kind":"channel","name":"x"},"body":"hi","label":"amateur"}"#;
    let me = "/api/v1/persons/me/callsign";
    let (code, m) = call("POST", "/api/v1/messages", &t.user, chat).await;
    assert_eq!(code, 200, "{m}");
    assert!(m.get("label").is_none(), "{m}");
    assert_ne!(
        call("PUT", me, &t.user, r#"{"callsign":"no"}"#).await.0,
        200
    );
    let (code, v) = call("PUT", me, &t.user, r#"{"callsign":" n0call "}"#).await;
    assert_eq!((code, &v["callsign"]), (200, &"N0CALL".into()));
    let (_, m) = call("POST", "/api/v1/messages", &t.user, chat).await;
    assert_eq!(m["label"], "amateur");
    let (_, m) = call("POST", "/api/v1/messages", &t.admin, chat).await;
    assert!(
        m.get("label").is_none(),
        "one person's callsign is theirs alone"
    );
    assert_eq!(call("PUT", me, &t.user, r#"{"callsign":""}"#).await.0, 200);
    let (_, m) = call("POST", "/api/v1/messages", &t.user, chat).await;
    assert!(m.get("label").is_none(), "{m}");

    // Turning amateur mode on declares the licence of the person who does it.
    let on = r#"{"callsign":"N0CALL","declaration":true}"#;
    assert_eq!(call("PUT", "/api/v1/amateur", &t.admin, on).await.0, 200);
    let (_, m) = call("POST", "/api/v1/messages", &t.admin, chat).await;
    assert_eq!(m["label"], "amateur");
    t.node.shutdown();
}

/// A sound input that plays a steady tone, at half scale for a gain of 0.5.
struct Tone(std::sync::Mutex<f32>);

impl am_host::audio::SoundInputs for Tone {
    fn list(&self) -> Result<Vec<am_host::audio::SoundInput>, String> {
        Ok(vec![am_host::audio::SoundInput {
            id: "fake:usb".into(),
            name: "USB Audio Device".into(),
        }])
    }
    fn listen(
        &self,
        id: &str,
        stop: &dyn Fn() -> bool,
        heard: &mut dyn FnMut(&[f32], u32),
    ) -> Result<(), String> {
        assert_eq!(id, "fake:usb");
        while !stop() {
            let gain = *self.0.lock().unwrap();
            let tone: Vec<f32> = (0..800u16)
                .map(|i| gain * (f32::from(i) * 0.7).sin())
                .collect();
            heard(&tone, 8_000);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Ok(())
    }
    fn gain(&self, _: &str) -> Option<f32> {
        Some(*self.0.lock().unwrap())
    }
    fn set_gain(&self, _: &str, gain: f32) -> Result<(), String> {
        *self.0.lock().unwrap() = gain;
        Ok(())
    }
}

/// Reads `/audio` until the radio `r` satisfies `ok`.
async fn audio_until(p: u16, token: &str, ok: impl Fn(&serde_json::Value) -> bool) {
    let h = format!("127.0.0.1:{p}");
    let mut last = String::new();
    for _ in 0..200 {
        let (code, out) = req(p, "GET", "/api/v1/audio", &h, Some(token), None).await;
        assert_eq!(code, 200);
        last = out.split("\r\n\r\n").nth(1).unwrap().to_string();
        let v: serde_json::Value = serde_json::from_str(&last).unwrap();
        if ok(&v["radios"]["r"]) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("never got there: {last}");
}

#[tokio::test]
async fn receive_volume_and_gain() {
    let mut reg = Registry::with_builtins();
    reg.set_sound_inputs(Arc::new(Tone(std::sync::Mutex::new(0.5))));
    let t = start_with(reg).await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    t.node
        .add_driver(am_host::config::DriverConfig {
            name: "r".into(),
            kind: "sim".into(),
            enabled: false.into(),
            config: toml::Table::new(),
        })
        .unwrap();
    let body =
        |auto| format!(r#"{{"input":"fake:usb","name":"USB Audio Device","auto_gain":{auto}}}"#);
    let put = async |who: &str, path: &str, b: &str| {
        let path = format!("/api/v1/audio/{path}");
        req(p, "PUT", &path, &h, Some(who), Some(b)).await.0
    };
    // Only an admin chooses an input, sets the gain or lists the inputs.
    assert_eq!(put(&t.user, "r", &body(false)).await, 403);
    assert_eq!(put(&t.user, "r/gain", r#"{"gain":0.1}"#).await, 403);
    let inputs = "/api/v1/audio/inputs";
    assert_eq!(req(p, "GET", inputs, &h, Some(&t.user), None).await.0, 403);
    let (code, out) = req(p, "GET", inputs, &h, Some(&t.admin), None).await;
    assert!(code == 200 && out.contains("fake:usb"));
    assert_eq!(put(&t.admin, "nope", &body(false)).await, 404);

    assert_eq!(put(&t.admin, "r", &body(false)).await, 200);
    assert_eq!(t.node.config().audio["r"].name, "USB Audio Device");
    audio_until(p, &t.user, |r| {
        r["verdict"] == "high" && (r["level"].as_f64().unwrap() - 100.0).abs() < 2.0
    })
    .await;
    assert_eq!(put(&t.admin, "r/gain", r#"{"gain":0.25}"#).await, 200);
    audio_until(p, &t.user, |r| r["verdict"] == "good" && r["gain"] == 0.25).await;

    // Too quiet, and the node brings it back into range by itself.
    assert_eq!(put(&t.admin, "r/gain", r#"{"gain":0.05}"#).await, 200);
    assert_eq!(put(&t.admin, "r", &body(true)).await, 200);
    audio_until(p, &t.user, |r| {
        r["verdict"] == "good" && r["gain"].as_f64().unwrap() >= 0.15
    })
    .await;

    // Without an input, or without the radio, nothing is measured.
    assert_eq!(put(&t.admin, "r", "null").await, 200);
    assert!(t.node.audio().is_empty() && t.node.config().audio.is_empty());
    assert_eq!(put(&t.admin, "r/gain", r#"{"gain":0.5}"#).await, 404);
    assert_eq!(put(&t.admin, "r", &body(false)).await, 200);
    t.node.remove_driver("r").unwrap();
    assert!(t.node.audio().is_empty() && t.node.config().audio.is_empty());
}

/// What a software TNC would be started with, and what it printed, are for admins: the
/// output shows traffic of other stations.
#[tokio::test]
async fn software_tncs_are_for_admins() {
    let mut reg = Registry::with_builtins();
    reg.set_tnc_programs(Arc::new(|dir, name| {
        vec![am_host::registry::TncProgram {
            id: "direwolf",
            title: "Direwolf",
            command: format!("direwolf -c {}/{name}.conf", dir.display()),
            settings: String::new(),
            found: None,
            install: "",
            pty: true,
        }]
    }));
    let t = start_with(reg).await;
    let h = format!("127.0.0.1:{}", t.port);
    for path in ["/api/v1/drivers/r/tnc", "/api/v1/drivers/output"] {
        let (code, _) = req(t.port, "GET", path, &h, Some(&t.user), None).await;
        assert_eq!(code, 403, "{path}");
        let (code, out) = req(t.port, "GET", path, &h, Some(&t.admin), None).await;
        assert_eq!(code, 200, "{path}");
        assert!(out.contains("/r.conf") || out.contains(r#""lines":[]"#));
    }
}

/// The web page asks which radios its changes would start before it applies them.
#[tokio::test]
async fn the_transmit_check_is_for_admins_and_changes_nothing() {
    let t = start().await;
    let h = format!("127.0.0.1:{}", t.port);
    let ask = |who: String, body: &'static str| {
        let h = h.clone();
        async move {
            req(
                t.port,
                "POST",
                "/api/v1/transmit-check",
                &h,
                Some(&who),
                Some(body),
            )
            .await
        }
    };
    let change = r#"{"region":{"region":"cept"},"components":{}}"#;
    let (code, _) = ask(t.admin.clone(), change).await;
    assert_eq!(code, 422, "unknown changes are not ignored");
    let change = r#"{"region":{"region":"cept"},"policy":{"kind":"receive-only"}}"#;
    let (code, _) = ask(t.user.clone(), change).await;
    assert_eq!(code, 403);
    let before = t.node.config();
    let (code, out) = ask(t.admin.clone(), change).await;
    assert_eq!(
        (code, out.contains(r#""starting":[]"#)),
        (200, true),
        "{out}"
    );
    let after = t.node.config();
    assert_eq!(before.mode.region, after.mode.region);
    assert_eq!(before.components.policy.kind, after.components.policy.kind);
}

/// One callsign, entered on the person's profile: the station follows its operator's.
#[tokio::test]
async fn the_station_uses_its_operators_callsign() {
    let t = start().await;
    let p = t.port;
    let h = format!("127.0.0.1:{p}");
    let call = |method: &'static str, path: &'static str, token: &str, body: &'static str| {
        let (h, token) = (h.clone(), token.to_string());
        async move {
            let r = req(p, method, path, &h, Some(&token), Some(body)).await;
            (r.0, json_body(&r.1))
        }
    };
    let me = "/api/v1/persons/me/callsign";
    let am = "/api/v1/amateur";
    let on_air = || {
        let s = t.node.status();
        (s.callsign.unwrap_or_default(), s.amateur_mode)
    };
    let declare = r#"{"declaration":true}"#;

    assert_ne!(
        call("PUT", am, &t.admin, declare).await.0,
        200,
        "no callsign"
    );
    call("PUT", me, &t.admin, r#"{"callsign":"N0CALL"}"#).await;
    assert_ne!(
        call("PUT", am, &t.admin, r#"{"declaration":false}"#)
            .await
            .0,
        200
    );
    assert_eq!(call("PUT", am, &t.admin, declare).await.0, 200);
    assert_eq!(on_air(), ("N0CALL".into(), true));

    // The operator's change goes on air; another person's does not.
    call("PUT", me, &t.admin, r#"{"callsign":"ea/n0call"}"#).await;
    assert_eq!(on_air(), ("EA/N0CALL".into(), true));
    call("PUT", me, &t.user, r#"{"callsign":"N1CALL"}"#).await;
    assert_eq!(on_air(), ("EA/N0CALL".into(), true));
    assert_eq!(call("GET", am, &t.user, "").await.1["own"], false);
    let info = call("GET", am, &t.admin, "").await.1;
    assert_eq!(info["own"], true);
    assert_eq!(info["home_call"], "N0CALL", "of EA/N0CALL");
    assert_eq!(call("PUT", am, &t.user, declare).await.0, 403);

    // Another administrator takes over, without leaving the profile in use.
    let user = call("GET", "/api/v1/persons/me/identity", &t.user, "")
        .await
        .1["identity_id"]
        .as_str()
        .unwrap()
        .to_string();
    t.node.set_admin(&user, true).unwrap();
    t.node.set_profile("unlicensed").unwrap();
    assert_eq!(call("PUT", am, &t.user, declare).await.0, 200);
    assert_eq!(on_air(), ("N1CALL".into(), true));
    assert_eq!(t.node.active_profile().id, "unlicensed");
    call("PUT", me, &t.admin, r#"{"callsign":"N0CALL"}"#).await;
    assert_eq!(on_air(), ("N1CALL".into(), true));

    // Without a callsign the station cannot identify itself.
    call("PUT", me, &t.user, r#"{"callsign":""}"#).await;
    assert!(!on_air().1);
    t.node.shutdown();
}

/// A configuration from before the callsign had one place: nothing changes by itself, and
/// the operator's next change on their profile reaches the station.
#[tokio::test]
async fn an_earlier_configuration_keeps_its_callsign() {
    let t = start().await;
    let admin = t
        .node
        .people()
        .into_iter()
        .find(|x| x.node_admin)
        .unwrap()
        .identity_id;
    t.node
        .set_person_callsign(&admin, Some("EA/N0CALL"))
        .unwrap();
    t.node.enable_amateur("N0CALL", true, "licensed").unwrap();
    let old = t.node.config();
    assert!(!toml::to_string(&old).unwrap().contains("person"));
    t.node.shutdown();

    let n = Node::start(old, Registry::with_builtins(), None)
        .await
        .unwrap();
    assert_eq!(n.status().callsign.as_deref(), Some("N0CALL"));
    assert!(n.is_station_operator(&admin));
    n.set_person_callsign(&admin, Some("EA8/N0CALL")).unwrap();
    assert_eq!(n.status().callsign.as_deref(), Some("EA8/N0CALL"));

    // Restarted from a file saved before the last change, it still follows the profile.
    let saved = n.config();
    n.set_person_callsign(&admin, Some("EA/N0CALL/P")).unwrap();
    n.shutdown();
    let n = Node::start(saved, Registry::with_builtins(), None)
        .await
        .unwrap();
    assert_eq!(n.status().callsign.as_deref(), Some("EA/N0CALL/P"));
    assert!(n.status().amateur_mode);
    n.shutdown();
}

/// Mail to a person is seen by its sender and by that person, once signed in, and by
/// nobody else: not the others at the node, nor its admin.
#[tokio::test]
async fn mail_to_a_person_is_theirs_alone() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    let t = start().await;
    let h = format!("127.0.0.1:{}", t.port);
    let get = |token: String, path: String| {
        let h = h.clone();
        async move { req(t.port, "GET", &path, &h, Some(&token), None).await }
    };
    let send = |to: String| {
        let (h, user) = (h.clone(), t.user.clone());
        async move {
            let body = format!(
                r#"{{"class":"chat","destination":{{"kind":"person","address":"{to}"}},"body":"for your eyes"}}"#
            );
            req(
                t.port,
                "POST",
                "/api/v1/messages",
                &h,
                Some(&user),
                Some(&body),
            )
            .await
        }
    };
    let (c, _) = Contents::create("jane", 0).unwrap();
    let address = c.identity.handle().address();
    let archive = archive::seal(&c, b"pw", false, KdfParams::LOW_MEMORY).unwrap();
    let sign_in = || {
        let (n, archive) = (t.node.clone(), archive.clone());
        tokio::task::spawn_blocking(move || {
            n.sign_in(&am_host::SignIn {
                archive: &archive,
                password: b"pw",
                card: None,
                list_in_directory: true,
                keep: false,
            })
            .unwrap()
            .token
        })
    };
    // Nobody is listed under the address, or it is no address at all.
    let (code, out) = send(address.clone()).await;
    assert!(code != 200 && out.contains("nobody is listed"), "{out}");
    let (code, out) = send("jane".into()).await;
    assert!(
        code != 200 && out.contains("not a person's address"),
        "{out}"
    );

    let token = sign_in().await.unwrap();
    t.node.persons().sign_out(&token);
    let (code, out) = send(address.to_uppercase()).await;
    assert_eq!(code, 200, "{out}");
    let rec: serde_json::Value =
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let id = rec["id"].as_str().unwrap().to_string();
    assert_eq!(rec["message"]["destination"]["address"], address.as_str());

    let text = "for your eyes";
    let list = |view: &str| format!("/api/v1/messages?view={view}");
    let one = format!("/api/v1/messages/{id}");
    assert!(get(t.user.clone(), list("sent")).await.1.contains(text));
    assert!(!get(t.user.clone(), list("inbox")).await.1.contains(text));
    for view in ["inbox", "all"] {
        assert!(!get(t.admin.clone(), list(view)).await.1.contains(text));
    }
    assert_eq!(get(t.admin.clone(), one.clone()).await.0, 404);
    // It waited for her.
    let jane = sign_in().await.unwrap();
    let (_, inbox) = get(jane.clone(), list("inbox")).await;
    assert!(inbox.contains(text) && inbox.contains(&address), "{inbox}");
    assert_eq!(get(jane, one).await.0, 200);
    t.node.shutdown();
}

#[tokio::test]
async fn the_owner_sets_a_new_node_up_once_with_a_code() {
    let t = start().await;
    let (p, h) = (t.port, format!("127.0.0.1:{}", t.port));
    let setup = "/api/v1/setup";
    let (_, r) = req(p, "GET", setup, &h, None, None).await;
    assert!(r.contains(r#""pending":false"#), "{r}");

    let dir = t.node.state_dir().to_path_buf();
    am_host::setup::begin(&dir).unwrap();
    let (code, hash) = am_host::setup::new_code();
    am_host::setup::allow(&dir, &hash).unwrap();
    let (_, r) = req(p, "GET", setup, &h, None, None).await;
    assert!(r.contains(r#""pending":true"#), "{r}");
    let body = |code: &str, password: &str| {
        serde_json::json!({
            "code": code, "node_name": "Clinic north", "full_name": "Ana García",
            "name": "ana.garcia", "password": password, "list_in_directory": false,
        })
        .to_string()
    };
    let (c, _) = req(
        p,
        "POST",
        setup,
        &h,
        None,
        Some(&body("nope", "long enough")),
    )
    .await;
    assert_eq!(c, 401);
    // A refused form leaves the code usable.
    let (c, _) = req(p, "POST", setup, &h, None, Some(&body(&code, "short"))).await;
    assert_eq!(c, 422);
    let (c, r) = req(
        p,
        "POST",
        setup,
        &h,
        None,
        Some(&body(&code, "long enough")),
    )
    .await;
    assert_eq!(c, 200, "{r}");
    let v: serde_json::Value = serde_json::from_str(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(v["recovery_code"].is_string() && v["archive"].is_string());
    assert!(!dir.join("first-run").exists());
    let (c, _) = req(
        p,
        "POST",
        setup,
        &h,
        None,
        Some(&body(&code, "long enough")),
    )
    .await;
    assert_eq!(c, 409);

    // Signed in as the owner, an admin, with what a mail client needs.
    let token = v["token"].as_str();
    let (_, r) = req(p, "GET", "/api/v1/whoami", &h, token, None).await;
    assert!(
        r.contains(r#""admin":true"#) && r.contains("ana.garcia-"),
        "{r}"
    );
    let (_, r) = req(p, "GET", "/api/v1/mail", &h, token, None).await;
    assert!(
        r.contains(r#""port":1143"#) && r.contains("ana.garcia-"),
        "{r}"
    );
    assert_eq!(req(p, "GET", "/api/v1/mail", &h, None, None).await.0, 401);
    let (_, r) = req(p, "GET", "/api/v1/status", &h, token, None).await;
    assert!(r.contains("Clinic north"), "{r}");
}
