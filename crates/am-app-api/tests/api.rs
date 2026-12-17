//! REST API over real HTTP: auth, admin gating, Host check, submission rules.

use std::sync::Arc;

use am_host::auth::TokenFileAuth;
use am_host::config::{ComponentRef, NodeConfig};
use am_host::{Node, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start() -> u16 {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-api-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.components.auth = ComponentRef {
        kind: "test".into(),
        config: toml::Table::new(),
    };
    let mut reg = Registry::with_builtins();
    reg.add_auth(
        "test",
        Arc::new(|_| {
            Ok(Arc::new(TokenFileAuth::in_memory(&[
                ("root", "admintok", true, false),
                ("ana", "usertok", false, false),
            ])) as Arc<dyn am_host::Authenticator>)
        }),
    );
    let node = Node::start(cfg, reg, None).await.unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let st = am_app_api::AppState::new(node, Arc::new(|| serde_json::json!({})), addr, false);
    tokio::spawn(async move { axum::serve(l, am_app_api::router(st)).await });
    addr.port()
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
    let p = start().await;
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
            Some("admintok"),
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
            Some("usertok"),
            None
        )
        .await
        .0,
        200
    );
    let drv = r#"{"name":"s","kind":"sim","config":{}}"#;
    assert_eq!(
        req(p, "POST", "/api/v1/drivers", &h, Some("usertok"), Some(drv))
            .await
            .0,
        403
    );
    assert_eq!(
        req(
            p,
            "POST",
            "/api/v1/drivers",
            &h,
            Some("admintok"),
            Some(drv)
        )
        .await
        .0,
        200
    );
    let ok = r#"{"class":"chat","destination":{"kind":"channel","name":"v"},"body":"hi"}"#;
    let (c, body) = req(p, "POST", "/api/v1/messages", &h, Some("usertok"), Some(ok)).await;
    assert_eq!(c, 200, "{body}");
    let big = format!(
        r#"{{"class":"sos","destination":{{"kind":"neighbourhood","hops":2}},"body":"{}"}}"#,
        "x".repeat(300)
    );
    assert_eq!(
        req(
            p,
            "POST",
            "/api/v1/messages",
            &h,
            Some("usertok"),
            Some(&big)
        )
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
            Some("usertok"),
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
        Some("usertok"),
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
            Some("usertok"),
            None
        )
        .await
        .0,
        400
    );
    let (c, page) = req(p, "GET", "/", &h, None, None).await;
    assert_eq!(c, 200);
    assert!(page.contains("content-security-policy"));
}

#[tokio::test]
async fn promote_and_demote_users() {
    let p = start().await;
    let h = format!("127.0.0.1:{p}");
    let admin = r#"{"admin":true,"responder":false}"#;
    let responder = r#"{"admin":false,"responder":true}"#;
    let plain = r#"{"admin":false,"responder":false}"#;
    // Only admins may change roles.
    let put = |tok: &'static str, who: &'static str, body: &'static str| {
        let h = h.clone();
        async move {
            req(
                p,
                "PUT",
                &format!("/api/v1/users/{who}"),
                &h,
                Some(tok),
                Some(body),
            )
            .await
            .0
        }
    };
    assert_eq!(put("usertok", "ana", admin).await, 403);
    // Responder rights travel across the mesh: only a gateway grants them.
    assert_eq!(put("admintok", "ana", responder).await, 422);
    assert_eq!(put("admintok", "ana", admin).await, 200);
    let (_, list) = req(p, "GET", "/api/v1/users", &h, Some("admintok"), None).await;
    assert!(
        list.contains(r#"{"name":"ana","admin":true,"responder":false}"#),
        "{list}"
    );
    // ana is now an admin and can demote root; the last admin cannot be demoted.
    assert_eq!(put("usertok", "root", plain).await, 200);
    assert_eq!(put("usertok", "ana", plain).await, 422);
    assert_eq!(put("usertok", "nobody", plain).await, 404);
}

#[tokio::test]
async fn detect_is_admin_only() {
    let p = start().await;
    let h = format!("127.0.0.1:{p}");
    let get = |tok| req(p, "GET", "/api/v1/drivers/detect", &h, Some(tok), None);
    assert_eq!(get("usertok").await.0, 403);
    let (c, body) = get("admintok").await;
    assert_eq!(c, 200, "{body}");
    assert!(body.contains("\r\n\r\n["), "{body}");
}

#[tokio::test]
async fn person_signs_in_with_archive() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    use base64::Engine as _;
    let p = start().await;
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
    let (_, list) = req(p, "GET", "/api/v1/persons", &h, Some("admintok"), None).await;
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
    let p = start().await;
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
        async move {
            let (code, out) = req(
                p,
                "GET",
                &format!("/api/v1/directory?q={q}"),
                &h,
                Some("usertok"),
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
    // A local account has no listing to change.
    let (code, _) = req(
        p,
        "PUT",
        "/api/v1/persons/me/directory",
        &h,
        Some("usertok"),
        Some(r#"{"listed":true}"#),
    )
    .await;
    assert_eq!(code, 422);
}

#[tokio::test]
async fn users_have_full_names_and_new_tokens() {
    let p = start().await;
    let h = format!("127.0.0.1:{p}");
    let body = |s: String| -> serde_json::Value {
        serde_json::from_str(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/users",
        &h,
        Some("admintok"),
        Some(r#"{"name":"bob","full_name":" Bob Jones ","admin":false,"responder":false}"#),
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let bob_tok = body(out)["token"].as_str().unwrap().to_string();
    let find = |list: serde_json::Value, n: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == n)
            .cloned()
            .unwrap()
    };
    let (_, list) = req(p, "GET", "/api/v1/users", &h, Some("admintok"), None).await;
    assert_eq!(find(body(list), "bob")["full_name"], "Bob Jones");

    // Changing roles without a full name keeps it; giving one changes it.
    req(
        p,
        "PUT",
        "/api/v1/users/bob",
        &h,
        Some("admintok"),
        Some(r#"{"admin":true,"responder":false}"#),
    )
    .await;
    let (_, list) = req(p, "GET", "/api/v1/users", &h, Some("admintok"), None).await;
    let bob = find(body(list), "bob");
    assert_eq!(
        (bob["full_name"].as_str(), bob["admin"].as_bool()),
        (Some("Bob Jones"), Some(true))
    );
    let (code, _) = req(
        p,
        "PUT",
        "/api/v1/users/bob",
        &h,
        Some("admintok"),
        Some(r#"{"admin":false,"responder":false,"full_name":"Robert Jones"}"#),
    )
    .await;
    assert_eq!(code, 200);
    let (_, list) = req(p, "GET", "/api/v1/users", &h, Some("admintok"), None).await;
    assert_eq!(find(body(list), "bob")["full_name"], "Robert Jones");

    // A new token replaces the old one; only admins issue them.
    assert_eq!(
        req(
            p,
            "POST",
            "/api/v1/users/bob/token",
            &h,
            Some(&bob_tok),
            None
        )
        .await
        .0,
        403
    );
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/users/bob/token",
        &h,
        Some("admintok"),
        None,
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let new_tok = body(out)["token"].as_str().unwrap().to_string();
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&bob_tok), None)
            .await
            .0,
        401
    );
    assert_eq!(
        req(p, "GET", "/api/v1/whoami", &h, Some(&new_tok), None)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn desk_creates_a_person_and_admins_can_override_listing() {
    use base64::Engine as _;
    let p = start().await;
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
            Some("usertok"),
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
        Some("admintok"),
        Some(r#"{"name":"mcalsyn","password":"short"}"#),
    )
    .await;
    assert_eq!(code, 422);
    let (code, out) = req(
        p,
        "POST",
        "/api/v1/persons",
        &h,
        Some("admintok"),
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
        async move {
            body(
                req(
                    p,
                    "GET",
                    &format!("/api/v1/directory?q={q}"),
                    &h,
                    Some("usertok"),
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
            Some("usertok"),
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
            Some("admintok"),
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
        Some("admintok"),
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
            Some("admintok"),
            Some(r#"{"listed":true}"#)
        )
        .await
        .0,
        200
    );
    assert_eq!(find("mcalsyn").await.as_array().unwrap().len(), 1);
    assert_eq!(
        req(p, "DELETE", &path, &h, Some("admintok"), None).await.0,
        200
    );
    assert!(find("mcalsyn").await.as_array().unwrap().is_empty());
    assert_eq!(
        req(p, "DELETE", &path, &h, Some("admintok"), None).await.0,
        404
    );
}
