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
    let admin = r#"{"admin":true,"responder":true}"#;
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
    assert_eq!(put("admintok", "ana", admin).await, 200);
    let (_, list) = req(p, "GET", "/api/v1/users", &h, Some("admintok"), None).await;
    assert!(
        list.contains(r#"{"name":"ana","admin":true,"responder":true}"#),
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
