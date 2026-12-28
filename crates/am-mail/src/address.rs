//! Mesh mail addresses and plain-text message parsing.

use am_host::message::{Destination, MessageClass, Protection};
use base64::Engine as _;

/// Map an address to a destination.
#[must_use]
pub fn parse_address(addr: &str, domain: &str) -> Option<Destination> {
    let addr = addr.trim().trim_start_matches('<').trim_end_matches('>');
    let (local, host) = addr.rsplit_once('@')?;
    let host = host.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    let sub = if host == domain {
        ""
    } else {
        host.strip_suffix(&format!(".{domain}"))?
    };
    let local = local.to_string();
    match sub {
        "" | "node" if local.len() == 32 && local.chars().all(|c| c.is_ascii_hexdigit()) => {
            Some(Destination::Node {
                id: local.to_ascii_lowercase(),
            })
        }
        "user" => am_identity::Handle::parse(&local)
            .ok()
            .map(|h| Destination::Person {
                address: h.address(),
                node: String::new(),
                tag: String::new(),
            }),
        "channel" if !local.is_empty() => Some(Destination::Channel { name: local }),
        "area" => cell(&local).map(|cell| Destination::Area { cell }),
        "role" if !local.is_empty() => {
            let (role, area) = match local.split_once('+') {
                Some((r, a)) => (r.to_string(), Some(cell(a)?)),
                None => (local, None),
            };
            Some(Destination::Role { role, area })
        }
        "hops" => local
            .parse()
            .ok()
            .filter(|h| *h > 0)
            .map(|hops| Destination::Neighbourhood { hops }),
        // A node's admin: `admin@<node id>.D`.
        id if local.eq_ignore_ascii_case(am_host::vault::ADMIN_NAME)
            && id.len() == 32
            && id.chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            Some(Destination::Node { id: id.to_string() })
        }
        _ => None,
    }
}

/// A valid H3 cell in canonical (lowercase hex) form.
fn cell(s: &str) -> Option<String> {
    am_geo::Cell::parse(s).ok().map(|c| c.to_string())
}

/// The address for a destination.
#[must_use]
pub fn format_address(d: &Destination, domain: &str) -> String {
    match d {
        Destination::Node { id } => format!("{id}@{domain}"),
        Destination::Channel { name } => format!("{name}@channel.{domain}"),
        Destination::Area { cell } => format!("{cell}@area.{domain}"),
        Destination::Role {
            role,
            area: Some(a),
        } => format!("{role}+{a}@role.{domain}"),
        Destination::Role { role, area: None } => format!("{role}@role.{domain}"),
        Destination::Neighbourhood { hops } => format!("{hops}@hops.{domain}"),
        Destination::Person { address, .. } => match address.rsplit_once('@') {
            Some((handle, _)) => format!("{handle}@user.{domain}"),
            None => format!("undisclosed@user.{domain}"),
        },
    }
}

/// What the SMTP adapter takes from a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMail {
    /// Subject.
    pub subject: String,
    /// Display name from `From`.
    pub from_name: Option<String>,
    /// Plain text body.
    pub text: String,
    /// Class.
    pub class: MessageClass,
    /// Requested protection, if the headers said.
    pub protection: Option<Protection>,
}

/// Header fields, unfolded, in order.
#[must_use]
pub fn headers(raw: &str) -> (Vec<(String, String)>, &str) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));
    let mut out: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    (out, body)
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn decode_qp(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'=' {
            if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if b.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let Some(hex) = s.get(i + 1..i + 3) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Parse a submitted message.
///
/// # Errors
/// A reason suitable for an SMTP 554 reply.
pub fn parse_mail(raw: &str) -> Result<ParsedMail, String> {
    let (h, body) = headers(raw);
    let ctype = header(&h, "Content-Type")
        .unwrap_or("text/plain")
        .to_ascii_lowercase();
    if !ctype.starts_with("text/plain") {
        return Err(
            "only plain-text mail can cross the mesh; turn off HTML and remove attachments".into(),
        );
    }
    let cte = header(&h, "Content-Transfer-Encoding")
        .unwrap_or("7bit")
        .to_ascii_lowercase();
    let bytes = match cte.as_str() {
        "quoted-printable" => decode_qp(body),
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(body.split_whitespace().collect::<String>())
            .map_err(|_| "bad base64 body")?,
        _ => body.as_bytes().to_vec(),
    };
    let text = String::from_utf8_lossy(&bytes)
        .replace("\r\n", "\n")
        .trim_end()
        .to_string();
    let class = match header(&h, "X-Aegis-Class") {
        Some(c) => MessageClass::parse(c).ok_or_else(|| format!("unknown X-Aegis-Class '{c}'"))?,
        None => MessageClass::Chat,
    };
    let protection = match header(&h, "X-Aegis-Protection")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("encrypted") => Some(Protection::Encrypted),
        Some("signed") => Some(Protection::Signed),
        Some(other) => return Err(format!("unknown X-Aegis-Protection '{other}'")),
        None => header(&h, "Sensitivity")
            .filter(|s| !s.eq_ignore_ascii_case("normal"))
            .map(|_| Protection::Encrypted),
    };
    let from_name = header(&h, "From").and_then(|f| {
        let name = f.split('<').next()?.trim().trim_matches('"').trim();
        (!name.is_empty() && !name.contains('@')).then(|| name.to_string())
    });
    Ok(ParsedMail {
        subject: header(&h, "Subject").unwrap_or("").to_string(),
        from_name,
        text,
        class,
        protection,
    })
}

/// Content type used for mail-shaped payloads: a subject line, a blank line, the text.
pub const MAIL_CONTENT_TYPE: &str = "text/x-aegis-mail; charset=utf-8";

/// Payload text for a parsed mail.
#[must_use]
pub fn payload(m: &ParsedMail) -> String {
    format!("{}\n\n{}", m.subject.replace(['\r', '\n'], " "), m.text)
}

/// Split a payload back into subject and text.
#[must_use]
pub fn split_payload<'a>(content_type: &str, body: &'a str) -> (String, &'a str) {
    if content_type.starts_with("text/x-aegis-mail") {
        if let Some((s, t)) = body.split_once("\n\n") {
            return (s.to_string(), t);
        }
    }
    let first: String = body.lines().next().unwrap_or("").chars().take(60).collect();
    (first, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "aegis.mesh";

    #[test]
    fn addresses_round_trip() {
        let id = "00112233445566778899aabbccddeeff";
        for a in [
            format!("{id}@aegis.mesh"),
            "jane-123456@user.aegis.mesh".into(),
            "village@channel.aegis.mesh".into(),
            "8539540bfffffff@area.aegis.mesh".into(),
            "medical@role.aegis.mesh".into(),
            "medical+8539540bfffffff@role.aegis.mesh".into(),
            "2@hops.aegis.mesh".into(),
        ] {
            let d = parse_address(&a, D).unwrap();
            assert_eq!(format_address(&d, D), a);
        }
        // Areas must be H3 cells; they are kept in canonical lowercase form.
        assert_eq!(parse_address("ezjm@area.aegis.mesh", D), None);
        assert_eq!(parse_address("medical+ezjm@role.aegis.mesh", D), None);
        assert_eq!(
            parse_address("8539540BFFFFFFF@area.aegis.mesh", D),
            Some(Destination::Area {
                cell: "8539540bfffffff".into()
            })
        );
        assert_eq!(
            parse_address(&format!("<{id}@node.AEGIS.mesh>"), D),
            Some(Destination::Node { id: id.into() })
        );
        assert!(parse_address("bob@example.com", D).is_none());
        assert_eq!(
            parse_address(&format!("Admin@{}.aegis.mesh", id.to_uppercase()), D),
            Some(Destination::Node { id: id.to_string() })
        );
        assert!(parse_address(&format!("bob@{id}.aegis.mesh"), D).is_none());
        assert!(parse_address("xyz@aegis.mesh", D).is_none());
        assert!(parse_address("0@hops.aegis.mesh", D).is_none());
    }

    #[test]
    fn parses_plain_and_qp() {
        let raw = "From: \"Ana\" <ana@x>\r\nSubject: Water\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nX-Aegis-Class: reunification\r\n\r\nAgua en la escuela=\r\n caf=C3=A9\r\n";
        let m = parse_mail(raw).unwrap();
        assert_eq!(m.subject, "Water");
        assert_eq!(m.from_name.as_deref(), Some("Ana"));
        assert_eq!(m.text, "Agua en la escuela café");
        assert_eq!(m.class, MessageClass::Reunification);
        let p = payload(&m);
        let (s, t) = split_payload(MAIL_CONTENT_TYPE, &p);
        assert_eq!((s.as_str(), t), ("Water", "Agua en la escuela café"));
    }

    #[test]
    fn refuses_html_and_attachments() {
        assert!(parse_mail("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n").is_err());
        assert!(parse_mail("Content-Type: text/html\r\n\r\n<p>hi</p>").is_err());
    }
}
