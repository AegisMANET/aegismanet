//! Mesh mail addresses and plain-text message parsing.

use am_host::message::{Destination, MessageClass};
use base64::Engine as _;

use crate::mime::{self, Part};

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
    /// Who the headers name.
    pub to: Recipients,
}

/// The recipients that everyone who gets the mail may see. Those of `Bcc` are never here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recipients {
    /// `To`.
    pub to: Vec<Destination>,
    /// `Cc`.
    pub cc: Vec<Destination>,
}

/// Most addresses taken from one `To` or `Cc`.
const MAX_LISTED: usize = 16;

/// The mesh addresses in a `To` or `Cc` value, without names. Others are left out: the
/// mail doesn't go there.
fn address_list(values: &str, domain: &str) -> Vec<Destination> {
    let mut out: Vec<Destination> = Vec::new();
    let mut item = String::new();
    let mut quoted = false;
    // `:` and `;` are of groups (`Team: a@x, b@y;`).
    for c in values.chars().chain([',']) {
        match c {
            '"' => {
                quoted = !quoted;
                item.push(c);
            }
            ',' | ':' | ';' if !quoted => {
                let a = item.rsplit_once('<').map_or(item.as_str(), |(_, a)| a);
                let a = a.trim().trim_end_matches('>');
                if let Some(d) = parse_address(a, domain).filter(|_| listable(a)) {
                    if !out.contains(&d) && out.len() < MAX_LISTED {
                        out.push(d);
                    }
                }
                item.clear();
            }
            c => item.push(c),
        }
    }
    out
}

/// Whether an address can stand in a list without quotes.
fn listable(a: &str) -> bool {
    !a.contains(|c: char| c.is_whitespace() || c.is_control() || "<>()[],:;\"\\".contains(c))
}

/// An address as it travels, without the mail domain: `ana-123456@user`. Nodes may use
/// different domains, and it is shorter.
fn short(d: &Destination) -> String {
    match d {
        Destination::Node { id } => format!("{id}@node"),
        d => format_address(d, "-").trim_end_matches(".-").to_string(),
    }
}

/// Header fields, unfolded, in order, and the body as it came.
#[must_use]
pub fn headers(raw: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let split = |sep: &[u8]| {
        raw.windows(sep.len())
            .position(|w| w == sep)
            .map(|i| (&raw[..i], &raw[i + sep.len()..]))
    };
    let (head, body) = split(b"\r\n\r\n")
        .or_else(|| split(b"\n\n"))
        .unwrap_or((raw, b""));
    let head = undeclared(head);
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

/// Text of an undeclared character set: UTF-8 if it reads as that, else Windows-1252,
/// which is what older Western European clients send.
fn undeclared(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::WINDOWS_1252.decode(b).0.into_owned(),
    }
}

/// Text of the character set `label`; `None` for one that is not known.
fn decode_charset(label: &str, b: &[u8]) -> Option<String> {
    let label = label.trim();
    if label.eq_ignore_ascii_case("us-ascii") {
        return Some(undeclared(b));
    }
    let e = encoding_rs::Encoding::for_label_no_replacement(label.as_bytes())?;
    Some(e.decode(b).0.into_owned())
}

/// The bytes and character set of one encoded word (RFC 2047), given without its `=?` and
/// `?=`.
fn encoded_word(w: &str) -> Option<(String, Vec<u8>)> {
    let mut it = w.splitn(3, '?');
    let (charset, enc, text) = (it.next()?, it.next()?, it.next()?);
    // A language may follow the character set (RFC 2231).
    let charset = charset.split('*').next()?.to_ascii_lowercase();
    let bytes = match enc {
        "B" | "b" => base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()?,
        "Q" | "q" => decode_qp(text.replace('_', " ").as_bytes()),
        _ => return None,
    };
    Some((charset, bytes))
}

/// A header value with its encoded words (`=?iso-8859-1?Q?Caf=E9?=`) as text. What does
/// not read as one stays as it is. Control characters become spaces.
#[must_use]
pub fn decode_words(s: &str) -> String {
    let mut out = String::new();
    // Words in a row whose spaces between them do not count, joined by character set, as
    // some clients split a character over two.
    let mut run: Option<(String, Vec<u8>, String)> = None;
    let flush = |run: &mut Option<(String, Vec<u8>, String)>, out: &mut String| {
        if let Some((cs, bytes, raw)) = run.take() {
            out.push_str(&decode_charset(&cs, &bytes).unwrap_or(raw));
        }
    };
    let mut rest = s;
    while let Some(i) = rest.find("=?") {
        // The end is the `?=` after the encoded text, as `?=` may also start that text.
        let word = rest[i + 2..].match_indices('?').nth(1).and_then(|(t, _)| {
            let text = i + 2 + t + 1;
            let end = text + rest[text..].find("?=")?;
            Some((&rest[i..end + 2], encoded_word(&rest[i + 2..end])?))
        });
        let Some((raw, (cs, bytes))) = word else {
            flush(&mut run, &mut out);
            out.push_str(&rest[..i + 2]);
            rest = &rest[i + 2..];
            continue;
        };
        let gap = &rest[..i];
        if run.is_some() && !gap.trim().is_empty() {
            flush(&mut run, &mut out);
        }
        if run.is_none() {
            out.push_str(gap);
        }
        rest = &rest[i + raw.len()..];
        match &mut run {
            Some((c, b, r)) if *c == cs => {
                b.extend_from_slice(&bytes);
                r.push(' ');
                r.push_str(raw);
            }
            _ => {
                flush(&mut run, &mut out);
                run = Some((cs, bytes, raw.to_string()));
            }
        }
    }
    flush(&mut run, &mut out);
    out.push_str(rest);
    out.replace(char::is_control, " ")
}

fn decode_qp(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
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
            let digit = |j: usize| b.get(j).and_then(|c| char::from(*c).to_digit(16));
            if let (Some(hi), Some(lo)) = (digit(i + 1), digit(i + 2)) {
                out.push(u8::try_from(hi * 16 + lo).unwrap_or_default());
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Text whose long lines were cut for the journey (`format=flowed`, RFC 3676), whole again:
/// a line that ends in a space goes on in the next one. With `delsp` that space was added.
fn unflow(text: &str, delsp: bool) -> String {
    let quote = |l: &str| l.len() - l.trim_start_matches('>').len();
    let mut out = String::new();
    // How deep the line is quoted that goes on.
    let mut open: Option<usize> = None;
    for (i, line) in text.lines().enumerate() {
        let depth = quote(line);
        let rest = &line[depth..];
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        if open != Some(depth) {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&line[..depth]);
            if depth > 0 {
                out.push(' ');
            }
        }
        let goes_on = rest.ends_with(' ') && rest != "-- ";
        out.push_str(if goes_on && delsp {
            &rest[..rest.len() - 1]
        } else {
            rest
        });
        open = goes_on.then_some(depth);
    }
    out
}

/// The class named by a tag at the start of a subject, and the subject without it:
/// `[bulletin] Water at noon`. Text in brackets that names no class is part of the subject.
#[must_use]
pub fn split_class_tag(subject: &str) -> Option<(MessageClass, &str)> {
    let (tag, rest) = subject.trim_start().strip_prefix('[')?.split_once(']')?;
    Some((MessageClass::parse(tag)?, rest.trim_start()))
}

/// The text of a plain-text mail. Formatted mail is refused even if it has a plain version
/// too: nothing that someone wrote is dropped without their knowing.
fn plain_part(p: &Part) -> Result<&Part, String> {
    fn formatted(p: &Part) -> bool {
        p.kind == "text/html" || p.parts.iter().any(formatted)
    }
    match p.kind.as_str() {
        "text/plain" => Ok(p),
        k if k.starts_with("multipart/") && p.parts.len() == 1 => plain_part(&p.parts[0]),
        _ if formatted(p) => Err(
            "only plain-text mail can cross the mesh; set your mail program to write plain text instead of HTML, and remove pictures and attachments"
                .into(),
        ),
        _ => Err("attachments can't cross the mesh; remove them".into()),
    }
}

/// Parse a submitted message.
///
/// # Errors
/// A reason suitable for an SMTP 554 reply.
pub fn parse_mail(raw: &[u8], domain: &str) -> Result<ParsedMail, String> {
    let (h, _) = headers(raw);
    let mail = mime::parse(raw);
    let part = plain_part(&mail)?;
    let body = &raw[part.body.clone()];
    let bytes = match part.encoding.as_str() {
        "quoted-printable" => decode_qp(body),
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(
                body.iter()
                    .filter(|b| !b.is_ascii_whitespace())
                    .copied()
                    .collect::<Vec<u8>>(),
            )
            .map_err(|_| "bad base64 body")?,
        _ => body.to_vec(),
    };
    let param = |name: &str| {
        let mut all = part.params.iter();
        all.find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    };
    let yes = |name: &str, v: &str| param(name).is_some_and(|x| x.eq_ignore_ascii_case(v));
    let text = match param("charset") {
        Some(c) => decode_charset(c, &bytes)
            .ok_or_else(|| format!("unknown character set '{c}'; send the mail as UTF-8"))?,
        None => undeclared(&bytes),
    };
    let text = if yes("format", "flowed") {
        unflow(&text, yes("delsp", "yes"))
    } else {
        text
    };
    let text = text.replace("\r\n", "\n").trim_end().to_string();
    let mut subject = decode_words(header(&h, "Subject").unwrap_or(""));
    let class = if let Some(c) = header(&h, "X-Aegis-Class") {
        MessageClass::parse(c).ok_or_else(|| format!("unknown X-Aegis-Class '{c}'"))?
    } else if let Some((c, rest)) = split_class_tag(&subject) {
        let rest = rest.to_string();
        subject = rest;
        c
    } else {
        MessageClass::Chat
    };
    if let Some(p) = header(&h, "X-Aegis-Protection").filter(|p| !p.eq_ignore_ascii_case("signed"))
    {
        return Err(format!(
            "X-Aegis-Protection '{p}' is not possible: messages are signed, not encrypted"
        ));
    }
    let from_name = header(&h, "From").and_then(|f| {
        let name = f.split('<').next()?.trim().trim_matches('"').trim();
        (!name.is_empty() && !name.contains('@')).then(|| decode_words(name))
    });
    let list = |name: &str| {
        let v: Vec<&str> = h
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect();
        address_list(&v.join(","), domain)
    };
    let to = Recipients {
        to: list("To"),
        cc: list("Cc"),
    };
    Ok(ParsedMail {
        to,
        subject,
        from_name,
        text,
        class,
    })
}

/// Content type used for mail-shaped payloads: a subject line, a blank line, the text.
/// Right under the subject, `To: ` and `Cc: ` lines may name all recipients, without the
/// mail domain, so that the reader can answer everyone:
///
/// ```text
/// Water at noon
/// To: ana-123456@user, village@channel
/// Cc: medical@role
///
/// Bring your own bottles.
/// ```
pub const MAIL_CONTENT_TYPE: &str = "text/x-aegis-mail; charset=utf-8";

/// Payload text of a parsed mail for the recipient `d`. It lists the recipients unless `d`
/// is the only one named, or the list would make the mail too long for its class: then
/// the mail matters more.
#[must_use]
pub fn payload(m: &ParsedMail, d: &Destination) -> String {
    let subject = m.subject.replace(['\r', '\n'], " ");
    let plain = format!("{subject}\n\n{}", m.text);
    if m.to.cc.is_empty() && (m.to.to.is_empty() || m.to.to == [d.clone()]) {
        return plain;
    }
    let mut lists = String::new();
    for (name, list) in [("To", &m.to.to), ("Cc", &m.to.cc)] {
        if !list.is_empty() {
            let all: Vec<String> = list.iter().map(short).collect();
            lists.push_str(&format!("\n{name}: {}", all.join(", ")));
        }
    }
    let full = format!("{subject}{lists}\n\n{}", m.text);
    if full.len() > m.class.max_size() {
        return plain;
    }
    full
}

/// Split a payload back into subject, listed recipients and text.
#[must_use]
pub fn split_payload<'a>(content_type: &str, body: &'a str) -> (String, Recipients, &'a str) {
    let mut to = Recipients::default();
    if content_type.starts_with("text/x-aegis-mail") {
        if let Some((head, text)) = body.split_once("\n\n") {
            let mut subject = head;
            // From the end, so that only the lines right above the blank one count.
            while let Some((rest, line)) = subject.rsplit_once('\n') {
                let read = |v: &str| {
                    v.split(", ")
                        .take(MAX_LISTED)
                        .filter(|a| listable(a))
                        .filter_map(|a| parse_address(&format!("{a}.-"), "-"))
                        .collect()
                };
                if let Some(v) = line.strip_prefix("To: ") {
                    to.to = read(v);
                } else if let Some(v) = line.strip_prefix("Cc: ") {
                    to.cc = read(v);
                } else {
                    break;
                }
                subject = rest;
            }
            return (subject.to_string(), to, text);
        }
    }
    let first: String = body.lines().next().unwrap_or("").chars().take(60).collect();
    (first, to, body)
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
    fn mail_cannot_claim_to_be_encrypted() {
        let parse = |h: &str| parse_mail(format!("Subject: x\r\n{h}\r\n\r\nhi").as_bytes(), D);
        assert!(parse("X-Aegis-Protection: encrypted").is_err());
        assert!(parse("X-Aegis-Protection: signed").is_ok());
        assert!(parse("Sensitivity: private").is_ok());
    }

    #[test]
    fn parses_plain_and_qp() {
        let raw = "From: \"Ana\" <ana@x>\r\nSubject: Water\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nX-Aegis-Class: reunification\r\n\r\nAgua en la escuela=\r\n caf=C3=A9\r\n";
        let m = parse_mail(raw.as_bytes(), D).unwrap();
        assert_eq!(m.subject, "Water");
        assert_eq!(m.from_name.as_deref(), Some("Ana"));
        assert_eq!(m.text, "Agua en la escuela café");
        assert_eq!(m.class, MessageClass::Reunification);
        let p = payload(&m, &Destination::Neighbourhood { hops: 1 });
        let (s, to, t) = split_payload(MAIL_CONTENT_TYPE, &p);
        assert_eq!((s.as_str(), t), ("Water", "Agua en la escuela café"));
        assert_eq!(to, Recipients::default());
    }

    #[test]
    fn recipients_travel_with_mail_to_several() {
        let ana = parse_address("ana-123456@user.aegis.mesh", D).unwrap();
        let mail = |head: &str, text: &str| {
            parse_mail(
                format!("Subject: Water\r\n{head}\r\n\r\n{text}").as_bytes(),
                D,
            )
            .unwrap()
        };
        let id = "00112233445566778899aabbccddeeff";
        let m = mail(
            &format!(
                "To: \"Ruiz, Ana\" <ana-123456@user.aegis.mesh>, bob@example.com,\r\n {id}@aegis.mesh\r\nCc: Team: village@channel.aegis.mesh, medical@role.aegis.mesh;\r\nBcc: jane-123456@user.aegis.mesh"
            ),
            "At noon.",
        );
        let p = payload(&m, &ana);
        assert_eq!(
            p,
            format!("Water\nTo: ana-123456@user, {id}@node\nCc: village@channel, medical@role\n\nAt noon.")
        );
        let (s, to, t) = split_payload(MAIL_CONTENT_TYPE, &p);
        assert_eq!((s.as_str(), &to, t), ("Water", &m.to, "At noon."));
        // One recipient: nothing to list. Someone in Bcc sees who it was written to.
        let m = mail("To: ana-123456@user.aegis.mesh", "At noon.");
        assert_eq!(payload(&m, &ana), "Water\n\nAt noon.");
        let village = Destination::Channel {
            name: "village".into(),
        };
        assert_eq!(
            payload(&m, &village),
            "Water\nTo: ana-123456@user\n\nAt noon."
        );
        // The mail goes without the list rather than not at all.
        let long = "x".repeat(MessageClass::Chat.max_size() - 10);
        let m = mail("To: ana-123456@user.aegis.mesh", &long);
        assert_eq!(payload(&m, &village), format!("Water\n\n{long}"));
    }

    #[test]
    fn a_list_from_the_mesh_holds_only_addresses() {
        let (s, to, t) = split_payload(
            MAIL_CONTENT_TYPE,
            "Hi\nTo: a@channel, b\rX: y@channel, c d@channel, <e@channel>, f@example.com\n\nCc: x@role\n\nok",
        );
        assert_eq!(s, "Hi");
        assert_eq!(
            to.to,
            [Destination::Channel { name: "a".into() }],
            "{:?}",
            to.to
        );
        assert_eq!((to.cc.len(), t), (0, "Cc: x@role\n\nok"));
        // Plain messages have no lists.
        let (_, to, t) = split_payload("text/plain", "Hi\nTo: a@channel\n\nok");
        assert_eq!((to.to.len(), t), (0, "Hi\nTo: a@channel\n\nok"));
    }

    #[test]
    fn a_tag_in_the_subject_sets_the_class() {
        let parse = |head: &str| {
            let m = parse_mail(format!("{head}\r\n\r\nx").as_bytes(), D).unwrap();
            (m.class, m.subject)
        };
        for (head, class, subject) in [
            ("Subject: [bulletin] Water", MessageClass::Bulletin, "Water"),
            ("Subject: [SOS]Help", MessageClass::Sos, "Help"),
            (
                "Subject: =?utf-8?Q?[status]_Ni=C3=B1os?=",
                MessageClass::Status,
                "Niños",
            ),
            ("Subject: [chat] [sos] a", MessageClass::Chat, "[sos] a"),
            // A reply is an answer, not another bulletin.
            (
                "Subject: Re: [bulletin] Water",
                MessageClass::Chat,
                "Re: [bulletin] Water",
            ),
            ("Subject: [Team 3] Hi", MessageClass::Chat, "[Team 3] Hi"),
            ("Subject: [sos", MessageClass::Chat, "[sos"),
            // The header says it more exactly, so it wins.
            (
                "X-Aegis-Class: triage\r\nSubject: [sos] a",
                MessageClass::Triage,
                "[sos] a",
            ),
        ] {
            assert_eq!(parse(head), (class, subject.to_string()), "{head}");
        }
    }

    #[test]
    fn other_character_sets_keep_their_accents() {
        let mail = |charset: &str, cte: &str, body: &[u8]| {
            let mut raw = format!(
                "Content-Type: text/plain{charset}\r\nContent-Transfer-Encoding: {cte}\r\n\r\n"
            )
            .into_bytes();
            raw.extend_from_slice(body);
            parse_mail(&raw, D).map(|m| m.text)
        };
        let latin = "; charset=ISO-8859-1";
        assert_eq!(
            mail(latin, "8bit", b"caf\xe9 ma\xf1ana").unwrap(),
            "café mañana"
        );
        assert_eq!(mail(latin, "quoted-printable", b"caf=E9").unwrap(), "café");
        assert_eq!(mail(latin, "base64", b"Y2Fm\r\n6Q==").unwrap(), "café");
        assert_eq!(
            mail(
                "; format=flowed; charset=\"windows-1252\"",
                "8bit",
                b"5 \x80"
            )
            .unwrap(),
            "5 €"
        );
        assert_eq!(mail("; charset=koi8-r", "8bit", b"\xc4\xc1").unwrap(), "да");
        // Undeclared, or wrongly declared as ASCII.
        for none in ["", "; charset=us-ascii"] {
            assert_eq!(mail(none, "8bit", "café".as_bytes()).unwrap(), "café");
            assert_eq!(mail(none, "8bit", b"caf\xe9").unwrap(), "café");
        }
        let e = mail("; charset=x-klingon", "8bit", b"hi").unwrap_err();
        assert!(e.contains("x-klingon"), "{e}");
    }

    #[test]
    fn encoded_headers_become_text() {
        for (raw, text) in [
            ("Water at the school", "Water at the school"),
            ("=?iso-8859-1?Q?Caf=E9_ma=F1ana?=", "Café mañana"),
            (
                "=?UTF-8?B?w4FndWE=?= para =?utf-8*es?q?ni=C3=B1os?=",
                "Água para niños",
            ),
            // Spaces between words do not count, even where they split a character.
            (
                "=?utf-8?Q?caf=C3?= =?utf-8?Q?=A9_?=  =?utf-8?Q?sol?=",
                "café sol",
            ),
            ("=?iso-8859-1?Q?a?= =?utf-8?Q?=C3=A9?= b", "aé b"),
            // Not encoded words, or not readable: left alone.
            ("is 2 =? 3 ?= 4", "is 2 =? 3 ?= 4"),
            ("=?x-klingon?Q?Qapla?= ok", "=?x-klingon?Q?Qapla?= ok"),
            ("=?utf-8?B?***?=", "=?utf-8?B?***?="),
            ("=?utf-8?Q?one=0D=0ATwo?=", "one  Two"),
        ] {
            assert_eq!(decode_words(raw), text, "{raw}");
        }
        let m = parse_mail(
            b"From: =?iso-8859-1?Q?Jos=E9?= <jose@x>\r\nSubject: =?utf-8?Q?Ni=C3=B1os?=\r\n =?utf-8?Q?_bien?=\r\n\r\nok",
            D,
        )
        .unwrap();
        assert_eq!(m.from_name.as_deref(), Some("José"));
        assert_eq!(m.subject, "Niños bien");
        // Header text sent raw, in the older style.
        let m = parse_mail(b"Subject: Caf\xe9\r\n\r\nok", D).unwrap();
        assert_eq!(m.subject, "Café");
    }

    #[test]
    fn refuses_html_and_attachments() {
        let two = |kind: &str, second: &str| {
            format!("Content-Type: multipart/{kind}; boundary=x\r\n\r\n--x\r\n\r\nhi\r\n--x\r\nContent-Type: {second}\r\n\r\n<b>hi</b>\r\n--x--\r\n")
        };
        for (raw, why) in [
            (two("alternative", "text/html"), "plain text instead"),
            (two("mixed", "image/png"), "attachments can't"),
            (
                "Content-Type: text/html\r\n\r\n<p>hi</p>".into(),
                "plain text instead",
            ),
            (
                "Content-Type: application/pdf\r\n\r\nx".into(),
                "attachments can't",
            ),
        ] {
            let e = parse_mail(raw.as_bytes(), D).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        let one = "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--x--\r\n";
        assert_eq!(parse_mail(one.as_bytes(), D).unwrap().text, "hi");
    }

    #[test]
    fn lines_cut_by_the_mail_program_are_whole_again() {
        let parse = |p: &str, text: &str| {
            let raw = format!("Content-Type: text/plain; format=flowed{p}\r\n\r\n{text}");
            parse_mail(raw.as_bytes(), D).unwrap().text
        };
        assert_eq!(
            parse(
                "",
                "One long \r\nline.\r\n\r\n> quoted \r\n> text\r\n>> deeper\r\nmine\r\n-- \r\nAna"
            ),
            "One long line.\n\n> quoted text\n>> deeper\nmine\n-- \nAna"
        );
        assert_eq!(
            parse("; delsp=yes", "https://example.org/a \r\nbc\r\n\r\n  two"),
            "https://example.org/abc\n\n two"
        );
        assert_eq!(
            parse("", "\r\nfrom the second line"),
            "\nfrom the second line"
        );
    }
}
