//! The structure of a mail (RFC 2045, 2046) and how IMAP describes it.

use std::ops::Range;

use crate::address::headers;

/// Nesting beyond this is read as one plain part.
const MAX_DEPTH: usize = 8;
const MAX_PARTS: usize = 64;

type Params = Vec<(String, String)>;

/// A mail or one part of it. The ranges are into the whole mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Type and subtype, lower case: `text/plain`.
    pub kind: String,
    /// Parameters of the type; names in lower case.
    pub params: Params,
    /// Transfer encoding, lower case.
    pub encoding: String,
    disposition: Option<(String, Params)>,
    id: String,
    /// The header with the blank line after it.
    pub header: Range<usize>,
    /// The body, as it came.
    pub body: Range<usize>,
    /// Parts of a `multipart/` type.
    pub parts: Vec<Part>,
}

/// A value such as `text/plain; charset="utf-8"`, as its first word and its parameters.
fn value_params(v: &str) -> (String, Params) {
    let mut pieces = vec![String::new()];
    let (mut quoted, mut escaped) = (false, false);
    for c in v.chars() {
        let last = pieces.last_mut().expect("never empty");
        if escaped {
            last.push(c);
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ';' && !quoted {
            pieces.push(String::new());
        } else {
            last.push(c);
        }
    }
    let params = pieces[1..]
        .iter()
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (pieces[0].trim().to_ascii_lowercase(), params)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Where the header ends and the body starts.
fn header_end(raw: &[u8]) -> usize {
    if raw.starts_with(b"\r\n") {
        return 2;
    }
    find(raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| find(raw, b"\n\n").map(|i| i + 2))
        .unwrap_or(raw.len())
}

/// The parts between lines that start with `--boundary`.
fn split(raw: &[u8], body: &Range<usize>, boundary: &str) -> Vec<Range<usize>> {
    let mark = format!("--{boundary}").into_bytes();
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut at = body.start;
    while at < body.end {
        let end = raw[at..body.end]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(body.end, |i| at + i + 1);
        let rest = raw[at..end].strip_prefix(mark.as_slice());
        let rest = rest.map(<[u8]>::trim_ascii);
        if let Some(rest) = rest.filter(|r| r.is_empty() || *r == b"--") {
            if let Some(s) = start {
                // The line break before the mark belongs to the mark.
                let text = &raw[s..at];
                let text = text.strip_suffix(b"\n").unwrap_or(text);
                let text = text.strip_suffix(b"\r").unwrap_or(text);
                out.push(s..s + text.len());
            }
            if !rest.is_empty() || out.len() >= MAX_PARTS {
                return out;
            }
            start = Some(end);
        }
        at = end;
    }
    if let Some(s) = start {
        out.push(s..body.end);
    }
    out
}

/// Read the structure of a mail.
#[must_use]
pub fn parse(raw: &[u8]) -> Part {
    part(raw, 0..raw.len(), 0)
}

fn part(raw: &[u8], at: Range<usize>, depth: usize) -> Part {
    let cut = at.start + header_end(&raw[at.clone()]);
    let (h, _) = headers(&raw[at.start..cut]);
    let get = |name: &str| {
        h.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let (mut kind, mut params) = value_params(get("Content-Type").unwrap_or(""));
    if !kind.contains('/') {
        (kind, params) = ("text/plain".into(), Vec::new());
    }
    let body = cut..at.end;
    let boundary = params.iter().find(|(k, _)| k == "boundary");
    let parts = match boundary {
        Some((_, b)) if kind.starts_with("multipart/") && depth < MAX_DEPTH => split(raw, &body, b)
            .into_iter()
            .map(|r| part(raw, r, depth + 1))
            .collect(),
        _ => Vec::new(),
    };
    if parts.is_empty() && kind.starts_with("multipart/") {
        (kind, params) = ("text/plain".into(), Vec::new());
    }
    Part {
        kind,
        params,
        encoding: get("Content-Transfer-Encoding")
            .unwrap_or("7bit")
            .trim()
            .to_ascii_lowercase(),
        disposition: get("Content-Disposition").map(value_params),
        id: get("Content-ID").unwrap_or("").to_string(),
        header: at.start..cut,
        body,
        parts,
    }
}

/// A string as IMAP sends it: quoted, or as a literal if it can't be quoted.
#[must_use]
pub fn string(s: &str) -> String {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        format!("{{{}}}\r\n{s}", s.len())
    }
}

fn nstring(s: &str) -> String {
    if s.is_empty() {
        "NIL".into()
    } else {
        string(s)
    }
}

fn param_list(p: &Params) -> String {
    if p.is_empty() {
        return "NIL".into();
    }
    let each: Vec<String> = p
        .iter()
        .map(|(k, v)| format!("{} {}", string(&k.to_ascii_uppercase()), string(v)))
        .collect();
    format!("({})", each.join(" "))
}

impl Part {
    /// The IMAP description of the structure; `extended` for `BODYSTRUCTURE`.
    #[must_use]
    pub fn structure(&self, raw: &[u8], extended: bool) -> String {
        let (main, sub) = self.kind.split_once('/').unwrap_or(("text", "plain"));
        let (main, sub) = (main.to_ascii_uppercase(), sub.to_ascii_uppercase());
        let disposition = self.disposition.as_ref().map_or("NIL".into(), |(d, p)| {
            format!("({} {})", string(&d.to_ascii_uppercase()), param_list(p))
        });
        if !self.parts.is_empty() {
            let parts: String = self
                .parts
                .iter()
                .map(|p| p.structure(raw, extended))
                .collect();
            let more = if extended {
                format!(" {} {disposition} NIL", param_list(&self.params))
            } else {
                String::new()
            };
            return format!("({parts} {}{more})", string(&sub));
        }
        let body = &raw[self.body.clone()];
        // A mail in a mail would need its own envelope here: shown as a file instead.
        let (main, sub) = if main == "MESSAGE" {
            ("APPLICATION".into(), "OCTET-STREAM".into())
        } else {
            (main, sub)
        };
        let lines = if main == "TEXT" {
            format!(" {}", body.iter().filter(|b| **b == b'\n').count())
        } else {
            String::new()
        };
        let more = if extended {
            format!(" NIL {disposition} NIL")
        } else {
            String::new()
        };
        format!(
            "({} {} {} {} NIL {} {}{lines}{more})",
            string(&main),
            string(&sub),
            param_list(&self.params),
            nstring(&self.id),
            string(&self.encoding.to_ascii_uppercase()),
            body.len(),
        )
    }

    /// The part with an IMAP number such as `1.2`, and what follows the number (`MIME`).
    #[must_use]
    pub fn numbered<'a>(&self, section: &'a str) -> Option<(&Part, &'a str)> {
        let mut at = self;
        let mut rest = section;
        loop {
            let (n, after) = rest.split_once('.').unwrap_or((rest, ""));
            let Ok(n) = n.parse::<usize>() else {
                return Some((at, rest));
            };
            if !at.parts.is_empty() {
                at = at.parts.get(n.checked_sub(1)?)?;
            } else if n != 1 || rest.len() != section.len() {
                // The only part of a mail that has no parts is number 1.
                return None;
            }
            if after.is_empty() {
                return Some((at, ""));
            }
            rest = after;
        }
    }
}

/// The names and addresses in a `From` or `To` value, encoded words as they came.
#[must_use]
pub fn mailboxes(v: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut text, mut addr) = (String::new(), None::<String>);
    let (mut quoted, mut escaped, mut comment) = (false, false, 0u32);
    for c in v.chars().chain([',']) {
        if escaped {
            text.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' if comment == 0 => quoted = !quoted,
            _ if quoted => text.push(c),
            '(' => comment += 1,
            ')' => comment = comment.saturating_sub(1),
            _ if comment > 0 => {}
            '<' => addr = Some(String::new()),
            '>' => {}
            // The name of a group (`Team: a@x, b@y;`).
            ':' if addr.is_none() => text.clear(),
            ',' | ';' => {
                let name = std::mem::take(&mut text).trim().to_string();
                match addr.take() {
                    Some(a) => out.push((name, a.trim().to_string())),
                    None if name.contains('@') => out.push((String::new(), name)),
                    None => {}
                }
            }
            c => addr.as_mut().unwrap_or(&mut text).push(c),
        }
    }
    out
}

/// The IMAP envelope of a mail.
#[must_use]
pub fn envelope(h: &[(String, String)]) -> String {
    let get = |name: &str| {
        h.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v.as_str())
    };
    let list = |name: &str| {
        let each: String = mailboxes(get(name))
            .iter()
            .map(|(name, a)| {
                let (mbox, host) = a.rsplit_once('@').unwrap_or((a, ""));
                format!("({} NIL {} {})", nstring(name), string(mbox), string(host))
            })
            .collect();
        if each.is_empty() {
            "NIL".to_string()
        } else {
            format!("({each})")
        }
    };
    let from = list("From");
    let or_from = |l: String| if l == "NIL" { from.clone() } else { l };
    format!(
        "({} {} {from} {} {} {} {} {} {} {})",
        nstring(get("Date")),
        nstring(get("Subject")),
        or_from(list("Sender")),
        or_from(list("Reply-To")),
        list("To"),
        list("Cc"),
        list("Bcc"),
        nstring(get("In-Reply-To")),
        nstring(get("Message-ID")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALT: &[u8] = b"Subject: x\r\nContent-Type: multipart/alternative; boundary=\"b 1\"\r\n\r\nskip\r\n--b 1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhi\r\n--b 1\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nPGI+\r\n--b 1--\r\n";

    #[test]
    fn parts_are_found_and_described() {
        let p = parse(ALT);
        assert_eq!(p.parts.len(), 2);
        assert_eq!(&ALT[p.parts[0].body.clone()], b"hi");
        assert_eq!(
            p.structure(ALT, false),
            "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 2 0)(\"TEXT\" \"HTML\" NIL NIL NIL \"BASE64\" 4 0) \"ALTERNATIVE\")"
        );
        let (two, rest) = p.numbered("2.MIME").unwrap();
        assert_eq!((two.kind.as_str(), rest), ("text/html", "MIME"));
        assert!(p.numbered("3").is_none());
        let plain = b"Subject: x\r\n\r\nbody\r\n";
        let p = parse(plain);
        let (one, _) = p.numbered("1").unwrap();
        assert_eq!(&plain[one.body.clone()], b"body\r\n");
        assert!(p.numbered("2").is_none() && p.numbered("1.1").is_none());
    }

    #[test]
    fn broken_mail_is_one_plain_part() {
        for raw in [
            &b""[..],
            b"\r\n",
            b"Content-Type: multipart/mixed\r\n\r\nx",
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\nno parts",
        ] {
            let p = parse(raw);
            assert_eq!((p.kind.as_str(), p.parts.len()), ("text/plain", 0));
        }
    }

    #[test]
    fn address_lists() {
        assert_eq!(
            mailboxes("\"Garc, A\" <a@x>, b@y (Bob), Team: =?utf-8?Q?C?= <c@z>;"),
            [("Garc, A", "a@x"), ("", "b@y"), ("=?utf-8?Q?C?=", "c@z")]
                .map(|(a, b)| (a.to_string(), b.to_string()))
        );
    }
}
