//! Render stored messages as RFC 5322 mail for IMAP clients.

use am_host::message::{Destination, Flow, Lifecycle, MessageClass, MessageRecord};

use crate::address::{format_address, split_class_tag, split_payload};

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// (year, month 1-12, day) from days since 1970-01-01 (Howard Hinnant's algorithm).
const fn civil(days: i64) -> (i64, usize, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    (y, m as usize, d)
}

#[allow(clippy::cast_possible_wrap)]
fn parts(ms: u64) -> (i64, usize, i64, i64, i64, i64, usize) {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let wd = days.rem_euclid(7) as usize;
    (y, m, d, rem / 3600, rem / 60 % 60, rem % 60, wd)
}

/// RFC 5322 date, UTC.
#[must_use]
pub fn rfc5322_date(ms: u64) -> String {
    let (y, m, d, hh, mm, ss, wd) = parts(ms);
    format!(
        "{}, {d} {} {y} {hh:02}:{mm:02}:{ss:02} +0000",
        DAYS[wd],
        MONTHS[m - 1]
    )
}

/// IMAP INTERNALDATE, UTC.
#[must_use]
pub fn imap_date(ms: u64) -> String {
    let (y, m, d, hh, mm, ss, _) = parts(ms);
    format!("{d:02}-{}-{y} {hh:02}:{mm:02}:{ss:02} +0000", MONTHS[m - 1])
}

/// Days since 1970-01-01, UTC.
#[must_use]
pub const fn day(ms: u64) -> i64 {
    #[allow(clippy::cast_possible_wrap)]
    let secs = (ms / 1000) as i64;
    secs.div_euclid(86_400)
}

/// The same from a date such as `1-Feb-2027`.
#[must_use]
pub fn parse_day(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let d: i64 = it.next()?.parse().ok()?;
    let name = it.next()?;
    let m = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(name))? + 1;
    let y: i64 = it.next()?.parse().ok()?;
    if !(1..=31).contains(&d) || !(1970..=9999).contains(&y) {
        return None;
    }
    // Every year before this one, then day by day.
    let leap = |y: i64| y / 4 - y / 100 + y / 400;
    let start = (y - 1970) * 365 + leap(y - 1) - leap(1969);
    (start..start + 366).find(|n| civil(*n) == (y, m, d))
}

fn state_name(s: &Lifecycle) -> String {
    match s {
        Lifecycle::Queued => "queued".into(),
        Lifecycle::Forwarded { links } => format!("forwarded ({links} links)"),
        Lifecycle::Delivered => "delivered".into(),
        Lifecycle::Expired => "expired".into(),
        Lifecycle::Refused { reason } => format!("refused: {reason}"),
        Lifecycle::Received => "received".into(),
        Lifecycle::Cancelled => "cancelled".into(),
    }
}

/// A rendered message.
#[derive(Debug, Clone)]
pub struct Rendered {
    /// Header block including the final blank line, CRLF.
    pub header: String,
    /// Body, CRLF.
    pub text: String,
    /// Subject.
    pub subject: String,
    /// From display name and address.
    pub from: (String, String),
    /// To addresses.
    pub to: Vec<String>,
    /// Cc addresses.
    pub cc: Vec<String>,
    /// The recipient of this copy, for its sender only, if the others were not told.
    pub bcc: Vec<String>,
    /// Message-ID.
    pub message_id: String,
    /// Date header value.
    pub date: String,
}

impl Rendered {
    /// Whole message.
    #[must_use]
    pub fn full(&self) -> String {
        format!("{}{}", self.header, self.text)
    }
}

fn clean(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

/// Header text for old and new clients alike: as it is if plain ASCII, else as encoded
/// words (RFC 2047). They stay on one line, which RFC 5322 allows up to 998 characters.
#[must_use]
pub fn encode_words(s: &str) -> String {
    use base64::Engine as _;
    if s.is_ascii() {
        return s.to_string();
    }
    // 45 bytes make 60 characters; a word has at most 75.
    let mut words: Vec<String> = Vec::new();
    let mut part = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        part.push(c);
        if chars.peek().is_none_or(|n| part.len() + n.len_utf8() > 45) {
            let b = base64::engine::general_purpose::STANDARD.encode(&part);
            words.push(format!("=?utf-8?B?{b}?="));
            part.clear();
        }
    }
    words.join(" ")
}

/// Render a record. `known` says whether mail to the person who wrote it can be sent from
/// here: only then is the message from their address, so that a reply always has a way.
#[must_use]
pub fn render(r: &MessageRecord, domain: &str, known: bool) -> Rendered {
    let (subject, listed, text) = split_payload(&r.message.content_type, &r.message.body);
    let mut subject = clean(&subject);
    // Mail clients don't show the class header. A chat message is tagged only if its own
    // subject would read as another class.
    let class = r.message.class;
    if class != MessageClass::Chat || split_class_tag(&subject).is_some() {
        subject = format!("[{}] {subject}", class.name());
    }
    let from_addr = match &r.from_person {
        Some(a) if known => a.clone(),
        _ => format!("{}@{domain}", r.source_node),
    };
    let handle = r.from_person.as_deref().and_then(|a| a.split('@').next());
    let from_name = clean(r.sender_name.as_deref().or(handle).unwrap_or(match r.flow {
        Flow::Outbound => r.owner.as_deref().unwrap_or("me"),
        Flow::Inbound => "mesh node",
    }));
    let addresses = |l: &[Destination]| -> Vec<String> {
        l.iter().map(|d| format_address(d, domain)).collect()
    };
    let me = format_address(&r.message.destination, domain);
    let (mut to, cc) = (addresses(&listed.to), addresses(&listed.cc));
    let mut bcc = Vec::new();
    if to.is_empty() && cc.is_empty() {
        to.push(me);
    } else if r.flow == Flow::Outbound && !to.contains(&me) && !cc.contains(&me) {
        bcc.push(me);
    }
    let recipients: String = [("To", &to), ("Cc", &cc), ("Bcc", &bcc)]
        .into_iter()
        .filter(|(_, l)| !l.is_empty())
        .map(|(name, l)| format!("{name}: <{}>\r\n", l.join(">,\r\n <")))
        .collect();
    let message_id = format!("<{}@{domain}>", r.id);
    let date = rfc5322_date(r.created_ms);
    let header = format!(
        "Date: {date}\r\nFrom: {} <{from_addr}>\r\n{recipients}Subject: {}\r\nMessage-ID: {message_id}\r\nX-Aegis-Class: {}\r\nX-Aegis-State: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        if from_name.is_ascii() {
            format!("\"{}\"", from_name.replace('"', "'"))
        } else {
            encode_words(&from_name)
        },
        encode_words(&subject),
        class.name(),
        state_name(&r.state),
    );
    let mut body = text.replace("\r\n", "\n").replace('\n', "\r\n");
    if !body.ends_with("\r\n") {
        body.push_str("\r\n");
    }
    Rendered {
        header,
        text: body,
        subject,
        from: (from_name, from_addr),
        to,
        cc,
        bcc,
        message_id,
        date,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_host::message::{MessageId, OriginLabel, Protection, Submission};

    fn record(body: &str) -> MessageRecord {
        MessageRecord {
            id: MessageId([0; 16]),
            seq: 0,
            flow: Flow::Inbound,
            source_node: "ab".repeat(16),
            owner: None,
            sender_name: None,
            from_person: Some("jane-123456@user.aegis.mesh".into()),
            message: Submission {
                class: MessageClass::Chat,
                priority: None,
                destination: Destination::Channel {
                    name: "village".into(),
                },
                lifetime_s: None,
                protection: Protection::Signed,
                content_type: "text/plain".into(),
                body: body.into(),
                region: None,
            },
            label: OriginLabel::Unlabelled,
            created_ms: 0,
            updated_ms: 0,
            state: Lifecycle::Received,
        }
    }

    #[test]
    fn header_text_is_encoded_only_when_it_must_be() {
        assert_eq!(encode_words("Water"), "Water");
        assert_eq!(encode_words("Café"), "=?utf-8?B?Q2Fmw6k=?=");
        let long = "Niños y mañanas en la escuela, ".repeat(5);
        let e = encode_words(&long);
        assert!(e.split(' ').all(|w| w.len() <= 75), "{e}");
        assert_eq!(crate::address::decode_words(&e), long);
    }

    #[test]
    fn mail_is_from_the_person_when_a_reply_can_reach_them() {
        let r = record("hi");
        let from = |known| render(&r, "aegis.mesh", known).from;
        assert_eq!(
            from(true),
            ("jane-123456".into(), "jane-123456@user.aegis.mesh".into())
        );
        let subject = |class, body: &str| {
            let mut r = r.clone();
            r.message.class = class;
            r.message.body = body.into();
            render(&r, "aegis.mesh", true).subject
        };
        assert_eq!(subject(MessageClass::Chat, "hi"), "hi");
        assert_eq!(subject(MessageClass::Bulletin, "Water"), "[bulletin] Water");
        // A chat message can't pass for an SOS.
        assert_eq!(subject(MessageClass::Chat, "[sos] hi"), "[chat] [sos] hi");
        assert_eq!(
            from(false),
            (
                "jane-123456".into(),
                format!("{}@aegis.mesh", "ab".repeat(16))
            )
        );
    }

    #[test]
    fn every_recipient_is_shown_and_bcc_only_to_the_sender() {
        let mut r = record("Hi\nTo: ana-123456@user, b@channel\nCc: medical@role\n\nok");
        r.message.content_type = crate::address::MAIL_CONTENT_TYPE.into();
        let m = render(&r, "aegis.mesh", true);
        assert!(
            m.header.contains("\r\nTo: <ana-123456@user.aegis.mesh>,\r\n <b@channel.aegis.mesh>\r\nCc: <medical@role.aegis.mesh>\r\nSubject: Hi\r\n"),
            "{}",
            m.header
        );
        assert_eq!((m.bcc.len(), m.text.as_str()), (0, "ok\r\n"));
        r.flow = Flow::Outbound;
        let m = render(&r, "aegis.mesh", true);
        assert!(m
            .header
            .contains("\r\nBcc: <village@channel.aegis.mesh>\r\n"));
    }

    #[test]
    fn dates() {
        assert_eq!(rfc5322_date(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc5322_date(1_765_531_489_000),
            "Fri, 12 Dec 2025 09:24:49 +0000"
        );
        assert_eq!(parse_day("29-Feb-2000"), Some(day(951_782_400_000)));
        assert_eq!(parse_day("1-jan-1970"), Some(0));
        assert_eq!(parse_day("31-Dec-2027").map(civil), Some((2027, 12, 31)));
        assert_eq!(parse_day("31-Feb-2027"), None);
        assert_eq!(imap_date(951_782_400_000), "29-Feb-2000 00:00:00 +0000");
    }
}
