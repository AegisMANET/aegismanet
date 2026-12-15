//! Render stored messages as RFC 5322 mail for IMAP clients.

use am_host::message::{Flow, Lifecycle, MessageRecord};

use crate::address::{format_address, split_payload};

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
    /// To address.
    pub to: String,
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

/// Render a record.
#[must_use]
pub fn render(r: &MessageRecord, domain: &str) -> Rendered {
    let (subject, text) = split_payload(&r.message.content_type, &r.message.body);
    let subject = clean(&subject);
    let from_addr = format!("{}@{domain}", r.source_node);
    let from_name = clean(r.sender_name.as_deref().unwrap_or(match r.flow {
        Flow::Outbound => r.owner.as_deref().unwrap_or("me"),
        Flow::Inbound => "mesh node",
    }));
    let to = format_address(&r.message.destination, domain);
    let message_id = format!("<{}@{domain}>", r.id);
    let date = rfc5322_date(r.created_ms);
    let header = format!(
        "Date: {date}\r\nFrom: \"{}\" <{from_addr}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nMessage-ID: {message_id}\r\nX-Aegis-Class: {}\r\nX-Aegis-State: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        from_name.replace('"', "'"),
        r.message.class.name(),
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
        message_id,
        date,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(rfc5322_date(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc5322_date(1_765_531_489_000),
            "Fri, 12 Dec 2025 09:24:49 +0000"
        );
        assert_eq!(imap_date(951_782_400_000), "29-Feb-2000 00:00:00 +0000");
    }
}
