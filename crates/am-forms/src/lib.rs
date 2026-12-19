//! # am-forms
//!
//! Typed emergency forms. Operators in an emergency fill in standard forms rather than
//! free text: the receiver gets every field it needs, in a known place, and the form is
//! smaller on air than the same text with its labels.
//!
//! - [`FormKind::GeneralMessage`]: the ICS-213 general message.
//! - [`FormKind::ResourceRequest`]: a short resource request, after ICS-213 RR.
//! - [`FormKind::Welfare`]: a safe / welfare report, for the reunification board.
//!
//! ## Encoding (version 1)
//!
//! A form is a CBOR (RFC 8949) array of three elements: the form kind (unsigned), the
//! form version (unsigned, 1), and a map from field key (unsigned) to value. Text
//! fields are text strings; times are unsigned Unix seconds (UTC); counts are unsigned;
//! choices are the unsigned index of the choice in the field's public list. Fields that
//! are empty are left out. Keys are sorted, so one form has one encoding.
//!
//! The field tables in [`FormKind::fields`] are the public dictionary: on amateur links
//! the encoding is a published format, not a way to hide meaning. Anyone can decode a
//! form with this crate or by hand from the tables. Receivers ignore keys they do not
//! know, so later versions can add fields; a new meaning for an existing key needs a new
//! form version.
//!
//! [`Form::to_text`] gives the readable rendering (labels and values, one per line) for
//! display, printing and links that only carry text; [`Form::from_text`] reads it back.
//!
//! `no_std` with `alloc`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;

/// The encoding version this crate writes.
pub const VERSION: u8 = 1;
/// Largest encoded form accepted, in bytes.
pub const MAX_ENCODED: usize = 16 * 1024;

/// Which form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FormKind {
    /// ICS-213 general message.
    GeneralMessage = 1,
    /// Resource request (after ICS-213 RR).
    ResourceRequest = 2,
    /// Safe / welfare report.
    Welfare = 3,
}

/// What a field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// Text, up to this many bytes.
    Text(usize),
    /// Unix seconds, UTC.
    Time,
    /// A count.
    Count,
    /// One of a public list.
    Choice(&'static [&'static str]),
}

/// One field of a form: the public dictionary entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDef {
    /// Key on air.
    pub key: u8,
    /// Stable name, for APIs and the text form.
    pub name: &'static str,
    /// Label for people, as on the paper form.
    pub label: &'static str,
    /// What it holds.
    pub ty: FieldType,
    /// A form without it is incomplete.
    pub required: bool,
}

const fn f(
    key: u8,
    name: &'static str,
    label: &'static str,
    ty: FieldType,
    required: bool,
) -> FieldDef {
    FieldDef {
        key,
        name,
        label,
        ty,
        required,
    }
}

use FieldType::{Choice, Count, Text, Time};

const GENERAL: &[FieldDef] = &[
    f(1, "incident", "Incident name", Text(64), false),
    f(2, "to", "To (name and position)", Text(64), true),
    f(3, "from", "From (name and position)", Text(64), true),
    f(4, "subject", "Subject", Text(96), true),
    f(5, "time", "Date and time", Time, true),
    f(6, "message", "Message", Text(4096), true),
    f(
        7,
        "approved_by",
        "Approved by (name and position)",
        Text(64),
        false,
    ),
    f(8, "reply", "Reply", Text(4096), false),
    f(
        9,
        "replied_by",
        "Replied by (name and position)",
        Text(64),
        false,
    ),
    f(10, "reply_time", "Reply date and time", Time, false),
];

/// Urgency of a resource request.
pub const URGENCY: &[&str] = &["urgent", "routine", "low"];

const RESOURCE: &[FieldDef] = &[
    f(1, "incident", "Incident name", Text(64), false),
    f(
        2,
        "requested_by",
        "Requested by (name and position)",
        Text(64),
        true,
    ),
    f(3, "time", "Date and time", Time, true),
    f(4, "urgency", "Urgency", Choice(URGENCY), true),
    f(
        5,
        "items",
        "Items (quantity, kind, description; one per line)",
        Text(2048),
        true,
    ),
    f(6, "deliver_to", "Deliver to (place)", Text(128), true),
    f(7, "needed_by", "Needed by", Time, false),
    f(8, "contact", "Contact on site", Text(96), false),
    f(9, "notes", "Notes", Text(1024), false),
];

/// Status in a welfare report.
pub const WELFARE_STATUS: &[&str] = &["safe", "injured", "needs help", "evacuated", "missing"];

const WELFARE: &[FieldDef] = &[
    f(1, "name", "Name", Text(96), true),
    f(2, "status", "Status", Choice(WELFARE_STATUS), true),
    f(3, "time", "Date and time", Time, true),
    f(4, "location", "Where (place, shelter)", Text(128), false),
    f(5, "with", "People with them", Count, false),
    f(6, "message", "Message", Text(1024), false),
    f(7, "contact", "How to reach them", Text(96), false),
];

impl FormKind {
    /// Every form.
    pub const ALL: [Self; 3] = [Self::GeneralMessage, Self::ResourceRequest, Self::Welfare];

    /// The kind with this number.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| *k as u8 == v)
    }

    /// Stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GeneralMessage => "ics213",
            Self::ResourceRequest => "resource-request",
            Self::Welfare => "welfare",
        }
    }

    /// Title, as on the paper form.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::GeneralMessage => "GENERAL MESSAGE (ICS 213)",
            Self::ResourceRequest => "RESOURCE REQUEST",
            Self::Welfare => "WELFARE REPORT",
        }
    }

    /// The message class a node should send it as (see the host message classes).
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::GeneralMessage | Self::ResourceRequest => "responder-ops",
            Self::Welfare => "reunification",
        }
    }

    /// The public field table.
    #[must_use]
    pub const fn fields(self) -> &'static [FieldDef] {
        match self {
            Self::GeneralMessage => GENERAL,
            Self::ResourceRequest => RESOURCE,
            Self::Welfare => WELFARE,
        }
    }

    /// A field by name.
    #[must_use]
    pub fn field(self, name: &str) -> Option<&'static FieldDef> {
        self.fields().iter().find(|d| d.name == name)
    }

    fn by_key(self, key: u8) -> Option<&'static FieldDef> {
        self.fields().iter().find(|d| d.key == key)
    }
}

/// A field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Text.
    Text(String),
    /// Unix seconds, UTC.
    Time(u64),
    /// A count.
    Count(u64),
    /// Index into the field's choices.
    Choice(u8),
}

/// What is wrong with a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormError {
    /// Not a form this crate knows.
    UnknownKind(u64),
    /// A later encoding version.
    UnknownVersion(u64),
    /// No such field in this form.
    UnknownField(String),
    /// A value of the wrong type for its field.
    WrongType(&'static str),
    /// Text longer than the field allows.
    TooLong(&'static str),
    /// A choice that is not in the list.
    BadChoice(&'static str),
    /// A required field is missing.
    Missing(&'static str),
    /// Not valid CBOR, or not shaped like a form.
    Malformed(String),
}

impl fmt::Display for FormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind(k) => write!(f, "unknown form kind {k}"),
            Self::UnknownVersion(v) => write!(f, "form version {v} is newer than this software"),
            Self::UnknownField(n) => write!(f, "no field {n:?} in this form"),
            Self::WrongType(n) => write!(f, "field {n}: wrong type"),
            Self::TooLong(n) => write!(f, "field {n}: too long"),
            Self::BadChoice(n) => write!(f, "field {n}: not one of the choices"),
            Self::Missing(n) => write!(f, "field {n} is required"),
            Self::Malformed(m) => write!(f, "not a form: {m}"),
        }
    }
}

/// A filled-in form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// Which form.
    pub kind: FormKind,
    values: BTreeMap<u8, Value>,
}

impl Form {
    /// An empty form.
    #[must_use]
    pub fn new(kind: FormKind) -> Self {
        Self {
            kind,
            values: BTreeMap::new(),
        }
    }

    /// Set a field by name, checking type, length and choices. Empty text clears it.
    ///
    /// # Errors
    /// The field does not exist or the value does not fit it.
    pub fn set(&mut self, name: &str, v: Value) -> Result<&mut Self, FormError> {
        let d = self
            .kind
            .field(name)
            .ok_or_else(|| FormError::UnknownField(name.to_string()))?;
        check(d, &v)?;
        if matches!(&v, Value::Text(t) if t.is_empty()) {
            self.values.remove(&d.key);
        } else {
            self.values.insert(d.key, v);
        }
        Ok(self)
    }

    /// Set a text field.
    ///
    /// # Errors
    /// As [`Form::set`].
    pub fn text(&mut self, name: &str, t: &str) -> Result<&mut Self, FormError> {
        self.set(name, Value::Text(t.to_string()))
    }

    /// Set a choice field by its text (any case).
    ///
    /// # Errors
    /// As [`Form::set`], or the text is not one of the choices.
    pub fn choose(&mut self, name: &str, choice: &str) -> Result<&mut Self, FormError> {
        let d = self
            .kind
            .field(name)
            .ok_or_else(|| FormError::UnknownField(name.to_string()))?;
        let FieldType::Choice(list) = d.ty else {
            return Err(FormError::WrongType(d.name));
        };
        let i = list
            .iter()
            .position(|c| c.eq_ignore_ascii_case(choice.trim()))
            .ok_or(FormError::BadChoice(d.name))?;
        self.set(name, Value::Choice(i as u8))
    }

    /// A field's value.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(&self.kind.field(name)?.key)
    }

    /// Every required field is filled in.
    ///
    /// # Errors
    /// The first missing field.
    pub fn complete(&self) -> Result<(), FormError> {
        match self
            .kind
            .fields()
            .iter()
            .find(|d| d.required && !self.values.contains_key(&d.key))
        {
            Some(d) => Err(FormError::Missing(d.name)),
            None => Ok(()),
        }
    }

    /// The CBOR encoding (see the crate docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = minicbor::Encoder::new(Vec::new());
        // Writing to a Vec cannot fail.
        let _ = (|| -> Result<(), minicbor::encode::Error<core::convert::Infallible>> {
            e.array(3)?
                .u8(self.kind as u8)?
                .u8(VERSION)?
                .map(self.values.len() as u64)?;
            for (k, v) in &self.values {
                e.u8(*k)?;
                match v {
                    Value::Text(t) => e.str(t)?,
                    Value::Time(s) | Value::Count(s) => e.u64(*s)?,
                    Value::Choice(c) => e.u8(*c)?,
                };
            }
            Ok(())
        })();
        e.into_writer()
    }

    /// Decode and check a form. Unknown keys are skipped.
    ///
    /// # Errors
    /// Malformed CBOR, an unknown kind or version, or a value that does not fit.
    pub fn decode(b: &[u8]) -> Result<Self, FormError> {
        if b.len() > MAX_ENCODED {
            return Err(FormError::Malformed("too large".into()));
        }
        let bad = |e: minicbor::decode::Error| FormError::Malformed(e.to_string());
        let mut d = minicbor::Decoder::new(b);
        if d.array().map_err(bad)? != Some(3) {
            return Err(FormError::Malformed("expected an array of 3".into()));
        }
        let kind = d.u64().map_err(bad)?;
        let kind = u8::try_from(kind)
            .ok()
            .and_then(FormKind::from_u8)
            .ok_or(FormError::UnknownKind(kind))?;
        let version = d.u64().map_err(bad)?;
        if version != u64::from(VERSION) {
            return Err(FormError::UnknownVersion(version));
        }
        let n = d
            .map()
            .map_err(bad)?
            .ok_or_else(|| FormError::Malformed("indefinite map".into()))?;
        let mut form = Self::new(kind);
        for _ in 0..n {
            let key = d.u64().map_err(bad)?;
            let Some(def) = u8::try_from(key).ok().and_then(|k| kind.by_key(k)) else {
                d.skip().map_err(bad)?;
                continue;
            };
            let v = match def.ty {
                Text(_) => Value::Text(d.str().map_err(bad)?.to_string()),
                Time => Value::Time(d.u64().map_err(bad)?),
                Count => Value::Count(d.u64().map_err(bad)?),
                Choice(_) => Value::Choice(d.u8().map_err(bad)?),
            };
            check(def, &v)?;
            form.values.insert(def.key, v);
        }
        if d.position() != b.len() {
            return Err(FormError::Malformed("trailing bytes".into()));
        }
        Ok(form)
    }

    /// The readable rendering: a title line, then `label: value` per filled field, in
    /// table order. Times are `YYYY-MM-DD HH:MM UTC`. Multi-line text continues on lines
    /// that start with two spaces.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::from(self.kind.title());
        s.push('\n');
        for d in self.kind.fields() {
            let Some(v) = self.values.get(&d.key) else {
                continue;
            };
            let _ = write!(s, "{}: ", d.label);
            match (v, d.ty) {
                (Value::Text(t), _) => {
                    let mut lines = t.lines();
                    s.push_str(lines.next().unwrap_or(""));
                    for l in lines {
                        s.push_str("\n  ");
                        s.push_str(l);
                    }
                }
                (Value::Time(t), _) => s.push_str(&utc(*t)),
                (Value::Count(c), _) => {
                    let _ = write!(s, "{c}");
                }
                (Value::Choice(c), Choice(list)) => s.push_str(list[usize::from(*c)]),
                (Value::Choice(c), _) => {
                    let _ = write!(s, "{c}");
                }
            }
            s.push('\n');
        }
        s
    }

    /// Read the rendering of [`Form::to_text`] back.
    ///
    /// # Errors
    /// An unknown title or label, or a value that does not fit.
    pub fn from_text(text: &str) -> Result<Self, FormError> {
        let mut lines = text.lines();
        let title = lines.next().unwrap_or("").trim();
        let kind = FormKind::ALL
            .into_iter()
            .find(|k| k.title() == title)
            .ok_or_else(|| FormError::Malformed("unknown title".into()))?;
        let mut form = Self::new(kind);
        let mut current: Option<(&'static FieldDef, String)> = None;
        let finish =
            |form: &mut Self, cur: Option<(&'static FieldDef, String)>| -> Result<(), FormError> {
                if let Some((d, raw)) = cur {
                    let v = match d.ty {
                        Text(_) => Value::Text(raw),
                        Time => Value::Time(parse_utc(&raw).ok_or(FormError::WrongType(d.name))?),
                        Count => Value::Count(
                            raw.trim()
                                .parse()
                                .map_err(|_| FormError::WrongType(d.name))?,
                        ),
                        Choice(_) => return form.choose(d.name, &raw).map(|_| ()),
                    };
                    form.set(d.name, v)?;
                }
                Ok(())
            };
        for l in lines {
            if let Some(more) = l.strip_prefix("  ") {
                match &mut current {
                    Some((_, raw)) => {
                        raw.push('\n');
                        raw.push_str(more);
                    }
                    None => {
                        return Err(FormError::Malformed("continuation without a field".into()))
                    }
                }
                continue;
            }
            if l.trim().is_empty() {
                continue;
            }
            let (label, value) = l
                .split_once(": ")
                .or_else(|| l.strip_suffix(':').map(|x| (x, "")))
                .ok_or_else(|| FormError::Malformed(l.to_string()))?;
            let d = kind
                .fields()
                .iter()
                .find(|d| d.label == label)
                .ok_or_else(|| FormError::UnknownField(label.to_string()))?;
            finish(&mut form, current.take())?;
            current = Some((d, value.to_string()));
        }
        finish(&mut form, current.take())?;
        Ok(form)
    }
}

fn check(d: &FieldDef, v: &Value) -> Result<(), FormError> {
    match (d.ty, v) {
        (Text(max), Value::Text(t)) if t.len() > max => Err(FormError::TooLong(d.name)),
        (Text(_), Value::Text(_)) | (Time, Value::Time(_)) | (Count, Value::Count(_)) => Ok(()),
        (Choice(list), Value::Choice(c)) if usize::from(*c) < list.len() => Ok(()),
        (Choice(_), Value::Choice(_)) => Err(FormError::BadChoice(d.name)),
        _ => Err(FormError::WrongType(d.name)),
    }
}

/// `YYYY-MM-DD HH:MM UTC`.
fn utc(unix: u64) -> String {
    let (y, m, d) = civil((unix / 86_400) as i64);
    let s = unix % 86_400;
    let mut out = String::new();
    let _ = write!(
        out,
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        s / 3600,
        s / 60 % 60
    );
    out
}

fn parse_utc(s: &str) -> Option<u64> {
    let s = s.trim().strip_suffix("UTC")?.trim();
    let (date, time) = s.split_once(' ')?;
    let mut dp = date.split('-').map(str::parse::<i64>);
    let (y, m, d) = (dp.next()?.ok()?, dp.next()?.ok()?, dp.next()?.ok()?);
    let (hh, mm) = time.split_once(':')?;
    let (hh, mm): (u64, u64) = (hh.parse().ok()?, mm.parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    u64::try_from(days)
        .ok()
        .map(|days| days * 86_400 + hh * 3600 + mm * 60)
}

/// Days since 1970-01-01 to a date (H. Hinnant's algorithms).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests;
