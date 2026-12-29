//! Alert rules: notice certain incoming traffic at once (an SOS, "need medical", a
//! team's name) without watching every channel.
//!
//! Rules are evaluated on the receiving node only, against messages it has stored and
//! can read. Nothing goes on air, so they cost no airtime. A rule matches on the
//! message's class, tier, channel, role, area and sender, and on keywords in its
//! readable text; every criterion a rule sets must match, and within one criterion any
//! listed value will do. A match raises a [`crate::NodeEvent::Alert`], which the web UI
//! turns into a sound, a banner or a desktop notification.
//!
//! Rules look at messages only. They never describe or follow people or transmitters
//! outside the message flow.
//!
//! In `am-node.toml`:
//!
//! ```toml
//! [[alerts]]
//! name = "medical"
//! keywords = ["medical", "injured", "ambulance"]
//! areas = ["85394d0bfffffff"]
//! actions = ["sound", "banner", "notify"]
//! ```
//!
//! With no `[[alerts]]` at all, a node alerts on SOS traffic. `alerts = []` turns
//! alerts off.

use am_geo::Cell;
use am_types::Priority;
use serde::{Deserialize, Serialize};

use crate::message::{Destination, Flow, MessageClass, MessageRecord};

/// Most rules a node keeps; evaluation is per received message.
pub const MAX_RULES: usize = 64;
/// Longest text excerpt carried in an alert event, in characters.
pub const EXCERPT_CHARS: usize = 140;

/// What to do when a rule matches. All of these happen in the person's client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertAction {
    /// Play a sound.
    Sound,
    /// Show a banner that stays until dismissed.
    Banner,
    /// A desktop or phone notification, where the person allowed them.
    Notify,
}

/// One rule. Empty criteria match anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    /// Shown in the alert.
    pub name: String,
    /// Message classes (`sos`, `responder-ops`, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<MessageClass>,
    /// Match only this tier or a more urgent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Priority>,
    /// Channel names, compared without regard to case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<String>,
    /// Role names of role-addressed messages (`medical`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// H3 cells (hex). A message matches when its area, role area or region overlaps
    /// one of them (either contains the other). Messages without a place never match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub areas: Vec<String>,
    /// Sender node ids (hex) or sender display names, compared without regard to case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub senders: Vec<String>,
    /// Words or phrases in the message text, compared without regard to case and at
    /// word boundaries ("aid" does not match "said").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// What to do.
    #[serde(default = "default_actions")]
    pub actions: Vec<AlertAction>,
}

fn default_actions() -> Vec<AlertAction> {
    vec![AlertAction::Sound, AlertAction::Banner, AlertAction::Notify]
}

impl AlertRule {
    /// Whether this rule matches a message. Only inbound messages are considered.
    #[must_use]
    pub fn matches(&self, r: &MessageRecord) -> bool {
        if r.flow != Flow::Inbound {
            return false;
        }
        let m = &r.message;
        if !self.classes.is_empty() && !self.classes.contains(&m.class) {
            return false;
        }
        if let Some(t) = self.tier {
            // Lower discriminant is more urgent.
            if m.priority.unwrap_or(m.class.default_tier()) > t {
                return false;
            }
        }
        if !self.channels.is_empty() {
            let Destination::Channel { name } = &m.destination else {
                return false;
            };
            if !self.channels.iter().any(|c| c.eq_ignore_ascii_case(name)) {
                return false;
            }
        }
        if !self.roles.is_empty() {
            let Destination::Role { role, .. } = &m.destination else {
                return false;
            };
            if !self.roles.iter().any(|c| c.eq_ignore_ascii_case(role)) {
                return false;
            }
        }
        if !self.areas.is_empty() && !self.area_matches(r) {
            return false;
        }
        if !self.senders.is_empty()
            && !self.senders.iter().any(|s| {
                s.eq_ignore_ascii_case(&r.source_node)
                    || r.sender_name
                        .as_deref()
                        .is_some_and(|n| s.eq_ignore_ascii_case(n))
            })
        {
            return false;
        }
        if !self.keywords.is_empty() {
            let text = m.body.to_lowercase();
            if !self
                .keywords
                .iter()
                .any(|k| has_phrase(&text, &k.to_lowercase()))
            {
                return false;
            }
        }
        true
    }

    fn area_matches(&self, r: &MessageRecord) -> bool {
        let m = &r.message;
        let place = match &m.destination {
            Destination::Area { cell } => Some(cell.as_str()),
            Destination::Role { area: Some(a), .. } => Some(a.as_str()),
            _ => None,
        }
        .or(m.region.as_deref());
        let Some(Ok(cell)) = place.map(Cell::parse) else {
            return false;
        };
        self.areas
            .iter()
            .filter_map(|a| Cell::parse(a).ok())
            .any(|a| a.contains(&cell) || cell.contains(&a))
    }

    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("an alert rule needs a name".into());
        }
        for a in &self.areas {
            Cell::parse(a).map_err(|e| format!("alert '{}': area {a:?}: {e}", self.name))?;
        }
        if self.keywords.iter().any(|k| k.trim().is_empty()) {
            return Err(format!("alert '{}': empty keyword", self.name));
        }
        Ok(())
    }
}

/// `phrase` occurs in `text` with no letter or digit right before or after it.
fn has_phrase(text: &str, phrase: &str) -> bool {
    let phrase = phrase.trim();
    if phrase.is_empty() {
        return false;
    }
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    text.match_indices(phrase).any(|(i, p)| {
        !word(text[..i].chars().next_back()) && !word(text[i + p.len()..].chars().next())
    })
}

/// The node's rule set: `[[alerts]]` in the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Alerts(pub Vec<AlertRule>);

impl Default for Alerts {
    /// Alert on SOS traffic.
    fn default() -> Self {
        Self(vec![AlertRule {
            name: "SOS".into(),
            classes: vec![MessageClass::Sos],
            tier: None,
            channels: Vec::new(),
            roles: Vec::new(),
            areas: Vec::new(),
            senders: Vec::new(),
            keywords: Vec::new(),
            actions: default_actions(),
        }])
    }
}

impl Alerts {
    /// Whether this is the built-in rule set (not written back to the file).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Check names, cells and limits.
    ///
    /// # Errors
    /// A readable reason.
    pub fn validate(&self) -> Result<(), String> {
        if self.0.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} alert rules"));
        }
        self.0.iter().try_for_each(AlertRule::validate)
    }

    /// The rules that match a message.
    pub fn matching<'a>(&'a self, r: &'a MessageRecord) -> impl Iterator<Item = &'a AlertRule> {
        self.0.iter().filter(move |rule| rule.matches(r))
    }
}

/// The start of a message's text for an alert, on one line.
#[must_use]
pub fn excerpt(body: &str) -> String {
    let one_line: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s: String = one_line.chars().take(EXCERPT_CHARS).collect();
    if one_line.chars().count() > EXCERPT_CHARS {
        s.push('…');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Lifecycle, MessageId, Protection, Submission};

    const CELL: &str = "85394d0bfffffff";

    fn rec(class: MessageClass, destination: Destination, body: &str) -> MessageRecord {
        MessageRecord {
            id: MessageId([1; 16]),
            seq: 1,
            flow: Flow::Inbound,
            source_node: "AB".repeat(16),
            owner: None,
            sender_name: Some("Shelter 3".into()),
            from_person: None,
            message: Submission {
                class,
                priority: Some(class.default_tier()),
                destination,
                lifetime_s: Some(3600),
                protection: Protection::Signed,
                content_type: "text/plain".into(),
                body: body.into(),
                region: None,
            },
            label: Default::default(),
            created_ms: 0,
            updated_ms: 0,
            state: Lifecycle::Received,
        }
    }

    fn chan(name: &str) -> Destination {
        Destination::Channel { name: name.into() }
    }

    fn rule(toml_text: &str) -> AlertRule {
        let mut a: toml::Table = toml::from_str(toml_text).unwrap();
        a.entry("name").or_insert("t".into());
        a.try_into().unwrap()
    }

    #[test]
    fn default_alerts_on_sos_only() {
        let a = Alerts::default();
        let sos = rec(MessageClass::Sos, chan("village"), "help");
        let chat = rec(MessageClass::Chat, chan("village"), "help");
        assert_eq!(a.matching(&sos).count(), 1);
        assert_eq!(a.matching(&chat).count(), 0);
        let mut mine = sos.clone();
        mine.flow = Flow::Outbound;
        assert_eq!(a.matching(&mine).count(), 0, "own messages never alert");
    }

    #[test]
    fn keywords_at_word_boundaries() {
        let r = rule(r#"keywords = ["medical", "first aid"]"#);
        assert!(r.matches(&rec(MessageClass::Chat, chan("x"), "Need MEDICAL help")));
        assert!(r.matches(&rec(
            MessageClass::Chat,
            chan("x"),
            "first aid kit, please."
        )));
        assert!(!r.matches(&rec(MessageClass::Chat, chan("x"), "he said first aider")));
        assert!(!r.matches(&rec(MessageClass::Chat, chan("x"), "paramedical")));
        assert!(has_phrase("café médical", "médical"));
    }

    #[test]
    fn every_criterion_must_match() {
        let r = rule(
            r#"
            classes = ["chat", "responder-ops"]
            channels = ["Team-Red"]
            keywords = ["water"]
            "#,
        );
        assert!(r.matches(&rec(MessageClass::Chat, chan("team-red"), "water low")));
        assert!(!r.matches(&rec(MessageClass::Chat, chan("team-blue"), "water low")));
        assert!(!r.matches(&rec(MessageClass::Chat, chan("team-red"), "food low")));
        assert!(!r.matches(&rec(MessageClass::Bulletin, chan("team-red"), "water low")));
    }

    #[test]
    fn tier_roles_senders() {
        let r = rule(r#"tier = "responder""#);
        assert!(r.matches(&rec(MessageClass::Sos, chan("x"), "")));
        assert!(r.matches(&rec(MessageClass::Triage, chan("x"), "")));
        assert!(!r.matches(&rec(MessageClass::Chat, chan("x"), "")));

        let r = rule(r#"roles = ["medical"]"#);
        let to_role = Destination::Role {
            role: "Medical".into(),
            area: None,
        };
        assert!(r.matches(&rec(MessageClass::ResponderOps, to_role, "")));
        assert!(!r.matches(&rec(MessageClass::ResponderOps, chan("medical"), "")));

        let r = rule(r#"senders = ["shelter 3"]"#);
        assert!(r.matches(&rec(MessageClass::Chat, chan("x"), "")));
        let r = rule(&format!(r#"senders = ["{}"]"#, "ab".repeat(16)));
        assert!(r.matches(&rec(MessageClass::Chat, chan("x"), "")));
    }

    #[test]
    fn areas_overlap_either_way() {
        let cell = Cell::parse(CELL).unwrap();
        let parent = cell.parent(3).unwrap();
        let child = Cell::from_lat_lng(cell.center().0, cell.center().1, 7).unwrap();
        let other = cell
            .disk(3)
            .into_iter()
            .find(|c| *c != cell && !c.contains(&child))
            .unwrap();
        let to = |c: Cell| Destination::Area {
            cell: c.to_string(),
        };
        let r = rule(&format!(r#"areas = ["{CELL}"]"#));
        assert!(r.matches(&rec(MessageClass::Bulletin, to(cell), "")));
        assert!(r.matches(&rec(MessageClass::Bulletin, to(parent), "")));
        assert!(r.matches(&rec(MessageClass::Bulletin, to(child), "")));
        assert!(!r.matches(&rec(MessageClass::Bulletin, to(other), "")));
        assert!(
            !r.matches(&rec(MessageClass::Chat, chan("x"), "")),
            "no place, no match"
        );
        let mut with_region = rec(MessageClass::Chat, chan("x"), "");
        with_region.message.region = Some(parent.to_string());
        assert!(r.matches(&with_region));
    }

    #[test]
    fn validation_and_round_trip() {
        #[derive(Deserialize, Serialize)]
        struct F {
            #[serde(default)]
            alerts: Alerts,
        }
        let f: F = toml::from_str("").unwrap();
        assert!(f.alerts.is_default());
        let f: F = toml::from_str("alerts = []").unwrap();
        assert!(f.alerts.0.is_empty());
        let f: F = toml::from_str(
            "[[alerts]]\nname = \"m\"\nkeywords = [\"medical\"]\nactions = [\"banner\"]\n",
        )
        .unwrap();
        assert_eq!(f.alerts.0[0].actions, vec![AlertAction::Banner]);
        assert!(f.alerts.validate().is_ok());
        let back: F = toml::from_str(&toml::to_string(&f).unwrap()).unwrap();
        assert_eq!(back.alerts, f.alerts);
        let bad = Alerts(vec![rule(r#"areas = ["nope"]"#)]);
        assert!(bad.validate().is_err());
        assert!(toml::from_str::<F>("[[alerts]]\nname = \"x\"\ncolour = \"red\"\n").is_err());
    }

    #[test]
    fn excerpts() {
        assert_eq!(excerpt("a\n  b\tc"), "a b c");
        let long = "x".repeat(200);
        assert_eq!(excerpt(&long).chars().count(), EXCERPT_CHARS + 1);
    }
}
