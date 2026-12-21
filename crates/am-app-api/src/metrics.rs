//! A Prometheus text exposition of the node's and the router's counters (issue 72), at
//! `GET /api/v1/metrics`, for external monitoring. Counters start at zero when the
//! daemon starts, which scrapers treat as a reset.

use std::collections::BTreeMap;
use std::fmt::Write;

use serde_json::Value;

#[derive(Default)]
struct Families(BTreeMap<String, (&'static str, Vec<String>)>);

impl Families {
    fn add(&mut self, name: &str, kind: &'static str, labels: &[(&str, &str)], v: f64) {
        let mut line = name.to_string();
        if !labels.is_empty() {
            line.push('{');
            for (i, (k, val)) in labels.iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                let _ = write!(line, "{k}=\"{}\"", escape(val));
            }
            line.push('}');
        }
        let _ = write!(line, " {v}");
        self.0
            .entry(name.to_string())
            .or_insert((kind, Vec::new()))
            .1
            .push(line);
    }

    fn render(self) -> String {
        let mut s = String::new();
        for (name, (kind, lines)) in self.0 {
            let _ = writeln!(s, "# TYPE {name} {kind}");
            for l in lines {
                s.push_str(&l);
                s.push('\n');
            }
        }
        s
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// A metric name part from a JSON key: lower case letters, digits and underscores.
fn part(k: &str) -> String {
    k.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// The exposition for a node `status` (as `GET /status` gives it) and the router's
/// status (as `GET /router` gives it; `null` for a forwarder that shows none).
#[must_use]
pub fn render(status: &Value, router: &Value) -> String {
    let mut f = Families::default();
    f.add("am_up", "gauge", &[], 1.0);
    for (k, name) in [
        ("uptime_s", "am_uptime_seconds"),
        ("links", "am_links"),
        ("attended", "am_attended"),
        ("amateur_mode", "am_amateur_mode"),
        ("radio_silence", "am_radio_silence"),
    ] {
        if let Some(v) = status.get(k).and_then(num) {
            f.add(name, "gauge", &[], v);
        }
    }
    if let Some(c) = router.get("counters").and_then(Value::as_object) {
        for (k, v) in c {
            if let Some(v) = num(v) {
                f.add(&format!("am_router_{}_total", part(k)), "counter", &[], v);
            }
        }
    }
    for l in router
        .get("links")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(id) = l.get("id").and_then(Value::as_str) else {
            continue;
        };
        let link = [("link", id)];
        if let Some(v) = l.get("transmit").and_then(num) {
            f.add("am_link_transmit", "gauge", &link, v);
        }
        if let Some(q) = l.get("queue").and_then(Value::as_object) {
            for (k, v) in q {
                if let Some(v) = num(v) {
                    let kind =
                        if matches!(k.as_str(), "refused" | "dropped_stale" | "sent" | "flushed") {
                            "counter"
                        } else {
                            "gauge"
                        };
                    f.add(&format!("am_link_queue_{}", part(k)), kind, &link, v);
                }
            }
        }
        let Some(s) = l.get("stats").and_then(Value::as_object) else {
            continue;
        };
        for (k, v) in s {
            match (k.as_str(), v) {
                ("sent" | "heard", Value::Object(by_kind)) => {
                    for (kind, c) in by_kind {
                        for what in ["frames", "bytes"] {
                            if let Some(n) = c.get(what).and_then(num) {
                                f.add(
                                    &format!("am_link_{k}_{what}_total"),
                                    "counter",
                                    &[("link", id), ("kind", kind)],
                                    n,
                                );
                            }
                        }
                    }
                }
                ("air_sent_ms" | "air_heard_ms", Value::Object(w)) => {
                    let base = k.trim_end_matches("_ms");
                    if let Some(n) = w.get("total").and_then(num) {
                        f.add(
                            &format!("am_link_{base}_seconds_total"),
                            "counter",
                            &link,
                            n / 1000.0,
                        );
                    }
                    for window in ["minute", "hour"] {
                        if let Some(n) = w.get(window).and_then(num) {
                            f.add(
                                &format!("am_link_{base}_seconds"),
                                "gauge",
                                &[("link", id), ("window", window)],
                                n / 1000.0,
                            );
                        }
                    }
                }
                (_, v) => {
                    if let Some(n) = num(v) {
                        f.add(&format!("am_link_{}_total", part(k)), "counter", &link, n);
                    }
                }
            }
        }
    }
    f.render()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn families_are_grouped_and_labels_escaped() {
        let status = json!({"uptime_s": 5, "radio_silence": true});
        let router = json!({
            "counters": {"frames_in": 3, "last_not_sent": "x"},
            "links": [
                {"id": "a\"b", "transmit": false, "queue": {"units": 2, "sent": 7},
                 "stats": {"sent": {"hello": {"frames": 1, "bytes": 60}},
                           "air_sent_ms": {"minute": 1500, "hour": 1500, "total": 1500},
                           "ack_timeouts": 2, "last_not_sent": null}},
                {"id": "c", "stats": {"sent": {"hello": {"frames": 4, "bytes": 240}}}}
            ]
        });
        let t = render(&status, &router);
        assert!(t.contains("am_radio_silence 1\n"));
        assert!(t.contains("am_router_frames_in_total 3\n"));
        assert!(!t.contains("last_not_sent"));
        assert!(t.contains("am_link_transmit{link=\"a\\\"b\"} 0\n"));
        assert!(t.contains("am_link_air_sent_seconds{link=\"a\\\"b\",window=\"minute\"} 1.5\n"));
        assert_eq!(
            t.matches("# TYPE am_link_sent_frames_total counter")
                .count(),
            1
        );
        assert!(t.contains("am_link_sent_frames_total{link=\"c\",kind=\"hello\"} 4\n"));
        assert!(t.contains("am_link_ack_timeouts_total{link=\"a\\\"b\"} 2\n"));
    }
}
