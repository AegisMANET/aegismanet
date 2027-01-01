//! The node's log on standard output.
//!
//! `RUST_LOG` chooses what is logged. Without it the level is `info`, less two warnings
//! of the QUIC library that tell an operator nothing.

use std::fmt::{Debug, Write as _};

use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, Filter, SubscriberExt as _};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{fmt, EnvFilter, Layer as _};

/// Start logging.
pub fn init() {
    let from_env = EnvFilter::try_from_default_env().ok();
    subscriber(from_env, std::io::stdout).init();
}

/// Start logging to `out` instead.
#[cfg(windows)]
pub fn init_to<W>(out: W)
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    subscriber(EnvFilter::try_from_default_env().ok(), out).init();
}

/// With a filter from the operator, exactly what it asks for is logged.
fn subscriber<W>(from_env: Option<EnvFilter>, out: W) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let quiet = HidePathNoise(from_env.is_none());
    tracing_subscriber::registry()
        .with(from_env.unwrap_or_else(|| "info".into()))
        .with(fmt::layer().with_writer(out).with_filter(quiet))
}

/// Hides (if true) the warnings `noq-proto` gives when the idle timer of a network path
/// fires and it cannot close that path: `ClosedPath` (it was closed already) and
/// `LastOpenPath` (the peer is gone; the router's "contact closed" says so). Its other
/// warnings stay.
struct HidePathNoise(bool);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Filter<S> for HidePathNoise {
    fn enabled(&self, _: &Metadata<'_>, _: &Context<'_, S>) -> bool {
        true
    }

    fn event_enabled(&self, event: &Event<'_>, _: &Context<'_, S>) -> bool {
        if !self.0 || event.metadata().target() != "noq_proto::connection" {
            return true;
        }
        let mut f = PathFailure::default();
        event.record(&mut f);
        !(f.message == "failed closing path"
            && matches!(f.err.as_str(), "ClosedPath" | "LastOpenPath"))
    }
}

#[derive(Default)]
struct PathFailure {
    message: String,
    err: String,
}

impl Visit for PathFailure {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let to = match field.name() {
            "message" => &mut self.message,
            "err" => &mut self.err,
            _ => return,
        };
        let _ = write!(to, "{value:?}");
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug)]
    enum PathError {
        ClosedPath,
        LastOpenPath,
        MultipathNotNegotiated,
    }

    #[derive(Clone, Default)]
    struct Out(Arc<Mutex<Vec<u8>>>);

    impl Write for Out {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn logged(from_env: Option<&str>) -> String {
        let out = Out::default();
        let to = out.clone();
        let s = subscriber(from_env.map(Into::into), move || to.clone());
        tracing::subscriber::with_default(s, || {
            for err in [
                PathError::ClosedPath,
                PathError::LastOpenPath,
                PathError::MultipathNotNegotiated,
            ] {
                tracing::warn!(target: "noq_proto::connection", ?err, "failed closing path");
            }
            tracing::warn!(target: "noq_proto::connection", "another warning");
            tracing::info!(target: "am_router::router", "contact closed");
            tracing::debug!(target: "am_router::router", "a detail");
        });
        let b = out.0.lock().unwrap().clone();
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn only_the_two_path_warnings_are_hidden() {
        let log = logged(None);
        assert!(!log.contains("ClosedPath"), "{log}");
        assert!(!log.contains("LastOpenPath"), "{log}");
        assert!(log.contains("MultipathNotNegotiated"), "{log}");
        assert!(log.contains("another warning"), "{log}");
        assert!(log.contains("contact closed"), "{log}");
        assert!(!log.contains("a detail"), "{log}");
    }

    #[test]
    fn a_filter_from_the_operator_is_followed_exactly() {
        let log = logged(Some("info,am_router=debug"));
        assert!(log.contains("ClosedPath"), "{log}");
        assert!(log.contains("LastOpenPath"), "{log}");
        assert!(log.contains("a detail"), "{log}");
        let log = logged(Some("error"));
        assert_eq!(log, "");
    }
}
