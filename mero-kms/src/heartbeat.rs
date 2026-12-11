//! A periodic "alive" log line.
//!
//! mero-kms logs on requests only, so an idle replica can write nothing to the
//! journal for days. The `TeeVmLogsSilent` alert (infrastructure repo) fires when
//! a TEE VM sends metrics but no journal line for 15 minutes; with this line
//! every [`HEARTBEAT_INTERVAL`], silence means the process or log shipping is
//! really broken, not that nobody asked for a key.
//!
//! The line carries the uptime and the number of HTTP requests answered, and
//! nothing about any request: no peer id, key path or key material.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use tokio::time::{interval_at, Instant, MissedTickBehavior};
use tracing::info;

/// How often the heartbeat line is logged. Well under the 15 minutes
/// `TeeVmLogsSilent` waits.
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// HTTP requests this process has answered, for the heartbeat line.
#[derive(Debug, Default)]
pub(crate) struct RequestCounter(AtomicU64);

impl RequestCounter {
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn increment(&self) {
        let _ = self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// Router middleware: count every request once it is answered.
pub(crate) async fn count_requests(
    counter: Arc<RequestCounter>,
    request: Request,
    next: Next,
) -> Response {
    let response = next.run(request).await;
    counter.increment();
    response
}

/// Log the heartbeat line every `every`, first one `every` after the start.
/// Runs until the runtime stops.
pub(crate) async fn run(every: Duration, requests: Arc<RequestCounter>) {
    let started = Instant::now();
    let mut ticks = interval_at(started + every, every);
    // After a stall, one line, not a burst of catch-up lines.
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let _ = ticks.tick().await;
        info!(
            uptime_s = started.elapsed().as_secs(),
            requests_served = requests.get(),
            "alive"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Mutex;

    use axum::body::Body;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    /// Collects formatted log output.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Captured {
        fn lines(&self) -> Vec<String> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_heartbeat_fires_once_per_interval_with_uptime_and_requests() {
        let captured = Captured::default();
        // The same formatter settings as `main`, so the line is what the journal gets.
        let subscriber = tracing_subscriber::fmt()
            .with_writer(captured.clone())
            .with_target(true)
            .with_level(true)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let requests = Arc::new(RequestCounter::default());
        requests.increment();
        requests.increment();
        let every = Duration::from_secs(5);
        let task = tokio::spawn(run(every, Arc::clone(&requests)));

        // Nothing before the first interval has passed.
        tokio::time::sleep(every - Duration::from_millis(1)).await;
        assert!(captured.lines().is_empty());

        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        requests.increment();
        tokio::time::sleep(every * 2).await;
        tokio::task::yield_now().await;
        task.abort();

        let lines = captured.lines();
        assert_eq!(lines.len(), 3, "one line per interval: {lines:?}");
        for line in &lines {
            assert!(line.contains(" INFO mero_kms::heartbeat: alive "), "{line}");
        }
        assert!(lines[0].ends_with("alive uptime_s=5 requests_served=2"));
        assert!(lines[1].ends_with("alive uptime_s=10 requests_served=3"));
        assert!(lines[2].ends_with("alive uptime_s=15 requests_served=3"));
    }

    #[tokio::test]
    async fn the_middleware_counts_answered_requests() {
        let counter = Arc::new(RequestCounter::default());
        let layer_counter = Arc::clone(&counter);
        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(move |req, next| {
                count_requests(Arc::clone(&layer_counter), req, next)
            }));
        for uri in ["/health", "/health", "/missing"] {
            let request = axum::http::Request::get(uri).body(Body::empty()).unwrap();
            let _ = app.clone().oneshot(request).await.unwrap();
        }
        assert_eq!(counter.get(), 3);
    }
}
