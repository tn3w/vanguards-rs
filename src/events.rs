use std::collections::HashMap;

use chrono::NaiveDateTime;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CircuitEvent {
    pub id: String,
    pub status: String,
    pub path: Vec<String>,
    pub purpose: String,
    pub hs_state: String,
    pub old_purpose: String,
    pub old_hs_state: String,
    pub reason: String,
    pub remote_reason: String,
    pub created_at: Option<f64>,
}

impl CircuitEvent {
    pub fn parse(content: &str) -> Option<Self> {
        let mut words = content.split_whitespace();
        let id = words.next()?.to_string();
        let status = words.next()?.to_string();
        let path = words
            .next()
            .filter(|word| word.starts_with('$'))
            .map(|hops| hops.split(',').map(fingerprint).collect())
            .unwrap_or_default();
        let fields = keywords(content);
        let field = |name| fields.get(name).copied().unwrap_or_default().to_string();

        Some(Self {
            id,
            status,
            path,
            purpose: field("PURPOSE"),
            hs_state: field("HS_STATE"),
            old_purpose: field("OLD_PURPOSE"),
            old_hs_state: field("OLD_HS_STATE"),
            reason: field("REASON"),
            remote_reason: field("REMOTE_REASON"),
            created_at: parse_time(&field("TIME_CREATED")),
        })
    }

    pub fn is_built(&self) -> bool {
        matches!(self.status.as_str(), "BUILT" | "GUARD_WAIT")
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.status.as_str(), "CLOSED" | "FAILED")
    }

    pub fn is_onion_service(&self) -> bool {
        self.purpose.starts_with("HS_")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BandwidthEvent {
    pub circuit_id: String,
    pub read: u64,
    pub written: u64,
    pub delivered_read: u64,
    pub overhead_read: u64,
}

impl BandwidthEvent {
    pub fn parse(content: &str) -> Option<Self> {
        let fields = keywords(content);
        let number = |name| fields.get(name)?.parse().ok();

        Some(Self {
            circuit_id: fields.get("ID")?.to_string(),
            read: number("READ")?,
            written: number("WRITTEN")?,
            delivered_read: number("DELIVERED_READ")?,
            overhead_read: number("OVERHEAD_READ")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionEvent {
    pub id: Option<String>,
    pub guard: String,
    pub status: String,
}

impl ConnectionEvent {
    pub fn parse(content: &str) -> Option<Self> {
        let mut words = content.split_whitespace();

        Some(Self {
            guard: fingerprint(words.next()?),
            status: words.next()?.to_string(),
            id: keywords(content).get("ID").map(|id| id.to_string()),
        })
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.status.as_str(), "CLOSED" | "FAILED")
    }
}

pub fn keywords(content: &str) -> HashMap<&str, &str> {
    content
        .split('"')
        .step_by(2)
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.split_once('='))
        .collect()
}

pub fn fingerprint(relay: &str) -> String {
    relay
        .trim_start_matches('$')
        .split(['~', '='])
        .next()
        .unwrap_or_default()
        .to_uppercase()
}

fn parse_time(text: &str) -> Option<f64> {
    let time = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    Some(time.and_utc().timestamp_micros() as f64 / 1e6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_circuit_with_values_unknown_to_stem() {
        let relay = "A".repeat(40);
        let event = CircuitEvent::parse(&format!(
            "7 CLOSED ${relay}~a,${relay}=b BUILD_FLAGS=IS_INTERNAL \
             PURPOSE=HS_SERVICE_HSDIR HS_STATE=HSSI_CONNECTING \
             TIME_CREATED=1970-01-01T00:01:00.500000 \
             SOCKS_USERNAME=\"x PURPOSE=GENERAL\" \
             REASON=DESTROYED REMOTE_REASON=CHANNEL_CLOSED"
        ))
        .unwrap();

        assert_eq!(event.path, [relay.clone(), relay]);
        assert_eq!(event.purpose, "HS_SERVICE_HSDIR");
        assert_eq!(event.remote_reason, "CHANNEL_CLOSED");
        assert_eq!(event.created_at, Some(60.5));
        assert!(event.is_closed());
    }

    #[test]
    fn parses_circuit_without_path() {
        let event = CircuitEvent::parse("8 LAUNCHED PURPOSE=GENERAL").unwrap();
        assert!(event.path.is_empty());
        assert_eq!(event.purpose, "GENERAL");
    }

    #[test]
    fn parses_connection_fingerprint() {
        let relay = "B".repeat(40);
        let event =
            ConnectionEvent::parse(&format!("${relay}~b CLOSED REASON=DONE ID=3"))
                .unwrap();
        assert_eq!(event.guard, relay);
        assert_eq!(event.id.as_deref(), Some("3"));
        assert!(event.is_closed());
    }

    #[test]
    fn rejects_incomplete_bandwidth() {
        assert_eq!(BandwidthEvent::parse("ID=1 READ=509 WRITTEN=0"), None);
    }
}
