use std::collections::VecDeque;

use tracing::info;

use crate::config::{LogLevel, LogguardConfig};

const TOR_LEVELS: [(LogLevel, &str); 5] = [
    (LogLevel::Debug, "DEBUG"),
    (LogLevel::Info, "INFO"),
    (LogLevel::Notice, "NOTICE"),
    (LogLevel::Warn, "WARN"),
    (LogLevel::Error, "ERR"),
];

#[derive(Debug)]
pub struct LogGuard {
    messages: VecDeque<String>,
    limit: usize,
}

impl LogGuard {
    pub fn new(config: &LogguardConfig) -> Self {
        Self {
            messages: VecDeque::new(),
            limit: config.dump_limit,
        }
    }

    pub fn event_names(dump_level: LogLevel) -> impl Iterator<Item = &'static str> {
        TOR_LEVELS
            .into_iter()
            .filter(move |(level, _)| *level >= dump_level || *level == LogLevel::Warn)
            .map(|(_, name)| name)
    }

    pub fn log_event(&mut self, level: &str, message: &str) {
        if level == "WARN" {
            info!("Tor log warn: {message}");
        }
        self.messages.push_back(format!("TOR_{level}: {message}"));
        while self.messages.len() > self.limit {
            self.messages.pop_front();
        }
    }

    pub fn dump(&mut self, circuit_id: &str, moment: &str) {
        for message in self.messages.drain(..) {
            info!("{moment}-close circuit {circuit_id} Tor log: {message}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_latest_messages_until_dumped() {
        let mut logguard = LogGuard::new(&LogguardConfig {
            dump_limit: 2,
            ..Default::default()
        });
        for message in ["one", "two", "three"] {
            logguard.log_event("NOTICE", message);
        }
        assert_eq!(logguard.messages, ["TOR_NOTICE: two", "TOR_NOTICE: three"]);

        logguard.dump("1", "Pre");
        assert!(logguard.messages.is_empty());
    }

    #[test]
    fn always_subscribes_to_warnings() {
        let names = |level| LogGuard::event_names(level).collect::<Vec<_>>();
        assert_eq!(names(LogLevel::Notice), ["NOTICE", "WARN", "ERR"]);
        assert_eq!(names(LogLevel::Error), ["WARN", "ERR"]);
    }
}
