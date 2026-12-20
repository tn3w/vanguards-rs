use std::time::Duration;

use stem_rs::Error as StemError;
use tracing::{debug, error, info, warn};

use crate::bandguards::Bandguards;
use crate::cbtverify::TimeoutStats;
use crate::config::Config;
use crate::error::{Error, Result};
use crate::events::{BandwidthEvent, CircuitEvent, ConnectionEvent};
use crate::logguard::LogGuard;
use crate::pathverify::PathVerify;
use crate::tor::{Event, Tor};
use crate::unix_now;
use crate::vanguards::VanguardState;

const UPDATE_RETRY_SECONDS: f64 = 5.0;
const ATTEMPTS_PER_WARNING: u32 = 10;

pub struct Vanguards {
    config: Config,
    state: VanguardState,
}

impl Vanguards {
    pub async fn from_config(config: Config) -> Result<Self> {
        config.validate()?;
        let state = VanguardState::load(&config.state_file)?;
        Ok(Self { config, state })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn state(&self) -> &VanguardState {
        &self.state
    }

    pub async fn run(&mut self) -> Result<()> {
        tokio::select! {
            result = self.run_sessions() => result,
            _ = tokio::signal::ctrl_c() => {
                info!("Got CTRL+C. Exiting.");
                Ok(())
            }
        }
    }

    async fn run_sessions(&mut self) -> Result<()> {
        let mut attempts = 0;
        loop {
            let error = match self.run_session().await {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };

            attempts += 1;
            let is_last = self
                .config
                .retry_limit
                .is_some_and(|limit| attempts >= limit);
            if is_last || self.config.one_shot_vanguards || is_fatal(&error) {
                return Err(error);
            }
            if attempts % ATTEMPTS_PER_WARNING == 1 {
                warn!("{error}. Trying again...");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn run_session(&mut self) -> Result<()> {
        let tor = Tor::connect(&self.config).await?;
        let mut session = Session::new(&self.config, &mut self.state, tor);

        if session.config.one_shot_vanguards {
            session.update().await?;
            session.tor.request("SAVECONF").await?;
            info!("Saved vanguards to torrc. Exiting.");
            return Ok(());
        }

        session.start().await?;
        loop {
            session.update_if_due().await?;
            let event = session.tor.next_event().await?;
            session.handle(&event).await?;
        }
    }
}

fn is_fatal(error: &Error) -> bool {
    matches!(
        error,
        Error::Config(_) | Error::State(_) | Error::Control(StemError::Authentication(_))
    )
}

struct Session<'a> {
    config: &'a Config,
    state: &'a mut VanguardState,
    tor: Tor,
    bandguards: Option<Bandguards>,
    timeouts: Option<TimeoutStats>,
    logguard: Option<LogGuard>,
    paths: Option<PathVerify>,
    next_update: Option<f64>,
}

impl<'a> Session<'a> {
    fn new(config: &'a Config, state: &'a mut VanguardState, tor: Tor) -> Self {
        let now = unix_now();
        let needs_consensus = config.enable_vanguards || config.enable_rendguard;
        Self {
            config,
            state,
            tor,
            bandguards: config
                .enable_bandguards
                .then(|| Bandguards::new(config.bandguards.clone(), now)),
            timeouts: config.enable_cbtverify.then(TimeoutStats::default),
            logguard: config
                .enable_logguard
                .then(|| LogGuard::new(&config.logguard)),
            paths: None,
            next_update: needs_consensus.then_some(now),
        }
    }

    async fn start(&mut self) -> Result<()> {
        let events = event_names(self.config).join(" ");
        self.tor.request(&format!("SETEVENTS {events}")).await?;

        if self.config.enable_logguard && self.config.logguard.protocol_warns {
            self.tor.request("SETCONF ProtocolWarnings=1").await?;
        }
        if self.config.enable_bandguards {
            self.load_existing_circuits().await?;
        }
        if self.config.enable_pathverify {
            self.update_if_due().await?;
            self.start_path_verification().await?;
        }
        Ok(())
    }

    async fn load_existing_circuits(&mut self) -> Result<()> {
        let connections = self.tor.get_info("orconn-status").await?;
        let circuits = self.tor.get_info("circuit-status").await?;
        let liveness = self.tor.get_info("network-liveness").await?;

        let now = unix_now();
        let Some(bandguards) = &mut self.bandguards else {
            return Ok(());
        };
        for event in connections.lines().filter_map(ConnectionEvent::parse) {
            bandguards.connection_event(event, now);
        }
        for event in circuits.lines().filter_map(CircuitEvent::parse) {
            bandguards.circuit_event(&event, now);
        }
        bandguards.network_liveness_event(&liveness, now);
        Ok(())
    }

    async fn start_path_verification(&mut self) -> Result<()> {
        let layer2 = self.tor.get_conf("HSLayer2Nodes").await?;
        let layer3 = self.tor.get_conf("HSLayer3Nodes").await?;
        let connections = self.tor.get_info("orconn-status").await?;

        let is_lite = !self.config.enable_vanguards && layer2.is_empty();
        let mut paths = if is_lite {
            PathVerify::lite()
        } else {
            PathVerify::full(&self.config.vanguards)
        };
        paths.set_layer("HSLayer2Nodes", &layer2);
        paths.set_layer("HSLayer3Nodes", &layer3);
        for event in connections.lines().filter_map(ConnectionEvent::parse) {
            paths.connection_event(&event);
        }

        self.paths = Some(paths);
        self.tor.request("SIGNAL NEWNYM").await?;
        Ok(())
    }

    async fn update_if_due(&mut self) -> Result<()> {
        let now = unix_now();
        if self.next_update.is_none_or(|due| due > now) {
            return Ok(());
        }

        match self.update().await {
            Err(error @ (Error::Consensus(_) | Error::NoNodesRemain)) => {
                warn!("Cannot update vanguards yet: {error}");
                self.next_update = Some(now + UPDATE_RETRY_SECONDS);
                Ok(())
            }
            result => result,
        }
    }

    async fn update(&mut self) -> Result<()> {
        let consensus = self.tor.consensus().await?;
        self.next_update = None;

        if self.config.enable_vanguards {
            let excluded = self.tor.exclude_nodes(&consensus).await?;
            self.state
                .update_vanguards(&consensus, &excluded, &self.config.vanguards)?;
            self.configure_tor().await?;
            self.next_update = self.state.next_expiry();
        }
        if self.config.enable_rendguard {
            self.state
                .rendguard
                .update(&consensus, &self.config.rendguard);
        }
        self.state
            .save(&self.config.state_file)
            .map_err(|error| Error::State(error.to_string()))
    }

    async fn configure_tor(&mut self) -> Result<()> {
        let vanguards = &self.config.vanguards;
        let layer2 = self.state.layer2.ids().join(",");
        let layer3 = self.state.layer3.ids().join(",");
        debug!("Layer 2 guards: {layer2}");
        debug!("Layer 3 guards: {layer3}");

        let mut command =
            format!("SETCONF VanguardsLiteEnabled=1 HSLayer2Nodes={layer2}");
        if vanguards.num_layer3_guards > 0 {
            command += &format!(" HSLayer3Nodes={layer3}");
        }
        if vanguards.num_layer1_guards > 0 {
            let count = vanguards.num_layer1_guards;
            command += &format!(" NumEntryGuards={count} NumDirectoryGuards={count}");
        }
        if vanguards.layer1_lifetime_days > 0 {
            let days = vanguards.layer1_lifetime_days;
            command += &format!(" GuardLifetime=\"{days} days\"");
        }
        self.tor.request(&command).await?;
        Ok(())
    }

    async fn handle(&mut self, event: &Event) -> Result<()> {
        let content = event.content.as_str();
        match event.name.as_str() {
            "CIRC" => self.circuit_event(content).await?,
            "CIRC_MINOR" => self.circuit_changed(content),
            "CIRC_BW" => self.bandwidth_event(content).await?,
            "BW" => self.heartbeat().await?,
            "ORCONN" => self.connection_event(content),
            "SIGNAL" if content == "RELOAD" => {
                info!("Tor reloaded its configuration. Reapplying vanguards.");
                self.request_update();
            }
            "NEWCONSENSUS" => self.request_update(),
            "NETWORK_LIVENESS" => {
                if let Some(bandguards) = &mut self.bandguards {
                    bandguards.network_liveness_event(content, unix_now());
                }
            }
            "BUILDTIMEOUT_SET" => {
                if let Some(timeouts) = &mut self.timeouts {
                    timeouts.timeout_event(content);
                }
            }
            "GUARD" => {
                if let Some(paths) = &mut self.paths {
                    paths.guard_event(content);
                }
            }
            "CONF_CHANGED" => self.configuration_changed(content),
            "DEBUG" | "INFO" | "NOTICE" | "WARN" | "ERR" => {
                if let Some(logguard) = &mut self.logguard {
                    logguard.log_event(&event.name, content);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn request_update(&mut self) {
        if self.config.enable_vanguards || self.config.enable_rendguard {
            self.next_update = Some(unix_now());
        }
    }

    async fn circuit_event(&mut self, content: &str) -> Result<()> {
        let Some(event) = CircuitEvent::parse(content) else {
            return Ok(());
        };

        if let Some(bandguards) = &mut self.bandguards {
            bandguards.circuit_event(&event, unix_now());
        }
        if let Some(timeouts) = &mut self.timeouts {
            timeouts.circuit_event(&event);
        }
        if let Some(paths) = &mut self.paths {
            log_problems(paths.circuit_problems(&event));
        }
        if let Some(logguard) = &mut self.logguard
            && event.is_closed()
            && event.reason == "REQUESTED"
        {
            logguard.dump(&event.id, "Post");
        }

        let rendguard = &self.config.rendguard;
        if self.config.enable_rendguard
            && self.state.rendguard.is_overused(&event, rendguard)
            && rendguard.close_circuits_on_overuse
        {
            self.close_circuit(&event.id).await?;
        }
        Ok(())
    }

    fn circuit_changed(&mut self, content: &str) {
        let Some(event) = CircuitEvent::parse(content) else {
            return;
        };
        if let Some(bandguards) = &mut self.bandguards {
            bandguards.circuit_changed(&event);
        }
        if let Some(paths) = &self.paths {
            log_problems(paths.purpose_problems(&event));
        }
    }

    async fn bandwidth_event(&mut self, content: &str) -> Result<()> {
        let (Some(bandguards), Some(event)) =
            (&mut self.bandguards, BandwidthEvent::parse(content))
        else {
            return Ok(());
        };
        if bandguards.should_close(&event) {
            self.close_circuit(&event.circuit_id).await?;
        }
        Ok(())
    }

    async fn heartbeat(&mut self) -> Result<()> {
        let Some(bandguards) = &self.bandguards else {
            return Ok(());
        };
        let now = unix_now();
        if let Some(problem) = bandguards.connectivity_problem(now) {
            warn!("{problem}");
        }
        for circuit_id in bandguards.aged_circuits(now) {
            info!("Circuit {circuit_id} exceeded circ_max_age_hours");
            self.close_circuit(&circuit_id).await?;
        }
        Ok(())
    }

    fn connection_event(&mut self, content: &str) {
        let Some(event) = ConnectionEvent::parse(content) else {
            return;
        };
        if let Some(paths) = &mut self.paths {
            paths.connection_event(&event);
        }
        if let Some(bandguards) = &mut self.bandguards {
            bandguards.connection_event(event, unix_now());
        }
    }

    fn configuration_changed(&mut self, content: &str) {
        let Some(paths) = &mut self.paths else {
            return;
        };
        for (option, value) in content.lines().filter_map(|line| line.split_once('=')) {
            paths.set_layer(option, value);
        }
    }

    async fn close_circuit(&mut self, circuit_id: &str) -> Result<()> {
        if let Some(logguard) = &mut self.logguard {
            logguard.dump(circuit_id, "Pre");
        }
        if !self.config.close_circuits {
            return Ok(());
        }

        let command = format!("CLOSECIRCUIT {circuit_id}");
        match self.tor.request(&command).await {
            Ok(_) => info!("Closed circuit {circuit_id}"),
            Err(Error::Control(StemError::OperationFailed { message, .. })) => {
                error!("Cannot close circuit {circuit_id}: {message}");
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

fn log_problems(problems: Vec<String>) {
    for problem in problems {
        warn!("{problem}");
    }
}

fn event_names(config: &Config) -> Vec<&'static str> {
    let mut names = vec!["BW", "CIRC", "SIGNAL", "NEWCONSENSUS"];
    if config.enable_bandguards || config.enable_pathverify {
        names.extend(["CIRC_MINOR", "ORCONN"]);
    }
    if config.enable_bandguards {
        names.extend(["CIRC_BW", "NETWORK_LIVENESS"]);
    }
    if config.enable_cbtverify {
        names.push("BUILDTIMEOUT_SET");
    }
    if config.enable_pathverify {
        names.extend(["GUARD", "CONF_CHANGED"]);
    }
    if config.enable_logguard {
        names.extend(LogGuard::event_names(config.logguard.dump_level));
    }
    names
}
