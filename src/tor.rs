use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;

use stem_rs::auth::authenticate;
use stem_rs::socket::{ControlMessage, ControlSocket};
use stem_rs::{AuthError, Error as StemError};
use tracing::{info, warn};

use crate::config::Config;
use crate::error::{Error, Result};
use crate::node_selection::{Consensus, ExcludeNodes};

const DEFAULT_SOCKET: &str = "/run/tor/control";
const DEFAULT_PORT: u16 = 9051;
const EVENT_STATUS: u16 = 650;
const COUNTRY_BATCH_SIZE: usize = 200;

pub struct Event {
    pub name: String,
    pub content: String,
}

impl From<ControlMessage> for Event {
    fn from(message: ControlMessage) -> Self {
        let content = message.all_content();
        let (name, content) = content
            .split_once([' ', '\n'])
            .unwrap_or((content.as_str(), ""));
        Self {
            name: name.to_string(),
            content: content.to_string(),
        }
    }
}

pub struct Tor {
    socket: ControlSocket,
    pending_events: VecDeque<Event>,
}

impl Tor {
    pub async fn connect(config: &Config) -> Result<Self> {
        let mut socket = open_socket(config).await?;
        match authenticate(&mut socket, config.control_pass.as_deref()).await {
            Err(StemError::Authentication(AuthError::MissingPassword)) => {
                authenticate(&mut socket, Some(&prompt_password()?)).await?;
            }
            result => result?,
        }

        let mut tor = Self {
            socket,
            pending_events: VecDeque::new(),
        };
        info!("Connected to Tor {}", tor.get_info("version").await?);
        Ok(tor)
    }

    pub async fn request(&mut self, command: &str) -> Result<ControlMessage> {
        self.socket.send(command).await?;
        loop {
            let message = self.socket.recv().await?;
            if message.status_code == EVENT_STATUS {
                self.pending_events.push_back(message.into());
                continue;
            }
            if message.is_ok() {
                return Ok(message);
            }
            return Err(Error::Control(StemError::OperationFailed {
                code: message.status_code.to_string(),
                message: message.content().to_string(),
            }));
        }
    }

    pub async fn next_event(&mut self) -> Result<Event> {
        if let Some(event) = self.pending_events.pop_front() {
            return Ok(event);
        }
        Ok(self.socket.recv().await?.into())
    }

    pub async fn get_info(&mut self, key: &str) -> Result<String> {
        let message = self.request(&format!("GETINFO {key}")).await?;
        Ok(value_of(message.content()))
    }

    pub async fn get_conf(&mut self, key: &str) -> Result<String> {
        let message = self.request(&format!("GETCONF {key}")).await?;
        Ok(value_of(message.content()))
    }

    pub async fn consensus(&mut self) -> Result<Consensus> {
        let directory = "dir/status-vote/current";
        let microdescriptors = format!("{directory}/consensus-microdesc");
        let document = match self.get_info(&microdescriptors).await {
            Err(Error::Control(StemError::OperationFailed { .. })) => {
                self.get_info(&format!("{directory}/consensus")).await
            }
            result => result,
        };
        match document {
            Err(Error::Control(StemError::OperationFailed { message, .. })) => {
                Err(Error::Consensus(message))
            }
            document => Consensus::parse(&document?),
        }
    }

    pub async fn exclude_nodes(&mut self, consensus: &Consensus) -> Result<ExcludeNodes> {
        let exclude_nodes = self.get_conf("ExcludeNodes").await?;
        let exclude_unknown = self.get_conf("GeoIPExcludeUnknown").await?;
        let mut excluded = ExcludeNodes::parse(&exclude_nodes, &exclude_unknown);

        if excluded.needs_countries() {
            excluded.set_relay_countries(self.relay_countries(consensus).await?);
        }
        Ok(excluded)
    }

    async fn relay_countries(
        &mut self,
        consensus: &Consensus,
    ) -> Result<HashMap<IpAddr, String>> {
        let mut countries = HashMap::new();
        for (family, is_family) in [
            ("ipv4", IpAddr::is_ipv4 as fn(&IpAddr) -> bool),
            ("ipv6", IpAddr::is_ipv6),
        ] {
            let key = format!("ip-to-country/{family}-available");
            if self.get_info(&key).await? != "1" {
                warn!("Tor has no {family} GeoIP file, so countries cannot be excluded");
                continue;
            }

            let keys: Vec<String> = consensus
                .relays
                .iter()
                .flat_map(|relay| &relay.addresses)
                .filter(|address| is_family(address))
                .map(|address| format!("ip-to-country/{address}"))
                .collect();
            for batch in keys.chunks(COUNTRY_BATCH_SIZE) {
                let command = format!("GETINFO {}", batch.join(" "));
                let message = self.request(&command).await?;
                countries.extend(message.lines.iter().filter_map(|line| {
                    let line = line.strip_prefix("ip-to-country/")?;
                    let (address, country) = line.split_once('=')?;
                    Some((address.parse().ok()?, country.to_lowercase()))
                }));
            }
        }
        Ok(countries)
    }
}

fn value_of(reply: &str) -> String {
    let value = reply.split_once('=').map_or("", |(_, value)| value);
    value.trim_start_matches('\n').to_string()
}

async fn open_socket(config: &Config) -> Result<ControlSocket> {
    if let Some(path) = &config.control_socket {
        return Ok(ControlSocket::connect_unix(path).await?);
    }
    if config.control_port.is_none()
        && let Ok(socket) = ControlSocket::connect_unix(Path::new(DEFAULT_SOCKET)).await
    {
        return Ok(socket);
    }

    let port = config.control_port.unwrap_or(DEFAULT_PORT);
    let address = tokio::net::lookup_host((config.control_ip.as_str(), port))
        .await?
        .next()
        .ok_or_else(|| {
            Error::Config(format!("cannot resolve host {}", config.control_ip))
        })?;
    Ok(ControlSocket::connect_port(address).await?)
}

fn prompt_password() -> Result<String> {
    eprint!("Controller password: ");
    let mut password = String::new();
    std::io::stdin().read_line(&mut password)?;
    Ok(password.trim().to_string())
}
