use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;

use tracing_subscriber::EnvFilter;

use crate::config::LogLevel;
use crate::error::{Error, Result};

const SYSLOG_TARGET: &str = ":syslog:";
const SYSLOG_SOCKETS: [&str; 2] = ["/dev/log", "/var/run/syslog"];

pub fn init(level: LogLevel, logfile: Option<&str>) -> Result<()> {
    let filter = match level {
        LogLevel::Debug => "trace",
        LogLevel::Info => "debug",
        LogLevel::Notice => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("vanguards_rs={filter}")));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);

    let result = match logfile {
        None => builder.try_init(),
        Some(SYSLOG_TARGET) => builder
            .with_ansi(false)
            .without_time()
            .with_writer(Mutex::new(SyslogWriter::connect()?))
            .try_init(),
        Some(path) => {
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            builder
                .with_ansi(false)
                .with_writer(Mutex::new(file))
                .try_init()
        }
    };
    result.map_err(|error| Error::Config(format!("cannot set up logging: {error}")))
}

struct SyslogWriter(UnixDatagram);

impl SyslogWriter {
    fn connect() -> Result<Self> {
        let socket = UnixDatagram::unbound()?;
        if SYSLOG_SOCKETS
            .iter()
            .any(|path| socket.connect(path).is_ok())
        {
            return Ok(Self(socket));
        }
        Err(Error::Config("no syslog socket found".into()))
    }
}

impl Write for SyslogWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let message = format!("vanguards: {}", String::from_utf8_lossy(buffer));
        self.0.send(message.as_bytes())?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
