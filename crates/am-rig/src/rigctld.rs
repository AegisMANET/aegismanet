//! Hamlib `rigctld` network protocol: one command per line, answers in lines, and
//! `RPRT n` for the status of a set command (0 is success, negative is an error).

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::{Rig, RigError};

/// A connection to `rigctld`.
#[derive(Debug)]
pub struct Rigctld {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl Rigctld {
    /// Default `rigctld` port.
    pub const PORT: u16 = 4532;

    /// Connect, with `timeout` for connecting and for each answer.
    pub fn connect(addr: impl ToSocketAddrs, timeout: Duration) -> Result<Self, RigError> {
        let addr = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| RigError::Protocol("no address".into()))?;
        let s = TcpStream::connect_timeout(&addr, timeout)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        s.set_nodelay(true)?;
        Ok(Self {
            reader: BufReader::new(s.try_clone()?),
            writer: s,
        })
    }

    fn line(&mut self) -> Result<String, RigError> {
        let mut l = String::new();
        if self.reader.read_line(&mut l)? == 0 {
            return Err(RigError::Protocol("connection closed".into()));
        }
        Ok(l.trim_end().to_string())
    }

    /// Send a get command and return its first answer line.
    fn get(&mut self, cmd: &str) -> Result<String, RigError> {
        writeln!(self.writer, "{cmd}")?;
        let l = self.line()?;
        if let Some(code) = l.strip_prefix("RPRT ") {
            return Err(RigError::Refused(format!("{cmd}: RPRT {code}")));
        }
        Ok(l)
    }

    /// Send a set command and check its `RPRT` status.
    fn set(&mut self, cmd: &str) -> Result<(), RigError> {
        writeln!(self.writer, "{cmd}")?;
        let l = self.line()?;
        match l.strip_prefix("RPRT ").map(str::trim) {
            Some("0") => Ok(()),
            Some(code) => Err(RigError::Refused(format!("{cmd}: RPRT {code}"))),
            None => Err(RigError::Protocol(format!("{cmd}: unexpected {l:?}"))),
        }
    }
}

impl Rig for Rigctld {
    fn frequency(&mut self) -> Result<u64, RigError> {
        let l = self.get("f")?;
        // Some backends answer with a decimal point ("14105000.000000").
        let int = l.split('.').next().unwrap_or("");
        int.trim()
            .parse()
            .map_err(|_| RigError::Protocol(format!("frequency {l:?}")))
    }

    fn set_frequency(&mut self, hz: u64) -> Result<(), RigError> {
        self.set(&format!("F {hz}"))
    }

    fn mode(&mut self) -> Result<String, RigError> {
        let mode = self.get("m")?;
        // The passband follows on a second line.
        let _passband = self.line()?;
        Ok(mode)
    }

    fn set_mode(&mut self, mode: &str) -> Result<(), RigError> {
        if mode.is_empty() || !mode.chars().all(|c| c.is_ascii_graphic()) {
            return Err(RigError::Refused(format!("mode {mode:?}")));
        }
        // Passband 0: the radio's normal one for the mode.
        self.set(&format!("M {mode} 0"))
    }

    fn set_ptt(&mut self, on: bool) -> Result<(), RigError> {
        self.set(if on { "T 1" } else { "T 0" })
    }

    fn ptt(&mut self) -> Result<bool, RigError> {
        let l = self.get("t")?;
        match l.trim() {
            "0" => Ok(false),
            "1" | "2" | "3" => Ok(true),
            _ => Err(RigError::Protocol(format!("ptt {l:?}"))),
        }
    }
}
