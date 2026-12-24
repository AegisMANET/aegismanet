//! FLRig's XML-RPC interface: `POST /RPC2` with a `methodCall`, over HTTP/1.0 so each
//! call is one short connection.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::{Rig, RigError};

/// A client for FLRig.
#[derive(Debug, Clone)]
pub struct Flrig {
    addr: SocketAddr,
    timeout: Duration,
}

/// An XML-RPC parameter.
enum Param {
    Int(i64),
    Double(f64),
    Text(String),
}

impl Flrig {
    /// Default FLRig port.
    pub const PORT: u16 = 12345;

    /// A client for FLRig at `addr`, with `timeout` per call.
    pub fn new(addr: impl ToSocketAddrs, timeout: Duration) -> Result<Self, RigError> {
        let addr = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| RigError::Protocol("no address".into()))?;
        Ok(Self { addr, timeout })
    }

    fn call(&self, method: &str, params: &[Param]) -> Result<String, RigError> {
        let mut body =
            format!("<?xml version=\"1.0\"?><methodCall><methodName>{method}</methodName><params>");
        for p in params {
            let v = match p {
                Param::Int(i) => format!("<i4>{i}</i4>"),
                Param::Double(d) => format!("<double>{d}</double>"),
                Param::Text(t) => format!(
                    "<string>{}</string>",
                    t.replace('&', "&amp;").replace('<', "&lt;")
                ),
            };
            body.push_str(&format!("<param><value>{v}</value></param>"));
        }
        body.push_str("</params></methodCall>");
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout)?;
        s.set_read_timeout(Some(self.timeout))?;
        s.set_write_timeout(Some(self.timeout))?;
        write!(
            s,
            "POST /RPC2 HTTP/1.0\r\nHost: {}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
            self.addr,
            body.len()
        )?;
        let mut resp = String::new();
        s.take(1 << 16).read_to_string(&mut resp)?;
        let xml = resp
            .split_once("\r\n\r\n")
            .map_or(resp.as_str(), |(_, b)| b);
        if xml.contains("<fault>") {
            return Err(RigError::Refused(format!(
                "{method}: {}",
                inner(xml, "string").unwrap_or("fault")
            )));
        }
        Ok(xml.to_string())
    }

    /// The first `<value>` of an answer, as text, whatever its type.
    fn value(xml: &str) -> Option<String> {
        let v = inner(xml, "value")?;
        for t in ["string", "double", "i4", "int"] {
            if let Some(x) = inner(v, t) {
                return Some(x.trim().to_string());
            }
        }
        Some(v.trim().to_string())
    }
}

/// The text between the first `<tag>` and the next `</tag>`.
fn inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(&xml[start..end])
}

impl Rig for Flrig {
    fn frequency(&mut self) -> Result<u64, RigError> {
        let xml = self.call("rig.get_vfo", &[])?;
        let v =
            Self::value(&xml).ok_or_else(|| RigError::Protocol("rig.get_vfo: no value".into()))?;
        let int = v.split('.').next().unwrap_or("");
        int.parse()
            .map_err(|_| RigError::Protocol(format!("rig.get_vfo: {v:?}")))
    }

    fn set_frequency(&mut self, hz: u64) -> Result<(), RigError> {
        self.call("rig.set_vfo", &[Param::Double(hz as f64)])
            .map(|_| ())
    }

    fn mode(&mut self) -> Result<String, RigError> {
        let xml = self.call("rig.get_mode", &[])?;
        Self::value(&xml).ok_or_else(|| RigError::Protocol("rig.get_mode: no value".into()))
    }

    fn set_mode(&mut self, mode: &str) -> Result<(), RigError> {
        self.call("rig.set_mode", &[Param::Text(mode.to_string())])
            .map(|_| ())
    }

    fn set_ptt(&mut self, on: bool) -> Result<(), RigError> {
        self.call("rig.set_ptt", &[Param::Int(i64::from(on))])
            .map(|_| ())
    }

    fn ptt(&mut self) -> Result<bool, RigError> {
        let xml = self.call("rig.get_ptt", &[])?;
        let v =
            Self::value(&xml).ok_or_else(|| RigError::Protocol("rig.get_ptt: no value".into()))?;
        Ok(v.trim() != "0")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_any_type() {
        let x = "<methodResponse><params><param><value><double>14105000.0</double></value></param></params></methodResponse>";
        assert_eq!(Flrig::value(x).as_deref(), Some("14105000.0"));
        let x =
            "<methodResponse><params><param><value>USB</value></param></params></methodResponse>";
        assert_eq!(Flrig::value(x).as_deref(), Some("USB"));
    }
}
