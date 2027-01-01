//! Bluetooth through a helper process, for macOS.
//!
//! macOS lets only programs in someone's log-in session use Bluetooth, but an installed
//! node starts with the computer, before anyone logs in. So the node listens on a socket
//! ([`Remote`]), and a helper that macOS starts at log-in connects to it ([`help`]), runs
//! the [`crate::Peripheral`] there, and passes events and notifications between the two.
//!
//! Anyone on the computer may connect to the socket. That gives them what a phone nearby
//! has anyway: a leaf link to the node. One helper is served at a time. Another (when two
//! users are logged in) waits until the first is gone.
//!
//! Each message is a length (four bytes, big-endian) and that much JSON.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;

use crate::{AdapterState, BleEvent, Gatt, PeripheralConfig};

/// More than any message needs: a fragment is at most 512 bytes.
const MAX_MESSAGE: usize = 64 * 1024;
const RETRY: Duration = Duration::from_secs(3);

/// From the node to the helper.
#[derive(Serialize, Deserialize)]
enum ToHelper {
    /// Always first.
    Start(PeripheralConfig),
    Notify {
        central: String,
        fragment: Vec<u8>,
    },
}

async fn write<T: Serialize>(to: &mut (impl AsyncWrite + Unpin), m: &T) -> io::Result<()> {
    let b = serde_json::to_vec(m)?;
    let len = u32::try_from(b.len()).map_err(io::Error::other)?;
    to.write_all(&len.to_be_bytes()).await?;
    to.write_all(&b).await
}

async fn read<T: DeserializeOwned>(from: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let len = usize::try_from(from.read_u32().await?).map_err(io::Error::other)?;
    if len > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut b = vec![0; len];
    from.read_exact(&mut b).await?;
    Ok(serde_json::from_slice(&b)?)
}

/// The node's side: a GATT peripheral that runs in the helper, while there is one.
#[derive(Debug)]
pub struct Remote {
    out: UnboundedSender<(String, Vec<u8>)>,
    task: JoinHandle<()>,
    socket: PathBuf,
}

impl Remote {
    /// Wait for helpers on `socket`. Must be called inside a tokio runtime.
    ///
    /// # Errors
    /// The socket cannot be made.
    pub fn start(
        cfg: PeripheralConfig,
        events: UnboundedSender<BleEvent>,
        socket: &Path,
    ) -> Result<Self, String> {
        use std::os::unix::fs::PermissionsExt as _;
        let fail = |e: io::Error| format!("{}: {e}", socket.display());
        // Left over from a run that did not end well.
        match std::fs::remove_file(socket) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(fail(e)),
            _ => {}
        }
        let listener = UnixListener::bind(socket).map_err(fail)?;
        // The helper runs as whoever is logged in.
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666)).map_err(fail)?;
        let (out, mut rx) = unbounded_channel();
        let task = tokio::spawn(async move {
            loop {
                let _ = events.send(BleEvent::State(AdapterState::NoSession));
                match listener.accept().await {
                    Ok((s, _)) => {
                        // For phones that the helper before this one had.
                        while rx.try_recv().is_ok() {}
                        // It ends when the helper goes away.
                        let _ = serve(s, &cfg, &events, &mut rx).await;
                    }
                    Err(_) => tokio::time::sleep(RETRY).await,
                }
            }
        });
        Ok(Self {
            out,
            task,
            socket: socket.to_path_buf(),
        })
    }
}

impl Gatt for Remote {
    fn notify(&self, central: &str, fragment: Vec<u8>) {
        let _ = self.out.send((central.to_string(), fragment));
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

async fn serve(
    stream: UnixStream,
    cfg: &PeripheralConfig,
    events: &UnboundedSender<BleEvent>,
    out: &mut UnboundedReceiver<(String, Vec<u8>)>,
) -> io::Result<()> {
    let (mut from, mut to) = stream.into_split();
    write(&mut to, &ToHelper::Start(cfg.clone())).await?;
    let incoming = async {
        loop {
            let e: BleEvent = read(&mut from).await?;
            if events.send(e).is_err() {
                return Ok(());
            }
        }
    };
    let outgoing = async {
        while let Some((central, fragment)) = out.recv().await {
            write(&mut to, &ToHelper::Notify { central, fragment }).await?;
        }
        Ok(())
    };
    first_of(incoming, outgoing).await
}

/// The helper's side: serve the node behind `socket` with a peripheral from `start`, over
/// and over, as the node comes and goes. Never returns.
pub async fn help<P, F>(socket: &Path, start: F)
where
    P: Gatt,
    F: Fn(PeripheralConfig, UnboundedSender<BleEvent>) -> Result<P, String>,
{
    loop {
        if let Ok(s) = UnixStream::connect(socket).await {
            // It ends when the node stops or turns Bluetooth off.
            let _ = help_once(s, &start).await;
        }
        tokio::time::sleep(RETRY).await;
    }
}

async fn help_once<P, F>(stream: UnixStream, start: &F) -> io::Result<()>
where
    P: Gatt,
    F: Fn(PeripheralConfig, UnboundedSender<BleEvent>) -> Result<P, String>,
{
    let (mut from, mut to) = stream.into_split();
    let ToHelper::Start(cfg) = read(&mut from).await? else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let (tx, mut events) = unbounded_channel();
    let gatt = match start(cfg, tx) {
        Ok(g) => g,
        Err(e) => return write(&mut to, &BleEvent::Advertising(Err(e))).await,
    };
    let incoming = async {
        loop {
            if let ToHelper::Notify { central, fragment } = read(&mut from).await? {
                gatt.notify(&central, fragment);
            }
        }
    };
    let outgoing = async {
        while let Some(e) = events.recv().await {
            write(&mut to, &e).await?;
        }
        Ok(())
    };
    first_of(incoming, outgoing).await
}

async fn first_of(
    a: impl Future<Output = io::Result<()>>,
    b: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    tokio::select! {
        r = a => r,
        r = b => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(UnboundedSender<(String, Vec<u8>)>);
    impl Gatt for Fake {
        fn notify(&self, central: &str, fragment: Vec<u8>) {
            let _ = self.0.send((central.to_string(), fragment));
        }
    }

    async fn next<T>(rx: &mut UnboundedReceiver<T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("in time")
            .expect("open")
    }

    #[tokio::test]
    async fn events_and_notifications_pass_and_a_lost_helper_is_noticed() {
        let socket = std::env::temp_dir().join(format!("am-ble-{}.sock", std::process::id()));
        let cfg = PeripheralConfig {
            service: "service".into(),
            rx: "rx".into(),
            tx: "tx".into(),
            info: "info".into(),
            info_value: b"{}".to_vec(),
            local_name: "AegisMANET 123456".into(),
            coded: false,
            adapter: None,
        };
        let (etx, mut events) = unbounded_channel();
        let node = Remote::start(cfg, etx, &socket).unwrap();
        let none = BleEvent::State(AdapterState::NoSession);
        assert_eq!(next(&mut events).await, none);

        let (ntx, mut notified) = unbounded_channel();
        let phone = BleEvent::Write {
            central: "phone".into(),
            data: vec![1, 2, 3],
        };
        let sent = phone.clone();
        let (path, held) = (socket.clone(), std::sync::Mutex::new(Vec::new()));
        let helper = tokio::spawn(async move {
            help(&path, |cfg, events| {
                assert_eq!(cfg.local_name, "AegisMANET 123456");
                events.send(sent.clone()).unwrap();
                held.lock().unwrap().push(events);
                Ok(Fake(ntx.clone()))
            })
            .await;
        });
        assert_eq!(next(&mut events).await, phone);
        node.notify("phone", vec![9; 500]);
        assert_eq!(next(&mut notified).await, ("phone".into(), vec![9; 500]));

        helper.abort();
        assert_eq!(next(&mut events).await, none);
        drop(node);
        assert!(!socket.exists());
    }
}
