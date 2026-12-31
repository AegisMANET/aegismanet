//! BlueZ GATT peripheral over D-Bus.
//!
//! The daemon exports a GATT application (one service with RX, TX and INFO
//! characteristics) and one or two advertisements, then registers them with BlueZ:
//!
//! - **TX uses `AcquireNotify`.** BlueZ hands over one socket per subscribed device, so
//!   a notification reaches only the phone it is for. (Changing the `Value` property
//!   would notify every subscribed phone.) BlueZ closes the socket when the phone
//!   unsubscribes or disconnects, which is how links go down.
//! - **RX writes** carry the writing device in their options.
//! - **Advertising:** a legacy LE 1M advertisement that every phone can see, and, where
//!   the adapter lists `Coded` in `SupportedSecondaryChannels`, an extended
//!   advertisement on LE Coded PHY for long range. The kernel puts both the primary
//!   and secondary channels of a coded advertisement on the coded PHY.
//!
//! The D-Bus policy must let the user talk to BlueZ (usually membership of the
//! `bluetooth` group, or a local session); otherwise the adapter reports
//! `Unauthorized`.

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard};

use rustix::net::{socketpair, AddressFamily, SocketFlags, SocketType};
use tokio::sync::mpsc::UnboundedSender;
use zbus::fdo::ObjectManager;
use zbus::{interface, Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

use crate::{AdapterState, Advertising, BleEvent, PeripheralConfig};

const APP: &str = "/org/aegismanet/ble";
const SERVICE: &str = "/org/aegismanet/ble/service0";
const RX: &str = "/org/aegismanet/ble/service0/rx";
const TX: &str = "/org/aegismanet/ble/service0/tx";
const INFO: &str = "/org/aegismanet/ble/service0/info";
const ADV_LEGACY: &str = "/org/aegismanet/adv/legacy";
const ADV_CODED: &str = "/org/aegismanet/adv/coded";

/// Per-device notification queues.
type Writers = Arc<Mutex<HashMap<String, std::sync::mpsc::Sender<Vec<u8>>>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn path(p: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(p).expect("constant object path")
}

/// The `device` option BlueZ passes to characteristic calls.
fn device(options: &HashMap<String, OwnedVariant>) -> Option<String> {
    match options.get("device").map(|v| &**v) {
        Some(Variant::ObjectPath(p)) => Some(p.to_string()),
        _ => None,
    }
}

fn mtu(options: &HashMap<String, OwnedVariant>) -> u16 {
    match options.get("mtu").map(|v| &**v) {
        Some(Variant::U16(m)) => *m,
        _ => 23,
    }
}

struct Service {
    uuid: String,
}

#[interface(name = "org.bluez.GattService1")]
impl Service {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        self.uuid.clone()
    }

    #[zbus(property, name = "Primary")]
    fn primary(&self) -> bool {
        true
    }
}

struct Rx {
    uuid: String,
    events: UnboundedSender<BleEvent>,
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl Rx {
    #[zbus(name = "WriteValue")]
    fn write_value(&self, value: Vec<u8>, options: HashMap<String, OwnedVariant>) {
        if let Some(central) = device(&options) {
            let _ = self.events.send(BleEvent::Write {
                central,
                data: value,
            });
        }
    }

    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        self.uuid.clone()
    }

    #[zbus(property, name = "Service")]
    fn service(&self) -> OwnedObjectPath {
        path(SERVICE)
    }

    #[zbus(property, name = "Flags")]
    fn flags(&self) -> Vec<String> {
        vec!["write-without-response".into(), "write".into()]
    }
}

struct Tx {
    uuid: String,
    events: UnboundedSender<BleEvent>,
    writers: Writers,
}

/// Serve one device's notification socket: a thread writes queued fragments, another
/// waits for BlueZ to close the socket.
fn serve_device(
    central: String,
    ours: OwnedFd,
    events: UnboundedSender<BleEvent>,
    writers: Writers,
) -> std::io::Result<()> {
    let watch = ours.try_clone()?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    lock(&writers).insert(central.clone(), tx);
    std::thread::Builder::new()
        .name("ble-notify".into())
        .spawn(move || {
            while let Ok(f) = rx.recv() {
                if rustix::io::write(&ours, &f).is_err() {
                    break;
                }
            }
        })?;
    std::thread::Builder::new()
        .name("ble-watch".into())
        .spawn(move || {
            let mut buf = [0u8; 64];
            // BlueZ never writes here; a read returns when it closes its end.
            while matches!(rustix::io::read(watch.as_fd(), &mut buf), Ok(n) if n > 0) {}
            lock(&writers).remove(&central);
            let _ = events.send(BleEvent::Unsubscribed { central });
        })?;
    Ok(())
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl Tx {
    #[zbus(name = "AcquireNotify")]
    fn acquire_notify(
        &self,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<(zbus::OwnedFd, u16)> {
        let central = device(&options)
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("no device option".into()))?;
        let mtu = mtu(&options);
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        serve_device(
            central.clone(),
            ours,
            self.events.clone(),
            self.writers.clone(),
        )
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let _ = self.events.send(BleEvent::Subscribed {
            central,
            max_update: usize::from(mtu.saturating_sub(3)),
        });
        Ok((theirs.into(), mtu))
    }

    #[zbus(property, name = "NotifyAcquired")]
    fn notify_acquired(&self) -> bool {
        false
    }

    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        self.uuid.clone()
    }

    #[zbus(property, name = "Service")]
    fn service(&self) -> OwnedObjectPath {
        path(SERVICE)
    }

    #[zbus(property, name = "Flags")]
    fn flags(&self) -> Vec<String> {
        vec!["notify".into()]
    }
}

struct Info {
    uuid: String,
    value: Vec<u8>,
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl Info {
    #[zbus(name = "ReadValue")]
    fn read_value(&self, options: HashMap<String, OwnedVariant>) -> Vec<u8> {
        let offset = match options.get("offset").map(|v| &**v) {
            Some(Variant::U16(o)) => usize::from(*o),
            _ => 0,
        };
        self.value.get(offset..).unwrap_or_default().to_vec()
    }

    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        self.uuid.clone()
    }

    #[zbus(property, name = "Service")]
    fn service(&self) -> OwnedObjectPath {
        path(SERVICE)
    }

    #[zbus(property, name = "Flags")]
    fn flags(&self) -> Vec<String> {
        vec!["read".into()]
    }
}

/// The legacy advertisement: LE 1M, seen by every phone.
struct LegacyAdv {
    service: String,
    name: String,
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl LegacyAdv {
    #[zbus(name = "Release")]
    fn release(&self) {}

    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        "peripheral".into()
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        vec![self.service.clone()]
    }

    #[zbus(property, name = "LocalName")]
    fn local_name(&self) -> String {
        self.name.clone()
    }
}

/// The long-range advertisement: extended, on LE Coded PHY.
struct CodedAdv {
    service: String,
    name: String,
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl CodedAdv {
    #[zbus(name = "Release")]
    fn release(&self) {}

    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        "peripheral".into()
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        vec![self.service.clone()]
    }

    #[zbus(property, name = "LocalName")]
    fn local_name(&self) -> String {
        self.name.clone()
    }

    #[zbus(property, name = "SecondaryChannel")]
    fn secondary_channel(&self) -> String {
        "Coded".into()
    }
}

/// A running BlueZ peripheral. Dropping it unregisters the application and
/// advertisements (BlueZ also drops them when the D-Bus connection closes).
pub struct Peripheral {
    writers: Writers,
    task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Peripheral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peripheral").finish_non_exhaustive()
    }
}

/// How often to look for an adapter, and to check that the one in use is still there.
const RETRY: std::time::Duration = std::time::Duration::from_secs(10);
const POWERED_OFF: &str = "adapter is powered off";

fn powered_off(e: &zbus::Error) -> bool {
    matches!(e, zbus::Error::Failure(m) if m == POWERED_OFF)
}

fn state_of(e: &zbus::Error) -> AdapterState {
    let text = e.to_string();
    if text.contains("AccessDenied") || text.contains("NotPermitted") {
        AdapterState::Unauthorized
    } else if ["UnknownObject", "ServiceUnknown", "failed to connect"]
        .iter()
        .any(|missing| text.contains(missing))
    {
        // No adapter, no BlueZ, or no system D-Bus at all.
        AdapterState::Unsupported
    } else {
        AdapterState::Unknown
    }
}

async fn get<T>(conn: &Connection, obj: &str, iface: &str, prop: &str) -> zbus::Result<T>
where
    T: TryFrom<OwnedVariant>,
    T::Error: Into<zbus::Error>,
{
    let reply = conn
        .call_method(
            Some("org.bluez"),
            obj,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(iface, prop),
        )
        .await?;
    let v: OwnedVariant = reply.body().deserialize()?;
    T::try_from(v).map_err(Into::into)
}

async fn bring_up(
    cfg: &PeripheralConfig,
    events: &UnboundedSender<BleEvent>,
    writers: &Writers,
) -> zbus::Result<(Connection, String, bool)> {
    let conn = Connection::system().await?;
    let adapter = format!("/org/bluez/{}", cfg.adapter.as_deref().unwrap_or("hci0"));
    let powered: bool = get(&conn, &adapter, "org.bluez.Adapter1", "Powered").await?;
    if !powered {
        let _ = events.send(BleEvent::State(AdapterState::PoweredOff));
        return Err(zbus::Error::Failure(POWERED_OFF.into()));
    }
    let _ = events.send(BleEvent::State(AdapterState::PoweredOn));
    let secondary: Vec<String> = get(
        &conn,
        &adapter,
        "org.bluez.LEAdvertisingManager1",
        "SupportedSecondaryChannels",
    )
    .await
    .unwrap_or_default();
    let coded = cfg.coded && secondary.iter().any(|c| c == "Coded");

    let srv = conn.object_server();
    srv.at(APP, ObjectManager).await?;
    srv.at(
        SERVICE,
        Service {
            uuid: cfg.service.clone(),
        },
    )
    .await?;
    srv.at(
        RX,
        Rx {
            uuid: cfg.rx.clone(),
            events: events.clone(),
        },
    )
    .await?;
    srv.at(
        TX,
        Tx {
            uuid: cfg.tx.clone(),
            events: events.clone(),
            writers: writers.clone(),
        },
    )
    .await?;
    srv.at(
        INFO,
        Info {
            uuid: cfg.info.clone(),
            value: cfg.info_value.clone(),
        },
    )
    .await?;
    srv.at(
        ADV_LEGACY,
        LegacyAdv {
            service: cfg.service.clone(),
            name: cfg.local_name.clone(),
        },
    )
    .await?;
    if coded {
        srv.at(
            ADV_CODED,
            CodedAdv {
                service: cfg.service.clone(),
                name: cfg.local_name.clone(),
            },
        )
        .await?;
    }

    let no_opts: HashMap<String, Variant<'_>> = HashMap::new();
    conn.call_method(
        Some("org.bluez"),
        adapter.as_str(),
        Some("org.bluez.GattManager1"),
        "RegisterApplication",
        &(ObjectPath::try_from(APP)?, &no_opts),
    )
    .await?;
    let mut ads = vec![ADV_LEGACY];
    if coded {
        ads.push(ADV_CODED);
    }
    for ad in ads {
        conn.call_method(
            Some("org.bluez"),
            adapter.as_str(),
            Some("org.bluez.LEAdvertisingManager1"),
            "RegisterAdvertisement",
            &(ObjectPath::try_from(ad)?, &no_opts),
        )
        .await?;
    }
    Ok((conn, adapter, coded))
}

impl Peripheral {
    /// Connect to BlueZ and start advertising, in the background. Must be called inside
    /// a tokio runtime. Progress and failures arrive as [`BleEvent`]s. An adapter that is
    /// missing, powered off or unplugged is looked for every ten seconds.
    ///
    /// # Errors
    /// Never today; kept for parity with other backends.
    pub fn start(cfg: PeripheralConfig, events: UnboundedSender<BleEvent>) -> Result<Self, String> {
        let writers: Writers = Arc::default();
        let w = writers.clone();
        let task = tokio::spawn(async move {
            loop {
                match bring_up(&cfg, &events, &w).await {
                    Ok((conn, adapter, coded)) => {
                        let _ = events.send(BleEvent::Advertising(Ok(Advertising { coded })));
                        // Hold the connection: BlueZ drops our objects when it closes.
                        while let Ok(true) =
                            get::<bool>(&conn, &adapter, "org.bluez.Adapter1", "Powered").await
                        {
                            tokio::time::sleep(RETRY).await;
                        }
                        // Unplugged or powered off: every central is gone.
                        lock(&w).clear();
                        let _ = events.send(BleEvent::State(AdapterState::Resetting));
                    }
                    Err(e) => {
                        let state = state_of(&e);
                        // A powered-off adapter has been reported by `bring_up`.
                        if state != AdapterState::Unknown {
                            let _ = events.send(BleEvent::State(state));
                        } else if !powered_off(&e) {
                            let _ = events.send(BleEvent::Advertising(Err(e.to_string())));
                        }
                        if state == AdapterState::Unauthorized {
                            return;
                        }
                        tokio::time::sleep(RETRY).await;
                    }
                }
            }
        });
        Ok(Self { writers, task })
    }

    /// Queue one fragment for a central (a BlueZ device path), as a TX notification.
    pub fn notify(&self, central: &str, fragment: Vec<u8>) {
        if let Some(tx) = lock(&self.writers).get(central) {
            let _ = tx.send(fragment);
        }
    }
}

impl Drop for Peripheral {
    fn drop(&mut self) {
        // Dropping the connection makes BlueZ release the application and
        // advertisements; closing the queues ends the notify threads.
        self.task.abort();
        lock(&self.writers).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_adapter_is_not_a_failure() {
        let e = |m: &str| zbus::Error::Failure(m.into());
        for (m, state) in [
            (
                "org.freedesktop.DBus.Error.UnknownObject: no hci0",
                AdapterState::Unsupported,
            ),
            (
                "failed to connect to `unix:path=/run/dbus/x`: No such file",
                AdapterState::Unsupported,
            ),
            ("org.bluez.Error.NotPermitted", AdapterState::Unauthorized),
            (POWERED_OFF, AdapterState::Unknown),
        ] {
            assert_eq!(state_of(&e(m)), state, "{m}");
        }
        assert!(powered_off(&e(POWERED_OFF)));
    }

    fn opts(pairs: Vec<(&str, Variant<'static>)>) -> HashMap<String, OwnedVariant> {
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), OwnedVariant::try_from(v).expect("owned")))
            .collect()
    }

    #[test]
    fn reads_device_and_mtu_options() {
        let dev = ObjectPath::try_from("/org/bluez/hci0/dev_11_22_33_44_55_66").expect("path");
        let o = opts(vec![
            ("device", Variant::from(dev)),
            ("mtu", Variant::U16(247)),
        ]);
        assert_eq!(
            device(&o).as_deref(),
            Some("/org/bluez/hci0/dev_11_22_33_44_55_66")
        );
        assert_eq!(mtu(&o), 247);
        let none = opts(vec![]);
        assert_eq!(device(&none), None);
        assert_eq!(mtu(&none), 23);
    }

    #[test]
    fn maps_bluez_errors_to_states() {
        let denied = zbus::Error::MethodError(
            zbus::names::OwnedErrorName::try_from("org.freedesktop.DBus.Error.AccessDenied")
                .expect("name"),
            None,
            zbus::message::Message::method_call("/", "x")
                .build(&())
                .expect("msg"),
        );
        assert_eq!(state_of(&denied), AdapterState::Unauthorized);
        assert_eq!(
            state_of(&zbus::Error::Failure("x".into())),
            AdapterState::Unknown
        );
    }
}
