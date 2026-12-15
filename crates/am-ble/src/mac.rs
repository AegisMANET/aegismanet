//! CoreBluetooth peripheral.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{define_class, msg_send, AllocAnyThread, DefinedClass, Message};
use objc2_core_bluetooth::{
    CBATTError, CBATTRequest, CBAdvertisementDataLocalNameKey, CBAdvertisementDataServiceUUIDsKey,
    CBAttributePermissions, CBCentral, CBCharacteristic, CBCharacteristicProperties,
    CBManagerState, CBMutableCharacteristic, CBMutableService, CBPeripheralManager,
    CBPeripheralManagerDelegate, CBService, CBUUID,
};
use objc2_foundation::{
    NSArray, NSData, NSDictionary, NSError, NSObject, NSObjectProtocol, NSString,
};
use tokio::sync::mpsc::UnboundedSender;

use crate::{AdapterState, BleEvent, PeripheralConfig};

/// CoreBluetooth objects. Touched only on the peripheral's serial queue (or under the
/// state lock before the queue has run anything), so sending them between threads is
/// sound in practice: no two threads use them at once.
struct OnQueue {
    manager: Retained<CBPeripheralManager>,
    _delegate: Retained<Delegate>,
    tx_char: Option<Retained<CBMutableCharacteristic>>,
    centrals: HashMap<String, Retained<CBCentral>>,
}

// SAFETY: see the type's documentation.
unsafe impl Send for OnQueue {}

#[derive(Default)]
struct State {
    /// Notifications waiting for room in CoreBluetooth's transmit queue.
    out: VecDeque<(String, Vec<u8>)>,
    q: Option<OnQueue>,
}

type Shared = Arc<Mutex<State>>;

fn lock(s: &Shared) -> MutexGuard<'_, State> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Ivars {
    events: UnboundedSender<BleEvent>,
    cfg: PeripheralConfig,
    shared: Shared,
}

fn uuid(s: &str) -> Retained<CBUUID> {
    // SAFETY: a plain constructor; an invalid string raises an Objective-C exception,
    // so callers pass only the fixed UUIDs from the configuration.
    unsafe { CBUUID::UUIDWithString(&NSString::from_str(s)) }
}

fn same(a: &CBUUID, b: &str) -> bool {
    // SAFETY: a getter.
    unsafe { a.UUIDString() }
        .to_string()
        .eq_ignore_ascii_case(b)
}

fn central_id(c: &CBCentral) -> String {
    // SAFETY: getters.
    unsafe { c.identifier().UUIDString() }.to_string()
}

fn error_text(e: Option<&NSError>) -> Option<String> {
    e.map(|e| e.localizedDescription().to_string())
}

/// Send queued notifications until CoreBluetooth's queue is full. Runs on the queue.
fn pump(shared: &Shared) {
    let mut g = lock(shared);
    let State { out, q } = &mut *g;
    let Some(q) = q.as_ref() else { return };
    let Some(ch) = q.tx_char.as_ref() else { return };
    while let Some((c, data)) = out.front() {
        let Some(central) = q.centrals.get(c) else {
            out.pop_front();
            continue;
        };
        let to = NSArray::from_retained_slice(std::slice::from_ref(central));
        // SAFETY: on the manager's queue, with a characteristic it published.
        let sent = unsafe {
            q.manager
                .updateValue_forCharacteristic_onSubscribedCentrals(
                    &NSData::with_bytes(data),
                    ch,
                    Some(&to),
                )
        };
        if !sent {
            // peripheralManagerIsReadyToUpdateSubscribers: calls pump again.
            break;
        }
        out.pop_front();
    }
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Delegate does not implement
    // Drop.
    #[unsafe(super(NSObject))]
    #[name = "AegisManetPeripheralDelegate"]
    #[ivars = Ivars]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl CBPeripheralManagerDelegate for Delegate {
        #[unsafe(method(peripheralManagerDidUpdateState:))]
        fn did_update_state(&self, p: &CBPeripheralManager) {
            let iv = self.ivars();
            // SAFETY: a getter, on the manager's queue.
            let st = unsafe { p.state() };
            let state = match st {
                CBManagerState::PoweredOn => AdapterState::PoweredOn,
                CBManagerState::PoweredOff => AdapterState::PoweredOff,
                CBManagerState::Unauthorized => AdapterState::Unauthorized,
                CBManagerState::Unsupported => AdapterState::Unsupported,
                CBManagerState::Resetting => AdapterState::Resetting,
                _ => AdapterState::Unknown,
            };
            {
                let mut g = lock(&iv.shared);
                g.out.clear();
                if let Some(q) = g.q.as_mut() {
                    q.centrals.clear();
                    q.tx_char = None;
                }
            }
            let _ = iv.events.send(BleEvent::State(state));
            if state != AdapterState::PoweredOn {
                return;
            }
            let cfg = &iv.cfg;
            // SAFETY: plain constructors and setters on new objects, then addService on
            // the manager's queue.
            unsafe {
                let rx = CBMutableCharacteristic::initWithType_properties_value_permissions(
                    CBMutableCharacteristic::alloc(),
                    &uuid(&cfg.rx),
                    CBCharacteristicProperties::WriteWithoutResponse
                        | CBCharacteristicProperties::Write,
                    None,
                    CBAttributePermissions::Writeable,
                );
                let tx = CBMutableCharacteristic::initWithType_properties_value_permissions(
                    CBMutableCharacteristic::alloc(),
                    &uuid(&cfg.tx),
                    CBCharacteristicProperties::Notify,
                    None,
                    CBAttributePermissions::Readable,
                );
                let info = CBMutableCharacteristic::initWithType_properties_value_permissions(
                    CBMutableCharacteristic::alloc(),
                    &uuid(&cfg.info),
                    CBCharacteristicProperties::Read,
                    Some(&NSData::with_bytes(&cfg.info_value)),
                    CBAttributePermissions::Readable,
                );
                let svc = CBMutableService::initWithType_primary(
                    CBMutableService::alloc(),
                    &uuid(&cfg.service),
                    true,
                );
                let chars: Retained<NSArray<CBCharacteristic>> = NSArray::from_retained_slice(&[
                    Retained::into_super(rx),
                    Retained::into_super(tx.clone()),
                    Retained::into_super(info),
                ]);
                svc.setCharacteristics(Some(&chars));
                p.removeAllServices();
                p.addService(&svc);
                if let Some(q) = lock(&iv.shared).q.as_mut() {
                    q.tx_char = Some(tx);
                }
            }
        }

        #[unsafe(method(peripheralManager:didAddService:error:))]
        fn did_add_service(
            &self,
            p: &CBPeripheralManager,
            _service: &CBService,
            error: Option<&NSError>,
        ) {
            let iv = self.ivars();
            if let Some(e) = error_text(error) {
                let _ = iv.events.send(BleEvent::Advertising(Err(format!(
                    "adding the service: {e}"
                ))));
                return;
            }
            let services = NSArray::from_retained_slice(&[uuid(&iv.cfg.service)]);
            let name = NSString::from_str(&iv.cfg.local_name);
            let services_obj: &AnyObject = services.as_ref();
            let name_obj: &AnyObject = name.as_ref();
            // SAFETY: the advertisement keys are CoreBluetooth's own constants; values
            // are an array of CBUUID and a string, as documented.
            unsafe {
                let adv = NSDictionary::from_slices(
                    &[
                        CBAdvertisementDataServiceUUIDsKey,
                        CBAdvertisementDataLocalNameKey,
                    ],
                    &[services_obj, name_obj],
                );
                p.startAdvertising(Some(&adv));
            }
        }

        #[unsafe(method(peripheralManagerDidStartAdvertising:error:))]
        fn did_start_advertising(&self, _p: &CBPeripheralManager, error: Option<&NSError>) {
            let r = error_text(error).map_or(Ok(crate::Advertising { coded: false }), Err);
            let _ = self.ivars().events.send(BleEvent::Advertising(r));
        }

        #[unsafe(method(peripheralManager:central:didSubscribeToCharacteristic:))]
        fn did_subscribe(
            &self,
            _p: &CBPeripheralManager,
            central: &CBCentral,
            ch: &CBCharacteristic,
        ) {
            let iv = self.ivars();
            // SAFETY: getters.
            if !same(unsafe { &ch.UUID() }, &iv.cfg.tx) {
                return;
            }
            let id = central_id(central);
            // SAFETY: a getter.
            let max_update = unsafe { central.maximumUpdateValueLength() };
            if let Some(q) = lock(&iv.shared).q.as_mut() {
                q.centrals.insert(id.clone(), central.retain());
            }
            let _ = iv.events.send(BleEvent::Subscribed {
                central: id,
                max_update,
            });
        }

        #[unsafe(method(peripheralManager:central:didUnsubscribeFromCharacteristic:))]
        fn did_unsubscribe(
            &self,
            _p: &CBPeripheralManager,
            central: &CBCentral,
            ch: &CBCharacteristic,
        ) {
            let iv = self.ivars();
            // SAFETY: getters.
            if !same(unsafe { &ch.UUID() }, &iv.cfg.tx) {
                return;
            }
            let id = central_id(central);
            {
                let mut g = lock(&iv.shared);
                g.out.retain(|(c, _)| *c != id);
                if let Some(q) = g.q.as_mut() {
                    q.centrals.remove(&id);
                }
            }
            let _ = iv.events.send(BleEvent::Unsubscribed { central: id });
        }

        #[unsafe(method(peripheralManager:didReceiveWriteRequests:))]
        fn did_receive_writes(&self, p: &CBPeripheralManager, requests: &NSArray<CBATTRequest>) {
            let iv = self.ivars();
            let mut first: Option<Retained<CBATTRequest>> = None;
            for r in requests.iter() {
                // SAFETY: getters on a request CoreBluetooth handed us.
                let (ch, central, value) = unsafe { (r.characteristic(), r.central(), r.value()) };
                // SAFETY: a getter.
                if same(unsafe { &ch.UUID() }, &iv.cfg.rx) {
                    let data = value.map(|v| v.to_vec()).unwrap_or_default();
                    let _ = iv.events.send(BleEvent::Write {
                        central: central_id(&central),
                        data,
                    });
                }
                if first.is_none() {
                    first = Some(r);
                }
            }
            if let Some(r) = first {
                // SAFETY: answering the first request of the batch, as CoreBluetooth
                // requires for writes with response; ignored for writes without.
                unsafe { p.respondToRequest_withResult(&r, CBATTError::Success) };
            }
        }

        #[unsafe(method(peripheralManagerIsReadyToUpdateSubscribers:))]
        fn ready_to_update(&self, _p: &CBPeripheralManager) {
            pump(&self.ivars().shared);
        }
    }
);

/// A running GATT peripheral. Dropping it stops advertising and removes the service.
pub struct Peripheral {
    queue: DispatchRetained<DispatchQueue>,
    shared: Shared,
}

impl std::fmt::Debug for Peripheral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peripheral").finish_non_exhaustive()
    }
}

impl Peripheral {
    /// Create the peripheral manager. Events, starting with the adapter state, arrive on
    /// `events`; advertising starts by itself once the adapter is powered on.
    ///
    /// # Errors
    /// Never today; kept for parity with other backends.
    pub fn start(cfg: PeripheralConfig, events: UnboundedSender<BleEvent>) -> Result<Self, String> {
        let shared: Shared = Arc::default();
        let queue = DispatchQueue::new("org.aegismanet.ble-peripheral", None);
        // Hold the lock while creating the manager so no callback can run before the
        // objects are stored.
        let mut g = lock(&shared);
        let delegate = Delegate::alloc().set_ivars(Ivars {
            events,
            cfg,
            shared: shared.clone(),
        });
        // SAFETY: NSObject's init on a freshly allocated object.
        let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
        // SAFETY: the delegate outlives the manager (both live in OnQueue), and the
        // queue is a serial queue we own.
        let manager = unsafe {
            CBPeripheralManager::initWithDelegate_queue(
                CBPeripheralManager::alloc(),
                Some(ProtocolObject::from_ref(&*delegate)),
                Some(&queue),
            )
        };
        g.q = Some(OnQueue {
            manager,
            _delegate: delegate,
            tx_char: None,
            centrals: HashMap::new(),
        });
        drop(g);
        Ok(Self { queue, shared })
    }

    /// Queue one fragment for a central, as a TX notification. Fragments to the same
    /// central go out in order; a full transmit queue holds them back, never drops them.
    pub fn notify(&self, central: &str, fragment: Vec<u8>) {
        lock(&self.shared)
            .out
            .push_back((central.to_string(), fragment));
        let s = self.shared.clone();
        self.queue.exec_async(move || pump(&s));
    }
}

impl Drop for Peripheral {
    fn drop(&mut self) {
        let s = self.shared.clone();
        self.queue.exec_async(move || {
            let q = lock(&s).q.take();
            if let Some(q) = q {
                // SAFETY: on the manager's queue.
                unsafe {
                    q.manager.stopAdvertising();
                    q.manager.removeAllServices();
                }
            }
        });
    }
}
