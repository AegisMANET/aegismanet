//! The node as a Windows service: what the Service Control Manager starts.

use std::ffi::OsString;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::Duration;

use am_host::config::service_state_dir;
use tokio::sync::watch;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// As in `packaging/windows/AppxManifest.xml`.
const NAME: &str = "AegisMANETNode";

static STOP: OnceLock<watch::Sender<bool>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hand the process over to the Service Control Manager. Returns when the service stops.
pub fn run() -> ExitCode {
    match service_dispatcher::start(NAME, ffi_service_main) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("am-node: `run --service` is for the Windows service only: {e}");
            ExitCode::FAILURE
        }
    }
}

fn status(state: ServiceState, failed: bool) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: if failed {
            ServiceExitCode::ServiceSpecific(1)
        } else {
            ServiceExitCode::Win32(0)
        },
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_main(_: Vec<OsString>) {
    let stop = STOP.get_or_init(|| watch::Sender::new(false));
    let handler = |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(s) = STOP.get() {
                s.send_replace(true);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let _ = handle.set_service_status(status(ServiceState::Running, false));
    let result = node(stop);
    if let Err(e) = &result {
        tracing::error!("{e}");
    }
    let _ = handle.set_service_status(status(ServiceState::Stopped, result.is_err()));
}

fn node(stop: &watch::Sender<bool>) -> Result<(), String> {
    let dir = service_state_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let private = keep_private(&dir);
    // A service has no console. The log of this run replaces that of the one before.
    let log = std::fs::File::create(dir.join("am-node.log")).map_err(|e| e.to_string())?;
    crate::logs::init_to(std::sync::Mutex::new(log));
    private?;
    let path = dir.join(crate::CONFIG);
    crate::first_start(&path)?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = runtime.block_on(crate::daemon(path, || {
        let mut asked = stop.subscribe();
        async move {
            let _ = asked.wait_for(|s| *s).await;
        }
    }));
    runtime.shutdown_timeout(crate::LEFTOVERS);
    result
}

/// Keep other users of the computer out of the state folder, which holds the node's key:
/// by default, everyone may read what is in `ProgramData`. The service made the folder,
/// so it may change the rights. The accounts are given by their fixed ids, because their
/// names are translated: SYSTEM, Administrators and Local Service.
fn keep_private(dir: &std::path::Path) -> Result<(), String> {
    let out = std::process::Command::new("icacls.exe")
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-19:(OI)(CI)F",
        ])
        .output()
        .map_err(|e| format!("icacls: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "cannot keep {} private: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}
