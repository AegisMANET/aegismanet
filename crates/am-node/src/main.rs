//! `am-node`: the AegisMANET host daemon for macOS, Linux and Windows.
//!
//! One headless process: the node runtime, the REST API and web management UI, and the
//! SMTP and IMAP adapters. The installers run it as a system service; see `packaging/`.

#![forbid(unsafe_code)]

mod logs;
mod open;
#[cfg(windows)]
mod service;

use std::path::PathBuf;

use am_host::config::{default_state_dir, service_state_dir, NodeConfig};
use am_host::{Node, Registry};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "am-node", version, about = "AegisMANET host daemon")]
struct Cli {
    /// Configuration file. Default: am-node.toml in your own state folder if there is
    /// one, otherwise that of the node installed on this computer.
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon (the default).
    Run {
        /// Run as the system service that the installers set up: use its state folder,
        /// and make a new node there if it has none.
        #[arg(long)]
        service: bool,
    },
    /// Open the node's web page in the browser. For a new node that is the page to set it
    /// up, and the computer asks for an administrator's password.
    Open {
        /// Show the address instead.
        #[arg(long)]
        print: bool,
    },
    /// Let whoever has the code with this hash set the new node up (`open` runs it).
    #[command(hide = true)]
    AllowSetup { hash: String },
    /// Run Bluetooth for the installed node, in the session of the user who is logged in.
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    BluetoothHelper,
    /// Write a starting configuration file for a node with this name. The environment
    /// variable `AM_NODE_TEMPLATE` names a file to start from instead of the built-in
    /// one; the container image sets it.
    Init {
        /// A short name people will recognise, such as "Clinic north" (at most 24
        /// characters). Neighbours see it; an admin can change it later.
        name: String,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Show how the node admin signs in (name, address, password), making the node
    /// admin first if there is none.
    Token,
    /// List driver kinds and other component kinds in this build.
    Components,
    /// Show network interfaces, Wi-Fi and BLE as this build sees them.
    Interfaces,
    /// Show this node's backbone identity: its node key, its addresses, and the
    /// `[[drivers.config.peers]]` block another gateway pastes into its configuration.
    PeerInfo,
    /// Show an invitation: a line of text that lets another node join the mesh through
    /// this one. The node must be running.
    Invite,
    /// Take an invitation from another node. The running node connects to the nodes in
    /// it within a few seconds.
    Join {
        /// The invitation (`aegisjoin1:...`), or the name of a file that holds it.
        invitation: String,
    },
}

fn registry() -> Registry {
    let mut r = Registry::with_builtins();
    am_host_iface::register(&mut r);
    am_router::register(&mut r);
    am_transport_kiss::register(&mut r);
    am_audio::register(&mut r);
    r
}

const CONFIG: &str = "am-node.toml";

fn config_path(cli: &Cli) -> PathBuf {
    if let Some(p) = &cli.config {
        return p.clone();
    }
    let own = default_state_dir().join(CONFIG);
    let service = service_state_dir();
    let installed = service.join(CONFIG);
    match cli.cmd {
        Some(Cmd::Run { service: true }) => installed,
        None if open::from_app_icon() => installed,
        // The page and the code are about the installed node, if there is one.
        Some(Cmd::Open { .. } | Cmd::AllowSetup { .. }) if service.is_dir() => installed,
        Some(Cmd::Init { .. }) => own,
        // Only its folder can be seen without an administrator's rights.
        _ if !own.exists() && service.is_dir() => installed,
        _ => own,
    }
}

fn load(path: &std::path::Path) -> Result<NodeConfig, String> {
    match path.try_exists() {
        Ok(true) => NodeConfig::load(path).map_err(|e| e.to_string()),
        Ok(false) => Err(format!(
            "{} does not exist; run `am-node init` first",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "{}: only an administrator may read the settings of the installed node. {}",
            path.display(),
            open::AS_ADMIN
        )),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Make a new node in the service's empty state folder, named after the computer. Its
/// owner names it when they set it up.
fn first_start(path: &std::path::Path) -> Result<(), String> {
    if path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let dir = path.parent().ok_or("no state folder")?;
    let text =
        NodeConfig::template_named(&am_host::config::default_name()).map_err(|e| e.to_string())?;
    // The mark first: with the configuration alone, the node would count as set up.
    am_host::setup::begin(dir).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// How long the process waits, once `run` is done, for blocking calls still under way (a
/// radio or `nmcli` that does not answer). `run` has already given them their time.
const LEFTOVERS: std::time::Duration = std::time::Duration::from_millis(500);

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    #[cfg(windows)]
    if matches!(cli.cmd, Some(Cmd::Run { service: true })) {
        return service::run();
    }
    logs::init();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("am-node: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(&cli));
    // Dropping the runtime would wait for blocking calls without limit.
    runtime.shutdown_timeout(LEFTOVERS);
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("am-node: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: &Cli) -> Result<(), String> {
    let path = config_path(cli);
    let default = if open::from_app_icon() {
        Cmd::Open { print: false }
    } else {
        Cmd::Run { service: false }
    };
    match cli.cmd.as_ref().unwrap_or(&default) {
        Cmd::Init { name, force } => {
            let text = match std::env::var_os("AM_NODE_TEMPLATE") {
                Some(t) => {
                    let t = PathBuf::from(t);
                    let base = std::fs::read_to_string(&t)
                        .map_err(|e| format!("template {}: {e}", t.display()))?;
                    NodeConfig::name_template(&base, name)
                }
                None => NodeConfig::template_named(name),
            }
            .map_err(|e| e.to_string())?;
            if path.exists() && !force {
                return Err(format!(
                    "{} exists (use --force to overwrite)",
                    path.display()
                ));
            }
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            std::fs::write(&path, text).map_err(|e| e.to_string())?;
            println!("wrote {}", path.display());
            Ok(())
        }
        Cmd::Token => {
            let cfg = load(&path)?;
            let a =
                am_host::vault::ensure_admin_in(&cfg.node.state_dir).map_err(|e| e.to_string())?;
            if a.created {
                println!("made the node admin");
            }
            row("name", a.name);
            row("address", a.address);
            match a.password {
                Some(p) => row("password", p),
                None => row("password", "(changed by the admin; not kept)"),
            }
            Ok(())
        }
        Cmd::Components => {
            let r = registry();
            println!("drivers:");
            for k in r.driver_kinds() {
                println!(
                    "  {:<10} {:<16} {}",
                    k.kind,
                    format!("{:?}", k.interface),
                    k.summary
                );
            }
            for (what, kinds) in r.component_kinds() {
                println!("{what}: {}", kinds.join(", "));
            }
            Ok(())
        }
        Cmd::Interfaces => {
            println!(
                "{}",
                serde_json::to_string_pretty(&am_host_iface::platform_info()).unwrap_or_default()
            );
            Ok(())
        }
        Cmd::PeerInfo => peer_info(&load(&path)?),
        Cmd::Open { print } => {
            let listen =
                load(&path).map_or_else(|_| NodeConfig::default().api.listen, |c| c.api.listen);
            let dir = path.parent().unwrap_or(std::path::Path::new("."));
            let opened = open::open(listen, dir, cli.config.as_deref(), *print).await;
            if let (Err(e), true) = (&opened, open::from_app_icon()) {
                open::alert(e);
            }
            opened
        }
        Cmd::AllowSetup { hash } => {
            let dir = path.parent().unwrap_or(std::path::Path::new("."));
            am_host::setup::allow(dir, hash).map_err(|e| e.to_string())
        }
        #[cfg(target_os = "macos")]
        Cmd::BluetoothHelper => {
            am_host_iface::ble::run_helper().await;
            Ok(())
        }
        Cmd::Run { service } => {
            if *service {
                first_start(&path)?;
            }
            daemon(path, stop_signal).await
        }
        Cmd::Invite => invite(&load(&path)?),
        Cmd::Join { invitation } => join(&load(&path)?, invitation),
    }
}

/// One line of `peer-info` or `token`. Values start in the same column whatever the
/// label's length.
fn row(label: &str, value: impl std::fmt::Display) {
    println!("{label:<11}  {value}");
}

fn peer_info(cfg: &NodeConfig) -> Result<(), String> {
    use am_host_iface::backbone::{local_endpoints, peer_block, ticket_text, BackboneConfig};
    let key = am_host::identity::load(&cfg.node.state_dir)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "no node key in {} yet: run the node once (`am-node run`) to make it",
                cfg.node.state_dir.display()
            )
        })?;
    let key_hex = am_host::util::hex(&key.public());
    let backbone = cfg
        .drivers
        .iter()
        .find(|d| d.kind == "backbone")
        .map(|d| {
            d.config
                .clone()
                .try_into::<BackboneConfig>()
                .map(|c| (registry().runs(d), c))
                .map_err(|e| format!("driver '{}': {e}", d.name))
        })
        .transpose()?;
    row("node key", &key_hex);
    row("node id", am_host::util::hex(&key.node_id()));
    let Some((enabled, bcfg)) = backbone else {
        println!();
        println!(
            "No backbone driver is configured, so other gateways cannot connect to this node."
        );
        println!("Add one (`kind = \"backbone\"`) to the configuration first.");
        return Ok(());
    };
    if !enabled {
        row(
            "warning",
            "the backbone driver is disabled in the configuration",
        );
    }
    let eps = local_endpoints(&bcfg);
    row("port", format_args!("{} (UDP)", bcfg.port));
    for e in &eps {
        row("endpoint", e);
    }
    let ticket = ticket_text(&key.seed(), &eps);
    if let Some(t) = &ticket {
        row("ticket", t);
    }
    row(
        "fingerprint",
        am_host_iface::gwticket::fingerprint(&key.public()),
    );
    println!();
    println!("# On the other gateway, add this under its backbone driver:");
    match &ticket {
        Some(t) => print!("[[drivers.config.peers]]\nticket = \"{t}\"\n"),
        None => print!("{}", peer_block(&key_hex, &eps)),
    }
    println!("# or, if the other gateway can reach this one at a fixed address, just:");
    println!("# [[drivers.config.peers]]");
    println!("# address = \"<this gateway's address>:{}\"", bcfg.port);
    println!();
    println!("# The endpoints come from this machine's interfaces, unchecked; the running");
    println!("# node's Status page has a ticket with only the addresses another gateway");
    println!("# actually reached. Either works: the other gateway also learns this one's");
    println!("# later addresses from the catalog and keeps them in its address book.");
    Ok(())
}

fn invite(cfg: &NodeConfig) -> Result<(), String> {
    let path = cfg
        .node
        .state_dir
        .join(am_host_iface::backbone::INVITATION_FILE);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    if text.is_empty() {
        return Err(
            "no invitation yet: the node must run, with the backbone driver on, and know at \
             least one address"
                .into(),
        );
    }
    println!("{text}");
    Ok(())
}

fn join(cfg: &NodeConfig, given: &str) -> Result<(), String> {
    use am_host_iface::invite::{Invitation, PREFIX};
    let text = if given.trim_start().starts_with(PREFIX) {
        given.to_owned()
    } else {
        std::fs::read_to_string(given).map_err(|e| format!("{given}: {e}"))?
    };
    let i = Invitation::from_text(&text).map_err(|e| format!("not a valid invitation: {e:?}"))?;
    let path = cfg.node.state_dir.join(am_host_iface::backbone::JOIN_FILE);
    std::fs::write(&path, i.to_text()).map_err(|e| format!("{}: {e}", path.display()))?;
    println!(
        "The node connects to the {} node(s) in the invitation, if it runs with the backbone \
         driver on.",
        i.tickets.len()
    );
    Ok(())
}

/// Runs the node until `stop` resolves. A second `stop`, while it is shutting down, skips
/// the wait for connections and drivers.
async fn daemon<S, F>(path: PathBuf, stop: S) -> Result<(), String>
where
    S: Fn() -> F,
    F: std::future::Future<Output = ()>,
{
    let cfg = load(&path)?;
    // Every node has an admin person from the start; `am-node token` shows how they
    // sign in.
    let state = cfg.node.state_dir.clone();
    tokio::task::spawn_blocking(move || am_host::vault::ensure_admin_in(&state))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let api = cfg.api.clone();
    let mail = cfg.mail.clone();
    let node = Node::start(cfg, registry(), Some(path.clone()))
        .await
        .map_err(|e| e.to_string())?;

    let state = am_app_api::AppState::new(
        node.clone(),
        std::sync::Arc::new(am_host_iface::platform_info),
        api.listen,
        api.allow_remote,
    );
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        am_app_api::serve(state)
            .await
            .map_err(|e| format!("api {}: {e}", api.listen))
    });
    if mail.enabled {
        let (n, d) = (node.clone(), mail.domain.clone());
        tasks.spawn(async move {
            am_mail::smtp::serve(n, mail.smtp_listen, d)
                .await
                .map_err(|e| format!("smtp {}: {e}", mail.smtp_listen))
        });
        let (n, d) = (node.clone(), mail.domain.clone());
        tasks.spawn(async move {
            am_mail::imap::serve(n, mail.imap_listen, d)
                .await
                .map_err(|e| format!("imap {}: {e}", mail.imap_listen))
        });
    }
    tasks.spawn(watch_config(node.clone(), path.clone()));
    tracing::info!("management UI: http://{}/", api.listen);
    let result = tokio::select! {
        () = stop() => Ok(()),
        Some(r) = tasks.join_next() => r.map_err(|e| e.to_string()).and_then(|r| r),
    };
    tracing::info!("shutting down");
    node.shutdown();
    // Give open connections and the drivers a moment to finish, then drop them. A second
    // Ctrl+C (or SIGTERM) skips the wait.
    let mut waiting = (true, true);
    let drain = async {
        let connections = async {
            while tasks.join_next().await.is_some() {}
            waiting.0 = false;
        };
        let drivers = async {
            node.drivers_stopped().await;
            waiting.1 = false;
        };
        tokio::join!(connections, drivers);
    };
    tokio::select! {
        () = drain => {}
        () = tokio::time::sleep(std::time::Duration::from_secs(3)) => {
            if waiting.0 {
                tracing::warn!("connections still open after 3 s; closing them");
            }
            if waiting.1 {
                tracing::warn!("drivers still stopping after 3 s; not waiting for them");
            }
        }
        () = stop() => {}
    }
    tasks.shutdown().await;
    result
}

/// Apply edits to the configuration file while running. Polls every two seconds (no
/// file-system notification dependency, and it copes with editors that replace the file
/// on save). A file that does not parse is reported and the running configuration kept.
async fn watch_config(node: Node, path: PathBuf) -> Result<(), String> {
    let mut last = tokio::fs::read(&path).await.ok();
    loop {
        tokio::select! {
            () = node.stopped() => return Ok(()),
            () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
        }
        let Ok(now) = tokio::fs::read(&path).await else {
            continue; // Missing for a moment while an editor saves; keep the last state.
        };
        if last.as_ref() == Some(&now) {
            continue;
        }
        last = Some(now);
        let cfg = match NodeConfig::load(&path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("config file changed but was not applied: {e}");
                continue;
            }
        };
        let r = node.reload_config(cfg);
        if r.is_empty() {
            continue;
        }
        tracing::info!(applied = ?r.applied, "config file reloaded");
        if !r.restart_needed.is_empty() {
            tracing::warn!(changes = ?r.restart_needed, "these config changes need a restart");
        }
        for f in &r.failed {
            tracing::warn!("config change not applied: {f}");
        }
    }
}

/// Resolves on Ctrl+C, or on SIGTERM where there is one (launchd, systemd and
/// `kill` send it).
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
