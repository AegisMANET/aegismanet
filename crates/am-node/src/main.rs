//! `am-node`: the AegisMANET host daemon for macOS, Linux and Windows.
//!
//! One headless process: the node runtime, the REST API and web management UI, and the
//! SMTP and IMAP adapters. Run it as a user service (launchd, systemd, Task Scheduler);
//! see `packaging/`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use am_host::config::{default_state_dir, NodeConfig};
use am_host::{Node, Registry};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "am-node", version, about = "AegisMANET host daemon")]
struct Cli {
    /// Configuration file (default: am-node.toml in the state folder).
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon (the default).
    Run,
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
}

fn registry() -> Registry {
    let mut r = Registry::with_builtins();
    am_host_iface::register(&mut r);
    am_router::register(&mut r);
    am_transport_kiss::register(&mut r);
    am_audio::register(&mut r);
    r
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .unwrap_or_else(|| default_state_dir().join("am-node.toml"))
}

fn load(path: &std::path::Path) -> Result<NodeConfig, String> {
    if path.exists() {
        NodeConfig::load(path).map_err(|e| e.to_string())
    } else {
        Err(format!(
            "{} does not exist; run `am-node init` first",
            path.display()
        ))
    }
}

/// How long the process waits, once `run` is done, for blocking calls still under way (a
/// radio or `nmcli` that does not answer). `run` has already given them their time.
const LEFTOVERS: std::time::Duration = std::time::Duration::from_millis(500);

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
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
    match cli.cmd.as_ref().unwrap_or(&Cmd::Run) {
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
            println!("name\t{}", a.name);
            println!("address\t{}", a.address);
            match a.password {
                Some(p) => println!("password\t{p}"),
                None => println!("password\t(changed by the admin; not kept)"),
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
        Cmd::Run => daemon(path).await,
    }
}

/// One `peer-info` line. Values start in the same column whatever the label's length.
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
                .map(|c| (d.enabled, c))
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

async fn daemon(path: PathBuf) -> Result<(), String> {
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
        () = stop_signal() => Ok(()),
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
        () = stop_signal() => {}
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
