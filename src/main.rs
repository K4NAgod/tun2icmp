//! A VPN that carries its traffic inside ping packets.

#[cfg(not(target_os = "linux"))]
compile_error!("tun2icmp runs on Linux only for now");

mod config;
mod engine;
mod icmp;
#[cfg(all(target_arch = "x86_64", target_env = "musl"))]
mod memset;
mod netcfg;
mod offload;
mod tun;

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use std::{env, fs, io, mem, process, ptr};

use anyhow::{Context, Result, bail, ensure};
use tracing::{Level, info};

use config::{Config, Key, Prefix};
use engine::{Engine, Transport};
use icmp::client::Client;
use icmp::server::Server;
use icmp::socket::Socket;
use tun::Tun;

/// The one in musl is slow, and every encrypted packet needs an allocation.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "usage:
  tun2icmp genkey                 print a new private key
  tun2icmp pubkey < private.key   print the public key that belongs to it
  tun2icmp run -c FILE [-v] [-stats SECONDS]";

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(|a| &a[..]) {
        Some("genkey") if args.len() == 1 => {
            let mut k = [0; 32];
            getrandom::fill(&mut k)?;
            k[0] &= 248;
            k[31] = k[31] & 127 | 64;
            println!("{}", Key(k));
        }
        Some("pubkey") if args.len() == 1 => {
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            let secret = gotatun_crypto::x25519::StaticSecret::from(line.trim().parse::<Key>()?.0);
            println!("{}", Key(gotatun_crypto::x25519::PublicKey::from(&secret).to_bytes()));
        }
        Some("run") => return run(&args[1..]),
        _ => {
            eprintln!("{USAGE}");
            process::exit(2);
        }
    }
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    let (mut file, mut level, mut stats) = (None, Level::INFO, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match &arg[..] {
            "-c" => file = Some(args.next().context("-c needs a file")?),
            "-v" => level = Level::DEBUG,
            "-stats" => {
                let seconds = args.next().and_then(|s| s.trim_end_matches('s').parse().ok()).filter(|&s| s > 0);
                stats = Some(Duration::from_secs(seconds.context("-stats needs a number of seconds")?));
            }
            _ => bail!("unknown argument {arg}\n{USAGE}"),
        }
    }
    let file = file.context(USAGE)?;
    let cfg = fs::read_to_string(file).map_err(Into::into).and_then(|text| Config::parse(&text));
    let cfg = cfg.with_context(|| file.clone())?;
    tracing_subscriber::fmt().with_max_level(level).with_target(false).with_writer(io::stderr).init();

    // Before any thread exists, so that all of them leave the signals to this one.
    let signals = block_signals()?;

    let server = cfg.server().map(resolve).transpose()?;
    let _undo_ping;
    let transport = if let Some(server) = server {
        Transport::Client(Client::new(server, cfg.mode, cfg.max_window)?)
    } else {
        let v6 = netcfg::kernel_ping_setting(true).exists();
        if !v6 {
            info!("IPv6 is disabled or the kernel is too old for it, using IPv4 only");
        }
        let s = Server::new(v6)?;
        let silence = |socket: &Socket| netcfg::silence_kernel_ping(socket.is_v6());
        _undo_ping = s.sockets().iter().map(silence).collect::<Result<Vec<_>>>()?;
        Transport::Server(s)
    };
    let tun = Tun::create(&cfg.name, cfg.mtu.into())?;
    netcfg::configure_interface(&cfg.name, cfg.mtu, &cfg.addresses)?;
    let allowed: Vec<Prefix> = cfg.peers.iter().flat_map(|p| p.allowed_ips.iter().copied()).collect();
    let _undo_route = server.map(|s| netcfg::pin_route(s, &allowed)).transpose()?;
    netcfg::add_routes(&cfg.name, &allowed, &cfg.addresses)?;
    let engine = Arc::new(Engine::new(&cfg, tun, transport));
    engine.start(stats)?;
    match server {
        Some(server) => info!("{} is up, server {server}", cfg.name),
        None => info!("{} is up, answering pings", cfg.name),
    }

    // SAFETY: the set is initialized, and the information about the signal is optional.
    while unsafe { libc::sigwaitinfo(&raw const signals, ptr::null_mut()) } < 0 {}
    ensure!(!engine.failed(), "stopped because of an error");
    Ok(())
}

fn block_signals() -> io::Result<libc::sigset_t> {
    // SAFETY: an all-zero sigset_t is valid storage, which sigemptyset initializes.
    unsafe {
        let mut set: libc::sigset_t = mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGINT);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        match libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, ptr::null_mut()) {
            0 => Ok(set),
            e => Err(io::Error::from_raw_os_error(e)),
        }
    }
}

/// Returns the address of a host. One with both kinds is contacted over IPv4,
/// unless the configuration gives its IPv6 address.
fn resolve(host: &str) -> Result<IpAddr> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addresses = (host, 0).to_socket_addrs().with_context(|| format!("cannot resolve {host}"))?;
    addresses.map(|a| a.ip()).min_by_key(IpAddr::is_ipv6).with_context(|| format!("{host} has no address"))
}
