//! Sets up addresses, routes and kernel settings for the tunnel.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use crate::config::Prefix;

/// Reverts a change when dropped.
pub struct Undo(Option<Box<dyn FnOnce()>>);

impl Drop for Undo {
    fn drop(&mut self) {
        if let Some(undo) = self.0.take() {
            undo();
        }
    }
}

fn ip(args: &[&str]) -> Result<String> {
    let out = Command::new("ip").args(args).output().context("cannot run ip")?;
    ensure!(out.status.success(), "ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Assigns the addresses and brings the interface up.
pub fn configure_interface(name: &str, mtu: u16, addresses: &[Prefix]) -> Result<()> {
    for a in addresses {
        ip(&["addr", "add", &a.to_string(), "dev", name])?;
    }
    ip(&["link", "set", "dev", name, "mtu", &mtu.to_string(), "up"])?;
    Ok(())
}

/// Sends the prefixes through the interface. The routes disappear with it.
pub fn add_routes(name: &str, prefixes: &[Prefix], addresses: &[Prefix]) -> Result<()> {
    for p in split_defaults(prefixes) {
        // Assigning an address created the route to its network.
        if addresses.iter().any(|a| a.len <= p.len && a.contains(p.addr)) {
            continue;
        }
        ip(&["route", "add", &p.network().to_string(), "dev", name])?;
    }
    Ok(())
}

/// Replaces a default route by two halves, which take precedence over the existing
/// one without replacing it.
fn split_defaults(prefixes: &[Prefix]) -> Vec<Prefix> {
    let halves = |a: &str, b: &str| vec![a.parse().unwrap(), b.parse().unwrap()];
    let split = |p: &Prefix| match (p.len, p.addr.is_ipv4()) {
        (0, true) => halves("0.0.0.0/1", "128.0.0.0/1"),
        (0, false) => halves("::/1", "8000::/1"),
        _ => vec![*p],
    };
    prefixes.iter().flat_map(split).collect()
}

/// Keeps traffic to the server on its present path if one of the prefixes would
/// otherwise pull it into the tunnel that it carries.
pub fn pin_route(server: IpAddr, prefixes: &[Prefix]) -> Result<Undo> {
    if !prefixes.iter().any(|p| p.contains(server)) {
        return Ok(Undo(None));
    }
    let current = ip(&["-o", "route", "get", &server.to_string()])?;
    let mut route = vec![server.to_string()];
    let words: Vec<_> = current.split_whitespace().collect();
    for pair in words.windows(2) {
        if matches!(pair[0], "via" | "dev") {
            route.extend(pair.iter().map(ToString::to_string));
        }
    }
    let change = move |action: &str| {
        let args: Vec<_> = ["route", action].into_iter().chain(route.iter().map(|s| &s[..])).collect();
        ip(&args)
    };
    match change("add") {
        Ok(_) => Ok(Undo(Some(Box::new(move || drop(change("del")))))),
        Err(e) if e.to_string().contains("File exists") => Ok(Undo(None)),
        Err(e) => Err(e),
    }
}

/// The setting that stops the kernel from answering echo requests. For IPv6 it is
/// missing in old kernels, and if IPv6 is disabled.
pub fn kernel_ping_setting(v6: bool) -> &'static Path {
    Path::new(if v6 { "/proc/sys/net/ipv6/icmp/echo_ignore_all" } else { "/proc/sys/net/ipv4/icmp_echo_ignore_all" })
}

/// Stops the kernel from answering echo requests. Its replies would bounce all
/// upstream data back and use up the firewall's one reply.
pub fn silence_kernel_ping(v6: bool) -> Result<Undo> {
    let setting = kernel_ping_setting(v6);
    let old = fs::read(setting).with_context(|| setting.display().to_string())?;
    fs::write(setting, "1\n").context("cannot stop the kernel from answering pings")?;
    Ok(Undo(Some(Box::new(move || drop(fs::write(setting, old))))))
}
