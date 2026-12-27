//! The configuration file, which looks like a WireGuard one. A peer with an
//! Endpoint makes this side the client.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::prelude::{BASE64_STANDARD, Engine as _};

use crate::icmp::client::Mode;
use crate::icmp::window::{DEFAULT_MAX_WINDOW, MAX_MAX_WINDOW, MIN_WINDOW};

/// Seconds. Applies to the client only.
const DEFAULT_KEEPALIVE: u16 = 25;

pub struct Config {
    pub name: String,
    pub private_key: Key,
    pub addresses: Vec<Prefix>,
    pub mtu: u16,
    pub mode: Mode,
    pub max_window: usize,
    pub peers: Vec<Peer>,
}

pub struct Peer {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub allowed_ips: Vec<Prefix>,
    /// Host name or IPv4 address of the server.
    pub endpoint: Option<String>,
    /// Seconds, or 0 for never.
    pub keepalive: u16,
}

#[derive(Clone, PartialEq)]
pub struct Key(pub [u8; 32]);

impl FromStr for Key {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = BASE64_STANDARD.decode(s).ok().and_then(|b| b.try_into().ok());
        bytes.map(Self).context("a key is 32 bytes in base64")
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&BASE64_STANDARD.encode(self.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn is_host(&self) -> bool {
        self.len == if self.addr.is_ipv4() { 32 } else { 128 }
    }

    pub fn contains(&self, a: IpAddr) -> bool {
        match (self.addr, a) {
            (IpAddr::V4(p), IpAddr::V4(a)) => {
                (u32::from(p) ^ u32::from(a)).checked_shr(32 - u32::from(self.len)).unwrap_or(0) == 0
            }
            (IpAddr::V6(p), IpAddr::V6(a)) => {
                (u128::from(p) ^ u128::from(a)).checked_shr(128 - u32::from(self.len)).unwrap_or(0) == 0
            }
            _ => false,
        }
    }

    /// The prefix with all host bits cleared.
    pub fn network(&self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                IpAddr::from((u32::from(a) & mask).to_be_bytes())
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.len)).unwrap_or(0);
                IpAddr::from((u128::from(a) & mask).to_be_bytes())
            }
        };
        Self { addr, len: self.len }
    }
}

impl FromStr for Prefix {
    type Err = anyhow::Error;

    /// An address without a length is a single host.
    fn from_str(s: &str) -> Result<Self> {
        let (addr, len) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
        let addr: IpAddr = addr.parse().with_context(|| format!("invalid address {s:?}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = len.map_or(Ok(max), |l| number(l, 0, max.into()).map(|l| l as u8))?;
        Ok(Self { addr, len })
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A peer section that may still be incomplete.
#[derive(Default)]
struct PartialPeer {
    public_key: Option<Key>,
    preshared_key: Option<Key>,
    allowed_ips: Vec<Prefix>,
    endpoint: Option<String>,
    keepalive: Option<u16>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let mut private_key = None;
        let mut cfg = Self {
            name: "t2i0".into(),
            private_key: Key([0; 32]),
            addresses: vec![],
            mtu: 1400,
            mode: Mode::Auto,
            max_window: DEFAULT_MAX_WINDOW,
            peers: vec![],
        };
        let mut peers: Vec<PartialPeer> = vec![];
        let mut section = String::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            let mut parse = || {
                if line.starts_with('[') {
                    section = line.to_lowercase();
                    match &section[..] {
                        "[interface]" => {}
                        "[peer]" => peers.push(PartialPeer::default()),
                        _ => bail!("unknown section"),
                    }
                    return Ok(());
                }
                let (key, value) = line.split_once('=').context("expected key = value")?;
                let (key, value) = (key.trim().to_lowercase(), value.trim());
                match (&section[..], &key[..]) {
                    ("[interface]", "name") => cfg.name = value.into(),
                    ("[interface]", "privatekey") => private_key = Some(value.parse()?),
                    ("[interface]", "address") => cfg.addresses.extend(prefixes(value)?),
                    ("[interface]", "mtu") => cfg.mtu = number(value, 576, 9000)? as u16,
                    ("[interface]", "mode") => {
                        cfg.mode = match &value.to_lowercase()[..] {
                            "auto" => Mode::Auto,
                            "loose" => Mode::Loose,
                            "strict" => Mode::Strict,
                            _ => bail!("must be auto, loose or strict"),
                        }
                    }
                    ("[interface]", "maxwindow") => {
                        cfg.max_window = number(value, MIN_WINDOW as u32, MAX_MAX_WINDOW as u32)? as usize;
                    }
                    ("[peer]", key) => peers.last_mut().unwrap().set(key, value)?,
                    ("", _) => bail!("setting outside of a section"),
                    _ => bail!("unknown setting"),
                }
                Ok(())
            };
            // Leave the value out, as it may be a key.
            let name = line.split('=').next().unwrap().trim();
            parse().with_context(|| format!("line {}: {name}", i + 1))?;
        }

        cfg.private_key = private_key.context("[Interface] needs a PrivateKey")?;
        ensure!(!cfg.addresses.is_empty(), "[Interface] needs an Address");
        ensure!(!peers.is_empty(), "at least one [Peer] is needed");
        for (i, p) in peers.into_iter().enumerate() {
            let default = if p.endpoint.is_some() { DEFAULT_KEEPALIVE } else { 0 };
            cfg.peers.push(Peer {
                public_key: p.public_key.ok_or_else(|| anyhow!("peer {} needs a PublicKey", i + 1))?,
                preshared_key: p.preshared_key,
                allowed_ips: p.allowed_ips,
                endpoint: p.endpoint,
                keepalive: p.keepalive.unwrap_or(default),
            });
        }
        ensure!(cfg.peers.len() == 1 || cfg.server().is_none(), "a client can have only one peer, the server");
        Ok(cfg)
    }

    /// The host to connect to, or `None` if this side is the server.
    pub fn server(&self) -> Option<&str> {
        self.peers.iter().find_map(|p| p.endpoint.as_deref())
    }
}

impl PartialPeer {
    fn set(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "publickey" => self.public_key = Some(value.parse()?),
            "presharedkey" => self.preshared_key = Some(value.parse()?),
            "allowedips" => self.allowed_ips.extend(prefixes(value)?),
            "endpoint" => self.endpoint = Some(value.into()),
            "persistentkeepalive" => self.keepalive = Some(number(value, 0, 65535)? as u16),
            _ => bail!("unknown setting"),
        }
        Ok(())
    }
}

fn number(s: &str, min: u32, max: u32) -> Result<u32> {
    let n = s.parse().ok().filter(|n| (min..=max).contains(n));
    n.with_context(|| format!("must be a number from {min} to {max}"))
}

fn prefixes(s: &str) -> Result<Vec<Prefix>> {
    s.split(',').map(|p| p.trim().parse()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const KEY_B: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn client() -> String {
        format!(
            "[Interface]\nPrivateKey = {KEY_A}  # comment\nAddress = 10.9.0.2/24, fd09::2/64\nMode = Strict\n\n\
             [Peer]\nPublicKey = {KEY_B}\nEndpoint = 192.0.2.1\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = fd09::1\n"
        )
    }

    #[test]
    fn parses_client() {
        let c = Config::parse(&client()).unwrap();
        assert_eq!((&c.name[..], c.mtu, c.mode, c.addresses.len()), ("t2i0", 1400, Mode::Strict, 2));
        assert_eq!(c.private_key.to_string(), KEY_A);
        assert_eq!(c.server(), Some("192.0.2.1"));
        assert_eq!(c.peers[0].keepalive, 25);
        assert_eq!(c.peers[0].allowed_ips, prefixes("0.0.0.0/0, fd09::1/128").unwrap());
    }

    #[test]
    fn parses_server() {
        let c = Config::parse(&format!(
            "[Interface]\nPrivateKey={KEY_A}\nAddress=10.9.0.1/24\n[Peer]\nPublicKey={KEY_B}\n\
             AllowedIPs=10.9.0.2\n[Peer]\nPublicKey={KEY_A}\nAllowedIPs=10.9.0.3\n"
        ))
        .unwrap();
        assert_eq!((c.server(), c.peers.len(), c.peers[0].keepalive), (None, 2, 0));
    }

    #[test]
    fn rejects_mistakes() {
        let client = client();
        for (name, text) in [
            ("empty", String::new()),
            ("bad key", client.replace(KEY_A, "abc")),
            ("bad mode", client.replace("Strict", "fast")),
            ("bad prefix", client.replace("0.0.0.0/0", "0.0.0.0/33")),
            ("unknown setting", client.replace("Mode", "Moed")),
            ("unknown section", client.clone() + "[Pear]\n"),
            ("no section", "MTU = 1400\n".to_owned() + &client),
            ("no peer", client.split("[Peer]").next().unwrap().into()),
            ("two servers", client.clone() + "[Peer]\nPublicKey=" + KEY_A + "\n"),
        ] {
            assert!(Config::parse(&text).is_err(), "{name}");
        }
        let error = Config::parse(&client.replace(KEY_A, "secret")).err().unwrap();
        assert!(!format!("{error:#}").contains("secret"), "the error shows the key");
    }

    #[test]
    fn prefix() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        for (prefix, inside, outside) in [
            ("10.1.2.3/8", "10.255.0.1", "11.0.0.0"),
            ("10.1.2.3", "10.1.2.3", "10.1.2.4"),
            ("0.0.0.0/0", "255.255.255.255", "::1"),
            ("fd00::/8", "fdff::1", "fe00::1"),
            ("::/0", "ffff::", "1.2.3.4"),
        ] {
            assert!(p(prefix).contains(inside.parse().unwrap()), "{prefix} {inside}");
            assert!(!p(prefix).contains(outside.parse().unwrap()), "{prefix} {outside}");
        }
        assert_eq!(p("10.1.2.3/8").network(), p("10.0.0.0/8"));
        assert_eq!(p("1.2.3.4/0").network(), p("0.0.0.0/0"));
        assert_eq!(p("fd09::2/64").network(), p("fd09::/64"));
    }
}
