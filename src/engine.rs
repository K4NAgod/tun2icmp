//! Moves packets between the TUN device and the ICMP transport.
//!
//! There is one thread per direction, and each takes a batch of packets all the
//! way from one system call to the next. Encryption takes less time than handing
//! packets to other threads and putting them back in order would.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;
use std::time::Duration;

use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use gotatun_noise::errors::WireGuardError;
use gotatun_noise::handshake::parse_handshake_anon;
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{PresharedKey, Tunn, TunnResult};
use gotatun_packet::{Packet, WgKind};
use parking_lot::{Mutex, MutexGuard, RwLock};
use tracing::{debug, warn};

use crate::config::{Config, Prefix};
use crate::icmp::client::Client;
use crate::icmp::server::{Server, Session};
use crate::icmp::socket::{BATCH, Receiver};
use crate::offload::Coalescer;
use crate::tun::{ReadBuf, Tun};

type Job = Box<dyn FnOnce(&Engine) -> io::Result<()> + Send>;

const TICK: Duration = Duration::from_millis(100);
/// Handshakes per second and address before the sender has to prove that it can
/// receive at that address.
const HANDSHAKE_LIMIT: u64 = 100;

pub enum Transport {
    Client(Client),
    Server(Server),
}

pub struct Engine {
    tun: Tun,
    transport: Transport,
    mtu: u16,
    secret: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    peers: Vec<Peer>,
    by_key: HashMap<[u8; 32], usize>,
    /// Finds the peer for the receiver index in a message.
    by_index: RwLock<HashMap<u32, usize>>,
    indices: IndexTable,
    routes: Routes,
    failed: AtomicBool,
}

struct Peer {
    tunn: Mutex<Tunn>,
    /// Where the peer was last heard from. Only the server needs to know.
    session: Mutex<Option<Arc<Session>>>,
}

/// A WireGuard message from the network.
struct Incoming {
    packet: Packet,
    session: Option<Arc<Session>>,
}

impl Engine {
    pub fn new(cfg: &Config, tun: Tun, transport: Transport) -> Self {
        let secret = StaticSecret::from(cfg.private_key.0);
        let public = PublicKey::from(&secret);
        let limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_LIMIT));
        let indices = IndexTable::from_os_rng();
        let peers = cfg.peers.iter().map(|p| Peer {
            tunn: Mutex::new(Tunn::new(
                secret.clone(),
                PublicKey::from(p.public_key.0),
                p.preshared_key.as_ref().map(|k| PresharedKey::copy_from(&k.0)),
                Some(p.keepalive).filter(|&s| s > 0),
                indices.clone(),
                limiter.clone(),
            )),
            session: Mutex::default(),
        });
        Self {
            tun,
            transport,
            mtu: cfg.mtu,
            peers: peers.collect(),
            by_key: cfg.peers.iter().enumerate().map(|(i, p)| (p.public_key.0, i)).collect(),
            by_index: RwLock::default(),
            routes: Routes::new(cfg.peers.iter().map(|p| &p.allowed_ips[..])),
            failed: AtomicBool::new(false),
            indices,
            limiter,
            secret,
            public,
        }
    }

    /// Starts the threads. If one of them fails, the process gets a SIGTERM and
    /// [`Self::failed`] returns true.
    pub fn start(self: &Arc<Self>, stats: Option<Duration>) -> io::Result<()> {
        let spawn = |name: &str, run: Job| {
            let engine = self.clone();
            thread::Builder::new().name(name.into()).spawn(move || {
                let Err(e) = run(&engine) else { return };
                tracing::error!("{} thread failed: {e}", thread::current().name().unwrap());
                engine.failed.store(true, Relaxed);
                // SAFETY: a plain system call. It makes the main thread clean up.
                unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            })
        };
        spawn("upload", Box::new(Self::upload))?;
        // A server has one socket for IPv4 and one for IPv6.
        let sockets = match &self.transport {
            Transport::Client(_) => 1,
            Transport::Server(s) => s.sockets().len(),
        };
        for i in 0..sockets {
            spawn("download", Box::new(move |e| e.download(i)))?;
        }
        spawn("timer", Box::new(move |e| e.timer(stats)))?;
        Ok(())
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Relaxed)
    }

    fn upload(&self) -> io::Result<()> {
        let mut buf = ReadBuf::new();
        let mut packets = Vec::with_capacity(2 * BATCH);
        let mut out = Vec::with_capacity(2 * BATCH);
        loop {
            self.tun.read(&mut buf, &mut packets)?;
            let mut lock: Option<(usize, MutexGuard<Tunn>)> = None;
            let mut last = None;
            for packet in packets.drain(..) {
                let Some((_, to)) = addresses(&packet) else { continue };
                // Most batches are for one address.
                let peer = match last {
                    Some((address, peer)) if address == to => peer,
                    _ => self.routes.find(to),
                };
                last = Some((to, peer));
                let Some(peer) = peer else { continue };
                if lock.as_ref().is_none_or(|(locked, _)| *locked != peer) {
                    if let Some((previous, guard)) = lock.take() {
                        drop(guard);
                        self.send(previous, &mut out);
                    }
                    lock = Some((peer, self.peers[peer].tunn.lock()));
                }
                let tunn = &mut lock.as_mut().unwrap().1;
                if let Some(message) = tunn.handle_outgoing_packet(packet, || self.mtu) {
                    out.push(self.outgoing(peer, message));
                }
            }
            if let Some((peer, guard)) = lock {
                drop(guard);
                self.send(peer, &mut out);
            }
        }
    }

    fn download(&self, socket: usize) -> io::Result<()> {
        let mut rx = Receiver::new();
        let mut coalescer = Coalescer::default();
        let mut incoming = Vec::with_capacity(BATCH);
        let mut packets = Vec::with_capacity(BATCH);
        let mut failures = 0;
        loop {
            let received = match &self.transport {
                Transport::Client(c) => c.receive(&mut rx, |packet| incoming.push(Incoming { packet, session: None })),
                Transport::Server(s) => s.receive(&s.sockets()[socket], &mut rx, |packet, from| {
                    incoming.push(Incoming { packet, session: Some(from.clone()) });
                }),
            };
            match received {
                Ok(()) => failures = 0,
                Err(e) => {
                    // The network may be down for a while. That must not end the
                    // tunnel, but a lasting problem must not keep the CPU busy.
                    debug!("transport: {e}");
                    failures += 1;
                    if failures > 10 {
                        thread::sleep(TICK);
                    }
                }
            }
            self.handle_incoming(&mut incoming, &mut packets);
            if !packets.is_empty() {
                self.tun.write(&mut coalescer, &mut packets);
                packets.clear();
            }
        }
    }

    /// Decrypts messages into `packets` and answers handshakes.
    fn handle_incoming(&self, incoming: &mut Vec<Incoming>, packets: &mut Vec<Packet>) {
        let mut lock: Option<(usize, MutexGuard<Tunn>)> = None;
        let mut last_index = None;
        for Incoming { packet, session } in incoming.drain(..) {
            let from = match (&session, &self.transport) {
                (Some(s), _) => s.addr(),
                (None, Transport::Client(c)) => (c.server(), c.id()).into(),
                (None, Transport::Server(_)) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            };
            let message = match self.limiter.verify_packet(from, packet) {
                Ok(message) => message,
                Err(TunnResult::WriteToNetwork(cookie)) => {
                    self.send_to(session.as_deref(), &mut vec![cookie.into()]);
                    continue;
                }
                Err(_) => continue,
            };

            let by_index = |index: u32| self.by_index.read().get(&index).copied();
            let peer = match &message {
                WgKind::Data(m) => {
                    // Almost all messages of a batch belong to one session.
                    let index = m.header.receiver_idx.get();
                    match last_index {
                        Some((last, peer)) if last == index => Some(peer),
                        _ => by_index(index).inspect(|&peer| last_index = Some((index, peer))),
                    }
                }
                WgKind::HandshakeInit(m) => parse_handshake_anon(&self.secret, &self.public, m)
                    .ok()
                    .and_then(|h| self.by_key.get(&h.peer_static_public).copied()),
                WgKind::HandshakeResp(m) => by_index(m.receiver_idx.get()),
                WgKind::CookieReply(m) => by_index(m.receiver_idx.get()),
            };
            let Some(peer) = peer else { continue };
            if lock.as_ref().is_none_or(|(locked, _)| *locked != peer) {
                drop(lock.take()); // never hold two
                lock = Some((peer, self.peers[peer].tunn.lock()));
            }
            let tunn = &mut lock.as_mut().unwrap().1;

            match tunn.handle_incoming_packet(message) {
                TunnResult::Done => {} // a cookie, which says nothing about the sender
                TunnResult::Err(e) => debug!("message from {from}: {e:?}"),
                TunnResult::WriteToNetwork(reply) => {
                    self.set_session(peer, session);
                    let mut out = vec![self.outgoing(peer, reply)];
                    let queued: Vec<_> = tunn.get_queued_packets(|| self.mtu).collect();
                    out.extend(queued.into_iter().map(|m| self.outgoing(peer, m)));
                    self.send(peer, &mut out);
                }
                TunnResult::WriteToTunnel(mut packet) => {
                    self.set_session(peer, session);
                    if packet.is_empty() {
                        continue; // keepalive
                    }
                    let Some((source, _)) = addresses(&packet) else { continue };
                    if self.routes.find(source) != Some(peer) {
                        debug!("{from} may not send packets from {source}");
                        continue;
                    }
                    packet.truncate(ip_len(&packet));
                    packets.push(packet);
                }
            }
        }
    }

    fn timer(&self, stats: Option<Duration>) -> io::Result<()> {
        let mut ticks = 0u32;
        let stats = stats.map(|s| (s.as_millis() / TICK.as_millis()).max(1) as u32);
        loop {
            let ticked = match &self.transport {
                Transport::Client(c) => c.tick(),
                Transport::Server(_) => Ok(()),
            };
            if let Err(e) = ticked {
                debug!("transport: {e}");
            }
            self.limiter.try_reset_count();
            for (i, peer) in self.peers.iter().enumerate() {
                let mut tunn = peer.tunn.lock();
                let message = match tunn.update_timers() {
                    Ok(message) => message,
                    // The peer did not answer for a long time. A server waits to
                    // hear from it, a client keeps trying.
                    Err(WireGuardError::ConnectionExpired) => match self.transport {
                        Transport::Client(_) => tunn.format_handshake_initiation(true).map(Into::into),
                        Transport::Server(_) => None,
                    },
                    Err(e) => {
                        warn!("peer {i}: {e:?}");
                        None
                    }
                };
                let message = message.map(|m| self.outgoing(i, m));
                drop(tunn);
                if let Some(message) = message {
                    self.send(i, &mut vec![message]);
                }
            }
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(10) {
                self.by_index.write().retain(|&index, _| self.indices.in_use(index));
            }
            if stats.is_some_and(|s| ticks.is_multiple_of(s)) {
                match &self.transport {
                    Transport::Client(c) => c.log_stats(),
                    Transport::Server(s) => s.log_stats(),
                }
            }
            thread::sleep(TICK);
        }
    }

    /// Prepares a message for sending. Handshakes introduce the index the peer will
    /// use from then on. Call it before the peer is unlocked.
    fn outgoing(&self, peer: usize, message: WgKind) -> Packet {
        let index = match &message {
            WgKind::HandshakeInit(m) => Some(m.sender_idx.get()),
            WgKind::HandshakeResp(m) => Some(m.sender_idx.get()),
            _ => None,
        };
        if let Some(index) = index {
            self.by_index.write().insert(index, peer);
        }
        message.into()
    }

    fn set_session(&self, peer: usize, session: Option<Arc<Session>>) {
        let Some(new) = session else { return };
        let mut current = self.peers[peer].session.lock();
        if current.as_ref().is_none_or(|c| !Arc::ptr_eq(c, &new)) {
            *current = Some(new);
        }
    }

    fn send(&self, peer: usize, messages: &mut Vec<Packet>) {
        let session = self.peers[peer].session.lock().clone();
        self.send_to(session.as_deref(), messages);
    }

    /// Sends to the server, or to a client if it has been heard from.
    fn send_to(&self, session: Option<&Session>, messages: &mut Vec<Packet>) {
        let sent = match (&self.transport, session) {
            _ if messages.is_empty() => Ok(()),
            (Transport::Client(c), _) => c.send(messages),
            (Transport::Server(s), Some(session)) => s.send(session, messages),
            (Transport::Server(_), None) => Ok(()),
        };
        messages.clear();
        if let Err(e) = sent {
            debug!("send: {e}"); // lost, like any packet may be
        }
    }
}

/// Source and destination of an IP packet, if it is complete.
fn addresses(p: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 && (20..=p.len()).contains(&ip_len(p)) => {
            let a = |at: usize| IpAddr::from(<[u8; 4]>::try_from(&p[at..at + 4]).unwrap());
            Some((a(12), a(16)))
        }
        6 if p.len() >= 40 && ip_len(p) <= p.len() => {
            let a = |at: usize| IpAddr::from(<[u8; 16]>::try_from(&p[at..at + 16]).unwrap());
            Some((a(8), a(24)))
        }
        _ => None,
    }
}

/// Length of an IP packet according to its header.
fn ip_len(p: &[u8]) -> usize {
    let field = |at: usize| usize::from(u16::from_be_bytes([p[at], p[at + 1]]));
    if p[0] >> 4 == 4 { field(2) } else { 40 + field(4) }
}

/// Finds the peer an address belongs to: the most specific prefix wins.
struct Routes {
    hosts: HashMap<IpAddr, usize>,
    /// Longest prefix first.
    networks: Vec<(Prefix, usize)>,
}

impl Routes {
    fn new<'a>(peers: impl Iterator<Item = &'a [Prefix]>) -> Self {
        let mut r = Self { hosts: HashMap::new(), networks: Vec::new() };
        for (peer, prefixes) in peers.enumerate() {
            for p in prefixes {
                if p.is_host() {
                    r.hosts.insert(p.addr, peer);
                } else {
                    r.networks.push((*p, peer));
                }
            }
        }
        r.networks.sort_by_key(|(p, _)| std::cmp::Reverse(p.len));
        r
    }

    fn find(&self, a: IpAddr) -> Option<usize> {
        let network = || self.networks.iter().find(|(p, _)| p.contains(a)).map(|(_, peer)| *peer);
        self.hosts.get(&a).copied().or_else(network)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn most_specific_route_wins() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let peers = [vec![p("0.0.0.0/0"), p("fd00::/8")], vec![p("10.0.0.0/8"), p("10.1.2.3")], vec![p("10.1.0.0/16")]];
        let r = Routes::new(peers.iter().map(|p| &p[..]));
        for (addr, peer) in [
            ("8.8.8.8", Some(0)),
            ("10.9.9.9", Some(1)),
            ("10.1.9.9", Some(2)),
            ("10.1.2.3", Some(1)),
            ("fd12::1", Some(0)),
            ("2001::1", None),
        ] {
            assert_eq!(r.find(addr.parse().unwrap()), peer, "{addr}");
        }
    }

    #[test]
    fn checks_length() {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        for (len, ok) in [(0, false), (19, false), (20, true), (40, true), (41, false)] {
            p[3] = len;
            assert_eq!(addresses(&p).is_some(), ok, "IPv4 length {len}");
        }
        p[0] = 0x60;
        p[5] = 0;
        assert!(addresses(&p).is_some());
        p[5] = 1;
        assert!(addresses(&p).is_none());
        assert!(addresses(&p[..39]).is_none() && addresses(&[]).is_none());
    }
}
