//! The side that sends echo requests. It talks to exactly one server.

use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Buf;
use gotatun_packet::Packet;
use parking_lot::Mutex;
use tracing::info;

use super::socket::{Message, Receiver, Socket};
use super::window::Window;
use super::wire::{self, Tunnel};

/// How many replies the path lets through per request.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    /// Probe the path and pick one of the others.
    Auto,
    /// Any number.
    Loose,
    /// One.
    Strict,
}

/// Linux forgets an ICMP flow after 30 seconds, other NATs may be quicker.
const LOOSE_KEEPALIVE: Duration = Duration::from_secs(5);

const PROBE_WAIT: Duration = Duration::from_secs(1);
const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const QUICK_PROBES: u32 = 5;

pub struct Client {
    socket: Socket,
    server: Ipv4Addr,
    id: u16,
    start: Instant,
    strict: AtomicBool,
    window: Mutex<Window>,
    probe: Option<Mutex<Probe>>,
}

/// Keeps finding out how many replies to one request make it.
#[derive(Default)]
struct Probe {
    /// Tells the replies to the current probe from late ones. Unset in between.
    nonce: Option<[u8; wire::PROBE_NONCE_LEN]>,
    replies: usize,
    /// When to stop waiting for replies, or to start the next probe.
    due: Duration,
    round: u32,
    /// Consecutive probes that got exactly one reply.
    singles: u32,
}

impl Client {
    pub fn new(server: Ipv4Addr, mode: Mode, max_window: usize) -> Result<Self> {
        Ok(Self {
            socket: Socket::open(wire::ECHO_REPLY, Some(server))?,
            server,
            id: random()?,
            start: Instant::now(),
            // Strict works on every path, so it is also the mode to be in while probing.
            strict: AtomicBool::new(mode != Mode::Loose),
            window: Mutex::new(Window::new(random()?, max_window)),
            probe: (mode == Mode::Auto).then(Mutex::default),
        })
    }

    pub fn server(&self) -> Ipv4Addr {
        self.server
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    fn request(&self, id: u16, seq: u16, kind: u8, payload: Packet) -> Message {
        let arg = if self.strict.load(Relaxed) { wire::FLAG_STRICT } else { 0 };
        Message {
            to: self.server,
            from: Ipv4Addr::UNSPECIFIED,
            icmp_type: wire::ECHO_REQUEST,
            id,
            seq,
            tunnel: Some(Tunnel { kind, arg }),
            payload,
        }
    }

    pub fn send(&self, packets: &mut Vec<Packet>) -> io::Result<()> {
        let now = self.start.elapsed();
        let mut messages = Vec::with_capacity(packets.len());
        {
            let mut window = self.window.lock();
            messages.extend(packets.drain(..).map(|p| self.request(self.id, window.take(now), wire::DATA, p)));
        }
        self.socket.send(&messages)
    }

    /// Sends the empty requests that are due: enough to refill the window in
    /// strict mode, one now and then to keep the NAT entry in loose mode.
    fn poll(&self) -> io::Result<()> {
        let now = self.start.elapsed();
        let messages: Vec<_> = {
            let mut window = self.window.lock();
            let n = if self.strict.load(Relaxed) {
                window.deficit(now)
            } else {
                usize::from(now.saturating_sub(window.last_sent()) >= LOOSE_KEEPALIVE)
            };
            (0..n).map(|_| self.request(self.id, window.take(now), wire::POLL, Packet::default())).collect()
        };
        self.socket.send(&messages)
    }

    /// Blocks for replies and passes on the WireGuard messages in them.
    pub fn receive(&self, rx: &mut Receiver, mut handle: impl FnMut(Packet)) -> io::Result<()> {
        let strict = self.strict.load(Relaxed);
        let mut spent = Vec::new();
        rx.receive(&self.socket, |echo, mut packet| {
            if echo.icmp_type != wire::ECHO_REPLY || echo.src != self.server {
                return;
            }
            let Some((tunnel, body)) = wire::split_tunnel(&packet[echo.body..]) else {
                return;
            };
            if tunnel.kind == wire::PROBE_REPLY {
                self.on_probe_reply(body);
            } else if tunnel.kind == wire::DATA_REPLY && echo.id == self.id {
                if strict {
                    spent.push((echo.seq, tunnel.arg));
                }
                let start = packet.len() - body.len();
                packet.buf_mut().advance(start);
                handle(packet);
            }
        })?;
        if !spent.is_empty() {
            {
                let mut window = self.window.lock();
                for (seq, credits) in spent {
                    window.on_reply(seq, credits);
                }
            }
            self.poll()?;
        }
        Ok(())
    }

    /// Does what is due. Call it several times a second.
    pub fn tick(&self) -> io::Result<()> {
        let now = self.start.elapsed();
        self.window.lock().adapt(now);
        self.poll()?;
        self.tick_probe(now)
    }

    fn on_probe_reply(&self, nonce: &[u8]) {
        let Some(probe) = &self.probe else { return };
        let mut p = probe.lock();
        if p.nonce.is_some_and(|n| n == nonce) {
            p.replies += 1;
            if p.replies == 2 {
                // Several replies are proof, so there is no need to wait.
                p.singles = 0;
                if self.strict.swap(false, Relaxed) {
                    info!("path allows several replies per request: loose mode");
                }
            }
        }
    }

    fn tick_probe(&self, now: Duration) -> io::Result<()> {
        let Some(probe) = &self.probe else { return Ok(()) };
        let mut p = probe.lock();
        if now < p.due {
            return Ok(());
        }
        if p.nonce.take().is_some() {
            // One reply proves nothing, as the others may have been lost, so going
            // back to strict takes two rounds in a row.
            if p.replies == 1 {
                p.singles += 1;
                if p.singles == 2 {
                    if self.strict.swap(true, Relaxed) {
                        info!("path allows one reply per request: strict mode");
                    } else {
                        info!("path no longer allows several replies per request: strict mode");
                    }
                }
            }
            p.round = p.round.saturating_add(1);
            if p.round >= QUICK_PROBES || !self.strict.load(Relaxed) {
                p.due = now + PROBE_INTERVAL;
                return Ok(());
            }
        }

        let mut body = [0; wire::PROBE_BODY_LEN];
        let (nonce, _) = body.split_first_chunk_mut().unwrap();
        getrandom::fill(nonce)?;
        p.nonce = Some(*nonce);
        p.replies = 0;
        p.due = now + PROBE_WAIT;
        drop(p);
        // An ID of its own keeps the probe away from the tunnel's NAT entry.
        let id = self.id ^ random()?.max(1);
        self.socket.send(&[self.request(id, 1, wire::PROBE, Packet::copy_from(&body[..]))])
    }

    pub fn log_stats(&self) {
        let window = self.window.lock();
        info!(
            "server {} strict={} window={} outstanding={}",
            self.server,
            self.strict.load(Relaxed),
            window.size(),
            window.outstanding()
        );
    }
}

fn random() -> io::Result<u16> {
    let mut b = [0; 2];
    getrandom::fill(&mut b)?;
    Ok(u16::from_ne_bytes(b))
}
