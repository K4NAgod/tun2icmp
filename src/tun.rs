//! The TUN device.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result, ensure};
use gotatun_packet::Packet;
use libc::{c_short, iovec};
use tracing::{debug, info};

use crate::icmp::socket::BATCH;
use crate::offload::{Coalescer, VNET_LEN, split};

const TUNSETIFF: u32 = 0x4004_54ca;
const TUNSETOFFLOAD: u32 = 0x4004_54d0;
const OFFLOAD_TCP: u32 = 0x01 | 0x02 | 0x04; // checksum, TSO4, TSO6
const OFFLOAD_UDP: u32 = 0x20 | 0x40; // USO4, USO6: Linux 6.2 and later

pub struct Tun {
    file: File,
    mtu: usize,
    udp_offload: bool,
}

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: c_short,
    padding: [u8; 22],
}

impl Tun {
    /// Creates the device. It disappears with the process.
    pub fn create(name: &str, mtu: usize) -> Result<Self> {
        ensure!(!name.is_empty() && name.len() < libc::IFNAMSIZ, "invalid interface name {name:?}");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .context("cannot open /dev/net/tun")?;
        let mut req = IfReq {
            name: [0; _],
            flags: (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as c_short,
            padding: [0; _],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: TUNSETIFF takes a pointer to an ifreq, which IfReq matches.
        if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &raw mut req) } < 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("cannot create the TUN device {name}"));
        }
        let offload = |flags: u32| {
            // SAFETY: TUNSETOFFLOAD takes its argument by value.
            unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD as _, libc::c_ulong::from(flags)) == 0 }
        };
        let udp_offload = offload(OFFLOAD_TCP | OFFLOAD_UDP);
        ensure!(udp_offload || offload(OFFLOAD_TCP), "TUN offloads: {}", io::Error::last_os_error());
        if !udp_offload {
            info!("this kernel has no UDP offload for TUN devices");
        }
        Ok(Self { file, mtu, udp_offload })
    }

    /// Appends at least one packet to `packets`, waiting if necessary, and more
    /// if they are there already.
    pub fn read(&self, buf: &mut ReadBuf, packets: &mut Vec<Packet>) -> io::Result<()> {
        loop {
            match (&self.file).read(&mut buf.0) {
                Ok(n) if n > VNET_LEN => {
                    let (vnet, packet) = buf.0[..n].split_first_chunk_mut().unwrap();
                    if let Err(e) = split(vnet, packet, self.mtu, packets) {
                        debug!("dropped a packet from the TUN device: {e}");
                    }
                    if packets.len() >= BATCH {
                        return Ok(());
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !packets.is_empty() {
                        return Ok(());
                    }
                    let mut p = libc::pollfd { fd: self.file.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    // SAFETY: the pointer is to one live pollfd.
                    unsafe { libc::poll(&raw mut p, 1, -1) };
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Writes the packets, merged where possible. Each must be exactly one valid
    /// IP packet.
    pub fn write(&self, coalescer: &mut Coalescer, packets: &mut [Packet]) {
        coalescer.plan(packets, self.udp_offload);
        coalescer.write(packets, |pieces| {
            let mut iov = [iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; BATCH + 1];
            let mut n = 0;
            for (iov, piece) in iov.iter_mut().zip(pieces) {
                *iov = iovec { iov_base: piece.as_ptr().cast_mut().cast(), iov_len: piece.len() };
                n += 1;
            }
            // SAFETY: the first n elements describe slices that are still borrowed.
            if unsafe { libc::writev(self.file.as_raw_fd(), iov.as_ptr(), n) } < 0 {
                debug!("dropped a packet to the TUN device: {}", io::Error::last_os_error());
            }
        });
    }
}

/// Room for the largest packet the kernel hands over.
pub struct ReadBuf(Box<[u8]>);

impl ReadBuf {
    pub fn new() -> Self {
        Self(vec![0; VNET_LEN + 65535].into())
    }
}
