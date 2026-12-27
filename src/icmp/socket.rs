//! A raw ICMP socket that sends and receives in batches.

use std::cell::RefCell;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use anyhow::{Context, Result};
use gotatun_packet::{Packet, PacketBufPool};
use libc::{c_int, c_void, iovec, mmsghdr, sockaddr_in};

use super::wire::{self, Echo, HEADER_LEN, Tunnel};

/// Messages per system call.
pub const BATCH: usize = 128;
/// Fits any tunnel packet up to the largest MTU the configuration allows.
pub const BUF_SIZE: usize = 9216;
const SOCKET_BUFFER: c_int = 4 << 20;

pub type Pool = PacketBufPool<BUF_SIZE>;

pub struct Socket {
    fd: OwnedFd,
    connected: bool,
}

/// An echo message to send.
pub struct Message {
    /// Destination and the source address to use. Ignored by a connected socket.
    pub to: Ipv4Addr,
    pub from: Ipv4Addr,
    pub icmp_type: u8,
    pub id: u16,
    pub seq: u16,
    /// `None` sends an ordinary ping message.
    pub tunnel: Option<Tunnel>,
    pub payload: Packet,
}

impl Socket {
    /// Opens a socket that receives only the given ICMP type, and only from `peer`
    /// if there is one.
    pub fn open(accept: u8, peer: Option<Ipv4Addr>) -> Result<Self> {
        // SAFETY: plain system calls. The descriptor is owned right away, and all
        // pointers are to live locals of the size that is passed along.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::IPPROTO_ICMP);
            if fd < 0 {
                return Err(io::Error::last_os_error())
                    .context("cannot open a raw ICMP socket, which needs root or CAP_NET_RAW");
            }
            let fd = OwnedFd::from_raw_fd(fd);
            const ICMP_FILTER: c_int = 1;
            let blocked: u32 = !(1 << accept);
            setsockopt(&fd, libc::SOL_RAW, ICMP_FILTER, &blocked).context("set ICMP filter")?;
            // The FORCE variants ignore rmem_max but need CAP_NET_ADMIN, which
            // creating the TUN device needs as well. Smaller buffers still work.
            let _ = setsockopt(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &SOCKET_BUFFER);
            let _ = setsockopt(&fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &SOCKET_BUFFER);
            if let Some(peer) = peer {
                let addr = sockaddr(peer);
                let len = size_of::<sockaddr_in>() as u32;
                if libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), len) < 0 {
                    return Err(io::Error::last_os_error()).context("no route to the server");
                }
            }
            Ok(Self { fd, connected: peer.is_some() })
        }
    }

    /// Sends all messages, skipping any the kernel refuses, and returns the first
    /// error.
    pub fn send(&self, messages: &[Message]) -> io::Result<()> {
        let mut result = Ok(());
        for batch in messages.chunks(BATCH) {
            if let Err(e) = self.send_batch(batch) {
                result = result.and(Err(e));
            }
        }
        result
    }

    fn send_batch(&self, messages: &[Message]) -> io::Result<()> {
        SCRATCH.with_borrow_mut(|scratch| {
            let Scratch { hdrs, iovs, icmp, addrs, controls } = &mut **scratch;
            for (i, m) in messages.iter().enumerate() {
                let len = wire::put_header(&mut icmp[i], m.icmp_type, m.id, m.seq, m.tunnel, &m.payload);
                iovs[i][0] = iovec { iov_base: icmp[i].as_mut_ptr().cast(), iov_len: len };
                iovs[i][1] = iovec { iov_base: m.payload.as_ptr().cast_mut().cast(), iov_len: m.payload.len() };
                let h = &mut hdrs[i].msg_hdr;
                h.msg_iov = iovs[i].as_mut_ptr();
                h.msg_iovlen = 2;
                if self.connected {
                    (h.msg_name, h.msg_namelen) = (ptr::null_mut(), 0);
                    (h.msg_control, h.msg_controllen) = (ptr::null_mut(), 0);
                } else {
                    addrs[i] = sockaddr(m.to);
                    h.msg_name = (&raw mut addrs[i]).cast();
                    h.msg_namelen = size_of::<sockaddr_in>() as u32;
                    controls[i] = PktInfo::new(m.from);
                    h.msg_control = (&raw mut controls[i]).cast();
                    h.msg_controllen = size_of::<PktInfo>() as _;
                }
            }

            let mut result = Ok(());
            let mut done = 0;
            while done < messages.len() {
                let hdrs = &mut hdrs[done..messages.len()];
                // The function in musl makes one system call per message, because
                // some fields are narrower than the kernel's. The gaps are always
                // zero here, so the kernel can read the headers as they are.
                // SAFETY: all headers are initialized, and everything they point to
                // outlives the call.
                let n =
                    unsafe { libc::syscall(libc::SYS_sendmmsg, self.fd.as_raw_fd(), hdrs.as_mut_ptr(), hdrs.len(), 0) };
                if n > 0 {
                    done += n as usize;
                    continue;
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    result = result.and(Err(e));
                    done += 1; // an error is about the first message only
                }
            }
            result
        })
    }
}

/// What the kernel needs to send a batch. It is large, so it is only cleared once.
struct Scratch {
    hdrs: [mmsghdr; BATCH],
    iovs: [[iovec; 2]; BATCH],
    icmp: [[u8; HEADER_LEN]; BATCH],
    addrs: [sockaddr_in; BATCH],
    controls: [PktInfo; BATCH],
}

thread_local! {
    // SAFETY: an all-zero value is valid for each of these C structs.
    static SCRATCH: RefCell<Box<Scratch>> = RefCell::new(unsafe { Box::new_zeroed().assume_init() });
}

/// The source address for a reply, as a control message.
#[repr(C)]
#[derive(Clone, Copy)]
struct PktInfo {
    header: libc::cmsghdr,
    info: libc::in_pktinfo,
}

impl Default for PktInfo {
    fn default() -> Self {
        // SAFETY: an all-zero value is valid for this C struct.
        unsafe { zeroed() }
    }
}

impl PktInfo {
    fn new(from: Ipv4Addr) -> Self {
        let mut p = Self::default();
        p.header.cmsg_len = (size_of::<libc::cmsghdr>() + size_of::<libc::in_pktinfo>()) as _;
        p.header.cmsg_level = libc::IPPROTO_IP;
        p.header.cmsg_type = libc::IP_PKTINFO;
        p.info.ipi_spec_dst.s_addr = u32::from(from).to_be();
        p
    }
}

fn sockaddr(a: Ipv4Addr) -> sockaddr_in {
    // SAFETY: an all-zero value is valid for this C struct.
    let mut s: sockaddr_in = unsafe { zeroed() };
    s.sin_family = libc::AF_INET as _;
    s.sin_addr.s_addr = u32::from(a).to_be();
    s
}

fn setsockopt<T>(fd: &OwnedFd, level: c_int, name: c_int, value: &T) -> io::Result<()> {
    // SAFETY: the pointer and length describe `value`.
    let r = unsafe {
        libc::setsockopt(fd.as_raw_fd(), level, name, ptr::from_ref(value).cast::<c_void>(), size_of::<T>() as u32)
    };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Receives batches into pooled buffers. There is one per receiving thread.
pub struct Receiver {
    pool: Pool,
    bufs: Vec<Packet>,
    hdrs: Box<[mmsghdr; BATCH]>,
    iovs: Box<[iovec; BATCH]>,
}

impl Receiver {
    pub fn new() -> Self {
        // One batch being read, one being processed.
        let pool = Pool::new(2 * BATCH);
        let bufs = (0..BATCH).map(|_| pool.get()).collect();
        // SAFETY: an all-zero value is valid for these C structs.
        let (hdrs, iovs) = unsafe { (Box::new_zeroed().assume_init(), Box::new_zeroed().assume_init()) };
        Self { pool, bufs, hdrs, iovs }
    }

    /// Blocks until something arrives and passes on each valid echo message, in
    /// order. The buffer holds the whole IP packet.
    pub fn receive(&mut self, socket: &Socket, mut handle: impl FnMut(Echo, Packet)) -> io::Result<()> {
        for ((h, iov), buf) in self.hdrs.iter_mut().zip(self.iovs.iter_mut()).zip(&mut self.bufs) {
            let buf = buf.buf_mut();
            *iov = iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            h.msg_hdr.msg_iov = iov;
            h.msg_hdr.msg_iovlen = 1;
        }
        // SAFETY: each header points to one iovec, which describes one buffer.
        let n = unsafe {
            libc::recvmmsg(
                socket.fd.as_raw_fd(),
                self.hdrs.as_mut_ptr(),
                BATCH as u32,
                libc::MSG_WAITFORONE as _,
                ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        for (hdr, buf) in self.hdrs[..n as usize].iter().zip(&mut self.bufs) {
            let len = hdr.msg_len as usize;
            if let Some(echo) = wire::parse(&buf[..len]) {
                let mut packet = std::mem::replace(buf, self.pool.get());
                packet.truncate(len);
                handle(echo, packet);
            }
        }
        Ok(())
    }
}
