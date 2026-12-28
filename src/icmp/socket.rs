//! A raw ICMP socket that sends and receives in batches.

use std::cell::RefCell;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use anyhow::{Context, Result};
use gotatun_packet::{Packet, PacketBufPool};
use libc::{c_int, c_void, iovec, mmsghdr, sockaddr_in, sockaddr_in6};

use super::wire::{self, Echo, HEADER_LEN, Tunnel};

/// Messages per system call.
pub const BATCH: usize = 128;
/// Fits any tunnel packet up to the largest MTU the configuration allows.
pub const BUF_SIZE: usize = 9216;
const SOCKET_BUFFER: c_int = 4 << 20;

pub type Pool = PacketBufPool<BUF_SIZE>;

pub struct Socket {
    fd: OwnedFd,
    v6: bool,
    connected: bool,
}

/// An echo message to send.
pub struct Message {
    /// Destination, which a connected socket ignores, and the source address to use,
    /// which the kernel picks if it is unspecified.
    pub to: IpAddr,
    pub from: IpAddr,
    /// Whether it is a request and not a reply.
    pub request: bool,
    pub id: u16,
    pub seq: u16,
    /// `None` sends an ordinary ping message.
    pub tunnel: Option<Tunnel>,
    pub payload: Packet,
}

impl Socket {
    /// Opens a socket for either IPv4 or IPv6 that receives only echo requests or
    /// only replies. With a `peer` over IPv4 it is connected, which saves the kernel
    /// some work but fixes the source address. IPv6 addresses change too often.
    pub fn open(v6: bool, requests: bool, peer: Option<IpAddr>) -> Result<Self> {
        // SAFETY: plain system calls. The descriptor is owned right away, and all
        // pointers are to live locals of the size that is passed along.
        unsafe {
            let (family, protocol) =
                if v6 { (libc::AF_INET6, libc::IPPROTO_ICMPV6) } else { (libc::AF_INET, libc::IPPROTO_ICMP) };
            let fd = libc::socket(family, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol);
            if fd < 0 {
                return Err(io::Error::last_os_error())
                    .context("cannot open a raw ICMP socket, which needs root or CAP_NET_RAW");
            }
            let fd = OwnedFd::from_raw_fd(fd);
            // Set bits are message types to block.
            const ICMP_FILTER: c_int = 1;
            let accept = usize::from(wire::echo_type(v6, requests));
            let mut blocked = [u32::MAX; 8];
            blocked[accept / 32] &= !(1 << (accept % 32));
            if v6 {
                setsockopt(&fd, libc::IPPROTO_ICMPV6, ICMP_FILTER, &blocked).context("set ICMP filter")?;
                let on: c_int = 1;
                setsockopt(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &on).context("IPV6_RECVPKTINFO")?;
            } else {
                setsockopt(&fd, libc::SOL_RAW, ICMP_FILTER, &blocked[0]).context("set ICMP filter")?;
            }
            // The FORCE variants ignore rmem_max but need CAP_NET_ADMIN, which
            // creating the TUN device needs as well. Smaller buffers still work.
            let _ = setsockopt(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &SOCKET_BUFFER);
            let _ = setsockopt(&fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &SOCKET_BUFFER);
            if let Some(peer) = peer.filter(IpAddr::is_ipv4) {
                let (addr, len) = Address::new(peer);
                if libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), len) < 0 {
                    return Err(io::Error::last_os_error()).context("no route to the server");
                }
            }
            Ok(Self { fd, v6, connected: peer.is_some_and(|p| p.is_ipv4()) })
        }
    }

    pub fn is_v6(&self) -> bool {
        self.v6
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
                let len = wire::put_header(&mut icmp[i], self.v6, m.request, m.id, m.seq, m.tunnel, &m.payload);
                iovs[i][0] = iovec { iov_base: icmp[i].as_mut_ptr().cast(), iov_len: len };
                iovs[i][1] = iovec { iov_base: m.payload.as_ptr().cast_mut().cast(), iov_len: m.payload.len() };
                let h = &mut hdrs[i].msg_hdr;
                h.msg_iov = iovs[i].as_mut_ptr();
                h.msg_iovlen = 2;
                (h.msg_name, h.msg_namelen) = (ptr::null_mut(), 0);
                if !self.connected {
                    (addrs[i], h.msg_namelen) = Address::new(m.to);
                    h.msg_name = (&raw mut addrs[i]).cast();
                }
                (h.msg_control, h.msg_controllen) = (ptr::null_mut(), 0);
                if !m.from.is_unspecified() {
                    let len;
                    (controls[i], len) = PktInfo::new(m.from);
                    h.msg_control = (&raw mut controls[i]).cast();
                    h.msg_controllen = len as _;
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
    addrs: [Address; BATCH],
    controls: [PktInfo; BATCH],
}

thread_local! {
    // SAFETY: an all-zero value is valid for each of these C structs.
    static SCRATCH: RefCell<Box<Scratch>> = RefCell::new(unsafe { Box::new_zeroed().assume_init() });
}

/// A socket address of either family.
#[repr(C)]
#[derive(Clone, Copy)]
union Address {
    v4: sockaddr_in,
    v6: sockaddr_in6,
}

impl Address {
    /// Returns the address and its length.
    fn new(a: IpAddr) -> (Self, u32) {
        // SAFETY: an all-zero value is valid for these C structs.
        let mut s: Self = unsafe { zeroed() };
        match a {
            IpAddr::V4(a) => {
                let mut v4: sockaddr_in = unsafe { zeroed() };
                v4.sin_family = libc::AF_INET as _;
                v4.sin_addr.s_addr = u32::from(a).to_be();
                s.v4 = v4;
                (s, size_of::<sockaddr_in>() as u32)
            }
            IpAddr::V6(a) => {
                let mut v6: sockaddr_in6 = unsafe { zeroed() };
                v6.sin6_family = libc::AF_INET6 as _;
                v6.sin6_addr.s6_addr = a.octets();
                s.v6 = v6;
                (s, size_of::<sockaddr_in6>() as u32)
            }
        }
    }
}

/// The local address of a message, as a control message.
#[repr(C)]
#[derive(Clone, Copy)]
struct PktInfo {
    header: libc::cmsghdr,
    info: PktInfoData,
}

#[repr(C)]
#[derive(Clone, Copy)]
union PktInfoData {
    v4: libc::in_pktinfo,
    v6: libc::in6_pktinfo,
}

impl PktInfo {
    /// Returns the control message that sets the source address, and its length.
    fn new(from: IpAddr) -> (Self, usize) {
        // SAFETY: an all-zero value is valid for these C structs.
        let mut p: Self = unsafe { zeroed() };
        let len = match from {
            IpAddr::V4(a) => {
                p.header.cmsg_level = libc::IPPROTO_IP;
                p.header.cmsg_type = libc::IP_PKTINFO;
                p.info.v4.ipi_spec_dst.s_addr = u32::from(a).to_be();
                size_of::<libc::in_pktinfo>()
            }
            IpAddr::V6(a) => {
                p.header.cmsg_level = libc::IPPROTO_IPV6;
                p.header.cmsg_type = libc::IPV6_PKTINFO;
                p.info.v6.ipi6_addr.s6_addr = a.octets();
                size_of::<libc::in6_pktinfo>()
            }
        };
        let len = size_of::<libc::cmsghdr>() + len;
        p.header.cmsg_len = len as _;
        (p, len.next_multiple_of(size_of::<usize>()))
    }

    /// The address a received ICMPv6 message was sent to.
    fn destination(&self) -> Option<Ipv6Addr> {
        let h = &self.header;
        (h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_PKTINFO)
            // SAFETY: the kernel has filled in the variant that belongs to the type.
            .then(|| unsafe { self.info.v6.ipi6_addr.s6_addr }.into())
    }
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
    /// Addresses of ICMPv6 messages. IPv4 packets come with their header.
    addrs: Box<[Address; BATCH]>,
    controls: Box<[PktInfo; BATCH]>,
}

impl Receiver {
    pub fn new() -> Self {
        // One batch being read, one being processed.
        let pool = Pool::new(2 * BATCH);
        let bufs = (0..BATCH).map(|_| pool.get()).collect();
        // SAFETY: an all-zero value is valid for each of these C structs.
        unsafe {
            Self {
                pool,
                bufs,
                hdrs: Box::new_zeroed().assume_init(),
                iovs: Box::new_zeroed().assume_init(),
                addrs: Box::new_zeroed().assume_init(),
                controls: Box::new_zeroed().assume_init(),
            }
        }
    }

    /// Blocks until something arrives and passes on each valid echo message, in
    /// order. For IPv4 the buffer holds the whole IP packet.
    pub fn receive(&mut self, socket: &Socket, mut handle: impl FnMut(Echo, Packet)) -> io::Result<()> {
        for (i, buf) in self.bufs.iter_mut().enumerate() {
            let buf = buf.buf_mut();
            self.iovs[i] = iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            let h = &mut self.hdrs[i].msg_hdr;
            h.msg_iov = &raw mut self.iovs[i];
            h.msg_iovlen = 1;
            if socket.v6 {
                h.msg_name = (&raw mut self.addrs[i]).cast();
                h.msg_namelen = size_of::<Address>() as _;
                h.msg_control = (&raw mut self.controls[i]).cast();
                h.msg_controllen = size_of::<PktInfo>() as _;
                self.controls[i].header.cmsg_type = 0; // not filled in yet
            }
        }
        // SAFETY: each header points to one iovec, which describes one buffer, and to
        // an address and a control message of the given sizes.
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
        for (i, buf) in self.bufs[..n as usize].iter_mut().enumerate() {
            let len = self.hdrs[i].msg_len as usize;
            let echo = if socket.v6 {
                // SAFETY: the kernel has filled in an address of the socket's family.
                let src = unsafe { self.addrs[i].v6.sin6_addr.s6_addr }.into();
                self.controls[i].destination().and_then(|dst| wire::parse_v6(&buf[..len], src, dst))
            } else {
                wire::parse_v4(&buf[..len])
            };
            if let Some(echo) = echo {
                let mut packet = std::mem::replace(buf, self.pool.get());
                packet.truncate(len);
                handle(echo, packet);
            }
        }
        Ok(())
    }
}
