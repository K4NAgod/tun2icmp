//! Segmentation and coalescing for a TUN device with offloads.
//!
//! The kernel hands over TCP and UDP data in packets of up to 64 KB, which
//! [`split`] cuts to size, and takes back what a [`Coalescer`] has put together.
//! One system call then moves dozens of packets.

use std::mem;

use bytes::BytesMut;
use gotatun_packet::Packet;

use crate::icmp::wire::{fold, sum};

/// Length of the `virtio_net_hdr` before each packet.
pub const VNET_LEN: usize = 10;

const NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

const TCP: u8 = 6;
const UDP: u8 = 17;

const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const CWR: u8 = 0x80;

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

/// Sum of the pseudo header for the packet's addresses.
fn pseudo_sum(ip: &[u8], protocol: u8, len: usize) -> u64 {
    let addresses = if ip[0] >> 4 == 4 { &ip[12..20] } else { &ip[8..40] };
    sum(addresses, u64::from(protocol) + len as u64)
}

/// Updates the length fields of an IP header to match a packet of `len` bytes.
fn set_ip_len(p: &mut [u8], ip_len: usize, len: usize) {
    if p[0] >> 4 == 4 {
        put16(p, 2, len as u16);
        put16(p, 10, 0);
        let checksum = !fold(sum(&p[..ip_len], 0));
        put16(p, 10, checksum);
    } else {
        put16(p, 4, (len - ip_len) as u16);
    }
}

/// Offset of the checksum in a transport header.
fn checksum_offset(protocol: u8) -> usize {
    if protocol == TCP { 16 } else { 6 }
}

/// Cuts a packet read from the TUN device into packets that fit the MTU, with
/// complete checksums. They are padded the way WireGuard wants it, so nothing has
/// to be reallocated later.
pub fn split(vnet: &[u8; VNET_LEN], p: &mut [u8], mtu: usize, out: &mut Vec<Packet>) -> Result<(), &'static str> {
    let gso_type = vnet[1] & !GSO_ECN;
    let field = |at: usize| usize::from(u16::from_ne_bytes([vnet[at], vnet[at + 1]]));
    let (gso_size, csum_start, csum_offset) = (field(4), field(6), field(8));
    let padded = |len: usize| len.next_multiple_of(16).min(mtu).max(len);

    if gso_type == GSO_NONE {
        if vnet[0] & NEEDS_CSUM != 0 {
            if csum_start + csum_offset + 2 > p.len() {
                return Err("checksum outside of the packet");
            }
            // The field already holds the sum of the pseudo header.
            let checksum = !fold(sum(&p[csum_start..], 0));
            put16(p, csum_start + csum_offset, if checksum == 0 { 0xffff } else { checksum });
        }
        let mut b = BytesMut::with_capacity(padded(p.len()));
        b.extend_from_slice(p);
        b.resize(padded(p.len()), 0);
        out.push(Packet::from_bytes(b));
        return Ok(());
    }

    let ip_len = csum_start; // the transport header follows the IP header
    let protocol = match (gso_type, p.first().map(|b| b >> 4)) {
        (GSO_TCPV4, Some(4)) | (GSO_TCPV6, Some(6)) => TCP,
        (GSO_UDP_L4, Some(4 | 6)) => UDP,
        _ => return Err("unknown segmentation type"),
    };
    if ip_len < if p[0] >> 4 == 4 { 20 } else { 40 } || p.len() < ip_len + 20 {
        return Err("packet too short to segment");
    }
    // The header length in the virtio header is not reliable for forwarded packets.
    let transport_len = if protocol == TCP { usize::from(p[ip_len + 12] >> 4) * 4 } else { 8 };
    let header_len = ip_len + transport_len;
    if gso_size == 0 || transport_len < 8 || p.len() <= header_len {
        return Err("invalid segmentation header");
    }

    let (header, payload) = p.split_at(header_len);
    let segments = payload.len().div_ceil(gso_size);
    let mut slab = BytesMut::with_capacity(segments * padded(header_len + gso_size));
    for (i, chunk) in payload.chunks(gso_size).enumerate() {
        let len = header_len + chunk.len();
        slab.extend_from_slice(header);
        slab.extend_from_slice(chunk);
        slab.resize(padded(len), 0);
        let mut b = slab.split();
        let s = &mut b[..header_len];
        if s[0] >> 4 == 4 {
            let id = be16(s, 4).wrapping_add(i as u16);
            put16(s, 4, id);
        }
        set_ip_len(s, ip_len, len);
        if protocol == TCP {
            let seq = be32(s, ip_len + 4).wrapping_add((i * gso_size) as u32);
            s[ip_len + 4..ip_len + 8].copy_from_slice(&seq.to_be_bytes());
            if i > 0 {
                s[ip_len + 13] &= !CWR;
            }
            if i + 1 < segments {
                s[ip_len + 13] &= !(FIN | PSH);
            }
        } else {
            put16(s, ip_len + 4, (len - ip_len) as u16);
        }
        let at = ip_len + checksum_offset(protocol);
        put16(s, at, 0);
        let headers = sum(&s[ip_len..], pseudo_sum(s, protocol, len - ip_len));
        let checksum = !fold(sum(chunk, headers));
        put16(s, at, if checksum == 0 { 0xffff } else { checksum });
        out.push(Packet::from_bytes(b));
    }
    Ok(())
}

/// Merges consecutive packets of a flow into larger ones without copying them.
#[derive(Default)]
pub struct Coalescer {
    groups: Vec<Group>,
    /// For each packet, the next one in its group.
    next: Vec<Option<usize>>,
}

/// Packets that are written to the TUN device as one.
struct Group {
    first: usize,
    last: usize,
    count: usize,
    /// Unset if nothing can be added.
    flow: Option<Flow>,
}

#[derive(Clone, Copy)]
struct Flow {
    protocol: u8,
    ip_len: usize,
    header_len: usize,
    /// Payload length of the first packet, and thus of all but the last.
    gso_size: usize,
    /// Payload length of the packet, or of the last one in the group.
    len: usize,
    /// Payload length of the whole group.
    total: usize,
    /// TCP sequence number, or the one the next packet must have.
    seq: u32,
    psh: bool,
}

impl Flow {
    /// Describes a packet, or returns `None` if it has to stay on its own.
    fn of(p: &[u8]) -> Option<Self> {
        let (ip_len, protocol) = match p.first()? {
            // No options and no fragments.
            0x45 if p.len() >= 28 && be16(p, 6) & 0x3fff == 0 => (20, p[9]),
            b if b >> 4 == 6 && p.len() >= 48 => (40, p[6]),
            _ => return None,
        };
        let t = &p[ip_len..];
        let (transport_len, seq, psh) = match protocol {
            TCP if t.len() >= 20 && t[13] & !PSH == ACK => (usize::from(t[12] >> 4) * 4, be32(t, 4), t[13] & PSH != 0),
            UDP if usize::from(be16(t, 4)) == t.len() && be16(t, 6) != 0 => (8, 0, false),
            _ => return None,
        };
        let len = t.len().checked_sub(transport_len).filter(|&len| len > 0 && transport_len >= 8)?;
        Some(Self {
            protocol,
            ip_len,
            header_len: ip_len + transport_len,
            gso_size: len,
            len,
            total: len,
            seq: seq.wrapping_add(if protocol == TCP { len as u32 } else { 0 }),
            psh,
        })
    }

    /// Whether two packets differ only in what segmentation changes.
    fn same_headers(&self, a: &[u8], other: &Self, b: &[u8]) -> bool {
        if (self.protocol, self.header_len, a[0]) != (other.protocol, other.header_len, b[0]) {
            return false;
        }
        let ip = if self.ip_len == 20 {
            // TOS, flags, TTL, protocol and addresses
            a[1] == b[1] && a[6..10] == b[6..10] && a[12..20] == b[12..20]
        } else {
            // traffic class, flow label, next header, hop limit and addresses
            a[..4] == b[..4] && a[6..40] == b[6..40]
        };
        let (a, b) = (&a[self.ip_len..self.header_len], &b[self.ip_len..self.header_len]);
        ip && a[..4] == b[..4]
            && (self.protocol == UDP
                // acknowledgement, window and options
                || a[8..13] == b[8..13] && a[14..16] == b[14..16] && a[20..] == b[20..])
    }

    fn accepts(&self, p: &Self) -> bool {
        self.len == self.gso_size
            && p.len <= self.gso_size
            && !self.psh
            && self.header_len + self.total + p.len <= 65535
            && (self.protocol == UDP || self.seq == p.seq.wrapping_sub(p.len as u32))
    }
}

impl Coalescer {
    /// Decides which packets to merge. Each must be exactly one valid IP packet.
    /// Packets of the same flow stay in order.
    pub fn plan(&mut self, packets: &[Packet], merge_udp: bool) {
        self.groups.clear();
        self.next.clear();
        self.next.resize(packets.len(), None);
        for (i, p) in packets.iter().enumerate() {
            let flow = Flow::of(p).filter(|f| f.protocol == TCP || merge_udp);
            if let Some(f) = flow {
                // Only the latest group of a flow may grow, or packets would overtake.
                let group = self.groups.iter_mut().rev().find_map(|g| {
                    let of_group = g.flow.as_mut()?;
                    of_group.same_headers(&packets[g.first], &f, p).then_some((&mut g.last, &mut g.count, of_group))
                });
                if let Some((last, count, g)) = group
                    && g.accepts(&f)
                {
                    self.next[*last] = Some(i);
                    *last = i;
                    *count += 1;
                    (g.len, g.total, g.seq, g.psh) = (f.len, g.total + f.len, f.seq, f.psh);
                    continue;
                }
            }
            self.groups.push(Group { first: i, last: i, count: 1, flow });
        }
    }

    /// Passes each merged packet to `write` as the pieces that make it up, starting
    /// with the virtio header.
    pub fn write(&mut self, packets: &mut [Packet], mut write: impl FnMut(&mut dyn Iterator<Item = &[u8]>)) {
        for g in &self.groups {
            let mut vnet = [0; VNET_LEN];
            let mut header_len = 0;
            if let Some(f) = g.flow.filter(|_| g.count > 1) {
                header_len = f.header_len;
                merge_headers(&f, &mut packets[g.first], &mut vnet);
            }
            let packets = &*packets;
            let mut at = Some(g.first);
            let mut skip = 0;
            let pieces = std::iter::from_fn(|| {
                let i = at?;
                at = self.next[i];
                Some(&packets[i][mem::replace(&mut skip, header_len)..])
            });
            write(&mut std::iter::once(&vnet[..]).chain(pieces));
        }
    }
}

/// Turns the headers of a group's first packet into those of the whole group.
fn merge_headers(f: &Flow, p: &mut [u8], vnet: &mut [u8; VNET_LEN]) {
    let len = f.header_len + f.total;
    set_ip_len(p, f.ip_len, len);
    let transport = f.ip_len;
    if f.protocol == TCP {
        if f.psh {
            p[transport + 13] |= PSH;
        }
    } else {
        put16(p, transport + 4, (len - transport) as u16);
    }
    // The kernel completes the checksum if it ever has to. The AEAD has already
    // proven that the data is what the peer sent, so there is no need to verify
    // the old ones; WireGuard in the kernel does not either.
    let offset = checksum_offset(f.protocol);
    let partial = fold(pseudo_sum(p, f.protocol, len - transport));
    put16(p, transport + offset, partial);

    vnet[0] = NEEDS_CSUM;
    vnet[1] = match (f.protocol, f.ip_len) {
        (UDP, _) => GSO_UDP_L4,
        (_, 20) => GSO_TCPV4,
        _ => GSO_TCPV6,
    };
    for (at, v) in [(2, f.header_len), (4, f.gso_size), (6, transport), (8, offset)] {
        vnet[at..at + 2].copy_from_slice(&(v as u16).to_ne_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: usize = 1400;

    /// Builds a complete packet with valid checksums.
    fn packet(v6: bool, protocol: u8, port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = if v6 {
            let mut h = vec![0x60, 0, 0, 0, 0, 0, protocol, 64];
            h.extend([0xfd; 16]);
            h.extend([0xfe; 16]);
            h
        } else {
            vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]
        };
        let ip_len = p.len();
        p.extend(port.to_be_bytes());
        p.extend(443u16.to_be_bytes());
        if protocol == TCP {
            p.extend(seq.to_be_bytes());
            p.extend(77u32.to_be_bytes());
            p.extend([0x80, flags, 1, 2, 0, 0, 0, 0]);
            p.extend([1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8]); // timestamps
        } else {
            p.extend([0; 4]);
            put16(&mut p, ip_len + 4, (8 + payload.len()) as u16);
        }
        p.extend(payload);
        let len = p.len();
        set_ip_len(&mut p, ip_len, len);
        let checksum = !fold(sum(&p[ip_len..], pseudo_sum(&p, protocol, len - ip_len)));
        put16(&mut p, ip_len + checksum_offset(protocol), checksum);
        p
    }

    fn assert_checksums(p: &[u8]) {
        let (ip_len, protocol) = if p[0] >> 4 == 4 { (20, p[9]) } else { (40, p[6]) };
        if ip_len == 20 {
            assert_eq!(fold(sum(&p[..20], 0)), 0xffff, "IP checksum");
        }
        let pseudo = pseudo_sum(p, protocol, p.len() - ip_len);
        assert_eq!(fold(sum(&p[ip_len..], pseudo)), 0xffff, "transport checksum");
    }

    type Written = ([u8; VNET_LEN], Vec<u8>);

    fn coalesce(packets: &[Vec<u8>]) -> Vec<Written> {
        let mut packets: Vec<_> = packets.iter().map(|p| Packet::copy_from(&p[..])).collect();
        let mut c = Coalescer::default();
        let mut out = vec![];
        c.plan(&packets, true);
        c.write(&mut packets, |pieces| {
            let bytes: Vec<u8> = pieces.flatten().copied().collect();
            let (vnet, packet) = bytes.split_first_chunk().unwrap();
            out.push((*vnet, packet.to_vec()));
        });
        out
    }

    /// Splits a packet and removes the padding again.
    fn split_all(written: &[Written]) -> Vec<Vec<u8>> {
        let mut out = vec![];
        for (vnet, p) in written {
            split(vnet, &mut p.clone(), MTU, &mut out).unwrap();
        }
        out.iter()
            .map(|p| {
                assert!(p.len() % 16 == 0 || p.len() == MTU, "not padded: {}", p.len());
                let len = if p[0] >> 4 == 4 { be16(p, 2) } else { be16(p, 4) + 40 };
                p[..len.into()].to_vec()
            })
            .collect()
    }

    fn payload(len: usize, from: usize) -> Vec<u8> {
        (from..from + len).map(|i| ((i * 31) >> 2) as u8).collect()
    }

    #[test]
    fn split_reverses_coalescing() {
        for v6 in [false, true] {
            for protocol in [TCP, UDP] {
                let mut packets = vec![];
                for (i, len) in [1200, 1200, 1200, 1200, 333].into_iter().enumerate() {
                    let flags = if i == 4 { ACK | PSH } else { ACK };
                    let seq = u32::MAX - 2000; // wraps on the way
                    let mut p =
                        packet(v6, protocol, 1, seq.wrapping_add(1200 * i as u32), flags, &payload(len, i * 1200));
                    if !v6 {
                        put16(&mut p, 4, i as u16);
                        set_ip_len(&mut p, 20, 20 + usize::from(protocol == TCP) * 24 + 8 + len);
                    }
                    assert_checksums(&p);
                    packets.push(p);
                }
                let written = coalesce(&packets);
                assert_eq!(written.len(), 1, "v6 {v6}, protocol {protocol}");
                assert_eq!(split_all(&written), packets, "v6 {v6}, protocol {protocol}");
            }
        }
    }

    #[test]
    fn keeps_what_does_not_belong_together() {
        let data = payload(1000, 0);
        let p = |port, seq, flags, len| packet(false, TCP, port, seq, flags, &data[..len]);
        // Each case is a list of packets and the number of packets to write.
        for (name, packets, expected) in [
            ("gap", vec![p(1, 0, ACK, 1000), p(1, 1001, ACK, 1000)], 2),
            ("reordered", vec![p(1, 1000, ACK, 1000), p(1, 0, ACK, 1000)], 2),
            ("growing", vec![p(1, 0, ACK, 500), p(1, 500, ACK, 1000)], 2),
            ("after a short one", vec![p(1, 0, ACK, 1000), p(1, 1000, ACK, 9), p(1, 1009, ACK, 9)], 2),
            ("after PSH", vec![p(1, 0, ACK | PSH, 1000), p(1, 1000, ACK, 1000)], 2),
            ("FIN", vec![p(1, 0, ACK, 1000), p(1, 1000, ACK | FIN, 1000)], 2),
            ("no payload", vec![p(1, 0, ACK, 0), p(1, 0, ACK, 0)], 2),
            ("two flows", vec![p(1, 0, ACK, 1000), p(2, 0, ACK, 1000), p(1, 1000, ACK, 1000), p(2, 1000, ACK, 9)], 2),
        ] {
            let written = coalesce(&packets);
            assert_eq!(written.len(), expected, "{name}");
            let mut split = split_all(&written);
            split.iter().for_each(|p| assert_checksums(p));
            // The IP ID is not preserved, and flows may move past each other.
            let mut packets = packets;
            for p in split.iter_mut().chain(&mut packets) {
                put16(p, 4, 0);
                put16(p, 10, 0);
            }
            for port in [1, 2] {
                let flow = |all: &[Vec<u8>]| all.iter().filter(|p| be16(p, 20) == port).cloned().collect::<Vec<_>>();
                assert_eq!(flow(&split), flow(&packets), "{name}, port {port}");
            }
        }
    }

    #[test]
    fn limits_size() {
        let packets: Vec<_> =
            (0..100).map(|i| packet(false, TCP, 1, i * 1000, ACK, &payload(1000, i as usize * 1000))).collect();
        let written = coalesce(&packets);
        assert_eq!(written.len(), 2);
        assert!(written.iter().all(|(_, p)| p.len() <= 65535));
        assert_eq!(split_all(&written).len(), 100);
    }

    #[test]
    fn completes_partial_checksum() {
        let mut p = packet(false, UDP, 1, 0, 0, b"hello");
        let expected = p.clone();
        let partial = fold(pseudo_sum(&p, UDP, 13));
        put16(&mut p, 26, partial);
        let mut vnet = [0; VNET_LEN];
        vnet[0] = NEEDS_CSUM;
        vnet[6..8].copy_from_slice(&20u16.to_ne_bytes());
        vnet[8..10].copy_from_slice(&6u16.to_ne_bytes());
        assert_eq!(split_all(&[(vnet, p)]), [expected]);
    }

    #[test]
    fn rejects_malformed() {
        let mut vnet = [0; VNET_LEN];
        let p = packet(false, TCP, 1, 0, ACK, &payload(3000, 0));
        for gso_type in 1..=5 {
            vnet[1] = gso_type;
            for len in [0, 1, 20, 39, 40, 52] {
                assert!(split(&vnet, &mut p[..len].to_vec(), MTU, &mut vec![]).is_err());
            }
        }
        vnet[0] = NEEDS_CSUM;
        vnet[1] = GSO_NONE;
        vnet[6..8].copy_from_slice(&5000u16.to_ne_bytes());
        assert!(split(&vnet, &mut p.clone(), MTU, &mut vec![]).is_err());
    }
}
