//! The ICMP and tunnel headers.

use std::net::Ipv4Addr;

pub const ECHO_REPLY: u8 = 0;
pub const ECHO_REQUEST: u8 = 8;

const IP_HEADER_LEN: usize = 20;
pub const ICMP_HEADER_LEN: usize = 8;
const TUNNEL_HEADER_LEN: usize = 4;
pub const HEADER_LEN: usize = ICMP_HEADER_LEN + TUNNEL_HEADER_LEN;

const MAGIC: [u8; 2] = *b"T2";

// Tunnel message types. Requests and replies use different values, so a kernel
// that echoes a request back verbatim can never be mistaken for the server.

/// Client to server: one WireGuard message.
pub const DATA: u8 = 0x01;
/// Client to server: nothing but a chance to reply.
pub const POLL: u8 = 0x02;
/// Client to server: asks for [`PROBE_REPLIES`] replies.
pub const PROBE: u8 = 0x03;
/// Server to client: one WireGuard message.
pub const DATA_REPLY: u8 = 0x81;
/// Server to client: echoes the nonce of a probe.
pub const PROBE_REPLY: u8 = 0x83;

/// Request argument that tells the server to reply at most once per request.
pub const FLAG_STRICT: u8 = 0x01;

pub const PROBE_REPLIES: usize = 3;
pub const PROBE_NONCE_LEN: usize = 8;
/// A probe must be at least as large as all the replies it triggers, so the
/// server cannot be used to amplify traffic towards a spoofed address.
pub const PROBE_BODY_LEN: usize =
    PROBE_REPLIES * (IP_HEADER_LEN + HEADER_LEN + PROBE_NONCE_LEN) - IP_HEADER_LEN - HEADER_LEN;

/// A received echo message. `body` is a range in the buffer it was read into.
#[derive(Debug, PartialEq)]
pub struct Echo {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub icmp_type: u8,
    pub id: u16,
    pub seq: u16,
    /// Start of the ICMP payload.
    pub body: usize,
}

/// The tunnel header of an echo message.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tunnel {
    pub kind: u8,
    pub arg: u8,
}

/// Parses an IPv4 packet as raw sockets deliver it.
pub fn parse(packet: &[u8]) -> Option<Echo> {
    if packet.len() < IP_HEADER_LEN || packet[0] >> 4 != 4 {
        return None;
    }
    let ip_len = usize::from(packet[0] & 15) * 4;
    if ip_len < IP_HEADER_LEN || packet.len() < ip_len + ICMP_HEADER_LEN {
        return None;
    }
    let icmp = &packet[ip_len..];
    // The checksum is not worth a pass over all data: a damaged WireGuard message
    // fails to decrypt, and a wrong sequence number costs no more than a credit.
    let is_data = matches!(split_tunnel(&icmp[ICMP_HEADER_LEN..]), Some((Tunnel { kind: DATA | DATA_REPLY, .. }, _)));
    if icmp[1] != 0 || !is_data && fold(sum(icmp, 0)) != 0xffff {
        return None;
    }
    let addr = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&packet[at..at + 4]).unwrap());
    Some(Echo {
        src: addr(12),
        dst: addr(16),
        icmp_type: icmp[0],
        id: u16::from_be_bytes([icmp[4], icmp[5]]),
        seq: u16::from_be_bytes([icmp[6], icmp[7]]),
        body: ip_len + ICMP_HEADER_LEN,
    })
}

/// Splits off the tunnel header. Returns `None` for ordinary pings.
pub fn split_tunnel(body: &[u8]) -> Option<(Tunnel, &[u8])> {
    match body {
        [m0, m1, kind, arg, rest @ ..] if [*m0, *m1] == MAGIC => Some((Tunnel { kind: *kind, arg: *arg }, rest)),
        _ => None,
    }
}

/// Fills in the headers of a message with the given payload and returns the
/// number of bytes used. Without a tunnel header it is an ordinary ping.
pub fn put_header(
    h: &mut [u8; HEADER_LEN],
    icmp_type: u8,
    id: u16,
    seq: u16,
    tunnel: Option<Tunnel>,
    payload: &[u8],
) -> usize {
    h[..4].copy_from_slice(&[icmp_type, 0, 0, 0]);
    h[4..6].copy_from_slice(&id.to_be_bytes());
    h[6..8].copy_from_slice(&seq.to_be_bytes());
    let len = if let Some(t) = tunnel {
        h[8..].copy_from_slice(&[MAGIC[0], MAGIC[1], t.kind, t.arg]);
        HEADER_LEN
    } else {
        ICMP_HEADER_LEN
    };
    let checksum = !fold(sum(payload, sum(&h[..len], 0)));
    h[2..4].copy_from_slice(&checksum.to_be_bytes());
    len
}

/// Adds `data` to a running Internet checksum. All but the last piece must have
/// an even length.
pub fn sum(data: &[u8], acc: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 64 && is_x86_feature_detected!("avx2") {
        #[target_feature(enable = "avx2")]
        fn with_avx2(data: &[u8], acc: u64) -> u64 {
            sum_lanes(data, acc)
        }
        // SAFETY: the CPU supports AVX2.
        return unsafe { with_avx2(data, acc) };
    }
    sum_lanes(data, acc)
}

#[inline(always)]
fn sum_lanes(data: &[u8], acc: u64) -> u64 {
    // The sum does not depend on byte order apart from a final swap, so native
    // words can be added. Lanes of 32 bits in 64 bit counters cannot overflow
    // for anything that fits into an IP packet, and the compiler vectorizes them.
    let mut lanes = [0u64; 8];
    let mut blocks = data.chunks_exact(32);
    for block in &mut blocks {
        for (lane, word) in lanes.iter_mut().zip(block.chunks_exact(4)) {
            *lane += u64::from(u32::from_ne_bytes(word.try_into().unwrap()));
        }
    }
    let mut native: u64 = lanes.iter().sum();
    let mut pairs = blocks.remainder().chunks_exact(2);
    for pair in &mut pairs {
        native += u64::from(u16::from_ne_bytes([pair[0], pair[1]]));
    }
    if let [last] = pairs.remainder() {
        native += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    acc + u64::from(u16::from_be(fold(native)))
}

pub fn fold(mut acc: u64) -> u16 {
    while acc > 0xffff {
        acc = (acc >> 16) + (acc & 0xffff);
    }
    acc as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definition from RFC 1071, to check the fast version against.
    fn slow_sum(data: &[u8]) -> u16 {
        let words = data.chunks(2);
        fold(words.map(|w| u64::from(w[0]) << 8 | u64::from(*w.get(1).unwrap_or(&0))).sum())
    }

    #[test]
    fn checksum() {
        // Example from RFC 1071, section 3.
        let example = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(sum(&example, 0)), 0xddf2);
        let data: Vec<u8> = (0..1500u32).map(|i| ((i * 7919) >> 3) as u8).collect();
        for len in (0..200).chain([1371, 1372, 1499, 1500]) {
            assert_eq!(fold(sum(&data[..len], 0)), slow_sum(&data[..len]), "{len} bytes");
        }
        assert_eq!(fold(sum(&[0xff; 65535], 0)), slow_sum(&[0xff; 65535]));
        assert_eq!(sum(&data[..100], 0) + 5, sum(&data[..100], 5));
    }

    fn ip_packet(tunnel: Option<Tunnel>, payload: &[u8]) -> Vec<u8> {
        let mut h = [0; HEADER_LEN];
        let len = put_header(&mut h, ECHO_REQUEST, 0xabcd, 0x1234, tunnel, payload);
        let mut p = vec![0; IP_HEADER_LEN];
        p[0] = 0x45;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p.extend_from_slice(&h[..len]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn round_trip() {
        let t = Tunnel { kind: POLL, arg: 7 };
        for payload in [&b""[..], b"odd", b"even"] {
            let mut p = ip_packet(Some(t), payload);
            let echo = parse(&p).unwrap();
            assert_eq!((echo.id, echo.seq, echo.icmp_type), (0xabcd, 0x1234, ECHO_REQUEST));
            assert_eq!(echo.src, Ipv4Addr::new(10, 0, 0, 1));
            assert_eq!(split_tunnel(&p[echo.body..]), Some((t, payload)));
            *p.last_mut().unwrap() ^= 1;
            assert_eq!(parse(&p), None, "corrupted message accepted");
        }
    }

    #[test]
    fn ordinary_ping() {
        for payload in [&b""[..], b"abc", b"abcdefghijklmnop"] {
            let p = ip_packet(None, payload);
            assert_eq!(split_tunnel(&p[parse(&p).unwrap().body..]), None);
        }
    }

    #[test]
    fn malformed() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[0x45; 27]), None);
        assert_eq!(parse(&[0x4f; 40]), None);
        assert_eq!(parse(&[0x60; 60]), None);
    }

    #[test]
    fn probe_does_not_amplify() {
        let request = IP_HEADER_LEN + HEADER_LEN + PROBE_BODY_LEN;
        let replies = PROBE_REPLIES * (IP_HEADER_LEN + HEADER_LEN + PROBE_NONCE_LEN);
        assert!(replies <= request);
    }
}
