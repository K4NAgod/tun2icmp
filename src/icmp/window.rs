//! Flow control for strict mode.
//!
//! A strict firewall lets one reply through per request, so every request the
//! server holds is a credit for one downstream packet. The server spends credits
//! oldest first. The client keeps enough of them outstanding to cover the
//! bandwidth-delay product and learns from each reply how many the server has
//! left.

use std::collections::VecDeque;
use std::time::Duration;

/// How long the server trusts a request to still have a NAT or firewall entry.
pub const CREDIT_LIFETIME: Duration = Duration::from_secs(5);
/// When the client replaces a credit, a little before the server drops it.
const CREDIT_REFRESH: Duration = Duration::from_secs(4);

const MAX_CREDITS: usize = 4096;
pub const MIN_WINDOW: usize = 16;
pub const DEFAULT_MAX_WINDOW: usize = 1024;
pub const MAX_MAX_WINDOW: usize = MAX_CREDITS / 2;

/// Granularity of the credit count carried in a reply.
const CREDIT_UNIT: usize = 8;

/// Packs the number of credits left into the one byte a reply has for it. Zero
/// always means the server has run dry.
pub fn encode_credits(n: usize) -> u8 {
    n.div_ceil(CREDIT_UNIT).min(255) as u8
}

/// The server's unanswered requests. It grows on demand: anyone can create a
/// session, so an idle one has to stay small.
#[derive(Default)]
pub struct Credits(VecDeque<(u16, Duration)>);

impl Credits {
    pub fn push(&mut self, seq: u16, now: Duration) {
        if self.0.len() == MAX_CREDITS {
            self.0.pop_front();
        }
        self.0.push_back((seq, now));
    }

    pub fn pop(&mut self, now: Duration) -> Option<u16> {
        while let Some((seq, at)) = self.0.pop_front() {
            if now.saturating_sub(at) <= CREDIT_LIFETIME {
                return Some(seq);
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// The client's view of the credits it has handed out.
pub struct Window {
    /// Next sequence number. The low 16 bits go on the wire.
    next: u64,
    /// Everything below was answered, lost or has expired.
    settled: u64,
    sent_at: Box<[Duration; MAX_CREDITS]>,
    /// Number of credits to keep outstanding, and its limit.
    size: usize,
    max: usize,
    last_sent: Duration,
    last_adapt: Duration,
    /// Replies since `last_adapt`, and the fewest credits one of them reported.
    replies: usize,
    lowest: usize,
}

impl Window {
    pub fn new(first_seq: u16, max: usize) -> Self {
        let start = (1 << 16) + u64::from(first_seq); // never underflows in on_reply
        Self {
            next: start,
            settled: start,
            sent_at: Box::new([Duration::ZERO; MAX_CREDITS]),
            size: MIN_WINDOW,
            max,
            last_sent: Duration::ZERO,
            last_adapt: Duration::ZERO,
            replies: 0,
            lowest: 0,
        }
    }

    /// Allocates the sequence number of a request that is sent now.
    pub fn take(&mut self, now: Duration) -> u16 {
        let seq = self.next;
        self.sent_at[seq as usize % MAX_CREDITS] = now;
        self.next += 1;
        self.last_sent = now;
        seq as u16
    }

    /// Accounts for a reply that spent the credit `seq`.
    pub fn on_reply(&mut self, seq: u16, credits: u8) {
        // Credits are spent oldest first, so anything older than seq is gone too:
        // spent on a reply that was lost or is late, or lost on its way there.
        let full = self.next - u64::from((self.next as u16).wrapping_sub(seq));
        if full != self.next && full >= self.settled {
            self.settled = full + 1;
        }

        let left = usize::from(credits) * CREDIT_UNIT;
        if self.replies == 0 || left < self.lowest {
            self.lowest = left;
        }
        self.replies += 1;
        // One more per reply doubles the window every round trip while the server
        // is short of credits.
        if (left == 0 || left < self.size / 4) && self.size < self.max {
            self.size += 1;
        }
    }

    /// Returns how many polls to send now.
    pub fn deficit(&mut self, now: Duration) -> usize {
        self.settled = self.settled.max(self.next - MAX_CREDITS as u64);
        while self.settled < self.next {
            let sent_at = self.sent_at[self.settled as usize % MAX_CREDITS];
            if now.saturating_sub(sent_at) <= CREDIT_REFRESH {
                break;
            }
            self.settled += 1;
        }
        self.size.saturating_sub(self.outstanding())
    }

    /// Shrinks a window that has been larger than needed. Call it regularly.
    pub fn adapt(&mut self, now: Duration) {
        if now.saturating_sub(self.last_adapt) < Duration::from_secs(1) {
            return;
        }
        if self.replies == 0 {
            self.size -= self.size / 4;
        } else if self.lowest > self.size / 2 {
            self.size -= self.size / 8;
        }
        self.size = self.size.max(MIN_WINDOW);
        (self.replies, self.lowest, self.last_adapt) = (0, 0, now);
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn outstanding(&self) -> usize {
        (self.next - self.settled) as usize
    }

    pub fn last_sent(&self) -> Duration {
        self.last_sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn credits() {
        let mut q = Credits::default();
        for i in 0..MAX_CREDITS as u16 + 10 {
            q.push(i, Duration::ZERO);
        }
        assert_eq!(q.len(), MAX_CREDITS);
        assert_eq!(q.pop(Duration::ZERO), Some(10), "the oldest go first");
        q.clear();
        q.push(1, Duration::ZERO);
        q.push(2, 3000 * MS);
        assert_eq!(q.pop(CREDIT_LIFETIME + 1000 * MS), Some(2), "expired credits are skipped");
        assert_eq!(q.pop(Duration::ZERO), None);
    }

    #[test]
    fn accounting() {
        let zero = Duration::ZERO;
        let mut w = Window::new(65530, 1024); // the wire sequence wraps early on
        let seqs: Vec<u16> = (0..w.deficit(zero)).map(|_| w.take(zero)).collect();
        assert_eq!(seqs.len(), MIN_WINDOW);
        assert_eq!(w.deficit(zero), 0);
        w.on_reply(seqs[9], 255); // ten credits gone, wherever the others went
        assert_eq!(w.deficit(zero), 10);
        w.on_reply(seqs[3], 255); // late
        assert_eq!(w.deficit(zero), 10);
        w.on_reply(w.next as u16, 255); // never sent
        assert_eq!(w.deficit(zero), 10);
        assert_eq!(w.deficit(CREDIT_REFRESH + MS), MIN_WINDOW);
    }

    #[test]
    fn upload_only() {
        let zero = Duration::ZERO;
        let mut w = Window::new(0, 1024);
        for _ in 0..200_000 {
            w.take(zero); // wraps three times without a single reply
        }
        assert_eq!(w.deficit(zero), 0);
        w.on_reply((w.next - 1) as u16, 255);
        assert_eq!(w.deficit(zero), MIN_WINDOW);
    }

    #[test]
    fn shrinks_when_idle() {
        let mut w = Window::new(0, 1024);
        w.size = 1024;
        for s in 1..=30 {
            w.adapt(Duration::from_secs(s));
        }
        assert_eq!(w.size, MIN_WINDOW);
    }

    /// Runs a download over a path with the given loss in each direction. Returns
    /// the share of the offered packets that the server could send in the last
    /// second and the final window.
    fn simulate(per_ms: usize, rtt: u32, loss: f64) -> (f64, usize) {
        let mut state = 1u64;
        let mut lost = move || {
            // xorshift64
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as f64 / (1u64 << 53) as f64 <= loss
        };
        let run = 6000;
        let mut w = Window::new(60000, MAX_MAX_WINDOW);
        let mut q = Credits::default();
        let mut up: VecDeque<(u32, u16)> = VecDeque::new();
        let mut down: VecDeque<(u32, u16, u8)> = VecDeque::new();
        let (mut offered, mut sent) = (0, 0);
        for ms in 0..run {
            let now = ms * MS;
            let mut poll = |w: &mut Window, up: &mut VecDeque<_>| {
                for _ in 0..w.deficit(now) {
                    let seq = w.take(now);
                    if !lost() {
                        up.push_back((ms + rtt / 2, seq));
                    }
                }
            };
            while up.front().is_some_and(|m| m.0 <= ms) {
                q.push(up.pop_front().unwrap().1, now);
            }
            while down.front().is_some_and(|m| m.0 <= ms) {
                let (_, seq, credits) = down.pop_front().unwrap();
                w.on_reply(seq, credits);
                poll(&mut w, &mut up);
            }
            if ms % 100 == 0 {
                w.adapt(now);
                poll(&mut w, &mut up);
            }
            for _ in 0..per_ms {
                let seq = q.pop(now);
                if ms >= run - 1000 {
                    offered += 1;
                    sent += usize::from(seq.is_some());
                }
                if let Some(seq) = seq
                    && !lost()
                {
                    down.push_back((ms + rtt / 2, seq, encode_credits(q.len())));
                }
            }
        }
        (sent as f64 / offered as f64, w.size)
    }

    #[test]
    fn finds_bandwidth_delay_product() {
        for (per_ms, rtt, loss) in [(9, 50, 0.0), (5, 200, 0.0), (9, 50, 0.03)] {
            let (share, size) = simulate(per_ms, rtt, loss);
            let bdp = per_ms * rtt as usize;
            println!("{per_ms}/ms, {rtt} ms, {loss} loss: {share:.3} sent, window {size}, BDP {bdp}");
            assert!(share > 0.97, "sent only {share:.3} of the packets");
            assert!(size < 4 * bdp, "window grew to {size}, BDP is {bdp}");
        }
    }
}
