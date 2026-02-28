//! Core quote parsing logic for parse-quote. Used by the binary and integration tests.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{self, Read, Write};

use pcap_file::pcap::PcapReader;

// ── Quote packet constants ────────────────────────────────────────────────────

const QUOTE_PREFIX: &[u8] = b"B6034";
const QUOTE_MIN_LEN: usize = 215;

/// Fixed offsets within the UDP payload (all ASCII except the final 0xff).
/// Re-exported for integration test helpers.
pub const ISSUE_CODE_OFFSET: usize = 5;
pub const ISSUE_CODE_LEN: usize = 12;
pub const BID_PRICE_BASE: usize = 29; // bid price(1st); each level = price(5) + qty(7) = 12 bytes
pub const BID_QTY_BASE: usize = 34;
pub const ASK_PRICE_BASE: usize = 96; // ask price(1st)
pub const ASK_QTY_BASE: usize = 101;
pub const ACCEPT_TIME_OFFSET: usize = 206;
pub const ACCEPT_TIME_LEN: usize = 8;

// ── UDP ports ─────────────────────────────────────────────────────────────────

const MARKET_PORTS: [u16; 2] = [15515, 15516];

// ── Reorder buffer ────────────────────────────────────────────────────────────

/// 3-second window in microseconds.
const WINDOW_US: u64 = 3_000_000;

/// Microseconds per day (for time-of-day from epoch).
const US_PER_DAY: u128 = 86400 * 1_000_000;

#[derive(Eq, PartialEq)]
struct QuoteRecord {
    accept_time_us: u64,
    line: String,
}

impl Ord for QuoteRecord {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.accept_time_us.cmp(&other.accept_time_us)
    }
}
impl PartialOrd for QuoteRecord {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Core processing loop. Reads a pcap stream and writes formatted quote lines.
pub fn process(
    reader: impl Read,
    reorder: bool,
    out: &mut impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut pcap_reader = PcapReader::new(reader)?;
    let mut heap: BinaryHeap<Reverse<QuoteRecord>> = BinaryHeap::new();

    while let Some(pkt) = pcap_reader.next_packet() {
        let pkt = pkt?;

        let ts = pkt.timestamp;
        let pkt_us = (ts.as_micros() % US_PER_DAY) as u64;

        if let Some((dst_port, payload)) = udp_payload(&pkt.data) {
            if MARKET_PORTS.contains(&dst_port)
                && payload.len() >= QUOTE_MIN_LEN
                && payload.starts_with(QUOTE_PREFIX)
            {
                if reorder {
                    let accept_time_us = parse_accept_time_us(&payload[ACCEPT_TIME_OFFSET..]);
                    let line = format_quote(ts, payload);
                    heap.push(Reverse(QuoteRecord {
                        accept_time_us,
                        line,
                    }));
                    flush_ready(&mut heap, pkt_us, out)?;
                } else {
                    write_quote(ts, payload, out)?;
                }
            }
        }
    }

    while let Some(Reverse(rec)) = heap.pop() {
        writeln!(out, "{}", rec.line)?;
    }

    Ok(())
}

fn flush_ready(
    heap: &mut BinaryHeap<Reverse<QuoteRecord>>,
    pkt_us: u64,
    out: &mut impl Write,
) -> io::Result<()> {
    let threshold = pkt_us.saturating_sub(WINDOW_US);
    while heap
        .peek()
        .map_or(false, |r| r.0.accept_time_us < threshold)
    {
        let Reverse(rec) = heap.pop().unwrap();
        writeln!(out, "{}", rec.line)?;
    }
    Ok(())
}

fn udp_payload(data: &[u8]) -> Option<(u16, &[u8])> {
    if data.len() < 14 {
        return None;
    }
    if u16::from_be_bytes([data[12], data[13]]) != 0x0800 {
        return None;
    }

    let ip = &data[14..];
    if ip.len() < 20 {
        return None;
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    if ip[9] != 17 {
        return None;
    }

    let udp = &ip[ihl..];
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    Some((dst_port, &ip[ihl + 8..]))
}

fn write_quote(ts: std::time::Duration, payload: &[u8], out: &mut impl Write) -> io::Result<()> {
    let s = ts.as_secs() % 86400;
    write!(
        out,
        "{:02}:{:02}:{:02}.{:06} ",
        s / 3600,
        (s % 3600) / 60,
        s % 60,
        ts.subsec_micros()
    )?;
    out.write_all(&payload[ACCEPT_TIME_OFFSET..ACCEPT_TIME_OFFSET + ACCEPT_TIME_LEN])?;
    out.write_all(b" ")?;
    out.write_all(payload[ISSUE_CODE_OFFSET..ISSUE_CODE_OFFSET + ISSUE_CODE_LEN].trim_ascii_end())?;
    for i in (0..5usize).rev() {
        out.write_all(b" ")?;
        out.write_all(&payload[BID_QTY_BASE + i * 12..BID_QTY_BASE + i * 12 + 7])?;
        out.write_all(b"@")?;
        out.write_all(&payload[BID_PRICE_BASE + i * 12..BID_PRICE_BASE + i * 12 + 5])?;
    }
    for i in 0..5usize {
        out.write_all(b" ")?;
        out.write_all(&payload[ASK_QTY_BASE + i * 12..ASK_QTY_BASE + i * 12 + 7])?;
        out.write_all(b"@")?;
        out.write_all(&payload[ASK_PRICE_BASE + i * 12..ASK_PRICE_BASE + i * 12 + 5])?;
    }
    out.write_all(b"\n")
}

fn format_quote(ts: std::time::Duration, payload: &[u8]) -> String {
    use std::fmt::Write as _;
    let s = ts.as_secs() % 86400;
    let mut line = String::with_capacity(180);
    write!(
        line,
        "{:02}:{:02}:{:02}.{:06} ",
        s / 3600,
        (s % 3600) / 60,
        s % 60,
        ts.subsec_micros()
    )
    .unwrap();
    line.push_str(
        std::str::from_utf8(&payload[ACCEPT_TIME_OFFSET..ACCEPT_TIME_OFFSET + ACCEPT_TIME_LEN])
            .unwrap_or("????????"),
    );
    line.push(' ');
    line.push_str(
        std::str::from_utf8(
            payload[ISSUE_CODE_OFFSET..ISSUE_CODE_OFFSET + ISSUE_CODE_LEN].trim_ascii_end(),
        )
        .unwrap_or(""),
    );
    for i in (0..5usize).rev() {
        line.push(' ');
        line.push_str(
            std::str::from_utf8(&payload[BID_QTY_BASE + i * 12..BID_QTY_BASE + i * 12 + 7])
                .unwrap(),
        );
        line.push('@');
        line.push_str(
            std::str::from_utf8(&payload[BID_PRICE_BASE + i * 12..BID_PRICE_BASE + i * 12 + 5])
                .unwrap(),
        );
    }
    for i in 0..5usize {
        line.push(' ');
        line.push_str(
            std::str::from_utf8(&payload[ASK_QTY_BASE + i * 12..ASK_QTY_BASE + i * 12 + 7])
                .unwrap(),
        );
        line.push('@');
        line.push_str(
            std::str::from_utf8(&payload[ASK_PRICE_BASE + i * 12..ASK_PRICE_BASE + i * 12 + 5])
                .unwrap(),
        );
    }
    line
}

fn parse_accept_time_us(data: &[u8]) -> u64 {
    let hh = d2(data, 0) as u64;
    let mm = d2(data, 2) as u64;
    let ss = d2(data, 4) as u64;
    let uu = d2(data, 6) as u64;
    (hh * 3600 + mm * 60 + ss) * 1_000_000 + uu * 10_000
}

#[inline]
fn d2(data: &[u8], offset: usize) -> u32 {
    (data[offset] - b'0') as u32 * 10 + (data[offset + 1] - b'0') as u32
}
