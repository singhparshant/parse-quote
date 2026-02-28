//! Integration tests for parse-quote. Uses the public API and test helpers
//! that build valid pcap streams.

use std::io::Cursor;

use tsuru_capital_task::{
    ACCEPT_TIME_LEN, ACCEPT_TIME_OFFSET, ASK_PRICE_BASE, ASK_QTY_BASE, BID_PRICE_BASE,
    BID_QTY_BASE, ISSUE_CODE_LEN, ISSUE_CODE_OFFSET, process,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Build a raw little-endian pcap byte stream from (ts_sec, ts_usec, frame) tuples.
fn make_pcap(packets: Vec<(u32, u32, Vec<u8>)>) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes()); // LE magic
    buf.extend_from_slice(&2_u16.to_le_bytes());
    buf.extend_from_slice(&4_u16.to_le_bytes());
    buf.extend_from_slice(&0_i32.to_le_bytes()); // thiszone
    buf.extend_from_slice(&0_u32.to_le_bytes()); // sigfigs
    buf.extend_from_slice(&65535_u32.to_le_bytes()); // snaplen
    buf.extend_from_slice(&1_u32.to_le_bytes()); // datalink = Ethernet
    for (ts_sec, ts_usec, frame) in packets {
        buf.extend_from_slice(&ts_sec.to_le_bytes());
        buf.extend_from_slice(&ts_usec.to_le_bytes());
        let len = frame.len() as u32;
        buf.extend_from_slice(&len.to_le_bytes()); // incl_len
        buf.extend_from_slice(&len.to_le_bytes()); // orig_len
        buf.extend_from_slice(&frame);
    }
    buf
}

/// Build an Ethernet/IPv4(IHL=5)/UDP frame for the given destination port.
fn make_frame(dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8u16 + payload.len() as u16;
    let ip_len = 20u16 + udp_len;
    let mut f = Vec::with_capacity(42 + payload.len());
    f.extend_from_slice(&[0u8; 12]); // dst + src MAC
    f.extend_from_slice(&0x0800_u16.to_be_bytes()); // EtherType = IPv4
    f.push(0x45);
    f.push(0x00); // version/IHL, DSCP
    f.extend_from_slice(&ip_len.to_be_bytes());
    f.extend_from_slice(&[0u8; 4]); // ID + flags/frag
    f.push(64);
    f.push(17); // TTL, protocol=UDP
    f.extend_from_slice(&[0u8; 2]); // checksum
    f.extend_from_slice(&[0u8; 8]); // src + dst IP
    f.extend_from_slice(&1234_u16.to_be_bytes()); // UDP src port
    f.extend_from_slice(&dst_port.to_be_bytes());
    f.extend_from_slice(&udp_len.to_be_bytes());
    f.extend_from_slice(&[0u8; 2]); // UDP checksum
    f.extend_from_slice(payload);
    f
}

/// Build a valid 215-byte quote payload with given issue code, bid/ask levels,
/// and accept time (HHMMSSuu, 8 ASCII chars).
/// bids/asks: (price, qty) for levels 1st through 5th.
fn make_quote(
    issue_code: &str,
    bids: [(u32, u32); 5],
    asks: [(u32, u32); 5],
    accept_time: &str,
) -> Vec<u8> {
    let mut p = [b'0'; 215];
    p[0..5].copy_from_slice(b"B6034");
    let ic = issue_code.as_bytes();
    p[ISSUE_CODE_OFFSET..ISSUE_CODE_OFFSET + ic.len().min(ISSUE_CODE_LEN)]
        .copy_from_slice(&ic[..ic.len().min(ISSUE_CODE_LEN)]);
    for i in 0..5 {
        let (price, qty) = bids[i];
        let po = BID_PRICE_BASE + i * 12;
        let qo = BID_QTY_BASE + i * 12;
        p[po..po + 5].copy_from_slice(format!("{price:05}").as_bytes());
        p[qo..qo + 7].copy_from_slice(format!("{qty:07}").as_bytes());
    }
    for i in 0..5 {
        let (price, qty) = asks[i];
        let po = ASK_PRICE_BASE + i * 12;
        let qo = ASK_QTY_BASE + i * 12;
        p[po..po + 5].copy_from_slice(format!("{price:05}").as_bytes());
        p[qo..qo + 7].copy_from_slice(format!("{qty:07}").as_bytes());
    }
    p[ACCEPT_TIME_OFFSET..ACCEPT_TIME_OFFSET + ACCEPT_TIME_LEN]
        .copy_from_slice(accept_time.as_bytes());
    p[214] = 0xff;
    p.to_vec()
}

fn run_process(pcap_bytes: Vec<u8>, reorder: bool) -> Vec<String> {
    let mut out = Vec::new();
    process(Cursor::new(pcap_bytes), reorder, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

// ── Tests ────────────────────────────────────────────────────────────────────

/// Non-quote packets (wrong port, wrong prefix) are silently ignored;
/// valid quotes on both ports 15515 and 15516 are emitted.
#[test]
fn test_filters_non_quote_packets() {
    let q = make_quote("KR0000000001", [(0, 0); 5], [(0, 0); 5], "09000000");
    let pcap = make_pcap(vec![
        (0, 0, make_frame(15515, &q)),       // ✓ port 15515
        (0, 0, make_frame(15516, &q)),       // ✓ port 15516
        (0, 0, make_frame(12345, &q)),       // ✗ wrong port
        (0, 0, make_frame(15515, b"XXXXX")), // ✗ wrong prefix
    ]);
    let lines = run_process(pcap, false);
    assert_eq!(lines.len(), 2);
}

/// Basic mode outputs packets in pcap arrival order regardless of accept time.
/// Verifies the output format: pkt_time accept_time issue_code bids asks.
#[test]
fn test_basic_mode_arrival_order_and_format() {
    let bids = [(100, 10), (110, 20), (120, 30), (130, 40), (140, 50)];
    let asks = [(200, 11), (210, 22), (220, 33), (230, 44), (240, 55)];
    let qa = make_quote("AAAAAAAAAA12", bids, asks, "00000200"); // accept=2s
    let qb = make_quote("BBBBBBBBBB12", [(0, 0); 5], [(0, 0); 5], "00000100"); // accept=1s
    let pcap = make_pcap(vec![
        (0, 0, make_frame(15515, &qa)),
        (1, 0, make_frame(15515, &qb)),
    ]);
    let lines = run_process(pcap, false);

    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("AAAAAAAAAA12"), "{}", lines[0]);
    assert!(lines[1].contains("BBBBBBBBBB12"), "{}", lines[1]);
    assert!(lines[0].starts_with("00:00:00.000000 00000200 AAAAAAAAAA12"));
    assert!(
        lines[0].contains("0000050@00140 0000040@00130 0000030@00120 0000020@00110 0000010@00100"),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains("0000011@00200 0000022@00210 0000033@00220 0000044@00230 0000055@00240"),
        "{}",
        lines[0]
    );
}

/// Reorder mode (-r) outputs packets sorted by accept time.
/// Packets within the 3s window are held until a later pcap timestamp forces a flush;
/// any remainder is drained at EOF.
#[test]
fn test_reorder_mode_sorts_by_accept_time() {
    let qa = make_quote("AAAAAAAAAA12", [(0, 0); 5], [(0, 0); 5], "00000200");
    let qb = make_quote("BBBBBBBBBB12", [(0, 0); 5], [(0, 0); 5], "00000100");
    let qc = make_quote("CCCCCCCCCC12", [(0, 0); 5], [(0, 0); 5], "00001000");
    let pcap = make_pcap(vec![
        (0, 0, make_frame(15515, &qa)),  // pkt_time=0s, accept=2s
        (1, 0, make_frame(15515, &qb)),  // pkt_time=1s, accept=1s
        (10, 0, make_frame(15515, &qc)), // pkt_time=10s → threshold=7s → flush A, B
    ]);
    let lines = run_process(pcap, true);

    assert_eq!(lines.len(), 3);
    assert!(
        lines[0].contains("BBBBBBBBBB12"),
        "B (accept=1s) first: {}",
        lines[0]
    );
    assert!(
        lines[1].contains("AAAAAAAAAA12"),
        "A (accept=2s) second: {}",
        lines[1]
    );
    assert!(lines[2].contains("CCCCCCCCCC12"), "C last: {}", lines[2]);
}
