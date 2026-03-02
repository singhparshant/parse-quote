# parse-quote


Parses a KOSPI 200 market data feed pcap and prints quote packets to stdout.

## AI Usage Disclosure

Claude (Anthropic) was used during development for Rust syntax, binary data handling (Ethernet/IPv4/UDP frame parsing, byte-level field extraction), and documentation.


## Usage

```bash
cargo build --release

# Basic: output in packet arrival order
./target/release/parse-quote mdf-kospi200.20110216-0.pcap

# Reorder: sort by quote accept time (3-second sliding window)
./target/release/parse-quote -r mdf-kospi200.20110216-0.pcap
```

## Output format

```
HH:MM:SS.micros  AcceptTime  IssueCode  Bqty5@Bprice5 ... Bqty1@Bprice1  Aqty1@Aprice1 ... Aqty5@Aprice5
```

Example:
```
09:00:00.123456 09000012 KR4101S30007 0000100@13250 ... 0000200@13300
```

## Implementation

- Streams the pcap file one packet at a time — **O(1) memory** in basic mode, O(3s of quotes) in reorder mode.
- Parses Ethernet → IPv4 → UDP; filters on destination ports 15515/15516 and the `B6034` payload prefix.
- Reorder mode uses a `BinaryHeap<Reverse<QuoteRecord>>` min-heap flushed whenever the packet timestamp advances more than 3 seconds beyond the oldest buffered accept time.

## Optimisations

Profiled with [dhat](https://docs.rs/dhat) (heap) and `cargo-flamegraph` (CPU) on the 16,004-quote sample file.

### Before

| Source | Heap blocks | Heap bytes | CPU share |
|---|---|---|---|
| `format_quote` String building | 80,020 | 7.4 MB | ~36% (alloc + realloc) |
| `field_str` (`from_utf8` + `trim`) | — | — | ~14% |
| pcap-file per-packet copies | 32,008 | 384 KB | — |
| **Total** | **112,035** | **15.8 MB** | |

Root cause: `format_quote` was called for every quote in both modes. It built an intermediate `pkt_time` String, then grew the result String through ~5 reallocations per quote.

### After

| Change | Effect |
|---|---|
| `write_quote()` — direct byte writes to `BufWriter`, no `String` | Eliminates all 80K format allocations in basic mode |
| `format_quote()` — `String::with_capacity(180)`, no intermediate String | 5 allocs/reallocs → 1 per quote in reorder mode |
| `process()` branches on `reorder` before any formatting | `format_quote` never called in basic mode |
| `field_str()` deleted — replaced by `trim_ascii_end()` on `[u8]` | Removes `from_utf8 + trim` hot path |

| | Heap blocks | Heap bytes |
|---|---|---|
| Before | 112,035 | 15.8 MB |
| After | ~32,008 | ~384 KB |
| **Reduction** | **~71%** | **~98%** |

The ~32K remaining blocks are pcap-file's internal per-packet `Cow` copies — inherent to the crate API and unavoidable without forking it.


## Tests

```bash
cargo test
```

3 integration tests using synthetic in-memory pcap data:
- `test_filters_non_quote_packets` — wrong port and wrong prefix are ignored
- `test_basic_mode_arrival_order_and_format` — arrival order preserved, output format correct
- `test_reorder_mode_sorts_by_accept_time` — 3-second window flushes in accept-time order
