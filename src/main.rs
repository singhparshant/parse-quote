use std::fs::File;
use std::io::{self, BufWriter};

use tsuru_capital_task::process;

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn main() {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();
    if let Err(e) = run() {
        if let Some(io_err) = e.downcast_ref::<io::Error>() {
            if io_err.kind() == io::ErrorKind::BrokenPipe {
                return;
            }
        }
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut reorder = false;
    let mut path: Option<String> = None;

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "-r" => reorder = true,
            _ => path = Some(arg),
        }
    }

    let path = path.ok_or("usage: parse-quote [-r] <pcap-file>")?;
    let file = File::open(&path)?;
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    process(file, reorder, &mut out)
}
