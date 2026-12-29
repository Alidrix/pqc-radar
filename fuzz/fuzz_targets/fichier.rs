//! Le lecteur de captures (pcap, pcapng) et tout ce qui le suit. Amorces : `tests/fixtures`.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pqc_radar::capture::analyze(data, &mut |_| {});
});
