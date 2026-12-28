#![no_main]

use libfuzzer_sys::fuzz_target;
use sessionpeek::analyze::analyze;
use sessionpeek::input;
use sessionpeek::model::Context;
use sessionpeek::report;
use sessionpeek::secret::Secret;

fuzz_target!(|data: &[u8]| {
    let secret = Secret::from_slice(data);
    if let Ok(parsed) = input::parse(&secret) {
        let reports: Vec<_> = parsed
            .items
            .iter()
            .map(|item| analyze(item, Context {
                now: 1_798_474_827,
                reveal: true,
            }, true))
            .collect();
        let _ = report::text(&reports, parsed.ignored_lines);
        let _ = report::json(&reports);
    }
});
