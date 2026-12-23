//! Timing helper for explicitly requested, ignored component benchmarks.
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

pub(crate) fn measure(name: &str, run: impl FnMut()) {
    measure_batch(name, 1, run);
}

pub(crate) fn measure_batch(name: &str, operations_per_run: usize, mut run: impl FnMut()) {
    assert!(operations_per_run > 0);
    let mut samples = [0.0f64; 5];
    for sample in &mut samples {
        let start = Instant::now();
        let mut count = 0;
        while start.elapsed() < Duration::from_millis(100) {
            run();
            count += 1;
        }
        let operations = black_box(count) as f64 * operations_per_run as f64;
        *sample = start.elapsed().as_secs_f64() * 1e9 / operations;
    }
    samples.sort_by(f64::total_cmp);
    let precision = if operations_per_run == 1 { 0 } else { 3 };
    std::println!("{name}: {:.precision$} ns/op", samples[2]);
}
