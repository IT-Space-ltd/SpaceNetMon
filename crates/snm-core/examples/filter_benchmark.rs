use snm_core::filter::{CompiledDomainIndex, FilterRuleOrigin, parse_filter_list};
use std::hint::black_box;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const DEFAULT_DOMAINS: u32 = 1_000_000;

fn base36(mut value: u32, width: usize) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = vec![b'0'; width];
    for index in (0..width).rev() {
        out[index] = DIGITS[(value % 36) as usize];
        value /= 36;
    }
    String::from_utf8(out).unwrap()
}

fn fixture_domain(index: u32) -> String {
    // Deterministic, unrestricted synthetic data. The counter label guarantees
    // uniqueness while the hash-shaped leading label avoids unrealistic full
    // prefix compression; common TLDs still resemble real blocklists.
    let hash = index
        .wrapping_mul(2_654_435_761)
        .wrapping_add(0x9e37_79b9)
        .rotate_left(13);
    let tld = ["com", "net", "org", "io", "dev", "app", "cloud", "info"][(index % 8) as usize];
    format!("{}.{}.{}", base36(hash, 7), base36(index, 6), tld)
}

fn missing_domain(index: u32) -> String {
    // The reserved .invalid TLD cannot collide with the generated public-suffix
    // fixture, so these samples truly measure misses rather than accidental
    // base36 truncation collisions.
    format!(
        "www.{}.invalid",
        base36(index.wrapping_add(0x51f3_19a7), 10)
    )
}

fn fixture_text(domains: u32) -> String {
    let mut input = String::with_capacity(domains as usize * 29);
    for index in 0..domains {
        let domain = fixture_domain(index);
        match index % 1000 {
            // A small exact-hosts and adblock-syntax minority exercises all
            // compiled spaces while keeping the fixture approximately plain-list scale.
            0..=19 => {
                input.push_str("0.0.0.0 ");
                input.push_str(&domain);
                input.push('\n');
            }
            20..=39 => {
                input.push_str("||");
                input.push_str(&domain);
                input.push_str("^\n");
            }
            40 if index % 10_000 == 40 => {
                input.push_str("under_score.");
                input.push_str(&domain);
                input.push('\n');
            }
            _ => {
                input.push_str(&domain);
                input.push('\n');
            }
        }
    }
    input
}

#[cfg(target_os = "linux")]
fn proc_status_kb(field: &str) -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix(field)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}

#[cfg(not(target_os = "linux"))]
fn proc_status_kb(_field: &str) -> Option<u64> {
    None
}

fn rss_kb() -> Option<u64> {
    proc_status_kb("VmRSS:")
}

fn hwm_kb() -> Option<u64> {
    proc_status_kb("VmHWM:")
}

#[cfg(target_os = "linux")]
fn trim_allocator() {
    unsafe extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    unsafe {
        malloc_trim(0);
    }
}

#[cfg(not(target_os = "linux"))]
fn trim_allocator() {}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    sorted[(sorted.len() * percent) / 100]
}

fn lookup_sample(
    index: &CompiledDomainIndex,
    hit: bool,
    samples: u32,
    domains: u32,
) -> (Vec<Duration>, Duration) {
    let mut times = Vec::with_capacity(samples as usize);
    let started = Instant::now();
    for sample in 0..samples {
        let domain_index = if hit {
            40 + ((sample as usize * 37) % (domains.saturating_sub(41).max(1) as usize)) as u32
        } else {
            1_500_000 + sample
        };
        let name = if hit {
            format!("www.{}", fixture_domain(domain_index))
        } else {
            missing_domain(domain_index)
        };
        let one = Instant::now();
        let decision = index.verdict_normalized(&name);
        times.push(one.elapsed());
        black_box(decision);
    }
    (times, started.elapsed())
}

fn print_distribution(label: &str, mut times: Vec<Duration>, elapsed: Duration, samples: u32) {
    times.sort_unstable();
    println!(
        "{label}: throughput {:.0} lookups/s p50 {:?} p90 {:?} p99 {:?} max {:?}",
        samples as f64 / elapsed.as_secs_f64(),
        percentile(&times, 50),
        percentile(&times, 90),
        percentile(&times, 99),
        times.last().copied().unwrap_or_default()
    );
}

fn main() {
    let domains = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(DEFAULT_DOMAINS);
    println!(
        "fixture: deterministic synthetic domains={domains}; no downloaded or restricted data"
    );
    println!("baseline rss {:?} KiB hwm {:?} KiB", rss_kb(), hwm_kb());

    let generate_start = Instant::now();
    let input = fixture_text(domains);
    println!(
        "fixture generation: {:?}; bytes {}; rss {:?} KiB",
        generate_start.elapsed(),
        input.len(),
        rss_kb()
    );

    let parse_start = Instant::now();
    let parsed = parse_filter_list(&input, 1, FilterRuleOrigin::Subscription);
    let parse_elapsed = parse_start.elapsed();
    println!(
        "parse: {:?}; domain_rules {} network_rules {} unsupported {}; rss {:?} KiB hwm {:?} KiB",
        parse_elapsed,
        parsed.domain_rules.len(),
        parsed.network_rules.len(),
        parsed.unsupported_lines,
        rss_kb(),
        hwm_kb()
    );

    let mode = std::env::args().nth(3).unwrap_or_else(|| "memory".into());
    let artifact_dir =
        std::env::temp_dir().join(format!("snm-filter-benchmark-{}", std::process::id()));
    let compile_start = Instant::now();
    let (index, artifact_path) = if mode == "mapped" {
        let (index, path) = CompiledDomainIndex::compile_mapped_with_fingerprint(
            black_box(&parsed.domain_rules),
            &artifact_dir,
            0xbf01,
        )
        .expect("mapped benchmark compile");
        (index, Some(path))
    } else {
        (
            CompiledDomainIndex::compile(black_box(&parsed.domain_rules)),
            None,
        )
    };
    let compile_elapsed = compile_start.elapsed();
    let artifact_bytes = artifact_path
        .as_ref()
        .and_then(|path| std::fs::metadata(path).ok())
        .map(|metadata| metadata.len());
    println!(
        "compile[{mode}]: {:?}; active {} redundant {}; artifact {:?} bytes; rss {:?} KiB hwm {:?} KiB",
        compile_elapsed,
        index.domain_rule_count,
        index.redundant_rule_count,
        artifact_bytes,
        rss_kb(),
        hwm_kb()
    );
    if let Some(path) = artifact_path.as_ref() {
        let reopen_start = Instant::now();
        let reopened = CompiledDomainIndex::open_mapped(path).expect("reopen compiled artifact");
        let reopen_elapsed = reopen_start.elapsed();
        assert_eq!(reopened.domain_rule_count, index.domain_rule_count);
        drop(reopened);
        println!(
            "cache reopen[{mode}]: {:?}; rss {:?} KiB",
            reopen_elapsed,
            rss_kb()
        );
    }

    drop(input);
    drop(parsed);
    trim_allocator();
    println!(
        "idle after dropping input/rules: rss {:?} KiB hwm {:?} KiB",
        rss_kb(),
        hwm_kb()
    );

    let samples = std::env::args()
        .nth(2)
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(50_000);
    let (hit_times, hit_elapsed) = lookup_sample(&index, true, samples, domains);
    print_distribution("hit lookup", hit_times, hit_elapsed, samples);
    let (miss_times, miss_elapsed) = lookup_sample(&index, false, samples, domains);
    print_distribution("miss lookup", miss_times, miss_elapsed, samples);
    println!("post-lookup rss {:?} KiB hwm {:?} KiB", rss_kb(), hwm_kb());

    // Exercise the same Arc<RwLock<Arc<_>>> shape used by FilterRuntime. The
    // query worker keeps sampling while a replacement index is compiled and
    // swapped; failures or tail stalls are reported instead of hidden.
    let shared = Arc::new(RwLock::new(Arc::new(index)));
    let query_shared = Arc::clone(&shared);
    let query_thread = std::thread::spawn(move || {
        let mut worst = Duration::ZERO;
        let mut count = 0u64;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(4) {
            let name = format!("www.{}", fixture_domain(40 + (count as u32 % 990_000)));
            let one = Instant::now();
            let decision = {
                let index = query_shared.read().unwrap().clone();
                index.verdict_normalized(&name)
            };
            worst = worst.max(one.elapsed());
            black_box(decision);
            count += 1;
        }
        (count, worst, started.elapsed())
    });

    let replacement_input = fixture_text(domains);
    let replacement_parsed =
        parse_filter_list(&replacement_input, 2, FilterRuleOrigin::Subscription);
    drop(replacement_input);
    let reload_start = Instant::now();
    let (replacement, replacement_artifact_path) = if mode == "mapped" {
        let (index, path) = CompiledDomainIndex::compile_mapped_with_fingerprint(
            &replacement_parsed.domain_rules,
            &artifact_dir,
            0xbf02,
        )
        .expect("mapped replacement compile");
        (index, Some(path))
    } else {
        (
            CompiledDomainIndex::compile(&replacement_parsed.domain_rules),
            None,
        )
    };
    let compile_replacement = reload_start.elapsed();
    let swap_start = Instant::now();
    *shared.write().unwrap() = Arc::new(replacement);
    let swap_elapsed = swap_start.elapsed();
    drop(replacement_parsed);
    trim_allocator();
    let (count, worst, elapsed) = query_thread.join().unwrap();
    println!(
        "reload/swap: replacement compile {:?}; critical swap {:?}; concurrent lookups {} in {:?} ({:.0}/s), worst {} us; rss {:?} KiB hwm {:?} KiB",
        compile_replacement,
        swap_elapsed,
        count,
        elapsed,
        count as f64 / elapsed.as_secs_f64(),
        worst.as_micros(),
        rss_kb(),
        hwm_kb()
    );
    if let Some(path) = artifact_path {
        let _ = std::fs::remove_file(path);
    }
    if let Some(path) = replacement_artifact_path {
        let _ = std::fs::remove_file(path);
    }
    let _ = std::fs::remove_dir(&artifact_dir);
}
