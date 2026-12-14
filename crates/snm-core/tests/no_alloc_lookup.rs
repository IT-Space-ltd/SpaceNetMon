use snm_core::filter::{CompiledDomainIndex, DomainVerdict, FilterRuleOrigin, parse_filter_list};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[test]
fn verdict_lookup_does_not_allocate_for_hits_or_misses() {
    let parsed = parse_filter_list(
        "example.com\n||tracking.test^\n0.0.0.0 exact-only.test\nunder_score.test\n",
        1,
        FilterRuleOrigin::Subscription,
    );
    let index = CompiledDomainIndex::compile(&parsed.domain_rules);
    let hit = "deep.tracking.test";
    let exact_hit = "exact-only.test";
    let miss = "missing.invalid";
    assert!(index.verdict_normalized(hit).is_blocked());
    ALLOCATIONS.store(0, Ordering::SeqCst);
    for _ in 0..1000 {
        black_box(index.verdict_normalized(black_box(hit)));
        black_box(index.verdict_normalized(black_box(exact_hit)));
        black_box(index.verdict_normalized(black_box(miss)));
    }
    assert_eq!(ALLOCATIONS.load(Ordering::SeqCst), 0);
    assert!(matches!(
        index.verdict_normalized(hit),
        DomainVerdict::Block(_)
    ));
}
