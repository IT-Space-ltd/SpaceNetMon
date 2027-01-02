use super::{SCORECARD_FIRST_PUBLICATION_ROWS, next_publication_chunk, publication_progress_text};

fn chunks(total: usize) -> Vec<(usize, usize)> {
    let mut output = Vec::new();
    let mut next = 0;
    while let Some((start, end)) = next_publication_chunk(total, next) {
        assert_eq!(start, next);
        assert!(end > start);
        assert!(end <= total);
        output.push((start, end));
        next = end;
    }
    output
}

#[test]
fn publication_chunks_have_deterministic_first_and_later_boundaries() {
    assert_eq!(chunks(0), Vec::<(usize, usize)>::new());
    assert_eq!(chunks(1), vec![(0, 1)]);
    assert_eq!(chunks(50), vec![(0, 50)]);
    assert_eq!(chunks(51), vec![(0, 50), (50, 51)]);
    assert_eq!(chunks(150), vec![(0, 50), (50, 150)]);
    assert_eq!(
        chunks(1000),
        vec![
            (0, 50),
            (50, 150),
            (150, 250),
            (250, 350),
            (350, 450),
            (450, 550),
            (550, 650),
            (650, 750),
            (750, 850),
            (850, 950),
            (950, 1000),
        ]
    );
}

#[test]
fn publication_chunks_preserve_exact_order_without_gaps_or_overlap() {
    for total in [2, 49, 50, 51, 99, 100, 101, 999, 1000] {
        let chunks = chunks(total);
        assert_eq!(
            chunks.first().map(|chunk| chunk.0),
            (total > 0).then_some(0)
        );
        assert_eq!(
            chunks.last().map(|chunk| chunk.1),
            (total > 0).then_some(total)
        );
        for pair in chunks.windows(2) {
            assert_eq!(pair[0].1, pair[1].0);
        }
        let covered = chunks
            .iter()
            .flat_map(|(start, end)| *start..*end)
            .collect::<Vec<_>>();
        assert_eq!(covered, (0..total).collect::<Vec<_>>());
    }
}

#[test]
fn first_publication_is_bounded_to_fifty_rows() {
    let (start, end) = next_publication_chunk(1000, 0).expect("first chunk");
    assert_eq!(start, 0);
    assert_eq!(end, SCORECARD_FIRST_PUBLICATION_ROWS);
}

#[test]
fn progress_text_is_explicitly_partial() {
    assert_eq!(
        publication_progress_text(50, 1000),
        "Loading rows 50 of 1000 — partial view"
    );
}
