//! Test support for stores.

use std::fmt::Debug;
use std::ops::Range;

use crate::{Ptr, Slice};

use super::{SparseStore, StoreError};

/// Domain size used for exhaustive tests.
pub(crate) const TEST_DOMAIN_SIZE: usize = 16;

/// Returns the slice for `start..end`.
pub(crate) fn slice(start: usize, end: usize) -> Slice {
    Slice::new_unchecked(Ptr::new(start), end - start)
}

/// Returns the maximal ranges of set bits in `mask`.
pub(crate) fn mask_runs(domain: usize, mask: usize) -> Vec<Range<usize>> {
    let mut runs = Vec::new();
    let mut start = 0;

    while start < domain {
        if mask & (1 << start) == 0 {
            start += 1;
            continue;
        }

        let mut end = start;
        while end < domain && mask & (1 << end) != 0 {
            end += 1;
        }
        runs.push(start..end);
        start = end;
    }

    runs
}

/// Returns the maximal contiguous runs of set values in `model`.
pub(crate) fn model_runs<T: Copy>(model: &[Option<T>]) -> Vec<(usize, Vec<T>)> {
    let mut runs = Vec::new();
    let mut start = 0;

    while start < model.len() {
        let Some(value) = model[start] else {
            start += 1;
            continue;
        };

        let mut values = vec![value];
        let mut end = start + 1;
        while end < model.len() {
            let Some(value) = model[end] else {
                break;
            };
            values.push(value);
            end += 1;
        }
        runs.push((start, values));
        start = end;
    }

    runs
}

/// Asserts that the store is consistent with the dense model.
pub(crate) fn assert_matches_model<T>(store: &SparseStore<T>, model: &[Option<T>])
where
    T: Copy + Debug + PartialEq,
{
    assert_eq!(store.len(), model.len(), "logical length mismatch");

    let expected_runs = model_runs(model);
    let expected_set = expected_runs
        .iter()
        .map(|(start, values)| *start..*start + values.len())
        .collect::<Vec<_>>();
    assert_eq!(
        store.set_ranges().iter().collect::<Vec<_>>(),
        expected_set,
        "set ranges mismatch"
    );

    let actual_runs = store.runs();
    assert_eq!(actual_runs.len(), expected_runs.len(), "run count mismatch");
    for (i, ((actual_start, actual_values), (expected_start, expected_values))) in
        actual_runs.iter().zip(expected_runs.iter()).enumerate()
    {
        assert_eq!(actual_start, expected_start, "run {i} start mismatch");
        assert_eq!(actual_values, expected_values, "run {i} values mismatch");
        assert!(!actual_values.is_empty(), "run {i} is empty");
    }
    for pair in expected_runs.windows(2) {
        let prev_end = pair[0].0 + pair[0].1.len();
        assert!(prev_end < pair[1].0, "runs are adjacent: {pair:?}");
    }

    for start in 0..=model.len() {
        for end in start..=model.len() {
            let current = slice(start, end);
            let is_set = model[start..end].iter().all(Option::is_some);
            assert_eq!(
                store.is_set(current),
                is_set,
                "is_set mismatch for {start}..{end}"
            );

            if is_set {
                let expected = model[start..end]
                    .iter()
                    .map(|value| value.unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(
                    store.try_get(current).unwrap(),
                    expected.as_slice(),
                    "try_get mismatch for {start}..{end}"
                );
            } else {
                assert!(
                    matches!(store.try_get(current), Err(StoreError::Uninit(_))),
                    "try_get should be uninitialized for {start}..{end}"
                );
            }
        }
    }
}

/// Calls `f` for every permutation of `items`.
pub(crate) fn for_each_permutation<T: Clone>(items: &[T], f: &mut impl FnMut(&[T])) {
    fn permute<T: Clone>(items: &mut [T], k: usize, f: &mut impl FnMut(&[T])) {
        if k == items.len() {
            f(items);
            return;
        }

        for i in k..items.len() {
            items.swap(k, i);
            permute(items, k + 1, f);
            items.swap(k, i);
        }
    }

    let mut items = items.to_vec();
    permute(&mut items, 0, f);
}

/// Builds a store by setting each set bit of `mask` individually in `order`.
pub(crate) fn build_bit_store(
    domain: usize,
    mask: usize,
    order: &[usize],
) -> (SparseStore<u8>, Vec<Option<u8>>) {
    let mut store = SparseStore::new();
    store.alloc(domain);

    let mut model = vec![None; domain];
    for &i in order {
        if mask & (1 << i) == 0 {
            continue;
        }

        let value = (i as u8).wrapping_add(1);
        store.try_set(slice(i, i + 1), &[value]).unwrap();
        model[i] = Some(value);
    }

    (store, model)
}
