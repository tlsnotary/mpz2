//! Sparse store.

use std::collections::BTreeMap;

use rangeset::ops::Set;

use crate::{Ptr, RangeSet, Slice};

use super::StoreError;

type Result<T> = core::result::Result<T, StoreError>;

/// A sparse store.
///
/// Only ranges which have been written are allocated. The store keeps
/// adjacent set ranges merged, so any fully-set slice is backed by a single
/// contiguous run.
#[derive(Debug, Clone)]
pub struct SparseStore<T> {
    /// Logical length of the store.
    len: usize,
    /// Set runs, keyed by their start.
    runs: BTreeMap<usize, Vec<T>>,
    /// Ranges which are set.
    set: RangeSet,
}

impl<T> Default for SparseStore<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SparseStore<T> {
    /// Creates a new store.
    #[inline]
    pub fn new() -> Self {
        Self {
            len: 0,
            runs: BTreeMap::new(),
            set: RangeSet::default(),
        }
    }

    /// Creates a new store with the given capacity.
    ///
    /// The capacity is a hint only; sparse storage is allocated on write.
    #[inline]
    pub fn with_capacity(_capacity: usize) -> Self {
        Self::new()
    }

    /// Returns the logical length of the store.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the given range is set.
    #[inline]
    pub fn is_set(&self, slice: Slice) -> bool {
        slice.to_range().is_subset(&self.set)
    }

    /// Returns the ranges of set data.
    #[inline]
    pub fn set_ranges(&self) -> &RangeSet {
        &self.set
    }

    /// Returns a slice if it is set.
    #[inline]
    pub fn try_get(&self, slice: Slice) -> Result<&[T]> {
        let range = slice.to_range();
        if range.is_empty() {
            return Ok(&[]);
        }

        let Some((&run_start, run)) = self.runs.range(..=range.start).next_back() else {
            return Err(StoreError::Uninit(slice));
        };
        let offset = range.start - run_start;
        let end = offset + range.len();
        if end > run.len() {
            return Err(StoreError::Uninit(slice));
        }

        Ok(&run[offset..end])
    }

    /// Returns a mutable slice if it is set.
    #[inline]
    pub fn try_get_slice_mut(&mut self, slice: Slice) -> Result<&mut [T]> {
        let range = slice.to_range();
        if range.is_empty() {
            return Ok(&mut []);
        }

        let Some((&run_start, run)) = self.runs.range_mut(..=range.start).next_back() else {
            return Err(StoreError::Uninit(slice));
        };
        let offset = range.start - run_start;
        let end = offset + range.len();
        if end > run.len() {
            return Err(StoreError::Uninit(slice));
        }

        Ok(&mut run[offset..end])
    }

    /// Returns the internal runs.
    #[cfg(test)]
    pub(crate) fn runs(&self) -> &BTreeMap<usize, Vec<T>> {
        &self.runs
    }

    /// Allocates uninitialized memory with the given length.
    #[inline]
    pub fn alloc(&mut self, len: usize) -> Slice {
        let ptr = Ptr::new(self.len);
        let slice = Slice::new_unchecked(ptr, len);

        self.len += len;

        slice
    }
}

impl<T: Copy> SparseStore<T> {
    /// Allocates memory with the given data.
    #[inline]
    pub fn alloc_with(&mut self, data: &[T]) -> Slice {
        let ptr = Ptr::new(self.len);
        let slice = Slice::new_unchecked(ptr, data.len());

        self.len += data.len();
        if !data.is_empty() {
            self.try_set(slice, data)
                .expect("fresh allocation must be disjoint");
        }

        slice
    }

    /// Attempts to set data, returning an error if any part is already set.
    #[inline]
    pub fn try_set(&mut self, slice: Slice, data: &[T]) -> Result<()> {
        let range = slice.to_range();
        if range.is_empty() {
            return Ok(());
        }
        let overlaps = self
            .runs
            .range(..range.end)
            .next_back()
            .is_some_and(|(start, run)| *start < range.end && range.start < *start + run.len());
        if overlaps {
            return Err(StoreError::AlreadySet(slice));
        } else if range.end > self.len {
            return Err(StoreError::InvalidSlice(slice));
        }
        assert_eq!(
            data.len(),
            range.len(),
            "data length must match the slice length"
        );

        // Merge with any adjacent runs so that every set range is a single
        // contiguous run.
        let pred_start = self
            .runs
            .range(..range.start)
            .next_back()
            .filter(|(start, run)| **start + run.len() == range.start)
            .map(|(start, _)| *start);
        let succ_start = self
            .runs
            .range(range.end..)
            .next()
            .filter(|(start, _)| **start == range.end)
            .map(|(start, _)| *start);

        match (pred_start, succ_start) {
            // Appending to a run: reuse its allocation.
            (Some(start), None) => {
                self.runs
                    .get_mut(&start)
                    .expect("run exists")
                    .extend_from_slice(data);
            }
            // Bridging two runs: extend the predecessor and absorb the
            // successor.
            (Some(start), Some(succ_start)) => {
                let succ = self.runs.remove(&succ_start).expect("run exists");
                let run = self.runs.get_mut(&start).expect("run exists");
                run.extend_from_slice(data);
                run.extend_from_slice(&succ);
            }
            // Prepending to a run.
            (None, Some(succ_start)) => {
                let succ = self.runs.remove(&succ_start).expect("run exists");
                let mut merged = Vec::with_capacity(data.len() + succ.len());
                merged.extend_from_slice(data);
                merged.extend_from_slice(&succ);
                self.runs.insert(range.start, merged);
            }
            (None, None) => {
                self.runs.insert(range.start, data.to_vec());
            }
        }

        self.set |= range;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};

    use super::*;
    use crate::store::test::{
        TEST_DOMAIN_SIZE, assert_matches_model, build_bit_store, for_each_permutation, mask_runs,
        slice,
    };

    #[test]
    fn test_sparse_store() {
        let mut store = SparseStore::new();
        let a = store.alloc(5);
        let b = store.alloc(5);
        assert_eq!(store.len(), 10);

        store.try_set(a, &[1; 5]).unwrap();
        assert!(store.is_set(a));
        assert_eq!(store.try_get(a).unwrap(), &[1; 5]);

        // An adjacent write merges into a single run.
        store.try_set(b, &[2; 5]).unwrap();
        assert_eq!(store.runs.len(), 1);
        assert_eq!(
            store
                .try_get(Slice::new_unchecked(Ptr::new(0), 10))
                .unwrap(),
            &[1, 1, 1, 1, 1, 2, 2, 2, 2, 2]
        );

        store
            .try_get_slice_mut(Slice::new_unchecked(Ptr::new(1), 2))
            .unwrap()
            .copy_from_slice(&[9, 9]);
        assert_eq!(store.try_get(a).unwrap(), &[1, 9, 9, 1, 1]);
    }

    #[test]
    fn test_sparse_store_empty() {
        let mut store = SparseStore::<u8>::new();
        assert_eq!(store.len(), 0);

        let empty = store.alloc(0);
        assert!(store.is_set(empty));
        assert_eq!(store.try_get(empty).unwrap(), &[]);
        assert!(store.runs.is_empty());
    }

    #[test]
    fn test_sparse_store_alloc_with_merges() {
        let mut store = SparseStore::new();
        let a = store.alloc_with(&[1, 2, 3]);
        let b = store.alloc(3);
        store.try_set(b, &[4, 5, 6]).unwrap();

        assert_eq!(store.runs.len(), 1);
        assert_eq!(
            store.try_get(Slice::new_unchecked(Ptr::new(0), 6)).unwrap(),
            &[1, 2, 3, 4, 5, 6]
        );
        assert_eq!(a.size + b.size, 6);
    }

    #[test]
    fn test_sparse_store_merge_branches() {
        let mut store = SparseStore::new();
        store.alloc(10);

        store.try_set(slice(0, 3), &[1, 2, 3]).unwrap();
        store.try_set(slice(8, 10), &[8, 9]).unwrap();
        // Bridges the predecessor and successor runs.
        store.try_set(slice(3, 8), &[4, 5, 6, 7, 8]).unwrap();

        let model = vec![
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
            Some(8),
            Some(8),
            Some(9),
        ];
        assert_matches_model(&store, &model);
        assert_eq!(store.runs.len(), 1);
    }

    #[test]
    fn test_sparse_store_rejects_partial_overlap() {
        let mut store = SparseStore::new();
        let range = store.alloc(5);
        store.try_set(range, &[1; 5]).unwrap();
        store.alloc(5);

        let overlap = slice(3, 7);
        assert!(matches!(
            store.try_set(overlap, &[2; 4]),
            Err(StoreError::AlreadySet(_))
        ));
    }

    #[test]
    #[should_panic(expected = "data length must match")]
    fn test_sparse_store_rejects_wrong_data_len() {
        let mut store = SparseStore::new();
        store.alloc(4);
        store.try_set(slice(0, 2), &[1, 2, 3]).unwrap();
    }

    #[test]
    fn test_sparse_store_errors() {
        let mut store = SparseStore::new();
        store.alloc(5);

        assert!(matches!(
            store.try_get(slice(0, 1)),
            Err(StoreError::Uninit(_))
        ));

        store.try_set(slice(0, 3), &[1, 2, 3]).unwrap();
        assert!(matches!(
            store.try_set(slice(2, 5), &[1, 2, 3]),
            Err(StoreError::AlreadySet(_))
        ));
        assert!(matches!(
            store.try_set(slice(3, 6), &[1, 2, 3]),
            Err(StoreError::InvalidSlice(_))
        ));
        assert!(matches!(
            store.try_get(slice(0, 4)),
            Err(StoreError::Uninit(_))
        ));
    }

    #[test]
    fn test_sparse_store_exhaustive_ascending() {
        for mask in 0..(1 << TEST_DOMAIN_SIZE) {
            let order = (0..TEST_DOMAIN_SIZE).collect::<Vec<_>>();
            let (store, model) = build_bit_store(TEST_DOMAIN_SIZE, mask, &order);
            assert_matches_model(&store, &model);
        }
    }

    #[test]
    fn test_sparse_store_exhaustive_descending() {
        for mask in 0..(1 << TEST_DOMAIN_SIZE) {
            let order = (0..TEST_DOMAIN_SIZE).rev().collect::<Vec<_>>();
            let (store, model) = build_bit_store(TEST_DOMAIN_SIZE, mask, &order);
            assert_matches_model(&store, &model);
        }
    }

    #[test]
    fn test_sparse_store_exhaustive_orders() {
        const DOMAIN: usize = 6;

        for mask in 0..(1 << DOMAIN) {
            let bits = (0..DOMAIN)
                .filter(|i| mask & (1 << i) != 0)
                .collect::<Vec<_>>();

            for_each_permutation(&bits, &mut |order| {
                let (store, model) = build_bit_store(DOMAIN, mask, order);
                assert_matches_model(&store, &model);
            });
        }
    }

    #[test]
    fn test_sparse_store_exhaustive_run_orders() {
        const DOMAIN: usize = 6;

        for mask in 0..(1 << DOMAIN) {
            let runs = mask_runs(DOMAIN, mask);

            for_each_permutation(&runs, &mut |order| {
                let mut store = SparseStore::<u8>::new();
                store.alloc(DOMAIN);
                let mut model = vec![None; DOMAIN];

                for run in order {
                    let values = (*run)
                        .clone()
                        .map(|i| (i as u8).wrapping_add(1))
                        .collect::<Vec<_>>();
                    store.try_set(slice(run.start, run.end), &values).unwrap();
                    for (i, value) in (*run).clone().zip(values) {
                        model[i] = Some(value);
                    }
                }

                assert_matches_model(&store, &model);
            });
        }
    }

    #[test]
    fn test_sparse_store_mutable_slices() {
        const DOMAIN: usize = 6;

        for mask in 0..(1 << DOMAIN) {
            let order = (0..DOMAIN).collect::<Vec<_>>();
            let (mut store, mut model) = build_bit_store(DOMAIN, mask, &order);

            for start in 0..=DOMAIN {
                for end in start..=DOMAIN {
                    let current = slice(start, end);
                    let is_set = model[start..end].iter().all(Option::is_some);

                    if is_set {
                        let mut values = model[start..end]
                            .iter()
                            .map(|value| value.unwrap())
                            .collect::<Vec<_>>();
                        for value in &mut values {
                            *value = value.wrapping_add(1);
                        }

                        store
                            .try_get_slice_mut(current)
                            .unwrap()
                            .copy_from_slice(&values);
                        for (i, value) in values.into_iter().enumerate() {
                            model[start + i] = Some(value);
                        }
                        assert_matches_model(&store, &model);
                    } else {
                        assert!(store.try_get_slice_mut(current).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn test_sparse_store_random_model() {
        const DOMAIN: usize = 32;

        let mut rng = StdRng::seed_from_u64(0);
        for _ in 0..256 {
            let mask = rng.random::<u32>() as usize;
            let mut order = (0..DOMAIN)
                .filter(|i| mask & (1 << i) != 0)
                .collect::<Vec<_>>();
            order.shuffle(&mut rng);

            let (store, model) = build_bit_store(DOMAIN, mask, &order);
            assert_matches_model(&store, &model);
        }
    }
}
