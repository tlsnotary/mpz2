//! Output linking as described in [CompGC: Efficient Offline/Online Semi-honest
//! Two-party Computation \[Groce et al., 2016\]](https://eprint.iacr.org/2016/458).
//!
//! Circuit linking is the `Link` procedure of component-based garbled circuits:
//! components are pre-garbled offline, before the function or inputs are known, and
//! are chained together online once the computation is fixed. Instead of sending a
//! fresh garbled circuit for each connection, the garbler sends a single label per
//! shared wire. Because free-XOR gives both sides of a wire labels that differ by the
//! same global offset `R`, one value `W ⊕ W'` shifts the zero and one labels
//! together, so the evaluator can XOR that link label into an evaluated output to
//! recover the labels the downstream call already holds. In this crate the same trick
//! links a call's output keys to an explicitly allocated output slice whose keys were
//! sampled earlier: this module holds the bookkeeping (outputs are tracked as future,
//! pending, or ready) and the transmitted label.

use std::collections::BTreeMap;

use mpz_core::Block;
use mpz_memory_core::{Slice, correlated::Mac};
use rangeset::{iter::RangeIterator, ops::Set, set::RangeSet};
use serde::{Deserialize, Serialize};

/// Link label sent for a pending output.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct OutputLinkLabel(Vec<Block>);

impl OutputLinkLabel {
    /// Computes the label linking the `target` output labels to the `produced`
    /// labels they must become, by XORing them pairwise.
    ///
    /// With free-XOR, one label per wire links both the zero and one labels,
    /// since both sides differ by the same global offset.
    pub(crate) fn link(target: &[Block], produced: &[Block]) -> Result<Self, LinkError> {
        if target.len() != produced.len() {
            return Err(LinkError::OutputLength {
                expected: target.len(),
                actual: produced.len(),
            });
        }

        Ok(Self(
            target
                .iter()
                .zip(produced)
                .map(|(target, produced)| *target ^ produced)
                .collect(),
        ))
    }

    /// Applies the label to `outputs` in place.
    ///
    /// An empty label is the identity, which is the case for outputs that did
    /// not need linking.
    ///
    /// # Panics
    /// Panics in debug builds if the label is non-empty and its length differs
    /// from `outputs`; the evaluator validates the length when receiving the
    /// label.
    pub(crate) fn apply(&self, outputs: &mut [Mac]) {
        if self.0.is_empty() {
            return;
        }

        debug_assert_eq!(self.0.len(), outputs.len(), "link label length mismatch");

        for (output, label) in Mac::as_blocks_mut(outputs).iter_mut().zip(&self.0) {
            *output ^= label;
        }
    }

    /// Returns the number of wire labels.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Flips the first block of the label.
    ///
    /// Test-only fault injection: the label remains well-formed and keeps its
    /// length, but no longer recovers the target labels.
    #[cfg(test)]
    pub(crate) fn corrupt(&mut self) {
        if let Some(first) = self.0.first_mut() {
            *first ^= Block::new([1u8; 16]);
        }
    }
}

/// Link state for explicitly allocated outputs.
///
/// A slice returned by `alloc_output_raw` starts out *future*: its producer has not
/// been submitted yet, but the slice may already be used as an input by other calls,
/// which fixes the labels those calls will hold. When that happens the output becomes
/// *pending* --- the garbler samples its target keys up front, and once the producing
/// call is preprocessed the produced labels are reconciled with those keys through a
/// link label. Outputs in neither set are written directly: either they were never
/// used ahead of their producer, or their link label was already applied.
#[derive(Debug, Default)]
pub(crate) struct OutputLinks {
    /// Every output allocated with `alloc_output_raw`.
    allocated: RangeSet<usize>,
    /// Exact allocated ranges: range start -> range end.
    allocations: BTreeMap<usize, usize>,
    /// Outputs whose producer has not been submitted yet.
    future: RangeSet<usize>,
    /// Outputs used as inputs before being produced, whose keys are therefore fixed
    /// ahead of time and must be recovered by applying a link label.
    pending: RangeSet<usize>,
}

impl OutputLinks {
    pub(crate) fn mark_allocated(&mut self, slice: Slice) {
        let range = slice.to_range();
        self.allocated |= range.clone();
        self.allocations.insert(range.start, range.end);
    }

    /// Returns whether any part of `slice` is an allocated output.
    pub(crate) fn is_allocated(&self, slice: Slice) -> bool {
        !self
            .allocated
            .intersection(&slice.to_range())
            .into_set()
            .is_empty()
    }

    /// Checks that `slice` is either an exact allocated output or does not
    /// overlap one at all.
    pub(crate) fn check_slice(&self, slice: Slice) -> Result<(), LinkError> {
        if self.is_allocated(slice) && !self.is_exact_output(slice) {
            return Err(LinkError::NotExactOutput(slice));
        }

        Ok(())
    }

    pub(crate) fn mark_future(&mut self, slice: Slice) {
        debug_assert!(self.is_exact_output(slice));
        self.future |= slice.to_range();
    }

    pub(crate) fn is_future(&self, slice: Slice) -> bool {
        self.is_exact_output(slice) && slice.to_range().is_subset(&self.future)
    }

    pub(crate) fn is_pending(&self, slice: Slice) -> bool {
        self.is_exact_output(slice) && slice.to_range().is_subset(&self.pending)
    }

    /// Moves a future output to pending.
    ///
    /// Does nothing if `slice` is not a future output.
    pub(crate) fn mark_pending(&mut self, slice: Slice) {
        if !self.is_exact_output(slice) {
            return;
        }

        let range = slice.to_range();
        if !range.is_subset(&self.future) {
            return;
        }

        self.future = self.future.difference(&range).into_set();
        self.pending |= range;
    }

    /// Moves a pending output to ready.
    ///
    /// Does nothing if `slice` is not pending.
    pub(crate) fn mark_ready(&mut self, slice: Slice) {
        if !self.is_pending(slice) {
            return;
        }

        self.pending = self.pending.difference(&slice.to_range()).into_set();
    }

    fn is_exact_output(&self, slice: Slice) -> bool {
        let range = slice.to_range();
        self.allocations.get(&range.start) == Some(&range.end)
    }
}

/// Error for output linking.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LinkError {
    #[error("attempted to operate on a non-output slice: {0}")]
    NotOutput(Slice),
    #[error("output is not pending a link: {0}")]
    NotPending(Slice),
    #[error("allocated output cannot be decoded: {0}")]
    NotDecodable(Slice),
    #[error("slice is not an exact allocated output: {0}")]
    NotExactOutput(Slice),
    #[error("output length mismatch: expected={expected}, actual={actual}")]
    OutputLength { expected: usize, actual: usize },
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use mpz_core::Block;
    use mpz_memory_core::{Slice, correlated::Mac};

    use super::*;

    fn slice(range: Range<usize>) -> Slice {
        Slice::from_range_unchecked(range)
    }

    fn block(byte: u8) -> Block {
        Block::new([byte; 16])
    }

    #[test]
    fn output_links_track_allocated_outputs_forever() {
        let mut links = OutputLinks::default();
        let output = slice(4..8);

        links.mark_allocated(output);

        assert!(links.is_allocated(output));
        // Subranges and ranges which merely overlap are allocated as well.
        assert!(links.is_allocated(slice(5..7)));
        assert!(links.is_allocated(slice(6..10)));
        assert!(!links.is_allocated(slice(0..3)));

        // Link state transitions do not clear the allocation provenance.
        links.mark_future(output);
        links.mark_pending(output);
        links.mark_ready(output);

        assert!(links.is_allocated(output));
    }

    #[test]
    fn output_links_require_exact_allocated_ranges() {
        let mut links = OutputLinks::default();

        links.mark_allocated(slice(0..4));
        links.mark_future(slice(0..4));
        links.mark_allocated(slice(4..8));
        links.mark_future(slice(4..8));

        // Overlap checks still see both outputs.
        assert!(links.is_allocated(slice(1..3)));
        assert!(links.is_allocated(slice(0..8)));

        // Link state only applies to exact allocated ranges.
        assert!(links.is_future(slice(0..4)));
        assert!(!links.is_future(slice(1..3)));
        assert!(!links.is_future(slice(0..8)));
        assert!(links.check_slice(slice(0..4)).is_ok());
        assert!(matches!(
            links.check_slice(slice(1..3)),
            Err(LinkError::NotExactOutput(_))
        ));
        assert!(matches!(
            links.check_slice(slice(0..8)),
            Err(LinkError::NotExactOutput(_))
        ));
        assert!(links.check_slice(slice(8..12)).is_ok());
    }

    #[test]
    fn output_links_track_future_outputs() {
        let mut links = OutputLinks::default();
        let output = slice(0..4);

        links.mark_allocated(output);
        links.mark_future(output);

        assert!(links.is_future(output));
        assert!(!links.is_pending(output));
        // Only the exact allocated range is future.
        assert!(!links.is_future(slice(1..3)));
    }

    #[test]
    fn output_links_move_future_to_pending() {
        let mut links = OutputLinks::default();
        let output = slice(0..4);

        links.mark_allocated(output);
        links.mark_future(output);
        links.mark_pending(output);

        assert!(!links.is_future(output));
        assert!(links.is_pending(output));
    }

    #[test]
    fn output_links_ignore_non_future_slices() {
        let mut links = OutputLinks::default();
        let output = slice(0..4);

        // Not allocated as an output.
        links.mark_pending(output);
        assert!(!links.is_pending(output));

        // Marked ready, so no longer future.
        links.mark_allocated(output);
        links.mark_future(output);
        links.mark_pending(output);
        links.mark_ready(output);
        links.mark_pending(output);
        assert!(!links.is_pending(output));
    }

    #[test]
    fn output_links_only_ready_pending_outputs() {
        let mut links = OutputLinks::default();
        let output = slice(0..4);

        links.mark_allocated(output);
        links.mark_future(output);
        links.mark_ready(output);

        // Ready is a pending transition only: a future output stays future
        // and was never pending.
        assert!(links.is_future(output));
        assert!(!links.is_pending(output));

        links.mark_pending(output);
        assert!(links.is_pending(output));

        links.mark_ready(output);
        assert!(!links.is_pending(output));
    }

    #[test]
    fn output_link_label_links_produced_labels() {
        let target = [block(1), block(2)];
        let produced = [block(3), block(4)];

        let label = OutputLinkLabel::link(&target, &produced).unwrap();
        assert_eq!(label.len(), target.len());

        let mut outputs = Mac::from_blocks(produced.to_vec());
        label.apply(&mut outputs);

        assert_eq!(Mac::as_blocks(&outputs), target.as_slice());
    }

    #[test]
    fn output_link_label_rejects_length_mismatch() {
        let err = OutputLinkLabel::link(&[block(1)], &[block(2), block(3)]).unwrap_err();

        assert!(matches!(
            err,
            LinkError::OutputLength {
                expected: 1,
                actual: 2
            }
        ));
    }

    #[test]
    fn output_link_label_empty_is_identity() {
        let label = OutputLinkLabel::default();
        let mut outputs = Mac::from_blocks(vec![block(5), block(6)]);
        let before = Mac::as_blocks(&outputs).to_vec();

        label.apply(&mut outputs);

        assert_eq!(Mac::as_blocks(&outputs), before.as_slice());
    }
}
