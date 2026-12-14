use mpz_memory_core::{
    Slice, View as ViewTrait, binary::Binary, correlated::Mac, view::VisibilityView,
};
use rangeset::{iter::RangeIterator, ops::Set};
use serde::{Deserialize, Serialize};

use crate::store::OutputCommitment;

type Range = std::ops::Range<usize>;
type RangeSet = rangeset::set::RangeSet<usize>;
type Result<T, E = ViewError> = core::result::Result<T, E>;

#[derive(Debug, Default)]
struct InputView {
    /// Ranges which have been assigned.
    assigned: RangeSet,
    /// Ranges which are fully committed in both parties views.
    complete: RangeSet,
    /// All input ranges.
    all: RangeSet,
}

#[derive(Debug, Default)]
struct OutputView {
    /// Output ranges which are preprocessed but not executed.
    preprocessed: RangeSet,
    /// Output ranges which are executed.
    complete: RangeSet,
    /// All output ranges.
    all: RangeSet,
}

#[derive(Debug, Default)]
struct DecodeView {
    /// Ranges which have decode info sent.
    decode_info: RangeSet,
    /// Ranges which have decode commitments sent.
    commitments: RangeSet,
    /// Ranges which have already been decoded.
    complete: RangeSet,
    /// All ranges which are to be decoded.
    all: RangeSet,
}

/// Information on the content of the expected flushes.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlushView {
    /// Ranges for which the garbler is to send MACs.
    pub(crate) macs: RangeSet,
    /// Ranges for which the garbler is to send MACs using oblivious
    /// transfer.
    pub(crate) ot: RangeSet,
    /// Ranges for which the garbler is to send key bits for decoding.
    pub(crate) decode_info: RangeSet,
    /// Ranges for which the garbler is to send output commitments for decoding.
    pub(crate) decode_commitments: RangeSet,
    /// Ranges for which the evaluator is to prove MACs for decoding.
    pub(crate) decode: RangeSet,
}

impl FlushView {
    /// Returns the expected garbler flush size in bytes.
    pub fn garbler_flush_size(&self) -> usize {
        let macs = self.macs.len() * Mac::BYTE_SIZE;
        let decode_info = self.decode_info.len().div_ceil(8);
        let commitments = self.decode_commitments.len() * OutputCommitment::BYTE_SIZE;

        // Add 1024 bytes of cushion room.
        macs + decode_info + commitments + 1024
    }

    /// Returns the expected evaluator flush size in bytes.
    pub fn evaluator_flush_size(&self) -> usize {
        let decode = self.decode.len().div_ceil(8);
        let proof_size = if self.decode.is_empty() {
            0
        } else {
            blake3::OUT_LEN
        };

        // Add 1024 bytes of cushion room.
        decode + proof_size + 1024
    }

    /// Returns whether the evaluator is expected to send a MAC proof.
    pub fn expects_mac_proof(&self) -> bool {
        !self.decode.is_empty()
    }

    /// Returns whether the garbler has data to send in this flush.
    pub fn has_garbler_payload(&self) -> bool {
        !self.macs.is_empty()
            || !self.ot.is_empty()
            || !self.decode_info.is_empty()
            || !self.decode_commitments.is_empty()
    }

    /// Returns `true` if the flush state is empty.
    pub(crate) fn is_empty(&self) -> bool {
        !self.has_garbler_payload() && self.decode.is_empty()
    }

    /// Clears the flush state.
    fn clear(&mut self) {
        self.macs.clear();
        self.ot.clear();
        self.decode_info.clear();
        self.decode_commitments.clear();
        self.decode.clear();
    }
}

#[derive(Debug, Clone, Copy)]
enum Role {
    Garbler,
    Evaluator,
}

#[derive(Debug)]
pub(crate) struct View {
    role: Role,
    len: usize,
    input: InputView,
    output: OutputView,
    vis: VisibilityView,
    decode: DecodeView,
    flush: FlushView,
}

impl View {
    pub(crate) fn new_garbler() -> Self {
        Self {
            role: Role::Garbler,
            len: 0,
            input: InputView::default(),
            output: OutputView::default(),
            vis: VisibilityView::new(),
            decode: DecodeView::default(),
            flush: FlushView::default(),
        }
    }

    pub(crate) fn new_evaluator() -> Self {
        Self {
            role: Role::Evaluator,
            len: 0,
            input: InputView::default(),
            output: OutputView::default(),
            vis: VisibilityView::new(),
            decode: DecodeView::default(),
            flush: FlushView::default(),
        }
    }

    pub(crate) fn is_alloc(&self, range: Range) -> bool {
        range.end <= self.len
    }

    fn alloc(&mut self, size: usize) -> Range {
        let range = self.len..self.len + size;
        self.len += size;
        self.vis.alloc(size);
        range
    }

    pub(crate) fn wants_flush(&self) -> bool {
        !self.flush.is_empty()
    }

    pub(crate) fn flush(&self) -> &FlushView {
        &self.flush
    }

    pub(crate) fn alloc_input(&mut self, size: usize) {
        let range = self.alloc(size);

        self.input.all |= &range;
    }

    pub(crate) fn alloc_output(&mut self, size: usize) {
        let range = self.alloc(size);

        self.output.all |= &range;
    }

    pub(crate) fn is_output(&self, range: Range) -> bool {
        range.is_subset(&self.output.all)
    }

    fn mark_public(&mut self, range: Range) -> Result<()> {
        if self.vis.is_set_any(range.clone()) {
            return Err(ErrorRepr::VisibilityAlreadySet { range }.into());
        } else if !range.is_disjoint(&self.output.all) {
            return Err(ErrorRepr::VisibilityOutput { range }.into());
        }

        self.vis.set_public(range);

        Ok(())
    }

    fn mark_private(&mut self, range: Range) -> Result<()> {
        if self.vis.is_set_any(range.clone()) {
            return Err(ErrorRepr::VisibilityAlreadySet { range }.into());
        } else if !range.is_disjoint(&self.output.all) {
            return Err(ErrorRepr::VisibilityOutput { range }.into());
        }

        self.vis.set_private(range);

        Ok(())
    }

    fn mark_blind(&mut self, range: Range) -> Result<()> {
        if self.vis.is_set_any(range.clone()) {
            return Err(ErrorRepr::VisibilityAlreadySet { range }.into());
        } else if !range.is_disjoint(&self.output.all) {
            return Err(ErrorRepr::VisibilityOutput { range }.into());
        }

        self.vis.set_blind(range);

        Ok(())
    }

    pub(crate) fn assign(&mut self, range: Range) -> Result<()> {
        if !self.vis.is_visible(range.clone()) {
            return Err(ErrorRepr::VisibilityAssign { range }.into());
        } else if !range.is_disjoint(&self.output.all) {
            return Err(ErrorRepr::OutputAssign { range }.into());
        }

        self.input.assigned |= range;

        Ok(())
    }

    /// Marks an output range as preprocessed.
    pub(crate) fn set_preprocessed(&mut self, range: Range) -> Result<()> {
        // Assert is output.
        if !range.is_subset(&self.output.all) {
            return Err(ErrorRepr::NotOutput { range }.into());
        }

        self.output.preprocessed |= &range;
        let output = range.intersection(&self.output.all).into_set();
        // Transfer key bits for decoded outputs.
        let info = output.intersection(&self.decode.all).into_set();
        self.flush.decode_info |= info.difference(&self.decode.decode_info);
        // Transfer commitments for decoded outputs.
        let commitments = output.intersection(&self.decode.all).into_set();
        self.flush.decode_commitments |= commitments.difference(&self.decode.commitments);

        Ok(())
    }

    /// Marks an output range as complete.
    pub(crate) fn set_output(&mut self, range: Range) -> Result<()> {
        // Assert is output.
        if !range.is_subset(&self.output.all) {
            return Err(ErrorRepr::NotOutput { range }.into());
        }

        self.output.preprocessed |= &range;
        self.output.complete |= &range;
        let output = range.intersection(&self.output.all).into_set();
        // Transfer key bits for decoded outputs.
        let info = output.intersection(&self.decode.all).into_set();
        self.flush.decode_info |= info.difference(&self.decode.decode_info);
        // Transfer commitments for decoded outputs.
        let commitments = output.intersection(&self.decode.all).into_set();
        self.flush.decode_commitments |= commitments.difference(&self.decode.commitments);
        // If decoding info transferred, prove MACs.
        self.flush.decode |= range
            .intersection(&self.decode.decode_info)
            .difference(&self.decode.complete);

        Ok(())
    }

    pub(crate) fn is_committed(&self, range: Range) -> bool {
        range.is_subset(&self.input.complete) || range.is_subset(&self.output.complete)
    }

    pub(crate) fn commit(&mut self, range: Range) -> Result<()> {
        // Assert visibility is set.
        if !self.vis.is_set(range.clone()) {
            return Err(ErrorRepr::VisibilityNotSet { range }.into());
        }

        // Assert not output data.
        if !range.is_disjoint(&self.output.all) {
            return Err(ErrorRepr::OutputCommit { range }.into());
        }

        // Assert not committed.
        if !range.is_disjoint(&self.input.complete) {
            return Err(ErrorRepr::AlreadyCommitted { range }.into());
        }

        let blind = range.intersection(self.vis.blind()).into_set();
        let private = range.intersection(self.vis.private()).into_set();
        let public = range.intersection(self.vis.public()).into_set();

        // Assert visible data is assigned.
        if !public.is_subset(&self.input.assigned) || !private.is_subset(&self.input.assigned) {
            return Err(ErrorRepr::NotAssigned { range }.into());
        }

        match self.role {
            Role::Garbler => {
                // Send MACs for visible data.
                self.flush.macs |= public | private;
                // Send MACs with OT for blind data.
                self.flush.ot |= blind;
            }
            Role::Evaluator => {
                // Receive MACs for public and blind data.
                self.flush.macs |= public | blind;
                // Receive MACs with OT for private data.
                self.flush.ot |= private;
            }
        }

        Ok(())
    }

    pub(crate) fn decode(&mut self, range: Range) -> Result<()> {
        // Ignore already decoded data.
        let undecoded = range.difference(&self.decode.complete).into_set();
        if undecoded.is_empty() {
            return Ok(());
        }

        self.decode.all |= &undecoded;

        let input = range.intersection(&self.input.all).into_set();
        let output = range.intersection(&self.output.all).into_set();

        // Transfer decode info.
        //
        // Only send decode info for output data and garbler's inputs.
        let mut info = match self.role {
            Role::Garbler => input.intersection(self.vis.private()).into_set(),
            Role::Evaluator => input.intersection(self.vis.blind()).into_set(),
        };
        info |= output
            .intersection(&self.decode.all)
            .intersection(&self.output.preprocessed)
            .into_set();
        self.flush.decode_info |= info.difference(&self.decode.decode_info);

        // Commitments are only sent for decoded outputs whose encodings exist.
        let commitments = output
            .intersection(&self.decode.all)
            .intersection(&self.output.preprocessed)
            .into_set();
        self.flush.decode_commitments |= commitments.difference(&self.decode.commitments);

        // Prove MACs.
        //
        // Only prove MACs for output data and evaluator's inputs.
        let mut proof = match self.role {
            Role::Garbler => input
                .difference(self.vis.visible())
                .intersection(&self.input.complete)
                .into_set(),
            Role::Evaluator => input
                .intersection(self.vis.private())
                .intersection(&self.input.complete)
                .into_set(),
        };
        proof |= output
            .intersection(&self.decode.all)
            .intersection(&self.output.complete)
            .into_set();
        self.flush.decode |= proof.difference(&self.decode.complete);

        Ok(())
    }

    pub(crate) fn complete_flush(&mut self) {
        self.input.complete |= &self.flush.macs;
        self.input.complete |= &self.flush.ot;
        self.decode.decode_info |= &self.flush.decode_info;
        self.decode.commitments |= &self.flush.decode_commitments;
        self.decode.complete |= &self.flush.decode;

        let ready_inputs = self.flush.ot.intersection(&self.decode.all).into_set();
        let ready_outputs = self
            .flush
            .decode_info
            .intersection(&self.output.complete)
            .difference(&self.decode.complete)
            .into_set();

        self.flush.clear();

        // Decode evaluator inputs if they are ready.
        self.flush.decode |= ready_inputs;
        // Decode outputs if they are ready.
        self.flush.decode |= ready_outputs;
    }
}

impl ViewTrait<Binary> for View {
    type Error = ViewError;

    fn mark_public_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.mark_public(slice.to_range())
    }

    fn mark_private_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.mark_private(slice.to_range())
    }

    fn mark_blind_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.mark_blind(slice.to_range())
    }
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct ViewError(#[from] ErrorRepr);

#[derive(Debug, thiserror::Error)]
enum ErrorRepr {
    #[error("visibility not set: {range:?}")]
    VisibilityNotSet { range: Range },
    #[error("visibility already set: {range:?}")]
    VisibilityAlreadySet { range: Range },
    #[error("assigning blind data is not allowed: {range:?}")]
    VisibilityAssign { range: Range },
    #[error("setting visibility of output is not allowed: {range:?}")]
    VisibilityOutput { range: Range },
    #[error("must assign visible data: {range:?}")]
    NotAssigned { range: Range },
    #[error("already committed: {range:?}")]
    AlreadyCommitted { range: Range },
    #[error("assigning to output is not allowed: {range:?}")]
    OutputAssign { range: Range },
    #[error("committing output is not allowed: {range:?}")]
    OutputCommit { range: Range },
    #[error("attempted to treat input as output: {range:?}")]
    NotOutput { range: Range },
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::*;

    fn new(role: Role) -> View {
        match role {
            Role::Garbler => View::new_garbler(),
            Role::Evaluator => View::new_evaluator(),
        }
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_assign_blind(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_blind(0..10).unwrap();
        let err = view.assign(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::VisibilityAssign { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_assign_output(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        // Bypass the visibility guard.
        view.vis.set_public(0..10);

        let err = view.assign(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::OutputAssign { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_commit_before_visibility(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        let err = view.commit(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::VisibilityNotSet { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_commit_output(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        // Bypass the visibility guard.
        view.vis.set_public(0..10);

        let err = view.commit(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::OutputCommit { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_public_commit_wants_flush(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_public(0..10).unwrap();
        view.assign(0..10).unwrap();
        view.commit(0..10).unwrap();

        assert!(view.wants_flush());
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_private_commit_wants_flush(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_private(0..10).unwrap();
        view.assign(0..10).unwrap();
        view.commit(0..10).unwrap();

        assert!(view.wants_flush());
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_blind_commit_wants_flush(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_blind(0..10).unwrap();
        view.commit(0..10).unwrap();

        assert!(view.wants_flush());
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_alloc_ranges(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.alloc_output(5);

        assert!(view.is_alloc(0..15));
        assert!(!view.is_alloc(0..16));
        assert!(view.is_output(10..15));
        assert!(!view.is_output(0..10));
        // A range spanning an input and an output is not an output.
        assert!(!view.is_output(5..15));
        assert!(!view.is_committed(0..10));
        assert!(!view.is_committed(10..15));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_mark_visibility_twice(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_private(0..10).unwrap();
        let err = view.mark_blind(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::VisibilityAlreadySet { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_mark_visibility_output(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        let err = view.mark_public(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::VisibilityOutput { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_commit_unassigned(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_public(0..10).unwrap();
        let err = view.commit(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::NotAssigned { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_commit_twice(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_public(0..10).unwrap();
        view.assign(0..10).unwrap();
        view.commit(0..10).unwrap();
        // Inputs only become committed once the flush completes.
        view.complete_flush();
        assert!(view.is_committed(0..10));

        let err = view.commit(0..10).unwrap_err().0;

        assert!(matches!(err, ErrorRepr::AlreadyCommitted { .. }));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_set_output_requires_output(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        assert!(matches!(
            view.set_preprocessed(0..10).unwrap_err().0,
            ErrorRepr::NotOutput { .. }
        ));
        assert!(matches!(
            view.set_output(0..10).unwrap_err().0,
            ErrorRepr::NotOutput { .. }
        ));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_set_output_completes_output(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        assert!(!view.is_committed(0..10));

        view.set_output(0..10).unwrap();

        assert!(view.is_committed(0..10));
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_decode_output_after_preprocess(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        // Decoding an output which is not preprocessed transfers no info.
        view.decode(0..10).unwrap();
        assert!(view.flush().decode_info.is_empty());
        assert!(view.flush().decode_commitments.is_empty());

        view.set_preprocessed(0..10).unwrap();

        assert_eq!(
            view.flush().decode_info.iter().collect::<Vec<_>>(),
            vec![0..10]
        );
        assert_eq!(
            view.flush().decode_commitments.iter().collect::<Vec<_>>(),
            vec![0..10]
        );
        assert!(!view.flush().expects_mac_proof());
        assert!(view.flush().has_garbler_payload());
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_decode_input_is_role_specific(#[case] role: Role) {
        // Only the other party's inputs can have their values decoded.
        let mut view = new(role);
        view.alloc_input(10);
        match role {
            Role::Garbler => view.mark_private(0..10).unwrap(),
            Role::Evaluator => view.mark_blind(0..10).unwrap(),
        }
        view.decode(0..10).unwrap();
        assert_eq!(
            view.flush().decode_info.iter().collect::<Vec<_>>(),
            vec![0..10]
        );
        // Inputs never receive output commitments.
        assert!(view.flush().decode_commitments.is_empty());

        let mut view = new(role);
        view.alloc_input(10);
        match role {
            Role::Garbler => view.mark_blind(0..10).unwrap(),
            Role::Evaluator => view.mark_private(0..10).unwrap(),
        }
        view.decode(0..10).unwrap();
        assert!(view.flush().decode_info.is_empty());
        assert!(view.flush().decode_commitments.is_empty());
    }

    #[test]
    fn test_complete_flush_readies_evaluator_input_decode() {
        let mut view = new(Role::Evaluator);

        view.alloc_input(10);
        view.mark_private(0..10).unwrap();
        view.assign(0..10).unwrap();
        view.commit(0..10).unwrap();
        view.decode(0..10).unwrap();

        // The input is not committed until the OT flush completes.
        assert!(!view.is_committed(0..10));
        view.complete_flush();

        assert!(view.is_committed(0..10));
        assert_eq!(view.flush().decode.iter().collect::<Vec<_>>(), vec![0..10]);
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_commit_flush_partition(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(30);
        view.mark_public(0..10).unwrap();
        view.mark_private(10..20).unwrap();
        view.mark_blind(20..30).unwrap();
        view.assign(0..10).unwrap();
        view.assign(10..20).unwrap();
        view.commit(0..30).unwrap();

        // Visible data is sent as MACs to the evaluator and blind data via
        // OT, except on the evaluator where private data is received via OT.
        let (macs, ot) = match role {
            Role::Garbler => (
                std::iter::once(0..20).collect::<Vec<_>>(),
                std::iter::once(20..30).collect::<Vec<_>>(),
            ),
            Role::Evaluator => (
                vec![0..10, 20..30],
                std::iter::once(10..20).collect::<Vec<_>>(),
            ),
        };

        assert_eq!(view.flush().macs.iter().collect::<Vec<_>>(), macs);
        assert_eq!(view.flush().ot.iter().collect::<Vec<_>>(), ot);
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_complete_flush_readies_output_decode(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        view.set_preprocessed(0..10).unwrap();
        view.decode(0..10).unwrap();
        view.set_output(0..10).unwrap();

        view.complete_flush();

        assert_eq!(view.flush().decode.iter().collect::<Vec<_>>(), vec![0..10]);
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_set_output_readies_decode_after_info_sent(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        view.set_preprocessed(0..10).unwrap();
        view.decode(0..10).unwrap();
        // Send the decode info before the output completes.
        view.complete_flush();
        assert!(view.flush().decode.is_empty());

        view.set_output(0..10).unwrap();

        assert_eq!(view.flush().decode.iter().collect::<Vec<_>>(), vec![0..10]);
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_decode_commitments_not_resent(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_output(10);
        view.set_preprocessed(0..10).unwrap();
        view.decode(0..10).unwrap();

        assert_eq!(
            view.flush().decode_commitments.iter().collect::<Vec<_>>(),
            vec![0..10]
        );

        // The first flush sends decode info and commitments.
        view.complete_flush();
        assert!(view.flush().decode_commitments.is_empty());
        assert!(view.flush().decode_info.is_empty());

        // Completing the output only queues the proof; commitments and key
        // bits are not sent again.
        view.set_output(0..10).unwrap();
        assert!(view.flush().decode_commitments.is_empty());
        assert!(view.flush().decode_info.is_empty());
        assert_eq!(view.flush().decode.iter().collect::<Vec<_>>(), vec![0..10]);

        // Re-decoding an already decoded output does nothing.
        view.decode(0..10).unwrap();
        assert!(view.flush().decode_commitments.is_empty());
    }

    #[rstest]
    #[case::garbler(Role::Garbler)]
    #[case::evaluator(Role::Evaluator)]
    fn test_flush_payload_and_proof_are_independent(#[case] role: Role) {
        let mut view = new(role);

        view.alloc_input(10);
        view.mark_private(0..10).unwrap();
        view.assign(0..10).unwrap();
        view.commit(0..10).unwrap();

        // Input commitment only has garbler payload (MACs or OT).
        assert!(view.flush().has_garbler_payload());
        assert!(!view.flush().expects_mac_proof());

        let mut view = new(role);
        view.alloc_input(10);
        view.mark_private(0..10).unwrap();
        view.assign(0..10).unwrap();
        view.commit(0..10).unwrap();
        view.complete_flush();
        view.decode(0..10).unwrap();

        // Decoding an input can be proof-only or payload-only depending on
        // which party holds the input.
        match role {
            Role::Garbler => {
                assert!(view.flush().has_garbler_payload());
                assert!(!view.flush().expects_mac_proof());
            }
            Role::Evaluator => {
                assert!(!view.flush().has_garbler_payload());
                assert!(view.flush().expects_mac_proof());
            }
        }
    }
}
