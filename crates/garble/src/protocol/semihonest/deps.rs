//! Dependency tracking for explicitly allocated outputs.
//!
//! Linking is only sound when a producer's output keys are independent of the
//! target keys of the output being produced. Target keys are introduced when an
//! output is used before its producer is submitted, so a cycle in the call
//! graph can cancel the target keys out of the link label.
//!
//! For each tainted call output, this module records which call outputs are
//! downstream of it. Before a producer is accepted, the caller checks that none
//! of its inputs are reachable from the produced output.

use std::{collections::BTreeSet, ops::Range};

use mpz_memory_core::Slice;
use mpz_vm_core::Call;

/// An output node in the dependency graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Node {
    start: usize,
    end: usize,
}

impl Node {
    /// Creates a node from an output range.
    fn new(range: Range<usize>) -> Self {
        Self {
            start: range.start,
            end: range.end,
        }
    }

    /// Returns whether this node overlaps `range`.
    fn overlaps(&self, range: &Range<usize>) -> bool {
        self.start < range.end && range.start < self.end
    }
}

/// Tracks dependencies between explicitly allocated outputs.
#[derive(Debug, Default)]
pub(crate) struct Dependencies {
    /// Starts of ranges returned by `alloc_output_raw`.
    linked: Vec<usize>,
    /// Outputs that are part of a linked output's dependency graph, sorted by
    /// range start.
    ///
    /// A node is tainted if it is a linked output itself or is produced from a
    /// tainted input. Untainted outputs are not stored.
    nodes: Vec<Node>,
    /// Forward edges between tainted nodes: node -> outputs produced by calls
    /// that consume it.
    edges: Vec<(Node, Node)>,
}

impl Dependencies {
    /// Marks a range as an explicitly allocated output.
    pub(crate) fn track_linked(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }

        self.linked.push(range.start);
        self.insert_node(Node::new(range));
    }

    /// Records the dependencies of a call output.
    ///
    /// If `output` is a linked output, returns an error when producing it would
    /// close a cycle back to that output.
    pub(crate) fn record(&mut self, call: &Call, output: Slice) -> Result<(), ()> {
        self.record_ranges(
            call.inputs().iter().map(|input| input.to_range()),
            output.to_range(),
        )
    }

    /// Records dependencies for an output range and checks linked outputs for a
    /// cycle.
    fn record_ranges(
        &mut self,
        inputs: impl IntoIterator<Item = Range<usize>>,
        output: Range<usize>,
    ) -> Result<(), ()> {
        if output.is_empty() {
            return Ok(());
        }

        // Until a linked output is allocated, there can be no dependencies.
        if self.nodes.is_empty() {
            return Ok(());
        }

        // Output nodes overlapping the call's inputs.
        let mut input_nodes = Vec::new();
        for input in inputs {
            self.collect_tainted_nodes(&input, &mut input_nodes);
        }
        input_nodes.sort_unstable();
        input_nodes.dedup();

        let is_linked = self.linked.contains(&output.start);
        let output_node = Node::new(output);

        if is_linked {
            // The node was registered when the output was allocated.
            let index = self
                .nodes
                .binary_search_by_key(&output_node.start, |node| node.start)
                .expect("linked node must exist");
            debug_assert_eq!(self.nodes[index], output_node);

            if !input_nodes.is_empty() && self.reaches_any(output_node, &input_nodes) {
                return Err(());
            }
        } else {
            if input_nodes.is_empty() {
                return Ok(());
            }

            // At least one input is tainted, so this output is tainted.
            self.insert_node(output_node);
        }

        for input in input_nodes {
            self.edges.push((input, output_node));
        }

        Ok(())
    }

    /// Collects all tainted output nodes overlapping `range`.
    fn collect_tainted_nodes(&self, range: &Range<usize>, out: &mut Vec<Node>) {
        if range.is_empty() {
            return;
        }

        let index = self.nodes.partition_point(|node| node.start <= range.start);

        if index > 0 {
            let node = self.nodes[index - 1];
            if node.overlaps(range) {
                out.push(node);
            }
        }

        for node in &self.nodes[index..] {
            if node.start >= range.end {
                break;
            }

            if node.overlaps(range) {
                out.push(*node);
            }
        }
    }

    /// Returns whether `from` can reach any node in `targets`.
    fn reaches_any(&self, from: Node, targets: &[Node]) -> bool {
        if targets.is_empty() {
            return false;
        }

        let mut stack = vec![from];
        let mut seen = BTreeSet::new();

        while let Some(node) = stack.pop() {
            if !seen.insert(node) {
                continue;
            }

            if targets.contains(&node) {
                return true;
            }

            for &(source, consumer) in &self.edges {
                if source == node {
                    stack.push(consumer);
                }
            }
        }

        false
    }

    /// Inserts a node into the sorted node list.
    fn insert_node(&mut self, node: Node) {
        match self
            .nodes
            .binary_search_by_key(&node.start, |existing| existing.start)
        {
            Ok(index) => debug_assert_eq!(self.nodes[index], node),
            Err(index) => self.nodes.insert(index, node),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A producer reading its own output is rejected.
    #[test]
    fn direct_cycle_is_rejected() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..128);

        assert!(deps.record_ranges(std::iter::once(0..128), 0..128).is_err());
    }

    /// A producer reading a consumer of its output is rejected.
    #[test]
    fn indirect_cycle_is_rejected() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..128);

        // A consumer of the linked output.
        deps.record_ranges(std::iter::once(0..128), 128..256)
            .unwrap();

        // The producer reads the consumer.
        assert!(
            deps.record_ranges(std::iter::once(128..256), 0..128)
                .is_err()
        );
    }

    /// Two linked outputs feeding each other are rejected.
    #[test]
    fn mutual_cycle_is_rejected() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..128);
        deps.track_linked(128..256);

        deps.record_ranges(std::iter::once(128..256), 0..128)
            .unwrap();
        assert!(
            deps.record_ranges(std::iter::once(0..128), 128..256)
                .is_err()
        );
    }

    /// A cycle completed after an output has consumers is rejected.
    #[test]
    fn delayed_cycle_is_rejected() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..128);
        deps.track_linked(128..256);

        // A consumer of the first linked output.
        deps.record_ranges(std::iter::once(0..128), 256..384)
            .unwrap();

        // The first producer reads the second linked output.
        deps.record_ranges(std::iter::once(128..256), 0..128)
            .unwrap();

        // The second producer reads the first output's consumer, which only
        // becomes an ancestor of the first output after the producer above.
        assert!(
            deps.record_ranges(std::iter::once(256..384), 128..256)
                .is_err()
        );
    }

    /// Chaining two linked outputs is allowed.
    #[test]
    fn chain_is_allowed() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..128);
        deps.track_linked(128..256);

        // The outer producer reads the inner linked output.
        deps.record_ranges(std::iter::once(0..128), 128..256)
            .unwrap();

        // The inner producer reads raw inputs.
        deps.record_ranges(std::iter::once(256..384), 0..128)
            .unwrap();
    }

    /// Multiple consumers of one linked output are allowed.
    #[test]
    fn fan_out_is_allowed() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..128);

        deps.record_ranges(std::iter::once(0..128), 128..256)
            .unwrap();
        deps.record_ranges(std::iter::once(0..128), 256..384)
            .unwrap();
        deps.record_ranges(std::iter::once(384..512), 0..128)
            .unwrap();
    }

    /// Empty outputs are ignored.
    #[test]
    fn empty_outputs_are_ignored() {
        let mut deps = Dependencies::default();
        deps.track_linked(0..0);

        deps.record_ranges(std::iter::once(0..0), 0..0).unwrap();

        assert!(deps.linked.is_empty());
        assert!(deps.nodes.is_empty());
        assert!(deps.edges.is_empty());
    }
}
