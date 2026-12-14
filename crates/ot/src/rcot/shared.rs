//! Shared RCOT.

mod receiver;
mod sender;

pub use receiver::{SharedRCOTReceiver, SharedRCOTReceiverError, SingleFlushRCOTReceiver};
pub use sender::{SharedRCOTSender, SharedRCOTSenderError, SingleFlushRCOTSender};

#[cfg(test)]
mod tests {
    use mpz_common::{Flush, context::test_st_context};
    use mpz_core::Block;
    use mpz_ot_core::{
        rcot::{RCOTReceiver, RCOTSender},
        test::assert_cot,
    };
    use rand::{SeedableRng, rngs::StdRng};

    use crate::{ideal::rcot::ideal_rcot, test::test_rcot};

    use super::*;

    #[test]
    fn test_single_flush_allocation_budget() {
        let mut rng = StdRng::seed_from_u64(2);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));

        let mut sender = SharedRCOTSender::new(ideal_send).clone_single_flush(4);
        let mut receiver = SharedRCOTReceiver::new(ideal_recv).clone_single_flush(4);

        sender.alloc(0).unwrap();
        receiver.alloc(0).unwrap();
        assert_eq!(sender.allocated(), 0);
        assert_eq!(receiver.allocated(), 0);

        sender.alloc(3).unwrap();
        assert_eq!(sender.allocated(), 3);
        assert_eq!(sender.remaining(), 1);
        sender.alloc(1).unwrap();
        assert_eq!(sender.allocated(), 4);
        assert_eq!(sender.remaining(), 0);

        let err = sender.alloc(1).unwrap_err();
        assert!(
            err.to_string()
                .contains("budget 4, allocated 4, requested 1")
        );
        assert_eq!(sender.allocated(), 4);
        assert_eq!(sender.remaining(), 0);

        receiver.alloc(2).unwrap();
        receiver.alloc(2).unwrap();
        assert_eq!(receiver.allocated(), 4);
        assert_eq!(receiver.remaining(), 0);
        let err = receiver.alloc(1).unwrap_err();
        assert!(
            err.to_string()
                .contains("budget 4, allocated 4, requested 1")
        );
        assert_eq!(receiver.allocated(), 4);
        assert_eq!(receiver.remaining(), 0);
    }

    #[tokio::test]
    async fn test_single_flush_detaches_after_flush() {
        let mut rng = StdRng::seed_from_u64(3);
        let delta = Block::random(&mut rng);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), delta);

        let send_base = SharedRCOTSender::new(ideal_send);
        let recv_base = SharedRCOTReceiver::new(ideal_recv);

        let mut sender = send_base.clone_single_flush(16);
        let mut receiver = recv_base.clone_single_flush(16);

        // Drop the originals so the single-flush handles are the only
        // participants.
        drop(send_base);
        drop(recv_base);

        let (mut send_ctx, mut recv_ctx) = test_st_context(8);

        sender.alloc(16).unwrap();
        receiver.alloc(16).unwrap();

        let (send_res, recv_res) =
            futures::join!(sender.flush(&mut send_ctx), receiver.flush(&mut recv_ctx));
        send_res.unwrap();
        recv_res.unwrap();

        assert!(sender.is_detached());
        assert!(receiver.is_detached());
        assert!(!sender.wants_flush());
        assert!(!receiver.wants_flush());
        assert_eq!(sender.available(), 16);

        // A second flush is a no-op and must not touch the barrier.
        sender.flush(&mut send_ctx).await.unwrap();
        receiver.flush(&mut recv_ctx).await.unwrap();

        let send_out = sender.try_send_rcot(16).unwrap();
        let recv_out = receiver.try_recv_rcot(16).unwrap();
        assert_eq!(send_out.id, recv_out.id);
        assert_cot(delta, &recv_out.choices, &send_out.keys, &recv_out.msgs);
    }

    #[tokio::test]
    async fn test_single_flush_does_not_block_later_flushes() {
        const COUNT: usize = 16;

        let mut rng = StdRng::seed_from_u64(4);
        let delta = Block::random(&mut rng);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), delta);

        let mut send_base = SharedRCOTSender::new(ideal_send);
        let mut recv_base = SharedRCOTReceiver::new(ideal_recv);
        let mut send_single = send_base.clone_single_flush(2 * COUNT);
        let mut recv_single = recv_base.clone_single_flush(2 * COUNT);

        // The single-flush handles get id 1 on both sides and are elected
        // leader in the first round, so they exchange over this context pair.
        let (mut send_ctx_single, mut recv_ctx_single) = test_st_context(8);
        // The base clones (id 0) are the only participants in the second round.
        let (mut send_ctx_base, mut recv_ctx_base) = test_st_context(8);

        send_base.alloc(COUNT).unwrap();
        recv_base.alloc(COUNT).unwrap();
        send_single.alloc(COUNT).unwrap();
        recv_single.alloc(COUNT).unwrap();

        let base_send = send_base.queue_send_rcot(COUNT).unwrap();
        let base_recv = recv_base.queue_recv_rcot(COUNT).unwrap();
        let single_send = send_single.queue_send_rcot(COUNT).unwrap();
        let single_recv = recv_single.queue_recv_rcot(COUNT).unwrap();

        let (a, b, c, d) = futures::join!(
            send_base.flush(&mut send_ctx_base),
            recv_base.flush(&mut recv_ctx_base),
            send_single.flush(&mut send_ctx_single),
            recv_single.flush(&mut recv_ctx_single),
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        d.unwrap();

        assert!(send_single.is_detached());
        assert!(recv_single.is_detached());

        let (base_send, base_recv) = (base_send.await.unwrap(), base_recv.await.unwrap());
        assert_cot(delta, &base_recv.choices, &base_send.keys, &base_recv.msgs);
        let (single_send, single_recv) = (single_send.await.unwrap(), single_recv.await.unwrap());
        assert_cot(
            delta,
            &single_recv.choices,
            &single_send.keys,
            &single_recv.msgs,
        );

        // Second round: only the base clones participate. Without detaching,
        // this would wait forever for the single-flush handles.
        send_base.alloc(COUNT).unwrap();
        recv_base.alloc(COUNT).unwrap();
        let base_send = send_base.queue_send_rcot(COUNT).unwrap();
        let base_recv = recv_base.queue_recv_rcot(COUNT).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (a, b) = futures::join!(
                send_base.flush(&mut send_ctx_base),
                recv_base.flush(&mut recv_ctx_base),
            );
            a.unwrap();
            b.unwrap();
        })
        .await
        .expect("second flush must not wait for a detached single-flush handle");

        let (base_send, base_recv) = (base_send.await.unwrap(), base_recv.await.unwrap());
        assert_cot(delta, &base_recv.choices, &base_send.keys, &base_recv.msgs);

        // The single-flush handle still has its remaining budget available.
        assert_eq!(send_single.available(), COUNT);
        let single_send = send_single.try_send_rcot(COUNT).unwrap();
        let single_recv = recv_single.try_recv_rcot(COUNT).unwrap();
        assert_cot(
            delta,
            &single_recv.choices,
            &single_send.keys,
            &single_recv.msgs,
        );
    }

    #[test]
    fn test_shared_alloc_zero_is_noop() {
        let mut rng = StdRng::seed_from_u64(5);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));

        let mut sender = SharedRCOTSender::new(ideal_send);
        let mut receiver = SharedRCOTReceiver::new(ideal_recv);

        assert!(!sender.wants_flush());
        assert!(!receiver.wants_flush());

        sender.alloc(0).unwrap();
        receiver.alloc(0).unwrap();

        assert!(!sender.wants_flush());
        assert!(!receiver.wants_flush());
        assert!(sender.try_send_rcot(1).is_err());
        assert!(receiver.try_recv_rcot(1).is_err());
    }

    #[tokio::test]
    async fn test_single_flush_zero_budget() {
        const COUNT: usize = 8;

        let mut rng = StdRng::seed_from_u64(6);
        let delta = Block::random(&mut rng);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), delta);

        let send_base = SharedRCOTSender::new(ideal_send);
        let recv_base = SharedRCOTReceiver::new(ideal_recv);

        let mut sender = send_base.clone_single_flush(0);
        let mut receiver = recv_base.clone_single_flush(0);

        // A zero budget has no work to contribute, so the handles detach at
        // creation rather than waiting for a flush that would produce nothing.
        assert!(sender.is_detached());
        assert!(receiver.is_detached());
        assert_eq!(sender.budget(), 0);
        assert_eq!(sender.allocated(), 0);
        assert_eq!(sender.remaining(), 0);
        assert!(!sender.wants_flush());
        assert!(!receiver.wants_flush());

        sender.alloc(0).unwrap();
        receiver.alloc(0).unwrap();
        assert!(sender.alloc(1).is_err());
        assert!(receiver.alloc(1).is_err());
        assert!(sender.try_send_rcot(1).is_err());
        assert!(receiver.try_recv_rcot(1).is_err());

        let (mut send_ctx, mut recv_ctx) = test_st_context(8);
        sender.flush(&mut send_ctx).await.unwrap();
        receiver.flush(&mut recv_ctx).await.unwrap();
        assert!(sender.is_detached());
        assert!(receiver.is_detached());

        // The detached zero-budget handles must not keep the base handles from
        // running normal rounds.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            test_rcot(send_base, recv_base, COUNT, 2),
        )
        .await
        .expect("zero-budget handles must detach immediately");
    }

    #[tokio::test]
    async fn test_single_flush_drop_before_flush_releases_demand() {
        const COUNT: usize = 8;
        const BUDGET: usize = 16;

        let mut rng = StdRng::seed_from_u64(7);
        let delta = Block::random(&mut rng);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), delta);

        let send_base = SharedRCOTSender::new(ideal_send);
        let recv_base = SharedRCOTReceiver::new(ideal_recv);

        let send_single = send_base.clone_single_flush(BUDGET);
        let recv_single = recv_base.clone_single_flush(BUDGET);

        // The full budget is registered as outstanding demand at creation, so
        // the base handles want a flush even before either handle allocates.
        assert!(send_base.wants_flush());
        assert!(recv_base.wants_flush());
        assert!(!send_single.is_detached());
        assert!(!recv_single.is_detached());

        drop(send_single);
        drop(recv_single);

        // Dropping before the first flush must remove the demand, otherwise
        // the base handles would wait forever at the barrier.
        assert!(!send_base.wants_flush());
        assert!(!recv_base.wants_flush());

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            test_rcot(send_base, recv_base, COUNT, 2),
        )
        .await
        .expect("dropped single-flush handles must not block later flushes");
    }

    #[tokio::test]
    async fn test_single_flush_partial_allocation_produces_full_budget() {
        const BUDGET: usize = 16;
        const INITIAL: usize = 4;

        let mut rng = StdRng::seed_from_u64(8);
        let delta = Block::random(&mut rng);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), delta);

        let send_base = SharedRCOTSender::new(ideal_send);
        let recv_base = SharedRCOTReceiver::new(ideal_recv);

        let mut sender = send_base.clone_single_flush(BUDGET);
        let mut receiver = recv_base.clone_single_flush(BUDGET);

        assert!(!sender.is_detached());
        assert!(!receiver.is_detached());
        assert!(sender.wants_flush());
        assert!(receiver.wants_flush());
        assert_eq!(sender.budget(), BUDGET);
        assert_eq!(sender.allocated(), 0);
        assert_eq!(sender.remaining(), BUDGET);
        assert_eq!(sender.available(), 0);
        assert_eq!(receiver.available(), 0);

        sender.alloc(INITIAL).unwrap();
        receiver.alloc(INITIAL).unwrap();
        assert_eq!(sender.allocated(), INITIAL);
        assert_eq!(sender.remaining(), BUDGET - INITIAL);

        drop(send_base);
        drop(recv_base);

        let (mut send_ctx, mut recv_ctx) = test_st_context(8);
        let (send_res, recv_res) =
            futures::join!(sender.flush(&mut send_ctx), receiver.flush(&mut recv_ctx));
        send_res.unwrap();
        recv_res.unwrap();

        // The whole budget is produced by the single flush, regardless of how
        // much was allocated before it.
        assert!(sender.is_detached());
        assert!(receiver.is_detached());
        assert_eq!(sender.available(), BUDGET);
        assert_eq!(receiver.available(), BUDGET);
        assert_eq!(sender.allocated(), INITIAL);
        assert_eq!(sender.remaining(), BUDGET - INITIAL);

        // Queued operations still complete after detaching as long as they fit
        // in the remaining keys.
        let send_out = sender.queue_send_rcot(INITIAL).unwrap().await.unwrap();
        let recv_out = receiver.queue_recv_rcot(INITIAL).unwrap().await.unwrap();
        assert_eq!(send_out.id, recv_out.id);
        assert_cot(delta, &recv_out.choices, &send_out.keys, &recv_out.msgs);
        assert_eq!(sender.available(), BUDGET - INITIAL);
        assert_eq!(receiver.available(), BUDGET - INITIAL);

        // The rest of the budget may be allocated after the flush. This only
        // accounts for the claim; it does not schedule another flush.
        sender.alloc(BUDGET - INITIAL).unwrap();
        receiver.alloc(BUDGET - INITIAL).unwrap();
        assert_eq!(sender.allocated(), BUDGET);
        assert_eq!(sender.remaining(), 0);

        let err = sender.alloc(1).unwrap_err();
        assert!(
            err.to_string()
                .contains("budget 16, allocated 16, requested 1")
        );
        assert_eq!(sender.allocated(), BUDGET);
        assert_eq!(sender.remaining(), 0);

        let send_out = sender.try_send_rcot(BUDGET - INITIAL).unwrap();
        let recv_out = receiver.try_recv_rcot(BUDGET - INITIAL).unwrap();
        assert_eq!(send_out.id, recv_out.id);
        assert_cot(delta, &recv_out.choices, &send_out.keys, &recv_out.msgs);
        assert_eq!(sender.available(), 0);
        assert_eq!(receiver.available(), 0);
        assert!(sender.try_send_rcot(1).is_err());
        assert!(receiver.try_recv_rcot(1).is_err());
    }

    #[tokio::test]
    async fn test_multiple_single_flush_handles() {
        const BASE: usize = 4;
        const FIRST: usize = 5;
        const SECOND: usize = 7;

        let mut rng = StdRng::seed_from_u64(9);
        let delta = Block::random(&mut rng);
        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), delta);

        let mut send_base = SharedRCOTSender::new(ideal_send);
        let mut recv_base = SharedRCOTReceiver::new(ideal_recv);
        let mut send_first = send_base.clone_single_flush(FIRST);
        let mut recv_first = recv_base.clone_single_flush(FIRST);
        let mut send_second = send_base.clone_single_flush(SECOND);
        let mut recv_second = recv_base.clone_single_flush(SECOND);

        // Every single-flush handle registers its budget as demand when it is
        // created, even before any `alloc` call.
        assert!(send_base.wants_flush());
        assert!(recv_base.wants_flush());

        send_base.alloc(BASE).unwrap();
        recv_base.alloc(BASE).unwrap();
        send_first.alloc(FIRST / 2).unwrap();
        recv_first.alloc(FIRST / 2).unwrap();
        send_second.alloc(SECOND / 3).unwrap();
        recv_second.alloc(SECOND / 3).unwrap();

        // Each logical participant gets its own context pair. Only the leader
        // (the highest id, `second`) performs the actual inner flush.
        let (mut send_ctx_base, mut recv_ctx_base) = test_st_context(8);
        let (mut send_ctx_first, mut recv_ctx_first) = test_st_context(8);
        let (mut send_ctx_second, mut recv_ctx_second) = test_st_context(8);

        let base_send = send_base.queue_send_rcot(BASE).unwrap();
        let base_recv = recv_base.queue_recv_rcot(BASE).unwrap();
        let first_send = send_first.queue_send_rcot(FIRST).unwrap();
        let first_recv = recv_first.queue_recv_rcot(FIRST).unwrap();
        let second_send = send_second.queue_send_rcot(SECOND).unwrap();
        let second_recv = recv_second.queue_recv_rcot(SECOND).unwrap();

        let (a, b, c, d, e, f) = futures::join!(
            send_base.flush(&mut send_ctx_base),
            recv_base.flush(&mut recv_ctx_base),
            send_first.flush(&mut send_ctx_first),
            recv_first.flush(&mut recv_ctx_first),
            send_second.flush(&mut send_ctx_second),
            recv_second.flush(&mut recv_ctx_second),
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        d.unwrap();
        e.unwrap();
        f.unwrap();

        assert!(send_first.is_detached());
        assert!(recv_first.is_detached());
        assert!(send_second.is_detached());
        assert!(recv_second.is_detached());

        let (base_send, base_recv) = (base_send.await.unwrap(), base_recv.await.unwrap());
        assert_cot(delta, &base_recv.choices, &base_send.keys, &base_recv.msgs);
        let (first_send, first_recv) = (first_send.await.unwrap(), first_recv.await.unwrap());
        assert_cot(
            delta,
            &first_recv.choices,
            &first_send.keys,
            &first_recv.msgs,
        );
        let (second_send, second_recv) = (second_send.await.unwrap(), second_recv.await.unwrap());
        assert_cot(
            delta,
            &second_recv.choices,
            &second_send.keys,
            &second_recv.msgs,
        );

        assert_eq!(send_first.available(), 0);
        assert_eq!(send_second.available(), 0);
        assert_eq!(send_first.allocated(), FIRST / 2);
        assert_eq!(send_first.remaining(), FIRST - FIRST / 2);
        assert_eq!(send_second.allocated(), SECOND / 3);
        assert_eq!(send_second.remaining(), SECOND - SECOND / 3);

        // A later round with only the base handles must not wait for the
        // detached single-flush handles.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            test_rcot(send_base, recv_base, BASE, 2),
        )
        .await
        .expect("detached single-flush handles must not rejoin later rounds");
    }

    #[tokio::test]
    async fn test_shared_rcot() {
        let mut rng = StdRng::seed_from_u64(0);
        let n = 8;
        let cycles = 4;

        let (ideal_send, ideal_recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));

        let sender = SharedRCOTSender::new(ideal_send);
        let receiver = SharedRCOTReceiver::new(ideal_recv);

        let mut senders = vec![sender];
        let mut receivers = vec![receiver];
        for _ in 1..n {
            senders.push(senders[0].clone());
            receivers.push(receivers[0].clone());
        }

        // Drop a pair to make sure it is adaptive.
        senders.pop();
        receivers.pop();

        let tasks: Vec<_> = senders
            .into_iter()
            .zip(receivers)
            .map(|(send, recv)| tokio::spawn(test_rcot(send, recv, 128, cycles)))
            .collect();

        for task in tasks {
            task.await.unwrap();
        }
    }
}
