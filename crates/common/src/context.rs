//! Execution context.

#[cfg(any(test, feature = "test-utils"))]
mod test;

use std::sync::Arc;

use futures::future::{self, BoxFuture, Either};

#[cfg(any(test, feature = "test-utils"))]
pub use test::{
    RecordedMtData, RecordingDuplex, ReplayDuplex, recording_mt_context,
    recording_mt_context_with_limit, recording_mt_context_with_spawn_and_limit,
    recording_st_context, recording_st_context_with_limit, replay_mt_context,
    replay_mt_context_with_limit, replay_mt_context_with_spawn_and_limit, replay_st_context,
    test_mt_context, test_mt_context_with_spawn, test_st_context,
};

use crate::{ContextId, io::Io, mux::Mux, thread_pool::ThreadPool};

/// Default maximum number of [`map`](Context::map) items processed
/// concurrently, and with it the number of reusable lane channels a context
/// can open. Both parties must agree on this value, so it is a fixed constant
/// rather than data- or timing-dependent.
pub const DEFAULT_CONCURRENCY_LIMIT: usize = 32;

/// A task execution context.
///
/// Each context owns an I/O channel and a [`ContextId`]. Use [`join`],
/// [`try_join`], [`map`] etc. to run sub-tasks concurrently; whether they
/// actually execute in parallel depends on how the context was built.
///
/// [`join`]: Self::join
/// [`try_join`]: Self::try_join
/// [`map`]: Self::map
pub struct Context {
    id: ContextId,
    /// Default stream for this context.
    io: Io,
    /// Mux used to open this context's stream and to fork child streams.
    mux: Arc<dyn Mux + Send + Sync>,
    /// Pool for parallel execution; `None` runs sub-tasks cooperatively on the
    /// caller's future.
    pool: Option<ThreadPool>,
    /// Maximum number of [`map`](Context::map) items processed concurrently.
    concurrency_limit: usize,
    /// Sub-namespace counter incremented on each fork.
    fork_counter: u32,
    /// Namespace for this context's reusable [`map`](Context::map) lanes,
    /// allocated lazily on the first non-empty map.
    map_lane_root: Option<ContextId>,
    /// Reusable lane contexts, indexed by lane number. Lanes are opened lazily
    /// and kept alive until this context is dropped so sequential `map` calls
    /// can reuse them.
    map_lanes: Vec<Option<Context>>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("id", &self.id)
            .field("io", &self.io)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// Creates a new cooperative context from a mux.
    ///
    /// The root stream is opened from `mux`. Sub-tasks spawned via [`join`],
    /// [`try_join`], etc. are polled cooperatively on the caller's thread and
    /// use additional streams from the same mux. [`map`](Context::map) is
    /// sequential by default; configure a [`Session`](crate::Session) with a
    /// higher concurrency limit for cooperative map lanes.
    ///
    /// [`join`]: Self::join
    /// [`try_join`]: Self::try_join
    pub fn new_single_threaded<M>(mux: M) -> Result<Self, std::io::Error>
    where
        M: Mux + Send + Sync + 'static,
    {
        let id = ContextId::default();
        let mux: Arc<dyn Mux + Send + Sync> = Arc::new(mux);
        let io = mux.open(id.as_ref())?;

        Ok(Self::new_with_mux(id, io, mux, None, 1))
    }

    pub(crate) fn for_session(
        id: ContextId,
        mux: Arc<dyn Mux + Send + Sync>,
        pool: Option<ThreadPool>,
        concurrency_limit: usize,
    ) -> Result<Self, std::io::Error> {
        let io = mux.open(id.as_ref())?;

        Ok(Self::new_with_mux(id, io, mux, pool, concurrency_limit))
    }

    fn new_with_mux(
        id: ContextId,
        io: Io,
        mux: Arc<dyn Mux + Send + Sync>,
        pool: Option<ThreadPool>,
        concurrency_limit: usize,
    ) -> Self {
        Self {
            id,
            io,
            mux,
            pool,
            concurrency_limit,
            fork_counter: 0,
            map_lane_root: None,
            map_lanes: Vec::new(),
        }
    }

    fn child(&self, id: ContextId) -> Result<Self, ContextError> {
        let io = self.mux.open(id.as_ref()).map_err(ContextError::mux)?;
        Ok(Self::new_with_mux(
            id,
            io,
            self.mux.clone(),
            self.pool.clone(),
            self.concurrency_limit,
        ))
    }

    fn next_fork(&mut self) -> ContextId {
        let base = self.id.child(self.fork_counter);
        self.fork_counter += 1;
        base
    }

    /// Returns the context ID.
    pub fn id(&self) -> &ContextId {
        &self.id
    }

    /// Returns a reference to the I/O channel.
    pub fn io(&self) -> &Io {
        &self.io
    }

    /// Returns a mutable reference to the I/O channel.
    pub fn io_mut(&mut self) -> &mut Io {
        &mut self.io
    }

    /// Applies `f` to each item concurrently, returning the results in input
    /// order.
    ///
    /// # Channel usage
    ///
    /// Items are distributed round-robin over at most
    /// `concurrency_limit` *lanes*, each of which owns a single child context
    /// and processes its items sequentially. Lanes are owned by this context,
    /// derived from a lane namespace allocated once on the first non-empty
    /// `map`, and reused by subsequent `map` calls. A lane's channel is opened
    /// lazily the first time the lane is used and stays open until this context
    /// is dropped, so repeated `map` calls do not open new channels. The total
    /// number of channels opened for this context is at most
    /// `min(largest batch, concurrency_limit)`, and that is also the
    /// concurrency bound.
    ///
    /// The lane assignment (`index % lanes`) and the order of items within a
    /// lane depend only on the item index, so both parties derive an identical
    /// channel layout and an identical per-channel message order. Both must
    /// configure the same limit — see
    /// [`SessionBuilder::concurrency_limit`](crate::SessionBuilder::concurrency_limit).
    ///
    /// # Requirements on `f`
    ///
    /// Items may share a channel — both within one call and across sequential
    /// calls on the same context, because lanes are reused — so each
    /// invocation must consume exactly the messages its counterpart produced,
    /// on every path, including early returns. Items sharing a channel are not
    /// isolated from each other: messages one item leaves unread are read by
    /// the next item (or the next `map` call) on that channel, and since they
    /// carry the same wire types this is not detected.
    ///
    /// # Failure
    ///
    /// Not a recovery boundary. If any item fails, the results of this call
    /// and of every subsequent operation on this session are meaningless.
    pub async fn map<F, T, R>(&mut self, items: Vec<T>, f: F) -> Result<Vec<R>, ContextError>
    where
        F: for<'a> Fn(&'a mut Context, T) -> BoxFuture<'a, R> + Clone + Send + 'static,
        T: Send + 'static,
        R: Send + 'static,
    {
        let len = items.len();

        // A context with a concurrency limit of one has no lanes to reuse:
        // `map` runs sequentially on this context's own stream. Empty calls
        // still consume a fork index to keep peers in sync.
        if self.concurrency_limit <= 1 {
            if len == 0 {
                let _ = self.next_fork();
                return Ok(Vec::new());
            }
            let mut results = Vec::with_capacity(len);
            for item in items {
                results.push(f(self, item).await);
            }
            return Ok(results);
        }

        // Consume one fork index per `map` call, including empty calls. Only
        // the first non-empty call reserves that index for its lane namespace;
        // later calls reuse the namespace's lanes. Advancing the counter on
        // every call keeps the fork layout of subsequent join/try_join calls
        // deterministic and identical on both peers.
        let fork = self.next_fork();
        if len == 0 {
            return Ok(Vec::new());
        }

        let lanes = len.min(self.concurrency_limit);
        let lane_root = self.map_lane_root.get_or_insert(fork).clone();
        if self.map_lanes.len() < lanes {
            self.map_lanes.resize_with(lanes, || None);
        }

        let pool = self.pool.clone();
        let mut queues: Vec<Vec<T>> = (0..lanes)
            .map(|_| Vec::with_capacity(len.div_ceil(lanes)))
            .collect();
        for (i, item) in items.into_iter().enumerate() {
            queues[i % lanes].push(item);
        }

        // Open every missing lane's channel before spawning any task. `child`
        // only opens the channel and never touches the wire, so this makes
        // channel-open failure atomic: either every lane starts, or none do.
        // Existing lanes are left untouched, and any newly opened lanes stay
        // in the pool. Interleaving open and spawn instead would let a later
        // lane's open failure drop `tasks`, cancelling already-running earlier
        // lanes mid-message and desyncing the peer.
        for lane in 0..lanes {
            if self.map_lanes[lane].is_none() {
                let lane_index = u32::try_from(lane).expect("lane count fits in u32");
                let ctx = self.child(lane_root.child(lane_index))?;
                self.map_lanes[lane] = Some(ctx);
            }
        }

        // Take the lanes out of the pool for the duration of this call; the
        // tasks own them (they must be `'static` to run on a thread pool) and
        // return them so subsequent `map` calls reuse the same channels.
        let mut ctxs = Vec::with_capacity(lanes);
        for slot in self.map_lanes.iter_mut().take(lanes) {
            ctxs.push(slot.take().expect("lane was ensured above"));
        }

        let mut tasks = Vec::with_capacity(lanes);
        for (mut ctx, queue) in ctxs.into_iter().zip(queues) {
            let f = f.clone();
            tasks.push(run(pool.as_ref(), async move {
                let mut results = Vec::with_capacity(queue.len());
                for item in queue {
                    results.push(f(&mut ctx, item).await);
                }
                (results, ctx)
            }));
        }

        // Interleave lane outputs back into input order: lane `l`'s j-th
        // result corresponds to original index `l + j * lanes`, the mirror
        // of how items were scattered into lanes above. Return each lane's
        // context to the pool for reuse.
        let mut iters = Vec::with_capacity(lanes);
        for (lane, (results, ctx)) in future::join_all(tasks).await.into_iter().enumerate() {
            self.map_lanes[lane] = Some(ctx);
            iters.push(results.into_iter());
        }
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(iters[i % lanes].next().expect("one result per item"));
        }
        Ok(out)
    }

    /// Runs `a` and `b` concurrently and returns both results.
    pub async fn join<A, B, RA, RB>(&mut self, a: A, b: B) -> Result<(RA, RB), ContextError>
    where
        A: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, RA> + Send + 'static,
        B: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, RB> + Send + 'static,
        RA: Send + 'static,
        RB: Send + 'static,
    {
        let parent_id = self.next_fork();
        let pool = self.pool.clone();
        let mut ctx_a = self.child(parent_id.child(0))?;
        let mut ctx_b = self.child(parent_id.child(1))?;

        let task_a = run(pool.as_ref(), async move { a(&mut ctx_a).await });
        let task_b = run(pool.as_ref(), async move { b(&mut ctx_b).await });
        Ok(future::join(task_a, task_b).await)
    }

    /// Like [`Context::join`], but short-circuits as soon as either branch
    /// returns an error, potentially cancelling the other.
    pub async fn try_join<A, B, RA, RB, E>(
        &mut self,
        a: A,
        b: B,
    ) -> Result<Result<(RA, RB), E>, ContextError>
    where
        A: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RA, E>> + Send + 'static,
        B: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RB, E>> + Send + 'static,
        RA: Send + 'static,
        RB: Send + 'static,
        E: Send + 'static,
    {
        let parent_id = self.next_fork();
        let pool = self.pool.clone();
        let mut ctx_a = self.child(parent_id.child(0))?;
        let mut ctx_b = self.child(parent_id.child(1))?;

        let task_a = run(pool.as_ref(), async move { a(&mut ctx_a).await });
        let task_b = run(pool.as_ref(), async move { b(&mut ctx_b).await });
        Ok(future::try_join(task_a, task_b).await)
    }

    /// Same as [`Context::try_join`], but with three branches.
    pub async fn try_join3<A, B, C, RA, RB, RC, E>(
        &mut self,
        a: A,
        b: B,
        c: C,
    ) -> Result<Result<(RA, RB, RC), E>, ContextError>
    where
        A: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RA, E>> + Send + 'static,
        B: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RB, E>> + Send + 'static,
        C: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RC, E>> + Send + 'static,
        RA: Send + 'static,
        RB: Send + 'static,
        RC: Send + 'static,
        E: Send + 'static,
    {
        let parent_id = self.next_fork();
        let pool = self.pool.clone();
        let mut ctx_a = self.child(parent_id.child(0))?;
        let mut ctx_b = self.child(parent_id.child(1))?;
        let mut ctx_c = self.child(parent_id.child(2))?;

        let task_a = run(pool.as_ref(), async move { a(&mut ctx_a).await });
        let task_b = run(pool.as_ref(), async move { b(&mut ctx_b).await });
        let task_c = run(pool.as_ref(), async move { c(&mut ctx_c).await });
        Ok(future::try_join3(task_a, task_b, task_c).await)
    }

    /// Same as [`Context::try_join`], but with four branches.
    pub async fn try_join4<A, B, C, D, RA, RB, RC, RD, E>(
        &mut self,
        a: A,
        b: B,
        c: C,
        d: D,
    ) -> Result<Result<(RA, RB, RC, RD), E>, ContextError>
    where
        A: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RA, E>> + Send + 'static,
        B: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RB, E>> + Send + 'static,
        C: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RC, E>> + Send + 'static,
        D: for<'a> FnOnce(&'a mut Context) -> BoxFuture<'a, Result<RD, E>> + Send + 'static,
        RA: Send + 'static,
        RB: Send + 'static,
        RC: Send + 'static,
        RD: Send + 'static,
        E: Send + 'static,
    {
        let parent_id = self.next_fork();
        let pool = self.pool.clone();
        let mut ctx_a = self.child(parent_id.child(0))?;
        let mut ctx_b = self.child(parent_id.child(1))?;
        let mut ctx_c = self.child(parent_id.child(2))?;
        let mut ctx_d = self.child(parent_id.child(3))?;

        let task_a = run(pool.as_ref(), async move { a(&mut ctx_a).await });
        let task_b = run(pool.as_ref(), async move { b(&mut ctx_b).await });
        let task_c = run(pool.as_ref(), async move { c(&mut ctx_c).await });
        let task_d = run(pool.as_ref(), async move { d(&mut ctx_d).await });
        Ok(future::try_join4(task_a, task_b, task_c, task_d).await)
    }
}

/// Spawns `fut` on `pool` if one is provided, otherwise yields the future
/// as-is. The output type is identical either way.
fn run<F>(pool: Option<&ThreadPool>, fut: F) -> impl std::future::Future<Output = F::Output> + Send
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match pool {
        Some(pool) => Either::Left(crate::thread_pool::spawn_on(pool, fut)),
        None => Either::Right(fut),
    }
}

/// Error for [`Context`].
#[derive(Debug, thiserror::Error)]
#[error("context mux error: {source}")]
pub struct ContextError {
    #[source]
    source: std::io::Error,
}

impl ContextError {
    fn mux(source: std::io::Error) -> Self {
        Self { source }
    }
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use serio::{SinkExt, StreamExt};

    use super::*;
    use crate::{mux::test_framed_mux, session::SessionBuilder};

    #[test]
    fn test_single_threaded_opens_root_stream() {
        let (mux_a, mux_b) = test_framed_mux(8);
        let mut a = Context::new_single_threaded(mux_a).unwrap();
        let mut b = Context::new_single_threaded(mux_b).unwrap();

        block_on(async {
            a.io_mut().send(42u32).await.unwrap();
            let value: u32 = b.io_mut().next().await.unwrap().unwrap();
            assert_eq!(value, 42);
        });
    }

    #[test]
    fn test_try_join_forks_distinct_child_streams() {
        let (mux, _peer) = test_framed_mux(8);
        let mut ctx = Context::new_single_threaded(mux).unwrap();
        let parent_id = ctx.id().clone();

        let (a, b) = block_on(ctx.try_join(
            |ctx| Box::pin(async move { Ok::<_, std::io::Error>(ctx.id().clone()) }),
            |ctx| Box::pin(async move { Ok::<_, std::io::Error>(ctx.id().clone()) }),
        ))
        .unwrap()
        .unwrap();

        let fork_id = parent_id.child(0);
        assert_eq!(a, fork_id.child(0));
        assert_eq!(b, fork_id.child(1));
        assert_ne!(a, b);
        assert_eq!(ctx.fork_counter, 1);
    }

    #[test]
    fn test_map_with_one_lane_does_not_fork() {
        let (mux, _peer) = test_framed_mux(8);
        let mut ctx = Context::new_single_threaded(mux).unwrap();

        let results = block_on(ctx.map(vec![1u32, 2, 3], |_ctx, item| {
            Box::pin(async move { item * 2 })
        }))
        .unwrap();

        assert_eq!(results, vec![2, 4, 6]);
        assert_eq!(ctx.fork_counter, 0);
    }

    #[test]
    fn test_map_with_multiple_lanes_forks() {
        let (mux, _peer) = test_framed_mux(8);
        let session = SessionBuilder::default()
            .cooperative()
            .concurrency_limit(2)
            .build(mux)
            .unwrap();
        let mut ctx = session.new_context().unwrap();

        let results = block_on(ctx.map(vec![1u32, 2, 3, 4], |_ctx, item| {
            Box::pin(async move { item * 2 })
        }))
        .unwrap();

        assert_eq!(results, vec![2, 4, 6, 8]);
        assert_eq!(ctx.fork_counter, 1);
    }

    #[test]
    fn test_nested_fork_uses_child_namespace() {
        let (mux, _peer) = test_framed_mux(8);
        let mut ctx = Context::new_single_threaded(mux).unwrap();
        let root_id = ctx.id().clone();

        let first_fork = ctx.next_fork();
        assert_eq!(first_fork, root_id.child(0));

        let second_fork = ctx.next_fork();
        assert_eq!(second_fork, root_id.child(1));
        assert_ne!(first_fork, second_fork);

        let mut child = ctx.child(first_fork.clone()).unwrap();
        assert_eq!(child.fork_counter, 0);
        assert_eq!(child.next_fork(), first_fork.child(0));
    }
}
