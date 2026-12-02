//! Benchmarks for the single-threaded `Context::map` path.
//!
//! Run with:
//!
//! ```text
//! cargo bench -p mpz-common --bench context
//! ```
//!
//! Groups:
//!
//! - `context/map_cpu/empty`: pure `map` overhead.
//! - `context/map_cpu/busy`: CPU-bound work per item.
//! - `context/map_pingpong_mem`: each item sends a message on the context's I/O
//!   and receives its echo, over an in-memory duplex.
//! - `context/map_cpu_mt/{empty,busy}`: the same CPU workloads on a `Session`
//!   backed by a thread pool, using the default concurrency limit.
//! - `context/map_pingpong_mem_mt`: the ping-pong workload on two pooled
//!   sessions sharing one in-memory mux, using the default concurrency limit.
//!
//! The ST map workloads and the in-memory context pair live in
//! `support/context_body.rs` and are shared verbatim with the browser bench at
//! `crates/wasm-bench/benches/common/context.rs`. The MT groups additionally
//! use `support/mem_mux.rs` for mux-backed session streams.

use std::{hint::black_box, time::Duration};

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use mpz_common::{Session, ThreadPool};
use tokio::runtime::Runtime;

#[path = "support/context_body.rs"]
mod body;
#[path = "support/mem_mux.rs"]
mod mem_mux;

use mem_mux::mem_mux_pair;

fn map_cpu(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("context/map_cpu");
    group.sample_size(30);

    for &n in body::ITEM_COUNTS {
        group.throughput(Throughput::Elements(n as u64));

        let (mut ctx, _peer) = body::context_pair(64 * 1024);
        let items = vec![0u64; n];

        group.bench_with_input(BenchmarkId::new("empty", n), &n, |b, _| {
            b.iter_batched(
                || items.clone(),
                |items| {
                    let out = rt.block_on(body::run_empty_map(&mut ctx, items));
                    black_box(out);
                },
                BatchSize::SmallInput,
            );
        });

        group.bench_with_input(BenchmarkId::new("busy", n), &n, |b, _| {
            b.iter_batched(
                || items.clone(),
                |items| {
                    let out = rt.block_on(body::run_busy_map(&mut ctx, items));
                    black_box(out);
                },
                BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

fn map_pingpong_mem(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let (mut a, mut b) = body::context_pair(64 * 1024);

    let mut group = c.benchmark_group("context/map_pingpong_mem");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(5));

    for &n in body::ITEM_COUNTS {
        group.throughput(Throughput::Elements(n as u64));
        let items = vec![0u64; n];

        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |bencher, _| {
            bencher.iter_batched(
                || items.clone(),
                |items| {
                    rt.block_on(body::run_pingpong_map(&mut a, &mut b, items));
                },
                BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

fn mt_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
}

fn mt_pool(threads: usize) -> ThreadPool {
    ThreadPool::builder().num_threads(threads).build().unwrap()
}

fn mt_session(threads: usize) -> Session {
    let (mux, _peer) = mem_mux_pair(64 * 1024);
    Session::builder()
        .pool(mt_pool(threads))
        .build(mux)
        .unwrap()
}

fn mt_session_pair(threads: usize) -> (Session, Session) {
    let (mux_a, mux_b) = mem_mux_pair(64 * 1024);
    let pool = mt_pool(threads);

    let a = Session::builder().pool(pool.clone()).build(mux_a).unwrap();
    let b = Session::builder().pool(pool).build(mux_b).unwrap();

    (a, b)
}

fn map_cpu_mt(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let threads = mt_threads();

    let mut group = c.benchmark_group("context/map_cpu_mt");
    group.sample_size(20);

    for &n in body::ITEM_COUNTS {
        group.throughput(Throughput::Elements(n as u64));

        let session = mt_session(threads);
        let mut ctx = session.new_context().unwrap();
        let items = vec![0u64; n];

        group.bench_with_input(BenchmarkId::new("empty", n), &n, |b, _| {
            b.iter_batched(
                || items.clone(),
                |items| {
                    let out = rt.block_on(body::run_empty_map(&mut ctx, items));
                    black_box(out);
                },
                BatchSize::SmallInput,
            );
        });

        group.bench_with_input(BenchmarkId::new("busy", n), &n, |b, _| {
            b.iter_batched(
                || items.clone(),
                |items| {
                    let out = rt.block_on(body::run_busy_map(&mut ctx, items));
                    black_box(out);
                },
                BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

fn map_pingpong_mem_mt(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let threads = mt_threads();

    let mut group = c.benchmark_group("context/map_pingpong_mem_mt");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(5));

    for &n in body::ITEM_COUNTS {
        group.throughput(Throughput::Elements(n as u64));

        let (session_a, session_b) = mt_session_pair(threads);
        let (mut a, mut b) = (
            session_a.new_context().unwrap(),
            session_b.new_context().unwrap(),
        );
        let items = vec![0u64; n];

        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |bencher, _| {
            bencher.iter_batched(
                || items.clone(),
                |items| {
                    rt.block_on(body::run_pingpong_map(&mut a, &mut b, items));
                },
                BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    map_cpu,
    map_pingpong_mem,
    map_cpu_mt,
    map_pingpong_mem_mt
);
criterion_main!(benches);
