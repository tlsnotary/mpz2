//! Browser port of `crates/common/benches/context.rs`.
//!
//! The map workloads, item counts, and in-memory context pair are shared
//! verbatim via `#[path]` from
//! `crates/common/benches/support/context_body.rs`.
//!
//! ST groups use the JS event loop. MT groups install the mpz global web-worker
//! pool and drive each sample on the persistent rayon worker, matching the
//! other wasm MT benches.
//!
//! Run with (from `crates/wasm-bench`):
//!   cargo +nightly bench --bench common_context                 (ST)
//!   cargo +nightly bench --bench common_context --features rayon (MT)

use core::time::Duration;
use std::hint::black_box;

use wasm_bindgen_test::{Criterion, Instant, wasm_bindgen_bench, wasm_bindgen_test_configure};

#[path = "../../../common/benches/support/context_body.rs"]
#[allow(dead_code)] // MT-only builds don't use `context_pair`.
mod body;

#[cfg(feature = "rayon")]
#[path = "../support/pools.rs"]
mod pools;
#[cfg(feature = "rayon")]
#[path = "../../../common/benches/support/mem_mux.rs"]
mod mem_mux;

#[cfg(feature = "rayon")]
use mem_mux::mem_mux_pair;
#[cfg(feature = "rayon")]
use mpz_common::Session;

wasm_bindgen_test_configure!(run_in_browser);

#[cfg(not(feature = "rayon"))]
#[wasm_bindgen_bench]
async fn map_st(_c: &mut Criterion) {
    // Native benches use sample_size(30); the macro's criterion can't be
    // reconfigured.
    let mut c = Criterion::default()
        .with_location(file!(), module_path!())
        .sample_size(10);

    for &n in body::ITEM_COUNTS {
        let items = vec![0u64; n];
        c.bench_async_function(&format!("context/map_cpu/empty/{n}"), move |b| {
            let items = items.clone();
            Box::pin(b.iter_custom_future(move |iters| {
                let items = items.clone();
                async move {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        // Setup is untimed.
                        let (mut ctx, _peer) = body::context_pair(64 * 1024);
                        let items = items.clone();

                        let start = Instant::now();
                        let out = body::run_empty_map(&mut ctx, items).await;
                        total += start.elapsed();

                        black_box(out);
                    }
                    total
                }
            }))
        })
        .await;

        let items = vec![0u64; n];
        c.bench_async_function(&format!("context/map_cpu/busy/{n}"), move |b| {
            let items = items.clone();
            Box::pin(b.iter_custom_future(move |iters| {
                let items = items.clone();
                async move {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        // Setup is untimed.
                        let (mut ctx, _peer) = body::context_pair(64 * 1024);
                        let items = items.clone();

                        let start = Instant::now();
                        let out = body::run_busy_map(&mut ctx, items).await;
                        total += start.elapsed();

                        black_box(out);
                    }
                    total
                }
            }))
        })
        .await;

        let items = vec![0u64; n];
        c.bench_async_function(&format!("context/map_pingpong_mem/{n}"), move |b| {
            let items = items.clone();
            Box::pin(b.iter_custom_future(move |iters| {
                let items = items.clone();
                async move {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        // Setup is untimed.
                        let (mut a, mut b) = body::context_pair(64 * 1024);
                        let items = items.clone();

                        let start = Instant::now();
                        body::run_pingpong_map(&mut a, &mut b, items).await;
                        total += start.elapsed();
                    }
                    total
                }
            }))
        })
        .await;
    }
}

#[cfg(feature = "rayon")]
fn mt_session() -> Session {
    let (mux, _peer) = mem_mux_pair(64 * 1024);
    Session::builder().build(mux).unwrap()
}

#[cfg(feature = "rayon")]
fn mt_session_pair() -> (Session, Session) {
    let (mux_a, mux_b) = mem_mux_pair(64 * 1024);

    (
        Session::builder().build(mux_a).unwrap(),
        Session::builder().build(mux_b).unwrap(),
    )
}

#[cfg(feature = "rayon")]
#[wasm_bindgen_bench]
async fn map_mt(_c: &mut Criterion) {
    // Native benches use sample_size(20); the macro's criterion can't be
    // reconfigured.
    let mut c = Criterion::default()
        .with_location(file!(), module_path!())
        .sample_size(10);

    pools::init_mpz().await;
    pools::init_rayon_worker().await;

    for &n in body::ITEM_COUNTS {
        let items = vec![0u64; n];
        c.bench_async_function(&format!("context/map_cpu_mt/empty/{n}"), move |b| {
            let items = items.clone();
            Box::pin(b.iter_custom_future(move |iters| {
                let items = items.clone();
                async move {
                    pools::submit_rayon(move || {
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            pools::tick();
                            let session = mt_session();
                            let mut ctx = session.new_context().unwrap();
                            let items = items.clone();
                            let start = Instant::now();
                            let out = futures::executor::block_on(body::run_empty_map(
                                &mut ctx, items,
                            ));
                            total += start.elapsed();
                            black_box(out);
                        }
                        total
                    })
                    .await
                }
            }))
        })
        .await;

        let items = vec![0u64; n];
        c.bench_async_function(&format!("context/map_cpu_mt/busy/{n}"), move |b| {
            let items = items.clone();
            Box::pin(b.iter_custom_future(move |iters| {
                let items = items.clone();
                async move {
                    pools::submit_rayon(move || {
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            pools::tick();
                            let session = mt_session();
                            let mut ctx = session.new_context().unwrap();
                            let items = items.clone();
                            let start = Instant::now();
                            let out = futures::executor::block_on(body::run_busy_map(
                                &mut ctx, items,
                            ));
                            total += start.elapsed();
                            black_box(out);
                        }
                        total
                    })
                    .await
                }
            }))
        })
        .await;

        let items = vec![0u64; n];
        c.bench_async_function(&format!("context/map_pingpong_mem_mt/{n}"), move |b| {
            let items = items.clone();
            Box::pin(b.iter_custom_future(move |iters| {
                let items = items.clone();
                async move {
                    pools::submit_rayon(move || {
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            pools::tick();
                            let (session_a, session_b) = mt_session_pair();
                            let (mut a, mut b) = (
                                session_a.new_context().unwrap(),
                                session_b.new_context().unwrap(),
                            );
                            let items = items.clone();
                            let start = Instant::now();
                            futures::executor::block_on(body::run_pingpong_map(
                                &mut a, &mut b, items,
                            ));
                            total += start.elapsed();
                        }
                        total
                    })
                    .await
                }
            }))
        })
        .await;
    }
}
