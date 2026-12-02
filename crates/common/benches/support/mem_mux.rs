//! Minimal in-memory mux for the native MT context benches.
//!
//! Mirrors the `test_framed_mux` test helper, but is available to bench targets
//! (which cannot enable the `test-utils` feature of the crate under test) and
//! uses the same framed `Io` path as the single-threaded benches.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
};

use mpz_common::{io::Io, mux::Mux};
use tokio::io::{DuplexStream, duplex};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};

type Endpoint = Compat<DuplexStream>;

#[derive(Debug, Default)]
struct State {
    exists: HashSet<Vec<u8>>,
    waiting_a: HashMap<Vec<u8>, Endpoint>,
    waiting_b: HashMap<Vec<u8>, Endpoint>,
}

#[derive(Debug, Clone, Copy)]
enum Role {
    A,
    B,
}

/// A framed mux over in-memory duplex streams.
#[derive(Debug, Clone)]
pub struct MemMux {
    role: Role,
    buffer: usize,
    state: Arc<Mutex<State>>,
}

impl Mux for MemMux {
    fn open(&self, id: &[u8]) -> Result<Io, io::Error> {
        let mut state = self.state.lock().unwrap();

        if let Some(endpoint) = match self.role {
            Role::A => state.waiting_a.remove(id),
            Role::B => state.waiting_b.remove(id),
        } {
            return Ok(Io::from_io(endpoint));
        }

        if !state.exists.insert(id.to_vec()) {
            return Err(io::Error::other("duplicate stream id"));
        }

        let (a, b) = duplex(self.buffer);
        let (a, b) = (a.compat(), b.compat());

        match self.role {
            Role::A => {
                state.waiting_b.insert(id.to_vec(), b);
                Ok(Io::from_io(a))
            }
            Role::B => {
                state.waiting_a.insert(id.to_vec(), a);
                Ok(Io::from_io(b))
            }
        }
    }
}

/// Creates a connected pair of in-memory muxes.
pub fn mem_mux_pair(buffer: usize) -> (MemMux, MemMux) {
    let state = Arc::new(Mutex::new(State::default()));

    (
        MemMux {
            role: Role::A,
            buffer,
            state: state.clone(),
        },
        MemMux {
            role: Role::B,
            buffer,
            state,
        },
    )
}
