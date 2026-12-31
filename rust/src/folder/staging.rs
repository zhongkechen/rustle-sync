// SPDX-License-Identifier: MPL-2.0

//! Drain private local staging at graceful daemon shutdown.
//! A process can exit before detached reconciliation workers run their
//! destructors. Admission must close before waiting, and no network work
//! should hold a staging lease.

use std::io;
use std::sync::{Arc, Condvar, Mutex, OnceLock};

#[derive(Debug, Default)]
struct State {
    closed: bool,
    active: usize,
}

#[derive(Debug, Default)]
pub(super) struct StagingGate {
    state: Mutex<State>,
    drained: Condvar,
}

impl StagingGate {
    pub(super) fn enter(self: &Arc<Self>) -> io::Result<StagingLease> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "daemon is stopping local staging",
            ));
        }
        state.active += 1;
        Ok(StagingLease(Arc::clone(self)))
    }

    pub(super) fn close(&self) {
        self.state.lock().unwrap().closed = true;
    }

    pub(super) fn wait_drained(&self) {
        let state = self.state.lock().unwrap();
        drop(
            self.drained
                .wait_while(state, |state| state.active != 0)
                .unwrap(),
        );
    }
}

#[derive(Debug)]
pub(super) struct StagingLease(Arc<StagingGate>);

impl Drop for StagingLease {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.active -= 1;
        if state.active == 0 {
            self.0.drained.notify_all();
        }
    }
}

pub(super) fn gate() -> &'static Arc<StagingGate> {
    static GATE: OnceLock<Arc<StagingGate>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(StagingGate::default()))
}

pub(crate) fn drain_local_staging() {
    let gate = gate();
    gate.close();
    gate.wait_drained();
}
