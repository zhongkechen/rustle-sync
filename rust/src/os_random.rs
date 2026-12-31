// SPDX-License-Identifier: MPL-2.0

//! Shared OS-backed randomness for transport and cryptographic callers.

use rand::{rngs::SysRng, TryRng};

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut random = [0; N];
    SysRng
        .try_fill_bytes(&mut random)
        .expect("OS randomness is unavailable");
    random
}
