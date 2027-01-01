// SPDX-License-Identifier: MPL-2.0

//! Shared OS-backed randomness for transport and cryptographic callers.

use std::mem::MaybeUninit;

pub(crate) fn random<const N: usize>() -> [u8; N] {
    // SysRng previously filled a zero-initialized array through getrandom.
    // The same OS backend exposes an initialized slice only on success.
    // Neither uninitialized storage nor a default value can escape.
    let mut storage = [MaybeUninit::uninit(); N];
    getrandom::fill_uninit(&mut storage)
        .expect("OS randomness is unavailable")
        .try_into()
        .expect("OS randomness length changed")
}

#[cfg(test)]
mod tests {
    use super::random;

    #[test]
    fn os_random_array_lengths_and_independent_samples() {
        assert!(random::<0>().is_empty());
        let _id: [u8; 2] = random();
        let first: [u8; 32] = random();
        assert_ne!(first, random::<32>());
    }
}
