// SPDX-License-Identifier: MPL-2.0

//! Bounded parser for the one-entry private Windows DACL, independent of FFI.
const FILE_ALL_ACCESS: u32 = 0x1f01ff;

pub(crate) fn sid_bytes(bytes: &[u8]) -> Option<&[u8]> {
    // SID revision 1, six identifier-authority bytes, up to 15 subauthorities.
    let count = usize::from(*bytes.get(1)?);
    if bytes.first() != Some(&1) || count > 15 {
        return None;
    }
    bytes.get(..8 + count * 4)
}

pub(crate) fn private_acl_matches(acl: &[u8], user: &[u8], directory: bool) -> bool {
    fn le16(bytes: &[u8], start: usize) -> Option<u16> {
        Some(u16::from_le_bytes(
            bytes.get(start..start + 2)?.try_into().ok()?,
        ))
    }
    // The ACL_SIZE_INFORMATION::AclBytesInUse slice excludes free capacity.
    // ACL has an eight-byte header; ACCESS_ALLOWED_ACE has an eight-byte
    // header+mask followed by the entire binary SID.
    if acl.len() < 16
        || !matches!(acl[0], 2 | 4)
        || le16(acl, 2).is_none_or(|size| usize::from(size) < acl.len())
        || le16(acl, 4) != Some(1)
        || sid_bytes(user) != Some(user)
    {
        return false;
    }
    let ace = &acl[8..];
    if ace[0] != 0
        || ace[1] != if directory { 3 } else { 0 }
        || le16(ace, 2).map(usize::from) != Some(ace.len())
        || u32::from_le_bytes(ace[4..8].try_into().unwrap()) != FILE_ALL_ACCESS
    {
        return false;
    }
    let sid = &ace[8..];
    sid_bytes(sid) == Some(sid) && sid == user
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(directory: bool) -> (Vec<u8>, Vec<u8>) {
        // S-1-5-21, synthetic byte vector; never used for a real account.
        let sid = vec![1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
        let ace_size = (8 + sid.len()) as u16;
        let acl_size = 8 + ace_size;
        let mut acl = vec![2, 0];
        acl.extend_from_slice(&acl_size.to_le_bytes());
        acl.extend_from_slice(&[1, 0, 0, 0, 0, if directory { 3 } else { 0 }]);
        acl.extend_from_slice(&ace_size.to_le_bytes());
        acl.extend_from_slice(&FILE_ALL_ACCESS.to_le_bytes());
        acl.extend_from_slice(&sid);
        (acl, sid)
    }

    #[test]
    fn exact_private_acl_including_directory_inheritance() {
        for directory in [false, true] {
            let (mut acl, sid) = fixture(directory);
            assert!(private_acl_matches(&acl, &sid, directory));
            assert!(!private_acl_matches(&acl, &sid, !directory));
            // A valid ACL may contain unused space beyond AclBytesInUse.
            let capacity = (acl.len() + 8) as u16;
            acl[2..4].copy_from_slice(&capacity.to_le_bytes());
            assert!(private_acl_matches(&acl, &sid, directory));
        }
    }

    #[test]
    fn malformed_or_nonprivate_aces_fail_closed() {
        let (acl, sid) = fixture(false);
        for n in 0..acl.len() {
            assert!(!private_acl_matches(&acl[..n], &sid, false));
        }
        for (index, value) in [
            (0, 0),
            (2, 1),
            (4, 0),
            (4, 2),
            (8, 1),
            (9, 0x10),
            (10, 4),
            (10, 255),
            (12, 0),
            (16, 0),
            (17, 15),
            (17, 16),
            (24, 22),
        ] {
            let mut changed = acl.clone();
            changed[index] = value;
            assert!(
                !private_acl_matches(&changed, &sid, false),
                "offset {index}"
            );
        }
        assert!(!private_acl_matches(&acl, &sid[..sid.len() - 1], false));
        let mut extra = acl.clone();
        extra.extend_from_slice(&[0; 4]);
        assert!(!private_acl_matches(&extra, &sid, false));
    }
}
