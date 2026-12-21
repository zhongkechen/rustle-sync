// SPDX-License-Identifier: MPL-2.0

//! POSIX owner/group records in signed file and directory metadata.

use std::fs::File;
use std::os::unix::fs::{fchown, MetadataExt};

use anyhow::{ensure, Context, Result};
use nix::unistd::{Gid, Group, Uid, User};

use crate::bencode::{bytes, dict, int, Value};

pub(super) fn publication_acl(status: &super::EntryMeta, mode: u8) -> Option<Value> {
    if mode == 0 {
        return None;
    }
    let (uid, gid) = (status.0.st_uid, status.0.st_gid);
    let user = User::from_uid(Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.name);
    let group = Group::from_gid(Gid::from_raw(gid))
        .ok()
        .flatten()
        .map(|g| g.name);
    // nix decodes names lossily. Never publish a substituted account name.
    let name = |value: Option<String>| {
        value
            .filter(|s| !s.contains(char::REPLACEMENT_CHARACTER))
            .unwrap_or_default()
    };
    acl_record(mode, uid, gid, status.mode(), &name(user), &name(group))
}

fn acl_record(mode: u8, uid: u32, gid: u32, bits: u32, user: &str, group: &str) -> Option<Value> {
    if mode == 0 || (mode == 2 && (user.is_empty() || group.is_empty())) {
        return None;
    }
    Some(dict([
        ("type", int(0)),
        ("perm", int((bits & 0o777) as usize)),
        ("uid", Value::Int(i64::from(uid))),
        ("gid", Value::Int(i64::from(gid))),
        ("un", bytes(user)),
        ("gn", bytes(group)),
    ]))
}

fn name(raw: &[u8]) -> Result<&str> {
    ensure!(
        !raw.is_empty() && !raw.contains(&0),
        "invalid POSIX account name"
    );
    let text = std::str::from_utf8(raw)?;
    ensure!(
        !text.contains(char::REPLACEMENT_CHARACTER),
        "invalid POSIX account name"
    );
    Ok(text)
}

#[derive(Debug, PartialEq)]
pub(super) struct Owner {
    uid: u32,
    gid: u32,
}

impl Owner {
    pub(super) fn matches(&self, status: &super::EntryMeta) -> bool {
        (self.uid, self.gid) == (status.0.st_uid, status.0.st_gid)
    }

    pub(super) fn apply(&self, file: &File) -> Result<()> {
        let current = file.metadata()?;
        if (current.uid(), current.gid()) != (self.uid, self.gid) {
            fchown(file, Some(self.uid), Some(self.gid))?;
        }
        Ok(())
    }
}

pub(super) fn resolve(main: &Value, mode: u8) -> Result<Option<Owner>> {
    let Some(records) = main.get("acl").filter(|_| mode != 0) else {
        return Ok(None);
    };
    let mut result = None;
    for record in records.list()? {
        if record.num("type")? != 0 {
            continue;
        }
        ensure!(result.is_none(), "duplicate POSIX ACL");
        let uid = u32::try_from(record.num("uid")?)?;
        let gid = u32::try_from(record.num("gid")?)?;
        let (user, group) = (record.data("un")?, record.data("gn")?);
        ensure!(
            uid != u32::MAX && gid != u32::MAX,
            "invalid POSIX account ID"
        );
        ensure!(
            (0..=0o777).contains(&record.num("perm")?),
            "invalid POSIX permissions"
        );
        ensure!(
            !user.contains(&0) && !group.contains(&0),
            "invalid POSIX account name"
        );
        let (uid, gid) = match mode {
            1 => (uid, gid),
            2 => {
                // A failed local name lookup never authorizes a numeric fallback.
                let user = User::from_name(name(user)?)?.context("unknown POSIX user")?;
                let group = Group::from_name(name(group)?)?.context("unknown POSIX group")?;
                let ids = (user.uid.as_raw(), group.gid.as_raw());
                ensure!(
                    ids.0 != u32::MAX && ids.1 != u32::MAX,
                    "invalid local POSIX account ID"
                );
                ids
            }
            _ => anyhow::bail!("invalid POSIX ACL mode"),
        };
        result = Some(Owner { uid, gid });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::decode;

    #[test]
    fn posix_publication_vectors() -> Result<()> {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../posix-acl-publication.json"))?;
        for case in cases {
            let mode = case["mode"].as_u64().unwrap() as u8;
            let user = case["user"].as_str().unwrap();
            let group = case["group"].as_str().unwrap();
            let actual = acl_record(mode, 12, 34, 0o106640, user, group);
            assert_eq!(
                actual.is_some(),
                case["publish"].as_bool().unwrap(),
                "{case}"
            );
            if let Some(record) = actual {
                assert_eq!(
                    record,
                    dict([
                        ("type", int(0)),
                        ("uid", int(12)),
                        ("gid", int(34)),
                        ("perm", int(0o640)),
                        ("un", bytes(user)),
                        ("gn", bytes(group)),
                    ])
                );
            }
        }
        Ok(())
    }

    #[test]
    fn signed_record_vectors() -> Result<()> {
        let cases: serde_json::Value = serde_json::from_str(include_str!("../posix-acl.json"))?;
        for case in cases.as_array().unwrap() {
            let main = decode(case["main"].as_str().unwrap().as_bytes())?;
            assert_eq!(resolve(&main, 0)?, None);
            let result = resolve(&main, 1);
            let expected = &case["expected"];
            if expected == "invalid" {
                assert!(result.is_err(), "{}", case["name"]);
                assert!(resolve(&main, 2).is_err(), "{}", case["name"]);
            } else if expected.is_null() {
                assert_eq!(result?, None);
            } else {
                let owner = result?.unwrap();
                assert_eq!(expected, &serde_json::json!([owner.uid, owner.gid]));
                assert!(resolve(&main, 2).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn name_mapping_uses_local_ids_even_when_peer_numbers_differ() -> Result<()> {
        let uid = Uid::current().as_raw();
        let gid = Gid::current().as_raw();
        let mut record = acl_record(
            2,
            uid,
            gid,
            0o640,
            &User::from_uid(Uid::current())?.unwrap().name,
            &Group::from_gid(Gid::current())?.unwrap().name,
        )
        .unwrap();
        record.put("uid", Value::Int((uid ^ 1).into()));
        record.put("gid", Value::Int((gid ^ 1).into()));
        let main = dict([("acl", Value::List(vec![record]))]);
        assert_eq!(resolve(&main, 2)?, Some(Owner { uid, gid }));
        assert_eq!(
            resolve(&main, 1)?,
            Some(Owner {
                uid: uid ^ 1,
                gid: gid ^ 1
            })
        );
        Ok(())
    }
}
