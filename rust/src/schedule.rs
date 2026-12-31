// SPDX-License-Identifier: MPL-2.0

//! Portable weekly transfer policy, shared by daemon and native fixtures.

use crate::local_clock::LocalHour;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct Schedule {
    pub(crate) enabled: bool,
    pub(crate) rules: Vec<Rule>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    day: u8,
    start: u8,
    end: u8,
    down_limit: i64,
    up_limit: i64,
}

impl Schedule {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(self.rules.len() <= 168, "too many weekly transfer rules");
        let mut hours = [[false; 24]; 7];
        for rule in &self.rules {
            ensure!(
                rule.day < 7
                    && rule.start < rule.end
                    && rule.end <= 24
                    && (-1..=i32::MAX as i64).contains(&rule.down_limit)
                    && (-1..=i32::MAX as i64).contains(&rule.up_limit),
                "invalid weekly transfer rule"
            );
            for hour in &mut hours[rule.day as usize][rule.start as usize..rule.end as usize] {
                ensure!(!*hour, "weekly transfer rules overlap");
                *hour = true;
            }
        }
        Ok(())
    }

    fn current(&self, read_clock: impl FnOnce() -> Option<LocalHour>) -> Option<&Rule> {
        if !self.enabled || self.rules.is_empty() {
            return None;
        }
        let local = read_clock()?;
        self.rules
            .iter()
            .find(|rule| local.matches(rule.day, rule.start, rule.end))
    }

    /// The matching weekly rule overrides the global rates for both
    /// directions. A disabled/unavailable clock uses the global limits.
    pub(crate) fn effective_rates(
        &self,
        download: i64,
        upload: i64,
        read_clock: impl FnOnce() -> Option<LocalHour>,
    ) -> (i64, i64) {
        self.current(read_clock)
            .map_or((download, upload), |rule| (rule.down_limit, rule.up_limit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_clock::current_local_hour;
    use crate::rate::Rates;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    // A bounded real socket fixture, not a daemon or its wire protocol.
    // Only a direction admitted by the production rate and manual-pause
    // guards is allowed to transfer content. In the receive direction this
    // fixture also holds the real download-commit guard; it does not run
    // the daemon's file installation code.
    fn transfer(rates: &Rates, paused: &AtomicBool, uploading: bool, allowed: bool) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut sender = TcpStream::connect(listener.local_addr()?)?;
        let (mut receiver, _) = listener.accept()?;
        sender.set_write_timeout(Some(Duration::from_secs(2)))?;
        receiver.set_read_timeout(Some(Duration::from_millis(150)))?;
        let payload = [0x5a; 4096];
        let rate = if uploading {
            &rates.upload
        } else {
            &rates.download
        };
        let permit = rate.wait(payload.len(), || !paused.load(Ordering::Acquire));
        if allowed {
            permit?;
            let _commit = if uploading {
                None
            } else {
                Some(rates.download_commit(paused)?)
            };
            sender.write_all(&payload)?;
            let mut received = [0u8; 4096];
            receiver.read_exact(&mut received)?;
            assert_eq!(received, payload);
            rate.record(payload.len());
        } else {
            assert!(permit.is_err());
            if !uploading {
                assert!(rates.download_commit(paused).is_err());
            }
            let mut unexpected = [0u8; 1];
            let error = receiver.read(&mut unexpected).unwrap_err();
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
        }
        Ok(())
    }

    #[test]
    fn weekly_policy_drives_real_socket_and_reloaded_schedule() -> Result<()> {
        let actual = current_local_hour().expect("native local clock");
        let anchor = (0..168)
            .find(|hour| actual.matches(hour / 24, hour % 24, hour % 24 + 1))
            .unwrap();
        let civil = |offset: u8| {
            let hour = (u16::from(anchor) + u16::from(offset)) % 168;
            LocalHour::from_sunday((hour / 24 + 1) % 7, hour % 24).unwrap()
        };
        assert_eq!(civil(0), actual);
        let schedule = Schedule {
            enabled: true,
            rules: [(0, 0, 64), (1, 64, 0), (2, 0, 0)]
                .into_iter()
                .map(|(offset, down_limit, up_limit)| {
                    let hour = (anchor + offset) % 168;
                    Rule {
                        day: hour / 24,
                        start: hour % 24,
                        end: hour % 24 + 1,
                        down_limit,
                        up_limit,
                    }
                })
                .collect(),
        };
        schedule.validate()?;
        let rates = Rates::new(32, 48)?;
        let paused = AtomicBool::new(false);
        let check = |schedule: &Schedule, rates: &Rates, offset, manual, down, up| -> Result<()> {
            let effective = schedule.effective_rates(32, 48, || Some(civil(offset)));
            assert_eq!(effective, (down, up));
            rates.apply_policy(&paused, manual, effective.0, effective.1);
            assert_eq!(
                paused.load(Ordering::Acquire),
                manual || down == 0 && up == 0
            );
            transfer(rates, &paused, false, !manual && down != 0)?;
            transfer(rates, &paused, true, !manual && up != 0)?;
            Ok(())
        };
        // Real local-clock selection, then deterministic future civil hours.
        assert_eq!(schedule.effective_rates(32, 48, || Some(actual)), (0, 64));
        check(&schedule, &rates, 0, false, 0, 64)?;
        check(&schedule, &rates, 1, false, 64, 0)?;
        check(&schedule, &rates, 2, false, 0, 0)?;
        check(&schedule, &rates, 3, true, 32, 48)?;
        // The daemon's schedule uses this same serde representation. Reload
        // the schedule into fresh production rate state across fixture restart.
        let mut file = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(file.as_file_mut(), &schedule)?;
        file.as_file_mut().sync_all()?;
        let restored: Schedule = serde_json::from_reader(std::fs::File::open(file.path())?)?;
        restored.validate()?;
        let restarted = Rates::new(32, 48)?;
        check(&restored, &restarted, 3, true, 32, 48)?;
        check(&restored, &restarted, 3, false, 32, 48)?;
        assert_eq!(restarted.download.statistics(false).2, 4096);
        assert_eq!(restarted.upload.statistics(false).2, 4096);
        assert_eq!(restored.effective_rates(32, 48, || None), (32, 48));
        Ok(())
    }
}
