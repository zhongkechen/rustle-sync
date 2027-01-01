// SPDX-License-Identifier: MPL-2.0

//! Host-local civil time for weekly transfer rules (not elapsed time).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalHour {
    day: u8,
    hour: u8,
}

impl LocalHour {
    pub(crate) fn from_sunday(day: u16, hour: u16) -> Option<Self> {
        if day > 6 || hour > 23 {
            return None;
        }
        Some(Self {
            day: ((day + 6) % 7) as u8,
            hour: hour as u8,
        })
    }

    pub(crate) fn matches(self, day: u8, start: u8, end: u8) -> bool {
        self.day == day && (start..end).contains(&self.hour)
    }
}

#[cfg(unix)]
pub(crate) fn current_local_hour() -> Option<LocalHour> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let now: libc::time_t = now.as_secs().try_into().ok()?;
    let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
    // localtime_r initializes the caller-owned structure on success.
    let local = unsafe { libc::localtime_r(&now, local.as_mut_ptr()).as_ref()? };
    LocalHour::from_sunday(
        local.tm_wday.try_into().ok()?,
        local.tm_hour.try_into().ok()?,
    )
}

#[cfg(windows)]
pub(crate) use windows::current_local_hour;

#[cfg(windows)]
mod windows {
    use super::LocalHour;
    use std::mem::MaybeUninit;

    // Windows SYSTEMTIME, with wDayOfWeek numbered Sunday=0.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTime(utc: *mut SystemTime);
        fn SystemTimeToTzSpecificLocalTimeEx(
            zone: *const std::ffi::c_void,
            utc: *const SystemTime,
            local: *mut SystemTime,
        ) -> i32;
    }

    pub(crate) fn current_local_hour() -> Option<LocalHour> {
        let mut utc = MaybeUninit::<SystemTime>::uninit();
        let mut local = MaybeUninit::<SystemTime>::uninit();
        // GetSystemTime initializes utc. A null zone selects the current
        // Windows time zone, including its dynamic daylight-saving rules.
        unsafe {
            GetSystemTime(utc.as_mut_ptr());
            if SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), utc.as_ptr(), local.as_mut_ptr())
                == 0
            {
                return None;
            }
            let local = local.assume_init();
            LocalHour::from_sunday(local.day_of_week, local.hour)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // A deterministic US Pacific-style timezone, not the test host's
        // timezone. Explicit rules exercise Windows DST conversion without
        // modifying machine or process-global timezone settings.
        #[repr(C)]
        struct TimeZoneInformation {
            bias: i32,
            standard_name: [u16; 32],
            standard_date: SystemTime,
            standard_bias: i32,
            daylight_name: [u16; 32],
            daylight_date: SystemTime,
            daylight_bias: i32,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn SystemTimeToTzSpecificLocalTime(
                zone: *const TimeZoneInformation,
                utc: *const SystemTime,
                local: *mut SystemTime,
            ) -> i32;
            fn GetLocalTime(local: *mut SystemTime);
        }

        #[test]
        fn native_clock_matches_windows_local_time() {
            // A boundary during the calls can change the hour, so bracket
            // the production read with two independent OS local-time reads.
            fn read() -> LocalHour {
                let mut local = MaybeUninit::<SystemTime>::uninit();
                unsafe {
                    GetLocalTime(local.as_mut_ptr());
                    let local = local.assume_init();
                    LocalHour::from_sunday(local.day_of_week, local.hour).unwrap()
                }
            }
            let before = read();
            let actual = super::super::current_local_hour().unwrap();
            let after = read();
            assert!(actual == before || actual == after);
        }

        #[test]
        fn native_explicit_timezone_vectors() {
            let zone = TimeZoneInformation {
                bias: 480,
                standard_name: [0; 32],
                standard_date: SystemTime {
                    month: 11,
                    day: 1,
                    day_of_week: 0,
                    hour: 2,
                    ..SystemTime::default()
                },
                standard_bias: 0,
                daylight_name: [0; 32],
                daylight_date: SystemTime {
                    month: 3,
                    day: 2,
                    day_of_week: 0,
                    hour: 2,
                    ..SystemTime::default()
                },
                daylight_bias: -60,
            };
            for vector in super::super::tests::vectors() {
                let utc = SystemTime {
                    year: vector[0].try_into().unwrap(),
                    month: vector[1].try_into().unwrap(),
                    day: vector[2].try_into().unwrap(),
                    hour: vector[3].try_into().unwrap(),
                    minute: vector[4].try_into().unwrap(),
                    ..SystemTime::default()
                };
                let mut local = MaybeUninit::<SystemTime>::uninit();
                unsafe {
                    assert_ne!(
                        SystemTimeToTzSpecificLocalTime(&zone, &utc, local.as_mut_ptr()),
                        0,
                        "{vector:?}"
                    );
                    let local = local.assume_init();
                    let hour = LocalHour::from_sunday(local.day_of_week, local.hour).unwrap();
                    assert_eq!(
                        (i32::from(hour.day), i32::from(hour.hour)),
                        (vector[6], vector[7]),
                        "{vector:?}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn vectors() -> impl Iterator<Item = Vec<i32>> {
        include_str!("local_clock_vectors.tsv")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                line.split_whitespace()
                    .map(|v| v.parse().unwrap())
                    .collect()
            })
    }

    #[test]
    fn weekly_rule_vectors() {
        // Sunday 23–24 and Monday 00–01, 08–09, plus Sunday
        // 01–02 (repeated fall hour), 02–03 (skipped spring hour).
        let rules = [
            (6, 23, 24, 1),
            (0, 0, 1, 2),
            (0, 8, 9, 3),
            (6, 1, 2, 4),
            (6, 2, 3, 5),
        ];
        for vector in vectors() {
            let clock =
                LocalHour::from_sunday(((vector[6] + 1) % 7) as u16, vector[7] as u16).unwrap();
            let selected = rules
                .iter()
                .find(|&&(day, start, end, _)| clock.matches(day, start, end))
                .map_or(0, |rule| rule.3);
            assert_eq!(selected, vector[8], "{vector:?}");
        }
        assert_eq!(LocalHour::from_sunday(7, 1), None);
        assert_eq!(LocalHour::from_sunday(1, 24), None);
    }

    #[cfg(unix)]
    #[test]
    fn native_clock_has_valid_day_and_hour() {
        assert!(current_local_hour().is_some());
    }
}
