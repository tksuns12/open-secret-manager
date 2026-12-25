// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn backup_reminder_matches_desktop_1_day_unbacked_and_30_day_after_backup_rules() {
    let dir = tempfile::tempdir().unwrap();
    let start = 1_800_000_000;
    let age_of = |id: [u8; 32], recovery: bool, at: u64| {
        let age = backup_age_with(dir.path(), &id, recovery, None, at);
        (age.days, age.due)
    };
    let age = |at| age_of([1; 32], true, at);

    // Never backed up: starts counting on first look, due after 1 whole day.
    assert_eq!(age(start), (None, false));
    assert_eq!(age(start + DAY - 1), (None, false));
    assert_eq!(age(start + DAY), (None, true));
    assert_eq!(age(start + 30 * DAY), (None, true));

    // Local backup resets countdown to 30 whole days.
    note_local_backup(dir.path(), &[1; 32], start + 31 * DAY).unwrap();
    assert_eq!(age(start + 31 * DAY + 3_600), (Some(0), false));
    assert_eq!(age(start + 61 * DAY - 1), (Some(29), false));
    assert_eq!(age(start + 61 * DAY), (Some(30), true));

    // Phone without recovery enabled cannot back up, so never due.
    assert_eq!(age_of([1; 32], false, start + 90 * DAY), (Some(59), false));

    // Clock moved backwards never underflows or falsely triggers reminder.
    assert_eq!(age(start), (Some(0), false));

    // A different vault ID starts counting fresh.
    assert_eq!(age_of([2; 32], true, start + 100 * DAY), (None, false));
    assert_eq!(age_of([2; 32], true, start + 101 * DAY), (None, true));

    // Corrupt file is ignored safely and resets counting.
    std::fs::write(dir.path().join(RECORD_FILE), b"not json").unwrap();
    assert_eq!(age_of([2; 32], true, start + 200 * DAY), (None, false));
}

#[test]
fn cross_device_osm_backups_note_merges_with_local_record() {
    let dir = tempfile::tempdir().unwrap();
    let start = 1_800_000_000;
    let other = Some("9f8e7d6c".to_owned());
    let age = |noted: Option<(u64, Option<String>)>, at: u64| {
        let age = backup_age_with(dir.path(), &[1; 32], true, noted, at);
        (age.days, age.due, age.device)
    };

    assert_eq!(age(None, start), (None, false, None));
    assert_eq!(age(None, start + DAY), (None, true, None));

    // Another device's recent backup clears the reminder and names that device.
    let noted = Some((start + 29 * DAY, other.clone()));
    assert_eq!(
        age(noted.clone(), start + 30 * DAY),
        (Some(1), false, other.clone())
    );

    // A newer backup on this phone supersedes the other device's note.
    note_local_backup(dir.path(), &[1; 32], start + 40 * DAY).unwrap();
    assert_eq!(age(noted, start + 41 * DAY), (Some(1), false, None));

    // Vault's own note authored by this phone names no other device and expires at 30 days.
    assert_eq!(
        age(Some((start + 50 * DAY, None)), start + 80 * DAY),
        (Some(30), true, None)
    );

    // A later backup on another device wins again.
    assert_eq!(
        age(Some((start + 60 * DAY, other.clone())), start + 80 * DAY),
        (Some(20), false, other)
    );
}

#[cfg(unix)]
#[test]
fn symlink_backups_json_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside.json");
    std::fs::write(&outside, b"{}").unwrap();
    std::os::unix::fs::symlink(&outside, dir.path().join(RECORD_FILE)).unwrap();

    let err = note_local_backup(dir.path(), &[3; 32], 1_800_000_000).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(std::fs::read(&outside).unwrap(), b"{}");
}
