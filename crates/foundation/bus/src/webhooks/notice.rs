//! A notice and the one function that makes it.

/// What a notice reports.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum NoticeKind {
    /// A guard alert (kind 8 of the log).
    GuardAlert,
    /// The playbook slowed a program.
    Throttle,
    /// The playbook froze a tree.
    FreezeTree,
    /// The playbook froze the vault.
    FreezeVault,
    /// An emergency rotation of the KEK.
    EmergencyRotation,
    /// A withdrawal of a program's approvals.
    Revoke,
    /// An incident was opened.
    IncidentOpened,
    /// An incident was closed.
    IncidentClosed,
    /// A ransomware rollback.
    Rollback,
    /// A KEK rotation report.
    KekRotation,
    /// Notices were dropped by the outbox.
    OutboxDrops,
    /// A test notice (`crypthix notify test`).
    Test,
    /// The BPF guard was lost: the hardening mode went from Full to Degraded (O4, M-28).
    GuardLost,
}

impl NoticeKind {
    /// The code in a stored notice (1 to 13).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            NoticeKind::GuardAlert => 1,
            NoticeKind::Throttle => 2,
            NoticeKind::FreezeTree => 3,
            NoticeKind::FreezeVault => 4,
            NoticeKind::EmergencyRotation => 5,
            NoticeKind::Revoke => 6,
            NoticeKind::IncidentOpened => 7,
            NoticeKind::IncidentClosed => 8,
            NoticeKind::Rollback => 9,
            NoticeKind::KekRotation => 10,
            NoticeKind::OutboxDrops => 11,
            NoticeKind::Test => 12,
            NoticeKind::GuardLost => 13,
        }
    }

    /// The kind of a code, or `None` outside 1 to 13.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => NoticeKind::GuardAlert,
            2 => NoticeKind::Throttle,
            3 => NoticeKind::FreezeTree,
            4 => NoticeKind::FreezeVault,
            5 => NoticeKind::EmergencyRotation,
            6 => NoticeKind::Revoke,
            7 => NoticeKind::IncidentOpened,
            8 => NoticeKind::IncidentClosed,
            9 => NoticeKind::Rollback,
            10 => NoticeKind::KekRotation,
            11 => NoticeKind::OutboxDrops,
            12 => NoticeKind::Test,
            13 => NoticeKind::GuardLost,
            _ => return None,
        })
    }

    /// The name in a body.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            NoticeKind::GuardAlert => "guard_alert",
            NoticeKind::Throttle => "throttle",
            NoticeKind::FreezeTree => "freeze_tree",
            NoticeKind::FreezeVault => "freeze_vault",
            NoticeKind::EmergencyRotation => "emergency_rotation",
            NoticeKind::Revoke => "revoke",
            NoticeKind::IncidentOpened => "incident_opened",
            NoticeKind::IncidentClosed => "incident_closed",
            NoticeKind::Rollback => "rollback",
            NoticeKind::KekRotation => "kek_rotation",
            NoticeKind::OutboxDrops => "outbox_drops",
            NoticeKind::Test => "test",
            NoticeKind::GuardLost => "guard_lost",
        }
    }

    /// A syslog-style severity, 0 (emergency) to 7 (debug).
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            NoticeKind::FreezeVault | NoticeKind::EmergencyRotation => 1,
            NoticeKind::FreezeTree
            | NoticeKind::IncidentOpened
            | NoticeKind::Rollback
            | NoticeKind::GuardLost => 2,
            NoticeKind::GuardAlert | NoticeKind::Revoke | NoticeKind::OutboxDrops => 3,
            NoticeKind::Throttle => 4,
            NoticeKind::IncidentClosed | NoticeKind::KekRotation => 5,
            NoticeKind::Test => 6,
        }
    }
}

/// The most program hashes one notice names.
pub const MAX_PROGRAMS: usize = 8;

/// What may leave: no path, file name, canary location, key, passphrase or plaintext, since
/// there is no field that could hold one.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Notice {
    /// What happened.
    pub kind: NoticeKind,
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// A count (anomalies, dropped notices, files restored).
    pub count: u64,
    /// Hashes of the programs concerned, at most [`MAX_PROGRAMS`].
    pub programs: Vec<[u8; 32]>,
    /// The incident's entry number in the log.
    pub incident: Option<u64>,
}

/// What a producer knows about an event, including what must never leave. Only [`redact`]
/// reads it.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RawEvent {
    /// What happened.
    pub kind: NoticeKind,
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// A count.
    pub count: u64,
    /// Hashes of the programs concerned.
    pub programs: Vec<[u8; 32]>,
    /// The incident number.
    pub incident: Option<u64>,
    /// A path in the vault (never leaves).
    pub path: Option<String>,
    /// A file name (never leaves).
    pub file_name: Option<String>,
    /// Where a canary is (never leaves).
    pub canary_location: Option<String>,
    /// A program's path (never leaves).
    pub program_path: Option<String>,
    /// Free text from a producer (never leaves).
    pub detail: Option<String>,
    /// Key bytes (never leave).
    pub key_material: Vec<u8>,
    /// A passphrase (never leaves).
    pub passphrase: Option<String>,
    /// File content (never leaves).
    pub plaintext: Vec<u8>,
}

impl RawEvent {
    /// An event with nothing but its kind and time.
    #[must_use]
    pub fn new(kind: NoticeKind, time: u64) -> Self {
        Self {
            kind,
            time,
            count: 0,
            programs: Vec::new(),
            incident: None,
            path: None,
            file_name: None,
            canary_location: None,
            program_path: None,
            detail: None,
            key_material: Vec::new(),
            passphrase: None,
            plaintext: Vec::new(),
        }
    }
}

/// The only way to make a [`Notice`] from an event: it copies the kind, the time, the count, at
/// most [`MAX_PROGRAMS`] program hashes and the incident number, and nothing else.
#[must_use]
pub fn redact(raw: &RawEvent) -> Notice {
    Notice {
        kind: raw.kind,
        time: raw.time,
        count: raw.count,
        programs: raw.programs.iter().copied().take(MAX_PROGRAMS).collect(),
        incident: raw.incident,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [NoticeKind; 13] = [
        NoticeKind::GuardAlert,
        NoticeKind::Throttle,
        NoticeKind::FreezeTree,
        NoticeKind::FreezeVault,
        NoticeKind::EmergencyRotation,
        NoticeKind::Revoke,
        NoticeKind::IncidentOpened,
        NoticeKind::IncidentClosed,
        NoticeKind::Rollback,
        NoticeKind::KekRotation,
        NoticeKind::OutboxDrops,
        NoticeKind::Test,
        NoticeKind::GuardLost,
    ];

    #[test]
    fn every_kind_has_its_own_name_and_a_severity_in_range() {
        let mut names: Vec<&str> = ALL.iter().map(|kind| kind.name()).collect();
        assert!(names.iter().all(|name| !name.is_empty()));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL.len(), "names are unique");
        assert!(ALL.iter().all(|kind| kind.severity() <= 6));
    }

    #[test]
    fn codes_round_trip_and_nothing_else_decodes() {
        for kind in ALL {
            assert_eq!(NoticeKind::from_code(u64::from(kind.code())), Some(kind));
        }
        assert_eq!(NoticeKind::from_code(0), None);
        assert_eq!(NoticeKind::from_code(13), Some(NoticeKind::GuardLost));
        assert_eq!(NoticeKind::from_code(14), None);
    }

    #[test]
    fn redaction_keeps_the_allowed_fields_only() {
        let mut raw = RawEvent::new(NoticeKind::IncidentOpened, 1_700_000_000);
        raw.count = 5;
        raw.programs = vec![[1; 32], [2; 32]];
        raw.incident = Some(42);
        let notice = redact(&raw);
        assert_eq!(notice.kind, NoticeKind::IncidentOpened);
        assert_eq!(notice.time, 1_700_000_000);
        assert_eq!(notice.count, 5);
        assert_eq!(notice.programs, vec![[1; 32], [2; 32]]);
        assert_eq!(notice.incident, Some(42));
    }

    #[test]
    fn the_program_list_is_cut_at_its_bound() {
        let mut raw = RawEvent::new(NoticeKind::GuardAlert, 1);
        raw.programs = (0..20u8).map(|n| [n; 32]).collect();
        let notice = redact(&raw);
        assert_eq!(notice.programs.len(), MAX_PROGRAMS);
        assert_eq!(notice.programs[0], [0; 32]);
    }
}
