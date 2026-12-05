//! Decoy files and keys, made from the canary seed and shaped like the vault's own files
//! (A6, A-14, M-23, T-23).
//!
//! The plan is a pure function of the seed, a sample of the vault's real files and the paths
//! that are taken, so it needs no clock and no disk. What a decoy looks like follows the real
//! files: its size is one a real file has, its modification time lies within the real files'
//! range, its mode is what a secret or a document of that kind has, and it sits in a folder
//! that already holds real files.

use crypthix_crypto::canary as stream;
use crypthix_crypto::key::KdfKey;

/// The most canaries one vault holds.
pub const MAX_CANARIES: usize = 24;
/// The fewest the planner makes for a non-empty request.
pub const MIN_CANARIES: usize = 4;
/// The largest a `.env` decoy may be: real `.env` files are small.
const ENV_MOST: u64 = 4096;

/// What a canary imitates.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum CanaryKind {
    /// A `.env` file.
    Env,
    /// An SSH private key or its public half (a honey key).
    SshKey,
    /// A cloud credentials file (a honey key).
    CloudCredentials,
    /// A document: notes, a to-do list.
    Document,
}

/// What the planner knows of one real file of the vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FileSample {
    /// The folder, with no leading or trailing slash (empty for the top).
    pub dir: Vec<u8>,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, Unix seconds.
    pub mtime: u64,
    /// Mode bits.
    pub mode: u32,
}

/// One decoy to put in the vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Canary {
    /// The exact path, no leading slash.
    pub path: Vec<u8>,
    /// What it imitates.
    pub kind: CanaryKind,
    /// The bytes.
    pub content: Vec<u8>,
    /// Mode bits.
    pub mode: u32,
    /// Modification time, Unix seconds.
    pub mtime: u64,
    /// The nanoseconds of the modification time: a file written through the mount has them,
    /// so a decoy has them too (M-23).
    pub mtime_nanos: u32,
}

/// Numbers drawn at once: 32 numbers are 256 bytes, eight blocks of the stream.
const DRAWN_AT_ONCE: usize = 32;

/// A deterministic stream of numbers from the seed, [`DRAWN_AT_ONCE`] numbers for each context
/// of the canary stream, so one expansion serves many draws.
struct Draw<'a> {
    seed: &'a KdfKey,
    counter: u64,
    used: usize,
    block: [u8; DRAWN_AT_ONCE * 8],
}

impl<'a> Draw<'a> {
    fn new(seed: &'a KdfKey) -> Self {
        Self {
            seed,
            counter: 0,
            used: DRAWN_AT_ONCE,
            block: [0; DRAWN_AT_ONCE * 8],
        }
    }

    fn next(&mut self) -> u64 {
        if self.used == DRAWN_AT_ONCE {
            let context = [b"plan/".as_slice(), &self.counter.to_be_bytes()].concat();
            stream::stream(self.seed, &context, &mut self.block);
            self.counter += 1;
            self.used = 0;
        }
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&self.block[self.used * 8..self.used * 8 + 8]);
        self.used += 1;
        u64::from_be_bytes(bytes)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n.max(1) as u64).unwrap_or(0)
    }

    fn pick<'t, T>(&mut self, items: &'t [T]) -> &'t T {
        &items[self.below(items.len())]
    }
}

const ENV_NAMES: [&str; 4] = [".env", ".env.local", ".env.production", ".env.development"];
const DOC_NAMES: [&str; 5] = [
    "notes.md",
    "todo.txt",
    "meeting-notes.txt",
    "draft.txt",
    "ideas.md",
];
const ENV_KEYS: [&str; 12] = [
    "DATABASE_URL",
    "REDIS_URL",
    "SECRET_KEY",
    "API_TOKEN",
    "STRIPE_KEY",
    "SENTRY_DSN",
    "SMTP_PASSWORD",
    "JWT_SECRET",
    "AWS_REGION",
    "PORT",
    "NODE_ENV",
    "LOG_LEVEL",
];
const WORDS: [&str; 24] = [
    "review",
    "the",
    "release",
    "plan",
    "with",
    "team",
    "before",
    "friday",
    "update",
    "budget",
    "numbers",
    "call",
    "about",
    "migration",
    "schedule",
    "follow",
    "up",
    "on",
    "open",
    "tasks",
    "draft",
    "send",
    "notes",
    "later",
];
const COMMENTS: [&str; 3] = ["dev@workstation", "me@laptop", "ci@build"];
const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Lines from `line` until exactly `size` bytes are filled: whole lines while they fit, then
/// one comment line of the rest, so the file ends in a newline like a real one.
fn fill(
    size: usize,
    draw: &mut Draw<'_>,
    mut line: impl FnMut(&mut Draw<'_>) -> String,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    for _ in 0..4096 {
        let next = line(draw);
        if out.len() + next.len() > size {
            break;
        }
        out.extend_from_slice(next.as_bytes());
    }
    let rest = size - out.len();
    match rest {
        0 => {}
        1 => out.push(b'\n'),
        _ => {
            out.push(b'#');
            for _ in 0..rest - 2 {
                out.push(*draw.pick(ALNUM));
            }
            out.push(b'\n');
        }
    }
    out
}

fn env_file(size: usize, draw: &mut Draw<'_>) -> Vec<u8> {
    fill(size, draw, |draw| {
        let key = *draw.pick(&ENV_KEYS);
        let value = match key {
            "DATABASE_URL" => format!("postgres://app:{}@localhost:5432/app", token(draw, 16)),
            "REDIS_URL" => "redis://localhost:6379/0".to_owned(),
            "AWS_REGION" => "us-east-1".to_owned(),
            "PORT" => "3000".to_owned(),
            "NODE_ENV" => "development".to_owned(),
            "LOG_LEVEL" => "info".to_owned(),
            "SENTRY_DSN" => format!("https://{}@o4501.ingest.sentry.io/1234", token(draw, 32)),
            _ => token(draw, 40),
        };
        format!("{key}={value}\n")
    })
}

fn document(size: usize, draw: &mut Draw<'_>) -> Vec<u8> {
    fill(size, draw, |draw| {
        let count = 6 + draw.below(6);
        let words: Vec<&str> = (0..count).map(|_| *draw.pick(&WORDS)).collect();
        format!("{}\n", words.join(" "))
    })
}

fn token(draw: &mut Draw<'_>, len: usize) -> String {
    (0..len).map(|_| char::from(*draw.pick(ALNUM))).collect()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .fold(0_u32, |acc, b| (acc << 8) | u32::from(*b))
            << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(
                    BASE64[usize::try_from((n >> (18 - 6 * i)) & 63).unwrap_or(0)],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// An armor line of an OpenSSH private key; the word is a parameter so no source file holds
/// the whole marker of a private key.
fn armor(word: &str) -> String {
    format!("-----{word} OPENSSH PRIVATE KEY-----\n")
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The public blob and the private file of an OpenSSH Ed25519 key (PROTOCOL.key).
fn ssh_key(seed: &KdfKey, path: &[u8], comment: &str) -> (Vec<u8>, Vec<u8>) {
    let (private, public) = stream::ed25519(seed, path);
    let mut blob = Vec::new();
    put_string(&mut blob, b"ssh-ed25519");
    put_string(&mut blob, &public);
    let mut check = [0_u8; 4];
    stream::stream(seed, &[path, b"/check"].concat(), &mut check);
    let mut section = Vec::new();
    section.extend_from_slice(&check);
    section.extend_from_slice(&check);
    section.extend_from_slice(&blob);
    put_string(&mut section, &[private.as_slice(), &public].concat());
    put_string(&mut section, comment.as_bytes());
    for pad in 1..=8_u8 {
        if section.len() % 8 == 0 {
            break;
        }
        section.push(pad);
    }
    let mut file = b"openssh-key-v1\0".to_vec();
    put_string(&mut file, b"none");
    put_string(&mut file, b"none");
    put_string(&mut file, b"");
    file.extend_from_slice(&1_u32.to_be_bytes());
    put_string(&mut file, &blob);
    put_string(&mut file, &section);
    let mut text = armor("BEGIN");
    let encoded = base64(&file);
    for line in encoded.as_bytes().chunks(70) {
        text.push_str(std::str::from_utf8(line).unwrap_or_default());
        text.push('\n');
    }
    text.push_str(&armor("END"));
    (blob, text.into_bytes())
}

fn cloud_file(seed: &KdfKey, path: &[u8]) -> Vec<u8> {
    let mut raw = [0_u8; 56];
    stream::stream(seed, &[path, b"/cloud"].concat(), &mut raw);
    let id: String = raw[..16]
        .iter()
        .map(|b| char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[usize::from(*b) % 32]))
        .collect();
    let secret: String = raw[16..]
        .iter()
        .map(|b| char::from(BASE64[usize::from(*b) % 64]))
        .collect();
    format!("[default]\naws_access_key_id = AKIA{id}\naws_secret_access_key = {secret}\n")
        .into_bytes()
}

fn join(dir: &[u8], rest: &str) -> Vec<u8> {
    if dir.is_empty() {
        rest.as_bytes().to_vec()
    } else {
        [dir, b"/", rest.as_bytes()].concat()
    }
}

/// The real files' range of times and a size to imitate.
struct Shape<'a> {
    files: &'a [FileSample],
    low: u64,
    high: u64,
    now: u64,
}

impl Shape<'_> {
    /// A size of a real file of at most `most` bytes (a `.env` is small, a note may be large),
    /// and a size in the usual range when no real file is that small.
    fn size(&self, draw: &mut Draw<'_>, most: u64) -> usize {
        let small: Vec<u64> = self
            .files
            .iter()
            .map(|file| file.size)
            .filter(|size| (32..=most).contains(size))
            .collect();
        let size = if small.is_empty() {
            200 + draw.below(1800) as u64
        } else {
            *draw.pick(&small)
        };
        usize::try_from(size.clamp(32, most)).unwrap_or(32)
    }

    /// A time within the real files' range, with a nanosecond part like theirs.
    fn mtime(&self, draw: &mut Draw<'_>) -> (u64, u32) {
        let nanos = u32::try_from(1 + draw.next() % 999_999_999).unwrap_or(1);
        if self.files.is_empty() {
            return (self.now.saturating_sub(draw.next() % (180 * 86_400)), nanos);
        }
        let base = draw.pick(self.files).mtime;
        let secs = (base + draw.next() % 86_400).min(self.high).max(self.low);
        (secs, nanos)
    }
}

/// The state of one planning run.
struct Planner<'a> {
    seed: &'a KdfKey,
    shape: Shape<'a>,
    taken: &'a dyn Fn(&[u8]) -> bool,
    draw: Draw<'a>,
    out: Vec<Canary>,
}

impl Planner<'_> {
    fn usable(&self, path: &[u8]) -> bool {
        !(self.taken)(path) && self.out.iter().all(|c| c.path != path)
    }

    fn text(&mut self, kind: CanaryKind, dir: &[u8]) {
        let (names, mode_from_files): (&[&str], bool) = match kind {
            CanaryKind::Env => (&ENV_NAMES, false),
            _ => (&DOC_NAMES, true),
        };
        let path = join(dir, self.draw.pick(names));
        if !self.usable(&path) {
            return;
        }
        let (mtime, mtime_nanos) = self.shape.mtime(&mut self.draw);
        let (content, mode) = if mode_from_files {
            let size = self.shape.size(&mut self.draw, 65_536);
            let mode = if self.shape.files.is_empty() {
                0o644
            } else {
                self.draw.pick(self.shape.files).mode & 0o666 | 0o600
            };
            (document(size, &mut self.draw), mode)
        } else {
            let size = self.shape.size(&mut self.draw, ENV_MOST);
            (env_file(size, &mut self.draw), 0o600)
        };
        self.out.push(Canary {
            path,
            kind,
            content,
            mode,
            mtime,
            mtime_nanos,
        });
    }

    fn cloud(&mut self, dir: &[u8]) {
        let path = join(dir, ".aws/credentials");
        if self.usable(&path) {
            let (mtime, mtime_nanos) = self.shape.mtime(&mut self.draw);
            let content = cloud_file(self.seed, &path);
            self.out.push(Canary {
                path,
                kind: CanaryKind::CloudCredentials,
                content,
                mode: 0o600,
                mtime,
                mtime_nanos,
            });
        }
    }

    fn ssh(&mut self, dir: &[u8]) {
        let path = join(dir, ".ssh/id_ed25519");
        let public = [path.as_slice(), b".pub"].concat();
        if !self.usable(&path) || (self.taken)(&public) {
            return;
        }
        let (mtime, mtime_nanos) = self.shape.mtime(&mut self.draw);
        let comment = *self.draw.pick(&COMMENTS);
        let (blob, private) = ssh_key(self.seed, &path, comment);
        let line = format!("ssh-ed25519 {} {comment}\n", base64(&blob)).into_bytes();
        let kind = CanaryKind::SshKey;
        self.out.push(Canary {
            path,
            kind,
            content: private,
            mode: 0o600,
            mtime,
            mtime_nanos,
        });
        // A public key is world-readable, as `ssh-keygen` makes it.
        self.out.push(Canary {
            path: public,
            kind,
            content: line,
            mode: 0o644,
            mtime,
            mtime_nanos,
        });
    }
}

/// Plans the canaries of a vault: [`MIN_CANARIES`] to [`MAX_CANARIES`] of them, none at a path
/// for which `taken` says yes. `now` is only used when `files` is empty.
#[must_use]
pub fn plan(
    seed: &KdfKey,
    files: &[FileSample],
    now: u64,
    taken: &dyn Fn(&[u8]) -> bool,
) -> Vec<Canary> {
    let mut dirs: Vec<&[u8]> = files.iter().map(|f| f.dir.as_slice()).collect();
    dirs.sort_unstable();
    dirs.dedup();
    if dirs.is_empty() {
        dirs.push(b"");
    }
    let mut planner = Planner {
        seed,
        shape: Shape {
            files,
            low: files.iter().map(|f| f.mtime).min().unwrap_or(0),
            high: files.iter().map(|f| f.mtime).max().unwrap_or(0),
            now,
        },
        taken,
        draw: Draw::new(seed),
        out: Vec::new(),
    };
    let target = (files.len() / 20).clamp(MIN_CANARIES, MAX_CANARIES - 1);
    let start = planner.draw.below(4);
    for turn in (start..).take(target * 8) {
        if planner.out.len() >= target {
            break;
        }
        let dir = *planner.draw.pick(&dirs);
        // Credentials sit at the top of a vault (where `~/.ssh` and `~/.aws` are), never deep
        // in a project.
        match turn % 4 {
            0 => planner.text(CanaryKind::Env, dir),
            1 => planner.ssh(b""),
            2 => planner.cloud(b""),
            _ => planner.text(CanaryKind::Document, dir),
        }
    }
    planner.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> KdfKey {
        KdfKey::from_bytes([byte; 32]).expect("non-zero")
    }

    fn files(n: u64) -> Vec<FileSample> {
        (0..n)
            .map(|i| FileSample {
                dir: format!("proj{}/src", i % 7).into_bytes(),
                size: 100 + (i * 7919) % 30_000,
                mtime: 1_700_000_000 + i * 86_400 / 3,
                mode: if i % 5 == 0 { 0o600 } else { 0o644 },
            })
            .collect()
    }

    fn make(seed: u8, n: u64) -> Vec<Canary> {
        plan(&key(seed), &files(n), 1_800_000_000, &|_| false)
    }

    #[test]
    fn the_plan_is_deterministic_bounded_and_keyed() {
        let a = make(1, 200);
        assert_eq!(a, make(1, 200));
        assert_ne!(a, make(2, 200));
        assert!(
            (MIN_CANARIES..=MAX_CANARIES).contains(&a.len()),
            "{}",
            a.len()
        );
        let mut paths: Vec<&Vec<u8>> = a.iter().map(|c| &c.path).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), a.len(), "no path twice");
        assert!(plan(&key(1), &[], 1_800_000_000, &|_| false).len() >= MIN_CANARIES);
    }

    #[test]
    fn a_taken_path_is_never_used() {
        let all = make(3, 200);
        let first = all[0].path.clone();
        let again = plan(&key(3), &files(200), 1_800_000_000, &|p| {
            p == first.as_slice()
        });
        assert!(again.iter().all(|c| c.path != first));
        assert!(again.len() >= MIN_CANARIES);
    }

    #[test]
    fn sizes_times_and_places_follow_the_real_files() {
        let real = files(200);
        let sizes: Vec<u64> = real.iter().map(|f| f.size).collect();
        let (low, high) = (real[0].mtime, real[199].mtime);
        for canary in make(4, 200) {
            let len = canary.content.len() as u64;
            if matches!(canary.kind, CanaryKind::Env | CanaryKind::Document) {
                assert!(
                    sizes.contains(&len),
                    "{:?} has a size no real file has: {len}",
                    canary.kind
                );
            }
            assert!(
                (low..=high).contains(&canary.mtime),
                "the time is inside the real files' range"
            );
            let dir = canary
                .path
                .rsplitn(2, |b| *b == b'/')
                .nth(1)
                .unwrap_or_default();
            if matches!(
                canary.kind,
                CanaryKind::SshKey | CanaryKind::CloudCredentials
            ) {
                assert!(dir == b".ssh" || dir == b".aws", "credentials at the top");
                continue;
            }
            assert!(
                real.iter().any(|f| dir.starts_with(f.dir.as_slice())),
                "a decoy sits in a folder that holds real files: {}",
                String::from_utf8_lossy(dir)
            );
        }
    }

    #[test]
    fn secrets_have_the_mode_of_a_secret() {
        let real: Vec<u32> = files(200).iter().map(|f| f.mode & 0o666 | 0o600).collect();
        for canary in make(5, 200) {
            match (canary.kind, canary.path.ends_with(b".pub")) {
                (CanaryKind::Document, _) => assert!(
                    real.contains(&canary.mode) && canary.mode & 0o600 == 0o600,
                    "a document has the mode of a real file with the owner's access: {:o}",
                    canary.mode
                ),
                (CanaryKind::SshKey, true) => assert_eq!(canary.mode, 0o644, "a public key"),
                _ => assert_eq!(canary.mode, 0o600, "{:?}", canary.kind),
            }
        }
    }

    #[test]
    fn times_have_nanoseconds_and_credentials_sit_at_the_top() {
        let all = make(11, 400);
        assert!(
            all.iter().all(|c| c.mtime_nanos > 0),
            "a file written through the mount has a nanosecond part"
        );
        assert!(
            all.iter()
                .map(|c| c.mtime_nanos)
                .collect::<std::collections::HashSet<_>>()
                .len()
                > all.len() / 2,
            "the nanosecond parts differ"
        );
        for c in &all {
            if matches!(c.kind, CanaryKind::SshKey | CanaryKind::CloudCredentials) {
                assert!(
                    c.path.starts_with(b".ssh/") || c.path.starts_with(b".aws/"),
                    "{}",
                    String::from_utf8_lossy(&c.path)
                );
            }
            if c.kind == CanaryKind::Env {
                assert!(c.content.len() <= 4096, "a .env is small");
            }
        }
    }

    #[test]
    fn every_kind_is_made_and_nothing_names_itself() {
        let all = make(6, 400);
        for kind in [
            CanaryKind::Env,
            CanaryKind::SshKey,
            CanaryKind::CloudCredentials,
            CanaryKind::Document,
        ] {
            assert!(all.iter().any(|c| c.kind == kind), "{kind:?}");
        }
        for c in &all {
            let text = String::from_utf8_lossy(&c.content).to_lowercase();
            for word in ["canary", "honey", "crypthix", "decoy", "fake"] {
                assert!(!text.contains(word), "{word} in {:?}", c.kind);
            }
            let path = String::from_utf8_lossy(&c.path).to_lowercase();
            assert!(!path.contains("canary") && !path.contains("honey"));
        }
    }

    #[test]
    fn the_ssh_decoy_is_a_whole_openssh_key_whose_public_half_agrees() {
        let seed = key(7);
        let all = plan(&seed, &files(400), 1_800_000_000, &|_| false);
        let private = all
            .iter()
            .find(|c| c.kind == CanaryKind::SshKey && c.path.ends_with(b"/id_ed25519"))
            .expect("a private key");
        let text = String::from_utf8(private.content.clone()).expect("text");
        assert!(text.starts_with(&armor("BEGIN")));
        assert!(text.ends_with(&armor("END")));
        assert!(
            text.lines()
                .all(|l| l.len() <= 70 || l.starts_with("-----"))
        );
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = unbase64(&body);
        assert!(raw.starts_with(b"openssh-key-v1\0"));
        let (_, public) = stream::ed25519(&seed, &decoy_context(&private.path));
        assert!(
            raw.windows(32).any(|w| w == public),
            "the public key is inside"
        );
        let pubfile = all
            .iter()
            .find(|c| c.path == [private.path.as_slice(), b".pub"].concat())
            .expect("its public half beside it");
        let line = String::from_utf8(pubfile.content.clone()).expect("text");
        assert!(line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
        assert_eq!(unbase64(line.split(' ').nth(1).expect("blob")).len(), 51);
    }

    #[test]
    fn the_cloud_decoy_has_a_well_formed_key_pair_and_no_marker() {
        let all = make(8, 400);
        let creds = all
            .iter()
            .find(|c| c.kind == CanaryKind::CloudCredentials)
            .expect("one");
        let text = String::from_utf8(creds.content.clone()).expect("text");
        let id = text
            .lines()
            .find_map(|l| l.strip_prefix("aws_access_key_id = "))
            .expect("an id");
        assert!(id.len() == 20 && id.starts_with("AKIA"));
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        );
        let secret = text
            .lines()
            .find_map(|l| l.strip_prefix("aws_secret_access_key = "))
            .expect("a secret");
        assert_eq!(secret.len(), 40);
    }

    /// The context under which the planner derives a decoy: its path.
    fn decoy_context(path: &[u8]) -> Vec<u8> {
        path.to_vec()
    }

    fn unbase64(text: &str) -> Vec<u8> {
        let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0_u32, 0);
        for b in text.bytes().filter(|b| *b != b'=') {
            let v = table.iter().position(|t| *t == b).expect("base64");
            acc = (acc << 6) | u32::try_from(v).expect("small");
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xff).expect("byte"));
            }
        }
        out
    }
}
