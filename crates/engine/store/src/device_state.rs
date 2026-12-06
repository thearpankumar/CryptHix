//! The device state: what one device remembers of the newest root it accepted (FS-81, FS-82).

use std::error::Error;
use std::fmt;
use std::io;
use std::path::Path;

use crypthix_crypto::hash::Hash32;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::label::MacKeyLabel;
use crypthix_crypto::mac::Mac;
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{
    ConfigSeq, DeviceId, DeviceSetSeq, LogEntryId, LogHead, LogSeq, RootSeq, SlotId, VaultId,
};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType};

use crate::fs::Fs;

/// The most slot parameter records a state holds (as many as an unlock reads, FS-41).
pub const MAX_SLOT_PARAMS: usize = 16;

/// The Argon2id parameters a device recorded for a slot (FS-41).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotParams {
    /// The slot.
    pub slot_id: SlotId,
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p: u32,
}

/// The content of `device/state.chx`. Later phases add fields (`last_log`, `tpm_nv_index`,
/// `max_head_age`, format spec 14.2), so a caller makes one with [`DeviceState::new`].
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceState {
    /// `root_seq` of the newest root this device accepted.
    pub last_root_seq: RootSeq,
    /// The hash of that root file (`H(hash/root-chain, file)`).
    pub last_root_hash: Hash32,
    /// The highest `min_format_version` of any accepted root.
    pub max_min_format_version: u16,
    /// The newest config this device saw.
    pub last_config_seq: ConfigSeq,
    /// The newest device set this device saw.
    pub last_device_set_seq: DeviceSetSeq,
    /// The union of the feature bits of every accepted root.
    pub features_seen: Features,
    /// Argon2id parameters of the slots, sorted by `slot_id`.
    pub slot_params: Vec<SlotParams>,
    /// The newest genome log entry this device accepted (`last_log`, key -4): the head of the
    /// newest root it accepted. A backend that serves an older log, or another one, is caught by
    /// comparing it (FS-85).
    pub last_log: Option<LogHead>,
}

/// What reading the state found.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StateRead {
    /// No state and no enrolment: a fresh install or a recovery, which accepts any validly
    /// signed root (format spec 2.2).
    Fresh,
    /// The state.
    Known(DeviceState),
}

/// Why the state was not read or written.
#[non_exhaustive]
#[derive(Debug)]
pub enum StateError {
    /// A format error: `StateLost` for a missing state of an enrolled device or a failed MAC,
    /// or a refusal to move the state back (`Rollback`, `Fork`, `Downgrade`).
    Format(FormatError),
    /// An I/O error.
    Io(io::Error),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Format(error) => write!(f, "device state: {error}"),
            StateError::Io(_) => f.write_str("the device state could not be read or written"),
        }
    }
}

impl Error for StateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            StateError::Format(error) => Some(error),
            StateError::Io(error) => Some(error),
        }
    }
}

/// `K_state = KDF(RK, -, kdf/device-state, vault_id ‖ device_id)` (FS-38).
///
/// # Errors
///
/// [`MemError`] if no protected memory is free for the key.
pub fn state_key(
    root_key: &KdfKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<MacKey, MemError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .field(device_id.as_bytes());
    kdf::kdf(root_key, None, MacKeyLabel::DeviceState, &context)
}

const MAC_LEN: usize = 32;

fn state_mac(key: &MacKey, preamble: &[u8], map: &[u8]) -> Hash32 {
    Mac::new(key).update(preamble).update(map).finalize()
}

fn u32_of(item: Decoder<'_>) -> Result<u32, FormatError> {
    u32::try_from(item.uint()?).map_err(|_| FormatError::Schema)
}

fn pair(item: Decoder<'_>) -> Result<(Decoder<'_>, Decoder<'_>), FormatError> {
    let mut items = item.array()?;
    match (items.next(), items.next(), items.next()) {
        (Some(first), Some(second), None) => Ok((first?, second?)),
        _ => Err(FormatError::Schema),
    }
}

impl DeviceState {
    /// A state with the phase 1 fields of format spec 14.2.
    #[must_use]
    pub fn new(
        last_root: (RootSeq, Hash32),
        max_min_format_version: u16,
        last_seen: (ConfigSeq, DeviceSetSeq),
        features_seen: Features,
        slot_params: Vec<SlotParams>,
    ) -> Self {
        Self {
            last_root_seq: last_root.0,
            last_root_hash: last_root.1,
            max_min_format_version,
            last_config_seq: last_seen.0,
            last_device_set_seq: last_seen.1,
            features_seen,
            slot_params,
            last_log: None,
        }
    }

    /// This state with `last_log` set.
    #[must_use]
    pub fn with_last_log(self, last_log: Option<LogHead>) -> Self {
        Self { last_log, ..self }
    }

    fn map_bytes(&self) -> Result<Vec<u8>, FormatError> {
        if self.slot_params.len() > MAX_SLOT_PARAMS {
            return Err(FormatError::Limit);
        }
        if !self
            .slot_params
            .windows(2)
            .all(|w| w[0].slot_id.as_bytes() < w[1].slot_id.as_bytes())
        {
            return Err(FormatError::Schema);
        }
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.array(|a| {
                    a.uint(self.last_root_seq.get());
                    a.bytes(self.last_root_hash.as_bytes());
                    Ok(())
                })
            })?;
            map.entry(-2, |e| {
                e.uint(u64::from(self.max_min_format_version));
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.array(|a| {
                    a.uint(self.last_config_seq.get());
                    a.uint(self.last_device_set_seq.get());
                    Ok(())
                })
            })?;
            if let Some(head) = &self.last_log {
                map.entry(-4, |e| {
                    e.map(|m| {
                        m.entry(-1, |e| {
                            e.uint(head.seq.get());
                            Ok(())
                        })?;
                        m.entry(-2, |e| {
                            e.bytes(head.hash.as_bytes());
                            Ok(())
                        })
                    })
                })?;
            }
            map.entry(-5, |e| {
                e.map(|m| {
                    for (key, bits) in [
                        (-1, self.features_seen.compat()),
                        (-2, self.features_seen.ro_compat()),
                        (-3, self.features_seen.incompat()),
                    ] {
                        m.entry(key, |e| {
                            e.uint(bits);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
            map.entry(-6, |e| {
                e.array(|a| {
                    for slot in &self.slot_params {
                        a.map(|m| {
                            m.entry(-1, |e| {
                                e.bytes(slot.slot_id.as_bytes());
                                Ok(())
                            })?;
                            for (key, value) in [(-2, slot.m_cost), (-3, slot.t_cost), (-4, slot.p)]
                            {
                                m.entry(key, |e| {
                                    e.uint(u64::from(value));
                                    Ok(())
                                })?;
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// The file: preamble, the CBOR map and `MAC(K_state, preamble ‖ map)`.
    ///
    /// # Errors
    ///
    /// `Limit` for more than [`MAX_SLOT_PARAMS`] records, `Schema` for slot records out of order.
    pub fn to_file(&self, key: &MacKey) -> Result<Vec<u8>, FormatError> {
        let map = self.map_bytes()?;
        let body_len = u32::try_from(map.len() + MAC_LEN).map_err(|_| FormatError::Limit)?;
        let preamble = Preamble::new(FileType::DeviceState, body_len)?.to_bytes();
        let mac = state_mac(key, &preamble, &map);
        let mut file = preamble.to_vec();
        file.extend_from_slice(&map);
        file.extend_from_slice(mac.as_bytes());
        Ok(file)
    }

    /// Opens a state file.
    ///
    /// # Errors
    ///
    /// The errors of the preamble in the order of FS-07, `StateLost` for a MAC that does not
    /// match (checked before the map is read), then the errors of the map.
    pub fn from_file(file: &[u8], key: &MacKey) -> Result<Self, FormatError> {
        let (preamble, body) = Preamble::parse(file)?;
        if preamble.file_type() != FileType::DeviceState {
            return Err(FormatError::NameMismatch);
        }
        let split = body
            .len()
            .checked_sub(MAC_LEN)
            .ok_or(FormatError::Truncated)?;
        let (map, mac) = body.split_at(split);
        let expected = state_mac(key, &file[..Preamble::LEN], map);
        let found = <[u8; MAC_LEN]>::try_from(mac)
            .ok()
            .and_then(|bytes| Hash32::try_from_bytes(bytes).ok());
        if found != Some(expected) {
            return Err(FormatError::StateLost);
        }
        Self::decode(map)
    }

    fn decode(map: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(map, &Limits::FORMAT_0)?;
        let mut fields = document.root().map()?;
        let (seq, hash) = pair(fields.required(-1)?)?;
        let last_root_seq = RootSeq::try_new(seq.uint()?)?;
        let last_root_hash = Hash32::try_from_bytes(hash.bytes_exact()?)?;
        let max_min_format_version =
            u16::try_from(fields.required(-2)?.uint()?).map_err(|_| FormatError::Schema)?;
        let (config, set) = pair(fields.required(-3)?)?;
        let last_config_seq = ConfigSeq::try_new(config.uint()?)?;
        let last_device_set_seq = DeviceSetSeq::try_new(set.uint()?)?;
        let last_log = fields
            .optional(-4)?
            .map(|item| -> Result<LogHead, FormatError> {
                let mut head = item.map()?;
                let seq = LogSeq::try_new(head.required(-1)?.uint()?)?;
                let hash = LogEntryId::try_from_bytes(head.required(-2)?.bytes_exact()?)?;
                head.finish()?;
                Ok(LogHead { seq, hash })
            })
            .transpose()?;
        let mut seen = fields.required(-5)?.map()?;
        let compat = seen.required(-1)?.uint()?;
        let ro_compat = seen.required(-2)?.uint()?;
        let incompat = seen.required(-3)?.uint()?;
        seen.finish()?;
        let mut slot_params = Vec::new();
        for item in fields.required(-6)?.array()? {
            if slot_params.len() == MAX_SLOT_PARAMS {
                return Err(FormatError::Limit);
            }
            let mut slot = item?.map()?;
            let slot_id = SlotId::try_from_bytes(slot.required(-1)?.bytes_exact()?)?;
            let m_cost = u32_of(slot.required(-2)?)?;
            let t_cost = u32_of(slot.required(-3)?)?;
            let p = u32_of(slot.required(-4)?)?;
            slot.finish()?;
            slot_params.push(SlotParams {
                slot_id,
                m_cost,
                t_cost,
                p,
            });
        }
        if !slot_params
            .windows(2)
            .all(|w| w[0].slot_id.as_bytes() < w[1].slot_id.as_bytes())
        {
            return Err(FormatError::Schema);
        }
        // Unknown non-critical keys are ignored, and the MAC has already covered them.
        fields.finish()?;
        Ok(Self {
            last_root_seq,
            last_root_hash,
            max_min_format_version,
            last_config_seq,
            last_device_set_seq,
            features_seen: Features::new(compat, ro_compat, incompat),
            slot_params,
            last_log,
        })
    }

    /// Why `next` may not replace this state, if it may not: a lower sequence, a device set or
    /// config or log head is `Rollback`, another root or log entry at this sequence is `Fork`, a lower
    /// minimum format or
    /// fewer feature bits is `Downgrade` (FS-80, FS-81, FS-18).
    fn check_successor(&self, next: &Self) -> Result<(), FormatError> {
        if next.last_root_seq < self.last_root_seq
            || next.last_config_seq < self.last_config_seq
            || next.last_device_set_seq < self.last_device_set_seq
        {
            return Err(FormatError::Rollback);
        }
        // The head of the genome log never goes back, and a device that had one keeps one.
        if self
            .last_log
            .is_some_and(|old| next.last_log.is_none_or(|new| new.seq < old.seq))
        {
            return Err(FormatError::Rollback);
        }
        if next.last_root_seq == self.last_root_seq && next.last_root_hash != self.last_root_hash {
            return Err(FormatError::Fork);
        }
        if let (Some(old), Some(new)) = (self.last_log, next.last_log) {
            // Hashes are compared in constant time (FS-15).
            let same = Hash32::try_from_bytes(*old.hash.as_bytes())
                .ok()
                .zip(Hash32::try_from_bytes(*new.hash.as_bytes()).ok())
                .is_some_and(|(a, b)| a == b);
            if old.seq == new.seq && !same {
                return Err(FormatError::Fork);
            }
        }
        if next.max_min_format_version < self.max_min_format_version
            || !next.features_seen.contains(self.features_seen)
        {
            return Err(FormatError::Downgrade);
        }
        Ok(())
    }
}

const STATE_PATH: &str = "device/state.chx";
const DEVICE_KEY_PATH: &str = "device/device-key.chx";

/// Reads `device/state.chx`. A missing state of an enrolled device (`enrolled`) is `StateLost`,
/// never zeros (go-tuf CVE-2022-29173), and so is one that is there and cannot be used: a wrong
/// MAC, and also a truncated or replaced file (`Magic`, `Truncated`, a bad body). Whoever can
/// damage the file must not be able to hide the loss behind another error, so the one answer
/// is the one that offers the explicit re-trust (FS-81). [`DeviceState::from_file`] itself still
/// tells the causes apart.
///
/// # Errors
///
/// [`StateError`].
pub fn read_state(fs: &dyn Fs, key: &MacKey, enrolled: bool) -> Result<StateRead, StateError> {
    let bytes = match fs.read_at(Path::new(STATE_PATH), 0, 1 << 17, true) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return if enrolled {
                Err(StateError::Format(FormatError::StateLost))
            } else {
                Ok(StateRead::Fresh)
            };
        }
        Err(error) => return Err(StateError::Io(error)),
    };
    DeviceState::from_file(&bytes, key)
        .map(StateRead::Known)
        .map_err(|_| StateError::Format(FormatError::StateLost))
}

/// The Argon2id parameters recorded in `device/state.chx`, read **without checking its MAC**.
///
/// The record is under `MAC(K_state, ..)`, whose key comes from the root key, which only an
/// unlock gives. A caller that wants to refuse a slot that asks for more work than the device
/// recorded *before* it runs the slot's KDF (FS-41, M-10) can only use these numbers as a hint:
/// they are used to refuse and never to allow. A forged record that is lower makes an unlock
/// refuse, which is no worse than deleting the state (`StateLost`); a forged record that is
/// higher allows nothing the ceilings of FS-41 do not, and the caller still compares the
/// opened slot with the record of the verified state afterwards. A file that is missing or does
/// not parse gives no hint.
#[must_use]
pub fn unauthenticated_slot_params(fs: &dyn Fs) -> Vec<SlotParams> {
    let Ok(bytes) = fs.read_at(Path::new(STATE_PATH), 0, 1 << 17, true) else {
        return Vec::new();
    };
    let Ok((preamble, body)) = Preamble::parse(&bytes) else {
        return Vec::new();
    };
    if preamble.file_type() != FileType::DeviceState {
        return Vec::new();
    }
    let Some(split) = body.len().checked_sub(MAC_LEN) else {
        return Vec::new();
    };
    DeviceState::decode(&body[..split]).map_or_default(|state| state.slot_params)
}

/// Whether the device holds its device key file, which is what enrolment leaves.
///
/// # Errors
///
/// An I/O error.
pub fn is_enrolled(fs: &dyn Fs) -> io::Result<bool> {
    Ok(fs.stat(Path::new(DEVICE_KEY_PATH))?.is_some())
}

/// Replaces `device/state.chx` by a temporary file, fsync, rename and fsync of the folder
/// (FS-81), and refuses a state older than the one there. A state that is there and cannot be
/// read is `StateLost`: moving it forward is [`retrust_state`]'s explicit step, never a side
/// effect of a write.
///
/// # Errors
///
/// [`StateError`].
pub fn write_state(fs: &dyn Fs, key: &MacKey, state: &DeviceState) -> Result<(), StateError> {
    let present = fs
        .stat(Path::new(STATE_PATH))
        .map_err(StateError::Io)?
        .is_some();
    if present {
        match read_state(fs, key, true)? {
            StateRead::Known(old) => old.check_successor(state).map_err(StateError::Format)?,
            StateRead::Fresh => {}
        }
    }
    replace_state(fs, key, state)
}

/// Writes `state` over whatever is there, after the user re-trusted the newest root through a
/// protected action (FS-81: in Phase 1 a CLI flag that asks for the passphrase; the caller
/// owes that step and the log entry). The only way past a lost state.
///
/// # Errors
///
/// [`StateError`].
pub fn retrust_state(fs: &dyn Fs, key: &MacKey, state: &DeviceState) -> Result<(), StateError> {
    replace_state(fs, key, state)
}

fn replace_state(fs: &dyn Fs, key: &MacKey, state: &DeviceState) -> Result<(), StateError> {
    let file = state.to_file(key).map_err(StateError::Format)?;
    let tmp = Path::new("device/tmp/state.new");
    // A temporary file left by a crash of an earlier update is replaced.
    fs.remove(tmp).map_err(StateError::Io)?;
    fs.create_synced(tmp, &file).map_err(StateError::Io)?;
    fs.rename(tmp, Path::new(STATE_PATH))
        .map_err(StateError::Io)?;
    fs.sync_dir(Path::new("device")).map_err(StateError::Io)
}
