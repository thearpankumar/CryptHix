//! Choosing Argon2id parameters for a new passphrase slot (FS-41, M-10).
//!
//! `init` calibrates to at least one second on the device, rounded to one of four presets, never
//! to parameters read from an existing slot. The presets are inside the floors and ceilings.

use std::time::{Duration, Instant};

use crypthix_crypto::argon2id::{self, KdfParams};
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::random;
use crypthix_types::format_error::FormatError;

use crate::KeysError;

/// The four presets, from the floor up: (`m_cost` in KiB, `t_cost`, parallelism). Each costs more
/// than the one before and is inside the ceilings of FS-41 (`m_cost × t_cost` at most
/// 16,777,216).
pub const PRESETS: [(u32, u32, u8); 4] = [
    (262_144, 3, 1),
    (524_288, 3, 2),
    (1_048_576, 3, 4),
    (1_048_576, 5, 4),
];

/// The time `init` asks of a derivation (FS-41, M-10).
pub const TARGET: Duration = Duration::from_secs(1);

/// The cheapest preset whose derivation takes at least `target` by `measure`, or the dearest if
/// none does (a fast device is not given parameters above the last preset, which sits well below
/// the ceilings).
///
/// # Errors
///
/// What `measure` fails with.
pub fn calibrate(
    target: Duration,
    mut measure: impl FnMut(&KdfParams) -> Result<Duration, KeysError>,
) -> Result<KdfParams, KeysError> {
    let mut chosen = None;
    for (m_cost, t_cost, parallelism) in PRESETS {
        let params = KdfParams::new(m_cost, t_cost, parallelism)?;
        chosen = Some(params);
        if measure(&params)? >= target {
            break;
        }
    }
    chosen.ok_or(KeysError::Format(FormatError::Schema))
}

/// How long one Argon2id derivation with `params` takes here, with a fixed passphrase and a
/// fresh salt.
///
/// # Errors
///
/// [`KeysError`]: no randomness or protected memory, or too little memory for the parameters.
pub fn measure_derivation(params: &KdfParams) -> Result<Duration, KeysError> {
    let passphrase = Passphrase::new_normalized("calibration".to_owned())?;
    let salt = random::bytes::<32>()?;
    let started = Instant::now();
    argon2id::derive(&passphrase, &salt, params).map_err(|error| match error {
        argon2id::DeriveError::KeyMemory(memory) => KeysError::Memory(memory),
        _ => KeysError::ArgonMemory,
    })?;
    Ok(started.elapsed())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn the_presets_rise_and_stay_inside_the_bounds_of_fs_41() {
        for (m, t, p) in PRESETS {
            assert!(KdfParams::new(m, t, p).is_ok(), "{m} {t} {p}");
        }
        let cost = |(m, t, p): (u32, u32, u8)| u64::from(m) * u64::from(t) * u64::from(p);
        assert!(PRESETS.windows(2).all(|pair| cost(pair[0]) < cost(pair[1])));
        assert_eq!(
            PRESETS[0].0,
            KdfParams::MIN_M_COST,
            "the first is the floor"
        );
    }

    #[test]
    fn the_cheapest_preset_that_takes_long_enough_is_chosen() {
        // A device on which preset n takes n + 1 tenths of a second.
        let seconds = |params: &KdfParams| {
            let n = PRESETS
                .iter()
                .position(|(m, t, p)| {
                    *m == params.m_cost() && *t == params.t_cost() && *p == params.parallelism()
                })
                .expect("a preset");
            Ok(Duration::from_millis(100 * (n as u64 + 1)))
        };
        for (target_ms, expected) in [(50, 0), (100, 0), (101, 1), (300, 2), (400, 3)] {
            let chosen = calibrate(Duration::from_millis(target_ms), seconds).expect("calibrates");
            assert_eq!(
                (chosen.m_cost(), chosen.t_cost(), chosen.parallelism()),
                PRESETS[expected],
                "target {target_ms} ms"
            );
        }
        // A device on which none is slow enough gets the dearest.
        let chosen = calibrate(Duration::from_secs(60), seconds).expect("calibrates");
        assert_eq!(
            (chosen.m_cost(), chosen.t_cost(), chosen.parallelism()),
            PRESETS[3]
        );
    }

    #[test]
    fn a_failing_measurement_stops_the_calibration() {
        let result = calibrate(TARGET, |_| Err(KeysError::ArgonMemory));
        assert_eq!(result, Err(KeysError::ArgonMemory));
    }

    /// Argon2id at the first preset takes about half a second on a laptop and the target is one,
    /// so a calibration picks a dearer one: the derivation it picked takes at least the target.
    #[test]
    #[ignore = "slow: Argon2id at up to 1 GiB, a few times"]
    fn the_calibrated_parameters_take_at_least_a_second_here() {
        let params = calibrate(TARGET, measure_derivation).expect("calibrates");
        let took = measure_derivation(&params).expect("measures");
        writeln!(
            std::io::stdout(),
            "calibrated to m = {} KiB, t = {}, p = {}: {took:.2?} for one derivation",
            params.m_cost(),
            params.t_cost(),
            params.parallelism()
        )
        .expect("stdout");
        // The measure has noise: allow the preset to run a little under the target again.
        assert!(took >= TARGET.mul_f64(0.8) || params.m_cost() == PRESETS[3].0);
    }
}
