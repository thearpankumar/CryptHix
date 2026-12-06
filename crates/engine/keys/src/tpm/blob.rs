//! The `tpm` map of a TPM slot (key -9, format spec 9.1) and of a TPM protector (key -3, 9.6):
//! the sealed object, the signer and its signatures. Clear, and covered by the AAD of the wrap
//! that `K` opens (FS-40), so a changed field fails that wrap.

use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;

use crate::tpm::policy::PcrSelection;

/// The most signed policies a map holds: the boot state now and the states that were predicted
/// at the last re-sign (a kernel update, a firmware update), with room for a rollback boot.
pub const MAX_SIGNED_POLICIES: usize = 8;
/// The most bytes of the sealed object's public area.
const MAX_PUBLIC: usize = 256;
/// The most bytes of the sealed object's private part.
const MAX_PRIVATE: usize = 256;

/// One signed PCR policy: the digest of a boot state and the signer's signature over
/// `H(digest ‖ policy_ref)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedPolicy {
    /// The `PolicyPCR` digest of the boot state the signature approves.
    pub pcr_digest: [u8; 32],
    /// ECDSA `r ‖ s`.
    pub signature: [u8; 64],
}

/// The `tpm` map.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TpmBlob {
    /// `TPMT_PUBLIC` of the sealed object.
    pub public: Vec<u8>,
    /// The private part of the sealed object, wrapped by the TPM's storage key.
    pub private: Vec<u8>,
    /// The signer's public point `x ‖ y`.
    pub signer: [u8; 64],
    /// The `policyRef` of `PolicyAuthorize`: the ID of the slot or device.
    pub policy_ref: [u8; 16],
    /// The PCRs the signed policies name.
    pub pcrs: PcrSelection,
    /// Whether the object's `authValue` is a PIN.
    pub pin: bool,
    /// The signed policies, at most [`MAX_SIGNED_POLICIES`].
    pub signed: Vec<SignedPolicy>,
}

impl TpmBlob {
    /// Writes the map.
    ///
    /// # Errors
    ///
    /// `Limit` if a field is over its limit.
    pub(crate) fn write(&self, out: &mut Encoder) -> Result<(), FormatError> {
        let sized = |len: usize, max: usize| {
            if len > max {
                Err(FormatError::Limit)
            } else {
                Ok(())
            }
        };
        sized(self.public.len(), MAX_PUBLIC)?;
        sized(self.private.len(), MAX_PRIVATE)?;
        sized(self.signed.len(), MAX_SIGNED_POLICIES)?;
        out.map(|map| {
            map.entry(-1, |e| {
                e.bytes(&self.public);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(&self.private);
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.bytes(&self.signer);
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.bytes(&self.policy_ref);
                Ok(())
            })?;
            map.entry(-5, |e| {
                e.array(|pcrs| {
                    for pcr in self.pcrs.as_slice() {
                        pcrs.uint(u64::from(*pcr));
                    }
                    Ok(())
                })
            })?;
            map.entry(-6, |e| {
                e.bool(self.pin);
                Ok(())
            })?;
            map.entry(-7, |e| {
                e.array(|signed| {
                    for policy in &self.signed {
                        signed.map(|entry| {
                            entry.entry(-1, |e| {
                                e.bytes(&policy.pcr_digest);
                                Ok(())
                            })?;
                            entry.entry(-2, |e| {
                                e.bytes(&policy.signature);
                                Ok(())
                            })
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// Reads and checks the map.
    ///
    /// # Errors
    ///
    /// In byte order (FS-93): the CBOR errors, `Schema`, `UnknownCritical`, `Limit`, `ZeroValue`.
    pub(crate) fn read(item: &Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        // Each item is checked as it is read, so the first one in byte order that breaks a rule
        // decides (FS-93), not the last check of the function.
        let public = bounded(map.required(-1)?.bytes()?, MAX_PUBLIC)?.to_vec();
        if public.is_empty() {
            return Err(FormatError::Schema);
        }
        let private = bounded(map.required(-2)?.bytes()?, MAX_PRIVATE)?.to_vec();
        if private.is_empty() {
            return Err(FormatError::Schema);
        }
        let signer: [u8; 64] = map.required(-3)?.bytes_exact()?;
        if signer == [0; 64] {
            return Err(FormatError::ZeroValue);
        }
        let policy_ref: [u8; 16] = map.required(-4)?.bytes_exact()?;
        if policy_ref == [0; 16] {
            return Err(FormatError::ZeroValue);
        }
        let mut pcrs = Vec::new();
        for pcr in map.required(-5)?.array()? {
            pcrs.push(u8::try_from(pcr?.uint()?).map_err(|_| FormatError::Schema)?);
        }
        let pcrs = PcrSelection::new(&pcrs)?;
        let pin = map.required(-6)?.bool()?;
        let mut policies = Vec::new();
        for entry in map.required(-7)?.array()? {
            if policies.len() == MAX_SIGNED_POLICIES {
                return Err(FormatError::Limit);
            }
            let mut entry = entry?.map()?;
            let pcr_digest: [u8; 32] = entry.required(-1)?.bytes_exact()?;
            let signature: [u8; 64] = entry.required(-2)?.bytes_exact()?;
            entry.finish()?;
            policies.push(SignedPolicy {
                pcr_digest,
                signature,
            });
        }
        map.finish()?;
        Ok(Self {
            public,
            private,
            signer,
            policy_ref,
            pcrs,
            pin,
            signed: policies,
        })
    }
}

fn bounded(bytes: &[u8], max: usize) -> Result<&[u8], FormatError> {
    if bytes.len() > max {
        Err(FormatError::Limit)
    } else {
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    type Part<'a> = (i32, &'a dyn Fn(&mut Encoder));
    type BoxedPart<'a> = (i32, Box<dyn Fn(&mut Encoder) + 'a>);

    use super::*;
    use crypthix_types::cbor::{Document, Limits};

    fn blob() -> TpmBlob {
        TpmBlob {
            public: vec![1; 60],
            private: vec![2; 120],
            signer: [3; 64],
            policy_ref: [4; 16],
            pcrs: PcrSelection::new(&[4, 7]).expect("selection"),
            pin: true,
            signed: vec![SignedPolicy {
                pcr_digest: [5; 32],
                signature: [6; 64],
            }],
        }
    }

    fn encode(blob: &TpmBlob) -> Vec<u8> {
        let mut encoder = Encoder::new();
        blob.write(&mut encoder).expect("writes");
        encoder.finish(&Limits::FORMAT_0).expect("body")
    }

    fn read(bytes: &[u8]) -> Result<TpmBlob, FormatError> {
        let document = Document::parse(bytes, &Limits::FORMAT_0)?;
        TpmBlob::read(&document.root())
    }

    /// A map with arbitrary entries, for the checks a writer never produces.
    fn raw(entries: &[Part<'_>]) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder
            .map(|map| {
                for (key, value) in entries {
                    map.entry(*key, |e| {
                        value(e);
                        Ok(())
                    })?;
                }
                Ok(())
            })
            .expect("map");
        encoder.finish(&Limits::FORMAT_0).expect("body")
    }

    fn good_entries<'a>() -> Vec<BoxedPart<'a>> {
        vec![
            (-1, Box::new(|e: &mut Encoder| e.bytes(&[1; 60]))),
            (-2, Box::new(|e: &mut Encoder| e.bytes(&[2; 120]))),
            (-3, Box::new(|e: &mut Encoder| e.bytes(&[3; 64]))),
            (-4, Box::new(|e: &mut Encoder| e.bytes(&[4; 16]))),
            (
                -5,
                Box::new(|e: &mut Encoder| {
                    e.array(|a| {
                        a.uint(4);
                        a.uint(7);
                        Ok(())
                    })
                    .expect("array");
                }),
            ),
            (-6, Box::new(|e: &mut Encoder| e.bool(true))),
            (
                -7,
                Box::new(|e: &mut Encoder| e.array(|_| Ok(())).expect("array")),
            ),
        ]
    }

    fn with(replace: i32, value: Option<&dyn Fn(&mut Encoder)>) -> Vec<u8> {
        let good = good_entries();
        let mut entries: Vec<Part<'_>> = Vec::new();
        for (key, f) in &good {
            if *key == replace {
                if let Some(value) = value {
                    entries.push((*key, value));
                }
            } else {
                entries.push((*key, f.as_ref()));
            }
        }
        raw(&entries)
    }

    #[test]
    fn a_map_round_trips() {
        assert_eq!(read(&encode(&blob())), Ok(blob()));
        let mut no_pin = blob();
        no_pin.pin = false;
        no_pin.signed.clear();
        assert_eq!(read(&encode(&no_pin)), Ok(no_pin));
    }

    #[test]
    fn every_required_key_must_be_there_and_typed() {
        for key in -7..=-1 {
            assert_eq!(
                read(&with(key, None)),
                Err(FormatError::Schema),
                "key {key} missing"
            );
        }
        assert_eq!(
            read(&with(-3, Some(&|e| e.bytes(&[3; 63])))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&with(-4, Some(&|e| e.bytes(&[4; 17])))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&with(-6, Some(&|e| e.uint(1)))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&with(-5, Some(&|e| e.bytes(&[4, 7])))),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn the_sizes_are_checked_at_their_value_and_one_past() {
        let mut at = blob();
        at.public = vec![1; MAX_PUBLIC];
        at.private = vec![2; MAX_PRIVATE];
        assert_eq!(read(&encode(&at)), Ok(at));
        assert_eq!(
            read(&with(-1, Some(&|e| e.bytes(&[1; MAX_PUBLIC + 1])))),
            Err(FormatError::Limit)
        );
        assert_eq!(
            read(&with(-2, Some(&|e| e.bytes(&[2; MAX_PRIVATE + 1])))),
            Err(FormatError::Limit)
        );
        assert_eq!(
            read(&with(-1, Some(&|e| e.bytes(&[])))),
            Err(FormatError::Schema),
            "empty"
        );
        let mut many = blob();
        many.signed = (0..MAX_SIGNED_POLICIES)
            .map(|i| SignedPolicy {
                pcr_digest: [u8::try_from(i).expect("small"); 32],
                signature: [9; 64],
            })
            .collect();
        assert_eq!(read(&encode(&many)), Ok(many.clone()));
        many.signed.push(SignedPolicy {
            pcr_digest: [99; 32],
            signature: [9; 64],
        });
        let mut encoder = Encoder::new();
        assert_eq!(
            many.write(&mut encoder),
            Err(FormatError::Limit),
            "a writer refuses it too"
        );
        let nine = |e: &mut Encoder| {
            e.array(|a| {
                for i in 0..=MAX_SIGNED_POLICIES {
                    a.map(|m| {
                        m.entry(-1, |e| {
                            e.bytes(&[u8::try_from(i).expect("small"); 32]);
                            Ok(())
                        })?;
                        m.entry(-2, |e| {
                            e.bytes(&[9; 64]);
                            Ok(())
                        })
                    })?;
                }
                Ok(())
            })
            .expect("array");
        };
        assert_eq!(read(&with(-7, Some(&nine))), Err(FormatError::Limit));
    }

    #[test]
    fn a_zero_signer_a_zero_reference_and_a_bad_selection_are_refused() {
        assert_eq!(
            read(&with(-3, Some(&|e| e.bytes(&[0; 64])))),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            read(&with(-4, Some(&|e| e.bytes(&[0; 16])))),
            Err(FormatError::ZeroValue)
        );
        let unsorted = |e: &mut Encoder| {
            e.array(|a| {
                a.uint(7);
                a.uint(4);
                Ok(())
            })
            .expect("array");
        };
        assert_eq!(read(&with(-5, Some(&unsorted))), Err(FormatError::Schema));
    }

    #[test]
    fn the_first_item_in_byte_order_that_breaks_a_rule_decides() {
        // A zero reference at -4 comes before nine signed policies at -7.
        let nine = |e: &mut Encoder| {
            e.array(|a| {
                for i in 0..=MAX_SIGNED_POLICIES {
                    a.map(|m| {
                        m.entry(-1, |e| {
                            e.bytes(&[u8::try_from(i).expect("small"); 32]);
                            Ok(())
                        })?;
                        m.entry(-2, |e| {
                            e.bytes(&[9; 64]);
                            Ok(())
                        })
                    })?;
                }
                Ok(())
            })
            .expect("array");
        };
        let mut entries = good_entries();
        entries.retain(|(key, _)| *key != -4 && *key != -7);
        entries.push((-4, Box::new(|e: &mut Encoder| e.bytes(&[0; 16]))));
        entries.push((-7, Box::new(nine)));
        entries.sort_by_key(|(key, _)| std::cmp::Reverse(*key));
        let refs: Vec<Part<'_>> = entries.iter().map(|(k, f)| (*k, f.as_ref())).collect();
        assert_eq!(read(&raw(&refs)), Err(FormatError::ZeroValue));
        // A zero signer at -3 comes before a mistyped PIN flag at -6.
        let mut entries = good_entries();
        entries.retain(|(key, _)| *key != -3 && *key != -6);
        entries.push((-3, Box::new(|e: &mut Encoder| e.bytes(&[0; 64]))));
        entries.push((-6, Box::new(|e: &mut Encoder| e.uint(1))));
        entries.sort_by_key(|(key, _)| std::cmp::Reverse(*key));
        let refs: Vec<Part<'_>> = entries.iter().map(|(k, f)| (*k, f.as_ref())).collect();
        assert_eq!(read(&raw(&refs)), Err(FormatError::ZeroValue));
        // An empty object at -1 comes before a zero signer at -3.
        let mut entries = good_entries();
        entries.retain(|(key, _)| *key != -1 && *key != -3);
        entries.push((-1, Box::new(|e: &mut Encoder| e.bytes(&[]))));
        entries.push((-3, Box::new(|e: &mut Encoder| e.bytes(&[0; 64]))));
        entries.sort_by_key(|(key, _)| std::cmp::Reverse(*key));
        let refs: Vec<Part<'_>> = entries.iter().map(|(k, f)| (*k, f.as_ref())).collect();
        assert_eq!(read(&raw(&refs)), Err(FormatError::Schema));
    }

    #[test]
    fn an_unknown_critical_key_is_refused_and_a_non_critical_one_ignored() {
        let mut entries = good_entries();
        entries.push((-20, Box::new(|e: &mut Encoder| e.uint(1))));
        let refs: Vec<Part<'_>> = entries.iter().map(|(k, f)| (*k, f.as_ref())).collect();
        assert_eq!(read(&raw(&refs)), Err(FormatError::UnknownCritical));
        let mut entries = good_entries();
        entries.push((9, Box::new(|e: &mut Encoder| e.uint(1))));
        let refs: Vec<Part<'_>> = entries.iter().map(|(k, f)| (*k, f.as_ref())).collect();
        assert!(read(&raw(&refs)).is_ok());
    }
}
