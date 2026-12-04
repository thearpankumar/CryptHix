//! A sweep keeps every pack of a retained root's stale leaves when a marker lists every pack
//! (FS-91, FS-92): root 1 holds 24,000 files and root 2 removes all but one, so the location and
//! key entries of the removed files stay in leaves that no lookup of the one file reaches:
//! `cargo bench -p crypthix-store --bench gc_stale_leaves`. It builds a large vault, so it is not
//! in the main test suite; it exits non-zero when a check fails, and the long checks run it.

#[cfg(target_os = "linux")]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "../tests/gc_fixture/mod.rs"]
mod gc_fixture;
#[cfg(target_os = "linux")]
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

#[cfg(target_os = "linux")]
mod check {
    use crypthix_core::blob::ObjectClass;
    use crypthix_core::write::{Change, WriterLimits};
    use crypthix_store::{Candidate, GcPolicy, Retention, RootSource, sweep};

    use crate::gc_fixture::{DAY, Fixture, ISSUED, reads_whole, stored};
    use crate::vault::{TestVault, noise, path, put_owned};

    pub(crate) fn a_marker_that_lists_every_pack_deletes_no_pack_of_a_retained_roots_stale_leaves()
    {
        // Root 1 holds many files and root 2 removes all but one, so the location entries and key
        // entries of the removed files stay in leaves that no lookup of the one file reaches (only
        // a full read of the location tree and the key table does). A marker lists every shard;
        // roots 2 and 3 are retained and root 1 is not. Whatever root 2 reads, through any leaf,
        // must survive the sweep.
        let fx = Fixture::with_vault(
            TestVault::new().with_limits(
                WriterLimits::DEFAULT
                    .with_meta_pack_class(18)
                    .with_data_pack_class(18),
            ),
        );
        let files = 24_000u64;
        let r1 = fx.commit(
            None,
            (0..files)
                .map(|n| put_owned(&format!("f{n:05}"), ObjectClass::Ordinary, noise(200, n)))
                .collect(),
        );
        let kept = noise(200, 0);
        let r2 = fx.commit(
            Some(&r1),
            (1..files)
                .map(|n| Change::Remove(path(&format!("f{n:05}"))))
                .collect(),
        );
        let backend = fx.backend();
        let every: Vec<Candidate> = stored(&backend)
            .into_iter()
            .map(|shard_id| Candidate {
                shard_id,
                marked_at_seq: 3,
                marked_at_time: ISSUED,
            })
            .collect();
        let r3 = fx.mark(&r2, &every);
        let source = fx.source(&backend);
        // Ten days on, the two newest roots are retained and root 1 is not.
        let policy = GcPolicy {
            retention: Retention {
                min_count: 2,
                ..Retention::DEFAULT
            },
            ..GcPolicy::DEFAULT
        };
        let out = sweep(
            &backend,
            &source,
            &fx.dir,
            &fx.lock,
            policy,
            ISSUED + 10 * DAY,
            r3.root_seq(),
        )
        .expect("sweeps");
        assert!(
            !out.deleted.is_empty(),
            "what only root 1 needed is garbage and goes"
        );
        let after = stored(&backend);
        let walked = source.referenced(r2.root_seq()).expect("walks root 2");
        for shard in &walked {
            assert!(
                after.contains(shard),
                "a pack that root 2 references was deleted"
            );
        }
        reads_whole(&fx, &r2, "f00000", &kept);
        reads_whole(&fx, &r3, "f00000", &kept);
    }
}

#[cfg(target_os = "linux")]
#[expect(clippy::print_stdout, reason = "a benchmark reports what it ran")]
fn main() {
    let started = std::time::Instant::now();
    check::a_marker_that_lists_every_pack_deletes_no_pack_of_a_retained_roots_stale_leaves();
    println!(
        "gc stale leaves: every check passed in {:.1} s",
        started.elapsed().as_secs_f64()
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {}
