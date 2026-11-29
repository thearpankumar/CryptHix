//! libzstd's working memory on a real Linux kernel (R-26, T-31): every live allocation is
//! protected memory, no plaintext is left in freed memory, and a forked child cannot use a
//! context it inherited.
#![cfg(all(target_os = "linux", not(miri)))]

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::process::Command;

use crypthix_crypto::secure_mem::zstd_probe::{self, LiveBlock};
use crypthix_crypto::secure_mem::{
    self, Level, ZstdCParameter, ZstdCctx, ZstdDParameter, ZstdDctx,
};

/// Set, to the name of its test, in the child process [`in_child`] starts.
const CHILD: &str = "CRYPTHIX_TEST_CHILD";
const CHILD_DONE: &str = "child checks passed:";

fn text(len: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

fn compress(cctx: &mut ZstdCctx, src: &[u8]) -> Vec<u8> {
    for parameter in [
        ZstdCParameter::CompressionLevel(3),
        ZstdCParameter::ContentSizeFlag(true),
        ZstdCParameter::ChecksumFlag(false),
        ZstdCParameter::DictIdFlag(false),
        ZstdCParameter::WindowLog(20),
    ] {
        cctx.set_parameter(parameter).expect("sets");
    }
    // zstd-sys's bound, for a worst case.
    let mut frame = vec![0u8; src.len() + src.len() / 255 + 128];
    let written = cctx.compress2(&mut frame, src).expect("compresses");
    frame.truncate(written);
    frame
}

/// Decodes in 4 KiB steps, so libzstd also buffers the window.
fn decompress(dctx: &mut ZstdDctx, frame: &[u8], len: usize) -> Vec<u8> {
    dctx.set_parameter(ZstdDParameter::WindowLogMax(20))
        .expect("sets");
    dctx.reset_session().expect("resets");
    let mut out = vec![0u8; len];
    let (mut out_pos, mut in_pos) = (0, 0);
    loop {
        let end = (out_pos + 4096).min(len);
        if dctx
            .decompress_stream(&mut out[..end], &mut out_pos, frame, &mut in_pos)
            .expect("decodes")
            == 0
        {
            break;
        }
    }
    out
}

/// One mapping of `/proc/self/smaps`.
#[derive(Debug)]
struct Vma {
    start: usize,
    end: usize,
    perms: String,
    name: String,
    flags: Vec<String>,
}

fn smaps() -> Vec<Vma> {
    let text = std::fs::read_to_string("/proc/self/smaps").expect("procfs");
    let mut vmas: Vec<Vma> = Vec::new();
    for line in text.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        if first.contains('-') && first.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            let mut fields = line.split_whitespace();
            let (start, end) = fields
                .next()
                .and_then(|range| range.split_once('-'))
                .expect("range");
            let perms = fields.next().expect("perms").to_owned();
            let name = fields.skip(3).collect::<Vec<_>>().join(" ");
            vmas.push(Vma {
                start: usize::from_str_radix(start, 16).expect("hex"),
                end: usize::from_str_radix(end, 16).expect("hex"),
                perms,
                name,
                flags: Vec::new(),
            });
        } else if let (Some(rest), Some(vma)) = (line.strip_prefix("VmFlags:"), vmas.last_mut()) {
            vma.flags = rest.split_whitespace().map(str::to_owned).collect();
        }
    }
    vmas
}

fn vma_at(vmas: &[Vma], addr: usize) -> &Vma {
    vmas.iter()
        .find(|vma| vma.start <= addr && addr < vma.end)
        .unwrap_or_else(|| panic!("no mapping holds {addr:#x}"))
}

/// Checks every block libzstd holds right now: read-write, out of core dumps and forked
/// children, never `memfd_secret`, between two inaccessible guard mappings, and locked if
/// `expect_locked`.
fn check_blocks(blocks: &[LiveBlock], expect_locked: Option<bool>) {
    assert!(!blocks.is_empty(), "libzstd holds some memory");
    let vmas = smaps();
    for block in blocks {
        let vma = vma_at(&vmas, block.addr);
        assert!(vma.perms.starts_with("rw"), "{vma:?}");
        assert!(
            block.addr + block.len <= vma.end,
            "the block fits its mapping: {vma:?}"
        );
        assert!(
            !vma.name.contains("secret"),
            "plaintext never in secret pages: {vma:?}"
        );
        for flag in ["dd", "dc"] {
            assert!(
                vma.flags.iter().any(|f| f == flag),
                "{flag} missing: {vma:?}"
            );
        }
        if let Some(locked) = expect_locked {
            assert_eq!(vma.flags.iter().any(|f| f == "lo"), locked, "{vma:?}");
        }
        let before = vma_at(&vmas, vma.start - 1);
        let after = vma_at(&vmas, vma.end);
        for guard in [before, after] {
            assert!(guard.perms.starts_with("---"), "guard page: {guard:?}");
        }
    }
}

#[test]
fn every_live_allocation_is_dump_excluded_unforkable_and_between_guard_pages() {
    let chunk = text(100_000);
    let mut cctx = ZstdCctx::new().expect("context");
    let frame = compress(&mut cctx, &chunk);
    let mut dctx = ZstdDctx::new().expect("context");
    assert_eq!(decompress(&mut dctx, &frame, chunk.len()), chunk);
    let blocks = zstd_probe::live_blocks();
    // Two for the compressor (itself and its workspace), two for the decompressor (itself and
    // its window buffer).
    assert!(blocks.len() >= 3, "{blocks:?}");
    check_blocks(&blocks, None);
}

#[test]
#[expect(clippy::print_stderr, reason = "a skipped check says so")]
fn a_small_context_is_locked_when_the_limit_has_room() {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Memlock);
    if limit.current.is_some_and(|bytes| bytes < 4 << 20) {
        eprintln!("skipped: RLIMIT_MEMLOCK below 4 MiB");
        return;
    }
    let mut cctx = ZstdCctx::new().expect("context");
    compress(&mut cctx, &text(4096));
    check_blocks(&zstd_probe::live_blocks(), Some(true));
}

#[test]
fn with_no_lock_allowance_every_block_is_dump_excluded_and_nothing_fails() {
    in_child(
        "with_no_lock_allowance_every_block_is_dump_excluded_and_nothing_fails",
        || {
            rustix::process::setrlimit(
                rustix::process::Resource::Memlock,
                rustix::process::Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )
            .expect("lowering a limit is allowed");
            let chunk = text(100_000);
            let mut cctx = ZstdCctx::new().expect("context");
            let frame = compress(&mut cctx, &chunk);
            let mut dctx = ZstdDctx::new().expect("context");
            assert_eq!(decompress(&mut dctx, &frame, chunk.len()), chunk);
            check_blocks(&zstd_probe::live_blocks(), Some(false));
            let status = secure_mem::status();
            assert_eq!(status.buffer_level, Some(Level::DumpExcluded));
        },
    );
}

/// Every address in `/proc/self/mem` where `marker` starts.
fn find(marker: &[u8]) -> Vec<usize> {
    let mem = File::open("/proc/self/mem").expect("own memory");
    let maps = std::fs::read_to_string("/proc/self/maps").expect("procfs");
    let mut hits = Vec::new();
    let mut buffer = vec![0u8; (1 << 20) + marker.len()];
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (start, end) = fields
            .next()
            .and_then(|r| r.split_once('-'))
            .expect("range");
        let perms = fields.next().expect("perms");
        let name = fields.nth(3).unwrap_or("");
        if !perms.starts_with('r') || name.starts_with("[vvar") || name.starts_with("[vsyscall") {
            continue;
        }
        let (start, end) = (
            usize::from_str_radix(start, 16).expect("hex"),
            usize::from_str_radix(end, 16).expect("hex"),
        );
        let mut at = start;
        while at < end {
            let len = (end - at).min(1 << 20);
            let overlap = marker.len() - 1;
            let want = (len + overlap).min(end - at);
            let Ok(read) = mem.read_at(&mut buffer[..want], at as u64) else {
                break;
            };
            for (index, window) in buffer[..read].windows(marker.len()).enumerate() {
                // A read whose source holds this very buffer sees the bytes it has just copied
                // there: not a copy in the process.
                let own = buffer.as_ptr().addr()..buffer.as_ptr().addr() + buffer.len();
                if index < len && window == marker && !own.contains(&(at + index)) {
                    hits.push(at + index);
                }
            }
            buffer[..read].fill(0);
            at += len;
        }
    }
    hits
}

/// A 32-byte marker that is in no binary and no earlier test: made at run time.
fn marker() -> Vec<u8> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let seed = u64::try_from(nanos % (1 << 63)).expect("reduced") ^ u64::from(std::process::id());
    let mut state = seed | 1;
    (0..32)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b'A' + (state % 26) as u8
        })
        .collect()
}

/// An input of random letters with `marker` inside, so zstd keeps it as a literal run.
fn input_with(marker: &[u8]) -> Vec<u8> {
    let mut state = 12345u64;
    let mut data: Vec<u8> = (0..3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from((state >> 11) & 0xFF).expect("masked")
        })
        .collect();
    data[1000..1000 + marker.len()].copy_from_slice(marker);
    data
}

#[test]
fn plaintext_zstd_copies_stay_in_protected_blocks_and_are_gone_once_it_is_dropped() {
    let marker = marker();
    let input = input_with(&marker);
    let baseline = find(&marker);
    assert!(
        baseline
            .iter()
            .any(|at| input.as_ptr().addr() <= *at && *at < input.as_ptr().addr() + input.len())
    );
    let mut cctx = ZstdCctx::new().expect("context");
    let frame = compress(&mut cctx, &input);
    // The frame is the caller's output buffer, plaintext literals included (also past the length
    // zstd reports), not zstd's memory.
    let output = frame.as_ptr().addr()..frame.as_ptr().addr() + frame.capacity();
    let blocks = zstd_probe::live_blocks();
    let alive = find(&marker);
    let new: Vec<usize> = alive
        .iter()
        .copied()
        .filter(|at| !baseline.contains(at) && !output.contains(at))
        .collect();
    assert!(
        !new.is_empty(),
        "zstd kept a copy of the literals while the context lived"
    );
    // zstd's own copies are all inside blocks of the protected allocator: libzstd kept none on
    // the C heap.
    for at in &new {
        assert!(
            blocks.iter().any(|b| b.addr <= *at && *at < b.addr + b.len),
            "a copy at {at:#x} outside protected memory"
        );
    }
    drop(cctx);
    let after: Vec<usize> = find(&marker)
        .into_iter()
        .filter(|at| !baseline.contains(at) && !output.contains(at))
        .collect();
    assert!(
        after.is_empty(),
        "plaintext left in freed memory: {after:x?}"
    );
}

#[test]
#[expect(unsafe_code, reason = "the plain C API of libzstd, as the control")]
fn the_same_check_sees_a_marker_left_by_libzstds_own_heap_context() {
    // The control: the context of the C heap, freed, leaves its copy of the literals behind
    // (glibc does not wipe), so the check above could tell. Read at the copy's address right
    // after the free, through a file opened before, so nothing allocates over it first.
    use zstd_sys::{ZSTD_compress2, ZSTD_createCCtx, ZSTD_freeCCtx};
    let marker = marker();
    let input = input_with(&marker);
    let baseline = find(&marker);
    let mut frame = vec![0u8; input.len() + 200];
    let output = frame.as_ptr().addr()..frame.as_ptr().addr() + frame.capacity();
    let mem = File::open("/proc/self/mem").expect("own memory");
    let mut left = [0u8; 32];
    // SAFETY: the plain C API on a context made and freed here.
    let copy = unsafe {
        let cctx = ZSTD_createCCtx();
        ZSTD_compress2(
            cctx,
            frame.as_mut_ptr().cast(),
            frame.len(),
            input.as_ptr().cast(),
            input.len(),
        );
        let copy = find(&marker)
            .into_iter()
            .find(|at| !baseline.contains(at) && !output.contains(at))
            .expect("the C heap context holds a copy while it lives");
        ZSTD_freeCCtx(cctx);
        copy
    };
    mem.read_exact_at(&mut left, copy as u64)
        .expect("the C heap is still mapped");
    assert_eq!(left.as_slice(), marker.as_slice(), "freed, and not wiped");
}

#[test]
fn a_forked_child_cannot_use_an_inherited_context_and_drops_it_safely() {
    in_child(
        "a_forked_child_cannot_use_an_inherited_context_and_drops_it_safely",
        || {
            let mut cctx = ZstdCctx::new().expect("context");
            compress(&mut cctx, &text(10_000));
            let mut dctx = ZstdDctx::new().expect("context");
            let child = fork();
            if let Some(pid) = child {
                assert_eq!(wait(pid), 0, "the child reported success");
                return;
            }
            run_child(|| {
                // Using it panics (the hook of `run_child` would end the child at once, so hide it).
                std::panic::set_hook(Box::new(|_| {}));
                let used = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = cctx.compress2(&mut [0u8; 100], b"x");
                }));
                assert!(used.is_err(), "an inherited context must not be used");
                let used = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = dctx.reset_session();
                }));
                assert!(used.is_err());
                exit_on_panic();
                // Dropping touches no memory of the parent's, and a context of its own works.
                drop(cctx);
                drop(dctx);
                let mut own = ZstdCctx::new().expect("a context of its own");
                compress(&mut own, &text(10_000));
            });
        },
    );
}

#[test]
fn contexts_work_from_many_threads_at_once_with_every_block_protected() {
    let workers: Vec<_> = (0..4)
        .map(|worker| {
            std::thread::spawn(move || {
                let mut cctx = ZstdCctx::new().expect("context");
                let mut dctx = ZstdDctx::new().expect("context");
                for round in 0..10 {
                    let chunk = text(5000 * (worker + 1) + round);
                    let frame = compress(&mut cctx, &chunk);
                    assert_eq!(decompress(&mut dctx, &frame, chunk.len()), chunk);
                }
                check_blocks(&zstd_probe::live_blocks(), None);
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("no panic");
    }
}

#[expect(clippy::print_stdout, reason = "tells the parent test the checks ran")]
fn in_child(name: &str, checks: fn()) {
    if let Some(child) = std::env::var_os(CHILD) {
        assert_eq!(child, name);
        checks();
        println!("{CHILD_DONE} {name}");
        return;
    }
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("{CHILD_DONE} {name}\n")),
        "child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[expect(unsafe_code, reason = "fork has no safe interface")]
fn fork() -> Option<i32> {
    // SAFETY: the process runs only this test on one thread, so no other thread holds a lock
    // the child needs; the child ends in `run_child`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    (pid > 0).then_some(pid)
}

/// Makes a panic end the forked child at once, with status 101, instead of unwinding into the
/// harness it copied.
#[expect(clippy::print_stderr, reason = "a failed check says why")]
fn exit_on_panic() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("forked child: {info}");
        // SAFETY: `_exit` ends the process at once.
        #[expect(unsafe_code, reason = "_exit has no safe interface")]
        unsafe {
            libc::_exit(101)
        }
    }));
}

#[expect(unsafe_code, reason = "_exit has no safe interface")]
fn run_child(body: impl FnOnce()) -> ! {
    exit_on_panic();
    body();
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}

#[expect(unsafe_code, reason = "waitpid has no safe interface here")]
fn wait(pid: i32) -> i32 {
    let mut status = 0;
    // SAFETY: waits for our own child with a valid out pointer.
    let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert_eq!(waited, pid);
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    }
}
