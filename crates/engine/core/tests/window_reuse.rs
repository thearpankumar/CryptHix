//! One chunker window serves every object of a commit, and no reader sees what an earlier
//! reader left in it, whatever that reader did with the buffers it was lent.

mod vault;

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use vault::{TestVault, committed, path};

/// Writes junk over every buffer it is lent and reports only `content`.
struct Scribbler {
    content: Vec<u8>,
    done: bool,
}

impl Read for Scribbler {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(0xEE);
        if self.done {
            return Ok(0);
        }
        self.done = true;
        buf[..self.content.len()].copy_from_slice(&self.content);
        Ok(self.content.len())
    }
}

/// Looks at the first buffer it is lent before it writes, then gives `content`.
struct Observer {
    content: Vec<u8>,
    done: bool,
    saw_zeros: Arc<AtomicBool>,
    reads: Arc<AtomicUsize>,
}

impl Read for Observer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            self.saw_zeros
                .store(buf.iter().all(|byte| *byte == 0), Ordering::SeqCst);
        }
        if self.done {
            return Ok(0);
        }
        self.done = true;
        buf[..self.content.len()].copy_from_slice(&self.content);
        Ok(self.content.len())
    }
}

#[test]
fn the_second_reader_of_a_commit_sees_only_zeros_in_its_first_buffer() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let saw_zeros = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let changes = vec![
        Change::PutFile {
            fs_attrs: None,
            path: path("a"),
            class: ObjectClass::Ordinary,
            source: Box::new(Scribbler {
                content: b"first object".to_vec(),
                done: false,
            }),
        },
        Change::PutFile {
            fs_attrs: None,
            path: path("b"),
            class: ObjectClass::Ordinary,
            source: Box::new(Observer {
                content: b"second object".to_vec(),
                done: false,
                saw_zeros: Arc::clone(&saw_zeros),
                reads: Arc::clone(&reads),
            }),
        },
    ];
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    assert!(
        reads.load(Ordering::SeqCst) >= 1,
        "the second reader was read"
    );
    assert!(
        saw_zeros.load(Ordering::SeqCst),
        "the second reader's first buffer held bytes of the first object"
    );
    let root = vault.open_root(&file, &crypthix_core::root::LastAccepted::Nothing);
    let read = |name: &str| {
        vault
            .read_file(
                &backend,
                &root,
                name,
                crypthix_types::backend::ReadMode::Cached,
                None,
            )
            .expect("reads")
    };
    assert_eq!(read("a"), b"first object");
    assert_eq!(read("b"), b"second object");
}
