//! Inputs for the policy and `/proc` fuzz targets, at every limit and one over: random fuzzing
//! rarely lands on an exact length, so the boundaries are built here and run on stable Rust.

use std::fmt::Write;

use crypthix_fuzz_harness::{policy_path, policy_toml, proc_text};

/// The first byte of a `proc_text` input names the parser.
const STAT: u8 = 0;
const STATUS: u8 = 1;
const CGROUP: u8 = 2;
const ENVIRON: u8 = 3;
const CMDLINE: u8 = 4;
const EXE_PATH: u8 = 5;
const SEARCH_PATH: u8 = 6;
const SWAPS: u8 = 10;
const VIM: u8 = 11;
const EMACS: u8 = 12;

fn proc_input(parser: u8, body: &[u8]) -> Vec<u8> {
    [&[parser][..], body].concat()
}

#[test]
fn policy_texts_at_their_limits() {
    let rules = |count: usize| {
        let mut text = String::from("version = 1\n");
        for _ in 0..count {
            text.push_str("[[rule]]\npath = \"a/**\"\nallow = [\"/usr/bin/ssh\"]\n");
        }
        text
    };
    let padded = |extra: usize| {
        let mut text = String::from("version = 1\n");
        text.push_str(&"#".repeat(1 << 20));
        text.truncate((1 << 20) - 1 + extra);
        text.push('\n');
        text
    };
    let shadows = |count: usize| {
        let items: Vec<String> = (0..count).map(|n| format!("\"{{}}.x{n}\"")).collect();
        format!("version = 1\nshadow = [{}]\n", items.join(", "))
    };
    let list = |count: usize| {
        let items: Vec<String> = (0..count).map(|n| format!("\"/usr/bin/p{n}\"")).collect();
        format!(
            "version = 1\n[[rule]]\npath = \"a\"\nallow = [{}]\n",
            items.join(", ")
        )
    };
    let profiles = |count: usize| {
        let mut text = String::from("version = 1\n");
        for n in 0..count {
            let _ = writeln!(
                text,
                "[[mcp]]\nname = \"m{n}\"\nprogram = \"/usr/bin/m\"\nsecrets = [\"s/{n}\"]"
            );
        }
        text
    };
    // [[agent]] profiles: a count, a name and a `match_*` list at each limit and one over.
    let agents = |count: usize| {
        let mut text = String::from("version = 1\n");
        for n in 0..count {
            let _ = writeln!(
                text,
                "[[agent]]\nname = \"a{n}\"\nmatch_ancestor = [\"a{n}\"]"
            );
        }
        text
    };
    let agent_name = |len: usize| {
        format!(
            "version = 1\n[[agent]]\nname = \"{}\"\nmatch_script = [\"x\"]\n",
            "a".repeat(len)
        )
    };
    let agent_list = |count: usize| {
        let items: Vec<String> = (0..count).map(|n| format!("\"m{n}\"")).collect();
        format!(
            "version = 1\n[[agent]]\nname = \"a\"\nmatch_ancestor = [{}]\n",
            items.join(", ")
        )
    };
    let secrets = |count: usize| {
        let items: Vec<String> = (0..count).map(|n| format!("\"s/{n}\"")).collect();
        format!(
            "version = 1\n[[mcp]]\nname = \"m\"\nprogram = \"/usr/bin/m\"\nsecrets = [{}]\n",
            items.join(", ")
        )
    };
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        profiles(256).into_bytes(),
        profiles(257).into_bytes(),
        agents(64).into_bytes(),
        agents(65).into_bytes(),
        agent_name(64).into_bytes(),
        agent_name(65).into_bytes(),
        agent_list(16).into_bytes(),
        agent_list(17).into_bytes(),
        b"version = 1\n[[agent]]\nname = \"a\"\nmatch_env = [\"CLAUDECODE\"]\n".to_vec(),
        b"version = 1\n[[agent]]\nname = \"a\"\nmatch_env = [\"HOME\"]\n".to_vec(),
        b"version = 1\n[[agent]]\nname = \"a\"\n".to_vec(),
        b"version = 1\n[[agent]]\nname = \"X y\"\nmatch_script = [\"x\"]\n".to_vec(),
        b"version = 1\n[[rule]]\npath = \"a/**\"\ndeny_under_agents = true\n".to_vec(),
        // What an always answer writes (taken back by number), a rule that is more than a grant,
        // a header with odd spacing, and tables that add a name the base policy has.
        format!(
            "version = 1\n[[program]]\nref = \"hash:{h}\"\nkind = \"tool\"\n\n[[rule]]\npath = \"src/a.rs\"\nallow = [\"hash:{h}\"]\nread_only = true\n\n[[rule]]\npath = \"src/b.rs\"\nallow = [\"hash:{h}\"]\n",
            h = "01".repeat(32)
        )
        .into_bytes(),
        format!(
            "version = 1\n[[program]]\nref = \"hash:{h}\"\nkind = \"tool\"\n  [[ rule ]]  # mine\npath = \"p\"\nallow = [\"hash:{h}\"]\n[[rule]]\npath = \"q\"\ndeny = [\"**\"]\n[[rule]]\npath = \"r\"\nallow = [\"hash:{h}\"]\ndeny_under_agents = true\n",
            h = "01".repeat(32)
        )
        .into_bytes(),
        b"[[agent]]\nname = \"base\"\nmatch_ancestor = [\"x\"]\n".to_vec(),
        b"[[agent]]\nname = \"other\"\nmatch_ancestor = [\"x\"]\nallow = [\"**\"]\n".to_vec(),
        b"allow = [\"**\"]\n[[agent]]\nname = \"b\"\n".to_vec(),
        b"[[rule]]\npath = \"a\"\n".to_vec(),
        secrets(64).into_bytes(),
        secrets(65).into_bytes(),
        b"version = 1\n[[mcp]]\nname = \"m\"\nprogram = \"/usr/bin/m\"\nsecrets = [\"p/.env*\"]\n"
            .to_vec(),
        b"version = 1\n[[mcp]]\nname = \"m\"\nprogram = \"/usr/bin/m\"\nsecrets = []\n".to_vec(),
        b"version = 1\n".to_vec(),
        b"version = 1\n\xff".to_vec(),
        rules(4096).into_bytes(),
        rules(4097).into_bytes(),
        shadows(64).into_bytes(),
        shadows(65).into_bytes(),
        b"version = 1\nshadow = [\".{}.mine\", \".history/{}.old\"]\n".to_vec(),
        b"version = 1\nshadow = [\"{}\"]\n".to_vec(),
        b"version = 1\nshadow = [\"a/b/{}\"]\n".to_vec(),
        b"version = 1\nshadow = [\"{}{}\"]\n".to_vec(),
        b"version = 1\nshadow = \".{}.x\"\n".to_vec(),
        format!("version = 1\nshadow = [\"{}{{}}\"]\n", "a".repeat(128)).into_bytes(),
        format!("version = 1\nshadow = [\"{}{{}}\"]\n", "a".repeat(129)).into_bytes(),
        list(64).into_bytes(),
        list(65).into_bytes(),
        padded(0).into_bytes(),
        padded(1).into_bytes(),
        padded(2).into_bytes(),
        format!("version = 1\nx = {}\n", "[".repeat(100_000)).into_bytes(),
        format!("version = 1\nx = {}\n", "{a=".repeat(100_000)).into_bytes(),
        format!("version = 1\n[{}]\n", vec!["a"; 20_000].join(".")).into_bytes(),
        b"version = 1\n[[rule]]\npath = \"../x\"\n".to_vec(),
        b"version = 1\n[[rule]]\npath = \".env\"\nallow = [\"hash:00\"]\n".to_vec(),
    ];
    for input in inputs {
        policy_toml(&input);
    }
}

#[test]
fn paths_and_patterns_at_their_limits() {
    let join = |pattern: &[u8], path: &[u8]| [pattern, &[0xff], path].concat();
    let deep = |segments: usize| vec!["a"; segments].join("/").into_bytes();
    let component = |len: usize| vec![b'a'; len];
    let mut inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xff],
        join(b"**", b"a/b"),
        join(b"*", b"a/b"),
        join(b"a/*", b"a/b/c"),
        join(b"**/.env*", b"x/.ENV"),
        join(b"a/../b", b"a/../b"),
        join(b"a", b"a\0b"),
        join(b"a?c", b"abc"),
        join(b"[a]", b"a"),
        join(b"a**", b"a"),
    ];
    for count in [31, 32, 33, 128, 129] {
        inputs.push(join(&deep(count), &deep(count)));
    }
    for len in [254, 255, 256] {
        inputs.push(join(&component(len), &component(len)));
    }
    for len in [511, 512, 513] {
        inputs.push(join(&[b'a'; 1].repeat(len), b"a"));
    }
    for len in [4095, 4096, 4097] {
        let mut path = Vec::new();
        while path.len() < len {
            path.extend_from_slice(&component(255.min(len - path.len())));
            if path.len() < len {
                path.push(b'/');
            }
        }
        inputs.push(join(b"**", &path));
    }
    for input in inputs {
        policy_path(&input);
    }
}

#[test]
fn proc_texts_at_their_limits() {
    let stat_body = |name_len: usize| {
        let mut text = b"1 (".to_vec();
        text.resize(3 + name_len, b'x');
        text.extend_from_slice(b") S 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 77 1 1\n");
        text
    };
    let sized = |len: usize| vec![b'a'; len];
    let mut inputs = vec![
        proc_input(STAT, b""),
        proc_input(STAT, &stat_body(10)),
        proc_input(STAT, &sized(8192)),
        proc_input(STAT, &sized(8193)),
        proc_input(
            STATUS,
            b"Tgid:\t5\nTracerPid:\t0\nUid:\t1\t1\t1\t1\nNSpid:\t5\t1\n",
        ),
        proc_input(STATUS, &sized(32 * 1024)),
        proc_input(STATUS, &sized(32 * 1024 + 1)),
        proc_input(CGROUP, b"0::/user.slice\n"),
        proc_input(CGROUP, &sized(16 * 1024)),
        proc_input(CGROUP, &sized(16 * 1024 + 1)),
        proc_input(ENVIRON, b"LD_PRELOAD=/x\0A=b\0"),
        proc_input(
            ENVIRON,
            b"BASH_FUNC_x%%=() { :; }\0GIT_CONFIG_KEY_0=a\0PERL5LIB=/x\0",
        ),
        proc_input(ENVIRON, &sized(256 * 1024)),
        proc_input(ENVIRON, &sized(256 * 1024 + 1)),
        proc_input(CMDLINE, b"python3\0-c\0print(1)\0"),
        proc_input(CMDLINE, b"bash\0-lc\0cat .env\0"),
        proc_input(CMDLINE, b"git\0-C\0-c\0-\0--config-env=a=B\0"),
        proc_input(CMDLINE, b"-\0-\0-o\0ProxyCommand=x\0"),
        proc_input(CMDLINE, &sized(64 * 1024)),
        proc_input(CMDLINE, &sized(64 * 1024 + 1)),
        proc_input(EXE_PATH, b"/usr/bin/ld-linux-x86-64.so.2"),
        proc_input(EXE_PATH, b"/memfd:x (deleted)"),
        proc_input(9, b"anything"),
        Vec::new(),
        proc_input(SEARCH_PATH, b""),
        proc_input(SEARCH_PATH, b"/usr/bin:/bin"),
        proc_input(SEARCH_PATH, b"/usr/bin::/bin"),
        proc_input(SEARCH_PATH, b"/usr/bin:bin:/a/../b:/a/./b:"),
        proc_input(SEARCH_PATH, b"/usr/bin\0PATH=/x"),
    ];
    // The swap table at its limit of areas and one over, and with broken lines among them.
    let area = "/dev/sdb1 partition 1 0 -2\n";
    for count in [0, 1, 31, 32, 33, 1000] {
        inputs.push(proc_input(SWAPS, area.repeat(count).as_bytes()));
    }
    inputs.push(proc_input(
        SWAPS,
        b"Filename Type Size\n/dev/x file notanumber 0 0\n\0\xff",
    ));
    // Editor scripts: each option set outside the folder, set inside it, in a comment, repeated,
    // with the value cut off, and a line far longer than any real one.
    for script in [
        &b"set directory=/tmp\nset backupdir=~/b udir=/u\n"[..],
        b"set dir=. bdir=./b udir=.\n\" set directory=/x\n",
        b"set directory\nset directory=\nset dir+=",
        b"vim.opt.directory = \"/tmp\"\n-- vim.opt.undodir = \"/x\"\n",
        b"\xff\xfe set directory=\xc3",
    ] {
        inputs.push(proc_input(VIM, script));
        inputs.push(proc_input(EMACS, script));
    }
    inputs.push(proc_input(
        VIM,
        "set directory=/x ".repeat(100_000).as_bytes(),
    ));
    inputs.push(proc_input(
        EMACS,
        b"(setq backup-directory-alist 1)\n; (setq auto-save-file-name-transforms 2)\n",
    ));
    // 64 folders, the most a search path may have, and 65.
    for count in [1, 63, 64, 65, 1000] {
        inputs.push(proc_input(
            SEARCH_PATH,
            vec!["/usr/bin"; count].join(":").as_bytes(),
        ));
    }
    // An inline-code flag that sits just past the bound is not seen, and one before it is.
    let mut late = b"python3\0".to_vec();
    late.resize(64 * 1024, b'x');
    late.extend_from_slice(b"\0-c\0");
    inputs.push(proc_input(CMDLINE, &late));
    // One that ends exactly on the last byte read.
    let mut edge = b"python3\0".to_vec();
    edge.resize(64 * 1024 - 3, b'x');
    edge.extend_from_slice(b"\0-c");
    assert_eq!(edge.len(), 64 * 1024);
    inputs.push(proc_input(CMDLINE, &edge));
    edge.push(0);
    inputs.push(proc_input(CMDLINE, &edge));
    for input in inputs {
        proc_text(&input);
    }
}
