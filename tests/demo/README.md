# Demo

`demo.py` is the scripted demo of the MVP. It runs in a throwaway virtual machine (see [tests/bench/README.md](../bench/README.md) for the runner and what the guest is like): it makes a vault with `crypthix init`, mounts it, puts a project with a `.env` and two Python sources in it, writes the policy, and shows four results, each checked by the script (`CHECK <n> ok`, or `CHECK <n> FAILED` and exit 1):

1. **A malicious `postinstall` fails to read `.env`.** A local npm package (no network, no registry: `npm install <folder> --offline`) whose postinstall script runs under `node` tries to read the project's `.env` and gets `ENOENT`: the policy denies it the secret under npm (`deny_under_agents`), and a secret path that is denied looks as if it were not there. The same `node` outside npm reads it, so only the guard stopped it.
2. **A stand-in agent fails to read `.env`.** `crypthix agent run claude-code` starts a stand-in `claude` program in a control group the installed command line registered with the daemon; it reads the project's code (the profile allows code) and is denied `.env`; the same `python3` outside the agent reads it.
3. **Python and git work.** A Python script imports and reads the sources in the vault; `git init`, `add`, `status` and `commit` work in the mounted project, and `git status` does not list `.env`.
4. **Every denial is shown.** The agent's denied read is in `crypthix agent feed claude-code`, and the denials (of `node` under npm and of the agent) are in `crypthix log` once the deny summary is written (every 60 s, hashes only).

The policy: `.env` is readable by `cat`, `python3` and `node` (the programs the user chose), never under an agent or npm (`deny_under_agents`), and denied to `git` by name (a broad rule that names `git` for the code would otherwise grant it); the code is readable and writable by `python3` and `git`, and readable by `node` and `cat`. `seed_policy` is an example built by hand for the demo and is not installed by any package.

```bash
cargo build --release -p crypthix-cli -p crypthixd -p crypthix-helper
cargo build --release -p crypthixd --example seed_policy
tests/bench/run-vm.sh tests/demo/demo.py          # the demo, with its log
cargo test --manifest-path tests/Cargo.toml -p crypthix-demo --test vm -- --ignored --nocapture   # the same, as a test
```

The test is `#[ignore]`: it needs KVM and `vng` and runs at the end of a phase, not in the normal run.
