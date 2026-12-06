# Editor and agent settings that keep copies inside the vault

An editor, a build tool or an agent can keep a copy of a protected file next to it or somewhere else. A copy next to the file, made through the mount, is encrypted like the file and has its class (threat model M-137). A copy anywhere else is plain text on the disk. `crypthix doctor leaks` lists what it finds and a fix for each; this page says what to set. It is the part of leak-path control (A9, threat model M-27, M-139) that CryptHix cannot do for you.

How sure each statement is: **documented** means a vendor page said it when this was written; **reported** means it comes from search results or reports and was not checked against a page. Where the command finds a folder it says what is there, not what the editor's default is, so a wrong default here makes no false finding.

## Vim and Neovim

- Swap (`.name.swp`), backup (`name~`) and undo (`.name.un~`) files are made beside the file by default (reported). Inside a vault mount they are shadows of the file and are encrypted with its class. Leave `directory`, `backupdir` and `undodir` at `.` (the file's own folder) or unset.
- A setting that sends them elsewhere (`set directory=~/.vim/swap//`, `set undodir=/tmp`) puts plain copies outside the vault; `crypthix doctor leaks` reports each such option in `~/.vimrc`, `~/.vim/vimrc` and `~/.config/nvim/init.vim` or `init.lua`.
- To have none: `set noswapfile nobackup nowritebackup noundofile`. This costs crash recovery.
- Neovim keeps its swap, backup and undo files in `~/.local/state/nvim` by default (reported, not checked against its page). The command reports files it finds in `swap`, `backup` and `undo` there. Set `vim.opt.directory = "."` (and `backupdir`, `undodir`) in `init.lua`, then delete the folders.

## Emacs

- Backup (`name~`), auto-save (`#name#`) and lock (`.#name`) files are made beside the file by default (documented for auto-save). Leave them there: they are shadows of the file.
- `backup-directory-alist` and `auto-save-file-name-transforms` send them elsewhere; the command reports either one in `~/.emacs`, `~/.emacs.d/init.el` or `~/.config/emacs/init.el`. Remove it, or set `make-backup-files` and `auto-save-default` to `nil`.

## Visual Studio Code

- Hot exit keeps unsaved files in a `Backups` folder and Local History keeps saved versions in `User/History`, both under `~/.config/Code` (reported). They are plain text outside the vault. The command reports their size.
- Set `"files.hotExit": "off"` and `"workbench.localHistory.enabled": false`, then delete the folders. To keep local history for other files, `"workbench.localHistory.exclude"` takes glob patterns for the vault's paths (reported).

## JetBrains IDEs

- The IDEs save by writing `name___jb_tmp___` and then `___jb_old___` or `___jb_bak___` beside the file (reported). Leave them: they are shadows of the file.
- Local History is kept in the IDE's cache folder (`~/.cache/JetBrains/<product>/LocalHistory`, reported). It cannot be moved into a vault; the command reports its size, and the fix is to delete it.

## LibreOffice, Kate, patch and merge tools

`.~lock.name#`, `.name.kate-swp`, `name.orig`, `name.rej`, `name.bak` and `name.save` beside a file are shadows of it. Nothing to set.

## Python and build tools

- `__pycache__/name.cpython-XY.pyc` beside a source in a vault is a shadow of the source. Do not set `PYTHONPYCACHEPREFIX` for work in a vault: it sends bytecode to a mirror tree outside it. `crypthix agent run` takes it away for an agent's tree and says so. `python -I` and `-E` ignore the variable (documented).
- With a vault mounted, the command counts what lies in `CARGO_TARGET_DIR`, `CCACHE_DIR` and ccache's default folders when they are outside the vault, and says they "may hold" code built from it. Other build output is not scanned: CryptHix does not know which tool made it. Put the folders inside the vault.

## Agents

- Claude Code keeps transcripts in `~/.claude/projects/<project>/<session>.jsonl`, with tool results, and a history and file history beside them (documented). `crypthix agent run claude-code` starts it with `--settings '{"cleanupPeriodDays":1}'`. The `CLAUDE_CODE_SKIP_PROMPT_HISTORY` variable (documented) and `CLAUDE_CODE_TMPDIR` are not set for you: the first stops sessions from being resumed.
- Codex keeps `history.jsonl` under `~/.codex` (documented); `crypthix agent run codex` passes `-c history.persistence="none"`.
- Cursor has no option for this. Nothing keeps an agent from sending what it read to its provider: that is out of reach (threat model R-121).
- `crypthix agent run` also gives the agent's tree a `TMPDIR` of its own (mode 0700, in your runtime directory) when you have not set one and the directory has 256 MiB free. It cannot remove the folder when the agent ends, so the next `crypthix agent run` removes the folders of earlier launches that are over. Folder sizes are counts "at least N" when a limit cut the count.

## Swap

`crypthix doctor leaks` and the daemon's notice at each unlock say when a swap area is not encrypted or when the check cannot tell. Use a `dm-crypt` swap with a random key at boot (`swap` in `/etc/crypttab`), or turn swap off. The hibernation image is not checked (threat model W68).
