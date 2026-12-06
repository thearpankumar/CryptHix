#!/bin/sh
# Runs one guest script in a throwaway virtual machine (virtme-ng, KVM) and exits with its status.
#
#   tests/bench/run-vm.sh <guest script> [arguments for it]
#
# The guest sees the host's file system as a copy-on-write copy (nothing it writes reaches the
# host), has no network, 1.5 GB of memory (2 GB hung at boot with this kernel, and 1 GB is too little for the key derivation to reach its one second; CRYPTHIX_VM_MEMORY sets it) and 4 CPUs, runs the script as root and writes its log
# and exit code into one empty output folder, the only place it can write to the host. Nothing
# mounts on the host. Environment: CRYPTHIX_BIN (the folder with release builds of `crypthix`,
# `crypthixd` and `crypthix-helper`; default target/release), CRYPTHIX_VM_OUT (the empty output
# folder; default a new folder in $TMPDIR, outside the repository), CRYPTHIX_VM_TIMEOUT (seconds; default 1800).
# The guest also gets one disk: a sparse raw image file (CRYPTHIX_VM_DISK_MB megabytes, default
# 8192) in a private folder (mode 0700, made with mktemp) that QEMU shows it as a virtio block
# device (/dev/vda) with no other access to the host; the folder is removed at the end. The folder
# is in CRYPTHIX_VM_DISK_DIR (default $TMPDIR or /tmp) and must be on a disk, not a tmpfs, since
# the image then lives in the host's memory: the script refuses a tmpfs. The guest formats the
# image (ext4) and puts the store and the work folders on it (vmstack.work_dir), so a full-size
# run does not fill the guest's 725 MiB /dev/shm.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
script=${1:?"usage: run-vm.sh <guest script> [arguments]"}
shift
case $script in /*) ;; *) script=$PWD/$script ;; esac
bin=${CRYPTHIX_BIN:-$repo/target/release}
for name in crypthix crypthixd crypthix-helper; do
    [ -x "$bin/$name" ] || { echo "run-vm: $bin/$name is missing: cargo build --release -p crypthix-cli -p crypthixd -p crypthix-helper" >&2; exit 2; }
done
[ -x "$bin/examples/seed_policy" ] || { echo "run-vm: $bin/examples/seed_policy is missing: cargo build --release -p crypthixd --example seed_policy" >&2; exit 2; }
for tool in vng qemu-system-x86_64; do
    command -v "$tool" >/dev/null || { echo "run-vm: $tool is not installed" >&2; exit 2; }
done
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "run-vm: /dev/kvm is not usable" >&2; exit 2; }
kernel=/usr/lib/modules/$(uname -r)/vmlinuz
[ -r "$kernel" ] || { echo "run-vm: $kernel is not readable" >&2; exit 2; }
# A private folder for the disk image: a name that another user can guess or pre-make in a shared
# /tmp would let it redirect the image (a symbolic link) or read what the guest writes.
disk_root=${CRYPTHIX_VM_DISK_DIR:-${TMPDIR:-/tmp}}
case $(stat -f -c %T "$disk_root" 2>/dev/null) in
    tmpfs | ramfs) echo "run-vm: $disk_root is in memory: set CRYPTHIX_VM_DISK_DIR to a folder on a disk" >&2; exit 2 ;;
esac
private=$(mktemp -d "$disk_root/crypthix-vm.XXXXXX") || exit 2
trap 'rm -rf "$private"' EXIT
out=${CRYPTHIX_VM_OUT:-$private/out}
mkdir -p "$out" || exit 2
out=$(cd "$out" && pwd -P)
cd "$repo" || exit 2
[ -z "$(ls -A "$out")" ] || { echo "run-vm: $out is not empty" >&2; exit 2; }
rm -f "$out/log" "$out/code"
disk="$private/disk.img"
case $disk in *,* | *" "*) echo "run-vm: $disk has a comma or a space, which QEMU's options cannot carry" >&2; exit 2 ;; esac
truncate -s "${CRYPTHIX_VM_DISK_MB:-8192}M" "$disk" || exit 2
args=""
for a in "$@"; do args="$args '$a'"; done
timeout "${CRYPTHIX_VM_TIMEOUT:-1800}" vng --run "$kernel" --memory "${CRYPTHIX_VM_MEMORY:-1536M}" --cpus 4 --user root --rwdir "$out" --qemu-opts="-drive if=none,id=cxdisk,file=$disk,format=raw -device virtio-blk-pci,drive=cxdisk" \
    -- sh -c "CRYPTHIX_VM_DISK_DEV=/dev/vda CRYPTHIX_VM_STEP_TIMEOUT='${CRYPTHIX_VM_STEP_TIMEOUT:-1500}' CRYPTHIX_BIN='$bin' CRYPTHIX_VM_OUT='$out' python3 '$script' $args > '$out/log' 2>&1; echo \$? > '$out/code'" \
    < /dev/null > "$out/vng.out" 2>&1
status=$?
cat "$out/log" 2>/dev/null
if [ ! -s "$out/code" ]; then
    echo "run-vm: the guest did not finish (vng exit $status): a guest that does not report is a failure" >&2
    tail -20 "$out/vng.out" >&2
    exit 1
fi
exit "$(cat "$out/code")"
