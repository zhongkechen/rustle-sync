#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Real disposable Linux filesystems on hosted CI; daemon stays unprivileged.
set -euo pipefail
python=$1
target=$2
peer=$3
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rustle-root-identity.XXXXXX")
mnt="$work/mount"
mkdir "$mnt"
cleanup() {
    if mountpoint -q "$mnt"; then sudo umount "$mnt"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
for fs in ext4 xfs btrfs; do
    image="$work/$fs.img"
    truncate -s 512M "$image"
    case "$fs" in
        ext4) mkfs.ext4 -q -F "$image" ;;
        xfs) mkfs.xfs -q -f "$image" ;;
        btrfs) mkfs.btrfs -q -f "$image" ;;
    esac
    sudo mount -t "$fs" -o loop "$image" "$mnt"
    # Btrfs inode numbers are scoped to a subvolume, exercise its real ID.
    if [[ "$fs" == btrfs ]]; then
        sudo btrfs subvolume create "$mnt/test"
    else
        sudo mkdir "$mnt/test"
    fi
    sudo chown "$(id -u):$(id -g)" "$mnt/test"
    TMPDIR="$mnt/test" RUSTLE_SYNC_TEST_FS="$fs" "$python" e2e/run.py --jobs 2 --profile all \
        --case '*root_device_renumber*' --case '*full_share_id*' \
        --case '*replacement_root*' \
        --target-adapter rustle_adapter:RustleAdapter --peer-adapter rustle_adapter:RustleAdapter \
        --target-command "$target" --peer-command "$peer"
    sudo umount "$mnt"
    rm -- "$image"
done
