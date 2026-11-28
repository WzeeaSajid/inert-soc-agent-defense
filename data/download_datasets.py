"""Download the seed datasets into data/raw/.

Usage:
    python data/download_datasets.py            # download everything automatable
    python data/download_datasets.py --only ssh # just one source

Sources:
    ssh   -> Loghub OpenSSH 2k sample (single file)
    evtx  -> EVTX-ATTACK-SAMPLES (shallow git clone)
    csic  -> CSIC 2010 HTTP dataset (3 text files, ~56 MB) from a GitHub mirror
             pinned to a fixed commit; the official CSIC site is often offline.
"""
import argparse
import subprocess
import urllib.request
from pathlib import Path

RAW = Path(__file__).resolve().parent / "raw"

SSH_URL = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
EVTX_REPO = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git"

# Official source: https://www.tic.itefi.csic.es/dataset/ (frequently unreachable).
# Mirror: github.com/msudol/Web-Application-Attack-Datasets (GPL-3.0), pinned commit.
CSIC_COMMIT = "424c6e1c1951570473d9d6c0227eaaac6fdd6d02"
CSIC_BASE = (
    "https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/"
    f"{CSIC_COMMIT}/OriginalDataSets/csic_2010/"
)
CSIC_FILES = ["normalTrafficTraining.txt", "normalTrafficTest.txt", "anomalousTrafficTest.txt"]


def get_ssh():
    dest = RAW / "ssh" / "OpenSSH_2k.log"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        print(f"[ssh] already present: {dest}")
        return
    print("[ssh] downloading Loghub OpenSSH 2k sample ...")
    urllib.request.urlretrieve(SSH_URL, dest)
    print(f"[ssh] saved {dest} ({dest.stat().st_size} bytes)")


def get_evtx():
    dest = RAW / "evtx" / "EVTX-ATTACK-SAMPLES"
    if dest.exists():
        print(f"[evtx] already present: {dest}")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    print("[evtx] shallow-cloning EVTX-ATTACK-SAMPLES ...")
    subprocess.run(["git", "clone", "--depth", "1", EVTX_REPO, str(dest)], check=True)
    commit = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    (dest.parent / "EVTX_COMMIT.txt").write_text(commit + "\n")
    print(f"[evtx] done, commit {commit}")


def get_csic():
    dest_dir = RAW / "csic2010"
    dest_dir.mkdir(parents=True, exist_ok=True)
    for name in CSIC_FILES:
        dest = dest_dir / name
        if dest.exists():
            print(f"[csic] already present: {dest}")
            continue
        print(f"[csic] downloading {name} ...")
        urllib.request.urlretrieve(CSIC_BASE + name, dest)
        print(f"[csic] saved {dest} ({dest.stat().st_size} bytes)")
    (dest_dir / "CSIC_SOURCE.txt").write_text(CSIC_BASE + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--only", choices=["ssh", "evtx", "csic"])
    args = p.parse_args()
    steps = {"ssh": get_ssh, "evtx": get_evtx, "csic": get_csic}
    for name, fn in steps.items():
        if args.only in (None, name):
            fn()


if __name__ == "__main__":
    main()
