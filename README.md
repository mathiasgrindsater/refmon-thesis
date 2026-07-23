# refmon — a Secure-EL2 reference monitor for OP-TEE

Code accompanying the master's thesis *Enforcing Page-Table Integrity in Arm TrustZone: A Secure-EL2 Reference Monitor for OP-TEE* (KTH, 2026).

The defence lives in a fork of Hafnium (S-EL2 SPMC) and enforces page-table
integrity on the OP-TEE Secure Partition running below it at S-EL1. This
repository holds only the pieces that sit outside the Hafnium and OP-TEE
trees: the Shrinkwrap overlays that select the four experiment
configurations, the attack CA/TA, the performance-evaluation harness, and
the build-time manifest-generation script.

## Repositories

The defence and the intentionally vulnerable OP-TEE variant are hosted
separately:

- **Hafnium fork** — <https://github.com/mathiasgrindsater/hafnium-refmon>
  - `master` — upstream v2.14.0 baseline
  - `refmon` — the S-EL2 reference monitor
- **OP-TEE fork** — <https://github.com/mathiasgrindsater/optee_os>
  - `master` — upstream v4.6.0 baseline plus a small number of FVP
    platform tweaks (an ASLR seed source for FVP, and related build-
    visibility adjustments)
  - [`vulnerable`](https://github.com/mathiasgrindsater/optee_os/tree/vulnerable) —
    carries the attack syscall and the pgtable-attack TA hooks used by
    the A1–A24 PoC matrix

## Experiment matrix

Four Shrinkwrap overlays in `overlays/` select the two-by-two matrix of
Hafnium branch × OP-TEE branch:

| Overlay | Hafnium | OP-TEE | Purpose |
|---|---|---|---|
| `baseline.yaml` | `master` | `master` | Clean reference (correctness floor, perf baseline) |
| `defense-only.yaml` | `refmon` | `master` | Correctness under defence (xtest); performance overhead |
| `attack-no-defense.yaml` | `master` | `vulnerable` | Attacks land — baseline harm evidence |
| `attack-with-defense.yaml` | `refmon` | `vulnerable` | Attacks refused — defence evidence |

All four pin `CFG_DYN_CONFIG=n` in OP-TEE so the defence's build-time page-
table address extraction (see below) applies uniformly, and so xtest results
across overlays are comparable.

## Manifest generation

The defence needs a small set of OP-TEE page-table physical addresses at
build time (the L1 base, the per-thread L2, and the kernel L2/L3 pool
extent). These are extracted from the freshly-built `tee.elf` by
`scripts/gen_optee_manifest.py`, which writes them into
`src/arch/aarch64/inc/hf/arch/optee_sections.h` under the Hafnium tree
(git-ignored there, regenerated per build). Hafnium's `refmon.c`
`#include`s that header at compile time.

The extraction is wired into the Shrinkwrap base config
(`shrinkwrap/ffa-hafnium-optee.yaml`) as a Hafnium **prebuild hook**. It
runs automatically after OP-TEE compiles and before Hafnium compiles — no
manual invocation is needed.

**Path adjustment required before first build.** The base config references
the script by an absolute path via a placeholder:

```
python3 <REFMON_REPO>/scripts/gen_optee_manifest.py ...
```

Replace `<REFMON_REPO>` with the absolute path to your checkout of this
repository.

## Local-path adjustments before first use

Several files reference absolute paths that are specific to a local
environment; substitute them before the corresponding step is run.

| File | Placeholder | Replace with |
|---|---|---|
| `shrinkwrap/ffa-hafnium-optee.yaml` | `<REFMON_REPO>` | absolute path to this repository |
| `iris/read_icount.py` | `<FVP_INSTALL>` | absolute path to the FVP install (parent of `Base_RevC_AEMvA_pkg`) |
| `iris/read_icount.py` | `<REFMON_REPO>` | same as above |
| `iris/read_icount.py` | `<SHRINKWRAP_BUILD>` | absolute path to the Shrinkwrap `build` output directory |
| `ca/build.sh`, `ca/pgtable-attack/build.sh` | `<PATH_TO_AARCH64_CC>` | absolute path to an aarch64 cross-compiler (e.g. from a Buildroot host toolchain) |
| `ta/pgtable-attack/ta/Makefile` | `<SHRINKWRAP_BUILD>` | as above (may also be overridden per-invocation with `TA_DEV_KIT_DIR=... make`) |

## TF-A source modifications

Two files in the TF-A source tree fetched by Shrinkwrap require small
manual edits before the first build. These pin the OP-TEE Secure
Partition to a single vCPU (matching the single-core FVP configuration
used throughout) and bump the FF-A version declared in the SP manifest
from v1.1 to v1.2. Apply them once after `shrinkwrap sync`:

```
cd <SHRINKWRAP_BUILD>/source/ffa-hafnium-optee/tfa

sed -i \
    -e 's|ffa-version = <0x00010001>|ffa-version = <0x00010002>|' \
    -e 's|execution-ctx-count = <8>|execution-ctx-count = <1>|' \
    plat/arm/board/fvp/fdts/optee_sp_manifest.dts

sed -i 's|vcpu_count = <8>|vcpu_count = <1>|' \
    plat/arm/board/fvp/fdts/fvp_spmc_optee_sp_manifest.dts
```

## Building and running

The stack is built and run with
[Shrinkwrap](https://github.com/ArmDeveloperEcosystem/shrinkwrap). The base
configuration under `shrinkwrap/` is a copy of upstream's
`ffa-hafnium-optee.yaml` with the manifest-generation prebuild hook added.
Build with the overlay of choice:

```
shrinkwrap build \
    --overlay overlays/attack-with-defense.yaml \
    shrinkwrap/ffa-hafnium-optee.yaml
```

Run against a normal-world kernel image and rootfs:

```
shrinkwrap run \
    --overlay overlays/attack-with-defense.yaml \
    --rtvar KERNEL=<path/to/Image> \
    --rtvar ROOTFS=<path/to/rootfs.ext2> \
    ffa-hafnium-optee.yaml
```

Substitute any of the four overlays as needed.

## Directory layout

```
overlays/                    Shrinkwrap overlays for the four experiment cells
ca/
  ta_invoke_bench.c          performance benchmark CA (with build.sh)
  pgtable-attack/            attack CA — drives the A1–A24 syscall matrix
ta/
  pgtable-attack/            attack TA (UUID deadbeef-3337-4242-aabb-ccddeeff0033)
scripts/
  gen_optee_manifest.py      build-time PA extraction from tee.elf via nm
iris/
  read_icount.py             Iris-based instruction-count measurement
shrinkwrap/
  ffa-hafnium-optee.yaml     Shrinkwrap base config (with manifest prebuild hook)
```

## License

MIT — see [`LICENSE`](LICENSE).
