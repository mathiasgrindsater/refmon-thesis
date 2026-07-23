#!/usr/bin/env python3
"""
gen_optee_manifest.py — Generate section-boundary header for OP-TEE VMI.

Extracts section boundaries from tee.elf and generates a C header that
Hafnium's vmi_init() uses to set fine-grained S2 permissions AFTER OP-TEE
boots (not at SP load time — OP-TEE writes to .text during self-relocation).

Also strips any stale memory-regions node from the SP manifest DTS so that
Hafnium does not apply restrictive S2 permissions at load time.

The four regions produced:
  .text         R+X  (MM_MODE_R | MM_MODE_X)
  .rodata       R    (MM_MODE_R)
  .data/bss/..  R+W  (MM_MODE_R | MM_MODE_W)
  TA RAM        R+W  (MM_MODE_R | MM_MODE_W)

Usage:
  python3 gen_optee_manifest.py <tee.elf> <optee_sp_manifest.dts> <header_out>

  tee.elf               : OP-TEE ELF built by the Shrinkwrap build system
  optee_sp_manifest.dts : manifest DTS; memory-regions node will be stripped
  header_out            : output path for the generated C header
"""

import sys
import subprocess
import re

PAGE_SIZE = 0x1000

# Symbols that define the section boundaries we care about.
#
# Use the __flatmap_* symbols rather than __text_start / __rodata_start /
# __vcore_unpg_rw_start / __vcore_free_start. The latter mark the linker
# section starts, but OP-TEE uses the __flatmap_* boundaries at runtime —
# these are the page-aligned region edges that include the padding the
# linker inserts (CFG_CORE_RODATA_NOEXEC, CFG_CORE_RWDATA_NOEXEC). Using
# the wrong symbols puts boundaries 2-6 pages off and causes S2 faults
# when the defense over-restricts text/rodata transitions.
SYMBOLS = [
    '__flatmap_unpg_rx_start',  # start of text (= __text_start)
    '__flatmap_unpg_ro_start',  # start of rodata = end of text + padding
    '__flatmap_unpg_rw_start',  # start of kernel-rw = end of rodata + padding
    '__flatmap_free_start',     # start of VCORE_FREE = end of kernel-rw + padding
    '__vcore_free_end',         # end of VCORE_FREE = end of TEE_RAM
]


def extract_symbol_size(elf_path, name):
    """Get the size of a symbol from nm --print-size."""
    result = subprocess.run(
        ['nm', '--print-size', '--defined-only', elf_path],
        capture_output=True, text=True, check=True
    )
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3] == name:
            return int(parts[1], 16)
    return 0


def extract_symbols(elf_path):
    """Run nm on the ELF and return a dict of name -> address."""
    result = subprocess.run(
        ['nm', '--defined-only', elf_path],
        capture_output=True, text=True, check=True
    )
    syms = {}
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return syms


def pages(start, end):
    """Number of 4KB pages in [start, end)."""
    assert end > start, f"end {end:#x} <= start {start:#x}"
    assert (end - start) % PAGE_SIZE == 0, \
        f"region [{start:#x}, {end:#x}) is not page-aligned"
    return (end - start) // PAGE_SIZE


def build_memory_regions(syms, partition_mem_end):
    """Return a list of (name, base_pa, page_count, attributes) tuples.

    OP-TEE's TZDRAM layout in PA order (this build: CFG_WITH_PAGER=n,
    CFG_NS_VIRTUALIZATION=n):

        vcore_free  |  text  |  rodata  |  kernel-rw  |  pool
        (= OP-TEE's "VCORE_FREE" range; our manifest exposes it as
         OPTEE_VCORE_FREE_LINK. Previously called "pool0" in older
         thesis docs.)
        4pp   ~87pp    ~22pp           ~400pp                  ~2943pp

    Each high-level region below aggregates one or more linker sub-sections
    from kern.ld.S. Detailed contents per region:
    """
    # All nm-reported section boundaries are link-time addresses. At
    # runtime, the entire OP-TEE binary is shifted by +3 pages because
    # the SP packaging reserves 4 pages of VCORE_FREE (boot scratch) before
    # the loaded binary, while the linker only accounts for 1 page of
    # pre-text reserve. The empirical result: runtime_PA = nm_value + 3
    # pages for every section start, including rodata, kernel-rw, and
    # the vcore_free / pool boundary.
    SP_BINARY_SHIFT = 3 * PAGE_SIZE
    text_start  = syms['__flatmap_unpg_rx_start']           # = __text_start
    ro_start    = syms['__flatmap_unpg_ro_start'] + SP_BINARY_SHIFT
    rw_start    = syms['__flatmap_unpg_rw_start'] + SP_BINARY_SHIFT
    free_start  = syms['__flatmap_free_start']    + SP_BINARY_SHIFT
    free_end    = syms['__vcore_free_end']        + SP_BINARY_SHIFT

    # ----------------------------------------------------------------
    # optee-vcore-free (RW, 4 pages, BEFORE the OP-TEE binary)
    # ----------------------------------------------------------------
    # OP-TEE's own name for this range is VCORE_FREE (see linker.h
    # macros __vcore_free_start / __vcore_free_end). Earlier thesis
    # versions called it "pool0" — kept the same 4-page range, just
    # renamed to match OP-TEE's vocabulary.
    # Not in kern.ld.S — reserved by the SP image-packaging convention.
    # Layout of the 4 pages:
    #   page 0  : SP manifest / boot-handoff metadata (Hafnium-facing,
    #             read-only descriptor, never executed)
    #   page 1-3: boot scratch (initial page tables, early stack, boot
    #             handoff scratch)
    # At runtime OP-TEE registers all 4 pages as MEM_AREA_SEC_RAM_OVERALL
    # and aliases them to a high VA (~0x0ac00000 in this build). The
    # nex_core_pool recycles them as kernel-internal heap + NS-PTE L3
    # scratch (PA 0x06280000 = NS shared-memory L3 page; PA 0x06281–3000
    # = kernel heap pages for TA session structures).
    BOOT_RECYCLE_PAGES = 4
    vcore_free_start = text_start - PAGE_SIZE
    text_protected_start = vcore_free_start + BOOT_RECYCLE_PAGES * PAGE_SIZE

    # ----------------------------------------------------------------
    # optee-tee-ram-rx (RX, MEM_AREA_TEE_RAM_RX)
    # ----------------------------------------------------------------
    # The .text output section from kern.ld.S. Sub-sections (in order):
    #   .text._start                  — entry point
    #   .identity_map.data            — boot bridge data
    #   .identity_map.*               — boot bridge code (runs while MMU
    #                                    is being enabled; identity-mapped
    #                                    via L2[49])
    #   .text.get_core_pos_mpidr      — weak helper (overridable per plat)
    #   .text.init                    — early init code
    #   .text.plat_cpu_reset_early    — platform reset hook
    #   .text.reset / .text.reset_primary — reset entry
    #   .text.unhandled_cpu           — bring-up for unhandled secondaries
    #   .text.__assert_flat_mapped_range — boot-time range assertions
    #   .text / .text.*               — main kernel code
    #   .sram.text.glue_7* /
    #     .gnu.linkonce.t.*           — legacy ARM linkage glue
    # S1 attrs: RO + P + !PXN (executable from EL1).
    # MEM_AREA: MEM_AREA_TEE_RAM_RX.

    # ----------------------------------------------------------------
    # optee-tee-ram-ro (RO, MEM_AREA_TEE_RAM_RO)
    # ----------------------------------------------------------------
    # A grouped collection of read-only sub-sections:
    #   .rodata / .rodata.*           — constants
    #   .gnu.linkonce.r.*             — vague-linkage rodata
    #   .scattered_array*             — sorted dispatch tables
    #                                    (only if !CFG_CORE_ASLR)
    #   .data.rel.ro / .*             — relocatable rodata
    #                                    (only if CFG_CORE_ASLR)
    #   .got / .got.plt               — global offset table
    #   .note.gnu.property            — ELF notes
    #   .plt                          — procedure linkage table
    #   .ctors / .init_array          — global constructor pointers
    #   .dtors / .fini_array          — global destructor pointers
    #   .ARM.exidx                    — exception index (sorted)
    #   .ARM.extab                    — exception unwind tables
    # S1 attrs: RO + P + PXN + UXN.
    # MEM_AREA: MEM_AREA_TEE_RAM_RO.

    # ----------------------------------------------------------------
    # optee-tee-ram-rw (RW, MEM_AREA_TEE_RAM_RW)
    # ----------------------------------------------------------------
    # The named TEE_RAM_RW sub-sections from kern.ld.S — OP-TEE's mutable
    # kernel data, plus the VCORE_FREE reserve at the tail (the latter is
    # absorbed into the allocator at boot, but the linker reserves it
    # inside TEE_RAM_RW).
    #
    # If CFG_NS_VIRTUALIZATION=y, prepend the nex_rw block:
    #   .nex_data / .nex_data.*       — initialized nexus data
    #   .nex_bss / .nex_bss.*         — uninitialized nexus data
    #   .nex_stack
    #     (.nozi_stack.stack_tmp,
    #      .nozi_stack.stack_abt)     — temp / abort stacks
    #   .nex_heap                     — nexus heap (CFG_CORE_NEX_HEAP_SIZE)
    #   .nex_nozi
    #     (.nozi.mmu.base_table,
    #      .nozi.mmu.l2)              — nexus page-table backing
    # In this build CFG_NS_VIRTUALIZATION=n, so the nex_rw block has
    # size zero and __flatmap_nex_rw_start == __flatmap_unpg_rw_start.
    #
    # The named kernel-rw sub-sections (always present):
    #   .data / .data.* /
    #     .gnu.linkonce.d.*           — initialized RW data
    #   .bss / .bss.* /
    #     .gnu.linkonce.b.* / COMMON  — zero-initialized RW data
    #   .heap1                        — kernel malloc heap
    #                                    (CFG_CORE_HEAP_SIZE)
    #   .nozi / .nozi.*               — no-zero-init data; INCLUDES the
    #                                    kernel page-table backing:
    #     .nozi.mmu.base_table        — kernel L1 (TTBR0 base table)
    #     .nozi.mmu.l2                — kernel L2 / L3 pool
    #     .nozi.mmu.pgt_tables        — TA L3 cache
    #     .nozi.mmu.xlat_tables_ul1   — per-thread L2
    #   .nozi_stack                   — thread stacks
    #
    # S1 attrs: RW + P + PXN + UXN throughout.
    # MEM_AREA: MEM_AREA_TEE_RAM_RW.

    # ----------------------------------------------------------------
    # optee-ta-ram (RW + dynamic X, MEM_AREA_SEC_RAM_OVERALL)
    # ----------------------------------------------------------------
    # OP-TEE's TA_RAM, served by the nex_ta_pool allocator (falls back to
    # nex_core_pool in our single-secure-region build, since nex_ta_pool
    # is initialised with size 0). Starts at __vcore_free_start — i.e.,
    # the unused VCORE_FREE reserve is released back into TA_RAM at boot,
    # so the boundary is __vcore_free_start, not __vcore_free_end.
    # Holds:
    #   - TA .text and .data when a TA loads
    #   - ad-hoc kernel allocations during TA invocations
    # S1 attrs at boot: RW + P + PXN + UXN.
    # S2 needs +X granted dynamically when a per-thread L3 PTE marks a
    # page as RO + U + PXN + !UXN (TA code, W^X enforced).

    # NOTE: The kernel-rw / pool boundary uses __vcore_free_start, not
    # __vcore_free_end. Empirically, OP-TEE's allocator hands out PAs
    # inside the [__vcore_free_start, __vcore_free_end) range to TAs
    # (e.g., PA 0x6339000 was observed as a TA .text page). So
    # VCORE_FREE is NOT a kernel-only reserve — it's effectively part
    # of the allocator pool. An earlier version of this script used
    # __vcore_free_end here, which caused the defense's bootstrap_l3
    # check to reject legitimate TA code mappings as EL0-EXEC
    # violations.
    return [
        ('optee-vcore-free',       vcore_free_start,          BOOT_RECYCLE_PAGES),
        ('optee-tee-ram-rx',  text_protected_start, pages(text_protected_start, ro_start)),
        ('optee-tee-ram-ro',  ro_start,             pages(ro_start, rw_start)),
        ('optee-tee-ram-rw',  rw_start,             pages(rw_start, free_start)),
        ('optee-ta-ram',      free_start,           pages(free_start, partition_mem_end)),
    ]


def extract_partition_mem_end(manifest_path):
    """Extract load_address + mem_size from SP manifest to get partition memory end."""
    with open(manifest_path) as f:
        content = f.read()

    load_match = re.search(r'load-address\s*=\s*<(0x[0-9a-fA-F]+)>', content)
    size_match = re.search(r'mem-size\s*=\s*<(0x[0-9a-fA-F]+)>', content)
    if not load_match or not size_match:
        print('ERROR: could not find load_address/mem_size in manifest',
              file=sys.stderr)
        sys.exit(1)

    load_addr = int(load_match.group(1), 16)
    mem_size = int(size_match.group(1), 16)
    return load_addr + mem_size



def generate_header(regions, header_path, syms=None, elf_path=None):
    """
    Write a C header with PA constants and page counts for each OP-TEE section.
    Hafnium's vmi_protect_sections() includes this header and uses the constants
    to apply S2 permissions after OP-TEE has finished booting.
    """
    lines = [
        '/* Auto-generated by gen_optee_manifest.py — do not edit */',
        '/* Link-time addresses extracted from tee.elf via nm */',
        '#pragma once',
        '',
    ]
    for name, base, count in regions:
        macro = name.upper().replace('-', '_')
        end = base + count * PAGE_SIZE
        lines += [
            f'/* {name}: [{base:#010x}, {end:#010x}) */',
            f'#define {macro}_LINK   UINT64_C({base:#010x})',
            f'#define {macro}_PAGES  {count}U',
            '',
        ]

    # Helper: apply the +3-page shift for symbols inside the .text section.
    #
    # nm reports link-time addresses. For text-section symbols, the actual
    # runtime PA is +3 pages because the SP image-packaging consumes the
    # first 3 pages of the binary's .text region as VCORE_FREE (boot scratch).
    # Symbols OUTSIDE .text (rodata, kernel-rw, etc.) sit at their nm
    # values unchanged at runtime, so no shift is applied.
    #
    # introspection.c computes aslr_offset = vbar_runtime_VA - OPTEE_VBAR_LINK
    # and then applies that offset to OTHER manifest values to derive their
    # runtime VAs. For this to work consistently, ALL text-region manifest
    # values must reflect their runtime PA, not their nm link-time value.
    text_start = syms['__flatmap_unpg_rx_start']
    rodata_start = syms['__flatmap_unpg_ro_start']
    def runtime_pa(addr):
        if text_start <= addr < rodata_start:
            return addr + 3 * PAGE_SIZE
        return addr

    # VBAR (thread_excp_vect) — inside .text, needs the shift.
    if 'thread_excp_vect' in syms:
        vbar_pa = runtime_pa(syms['thread_excp_vect'])
        lines += [
            f'/* Runtime VBAR address for ASLR offset computation */',
            f'#define OPTEE_VBAR_LINK  UINT64_C({vbar_pa:#010x})',
            '',
        ]

    # Exception-vector trampoline: CFG_CORE_UNMAP_CORE_AT_EL0 maps
    # thread_excp_vect (a .text sub-range) EL0-executable into every user
    # address space. Emit its page-aligned runtime start and page count so
    # the VMI EL0-exec policy can allow it.
    if 'thread_excp_vect' in syms and 'thread_excp_vect_end' in syms:
        vect = runtime_pa(syms['thread_excp_vect'])
        vect_end = runtime_pa(syms['thread_excp_vect_end'])
        kc_start = vect & ~(PAGE_SIZE - 1)
        kc_end = (vect_end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        kc_pages = (kc_end - kc_start) // PAGE_SIZE
        lines += [
            f'/* thread_excp_vect: EL0-mapped exception-vector trampoline */',
            f'#define OPTEE_KCODE_LINK   UINT64_C({kc_start:#010x})',
            f'#define OPTEE_KCODE_PAGES  {kc_pages}U',
            '',
        ]

    # Extract user_va_idx — the per-thread L1 slot OP-TEE picks at boot.
    # ASLR makes this layout-dependent; we read OP-TEE's authoritative
    # value at activation and cross-check it against the snapshot.
    # Apply +3-page SP shift (same as PT symbols) to get the runtime PA.
    if 'user_va_idx' in syms:
        user_va_idx_pa = syms['user_va_idx'] + 3 * PAGE_SIZE
        lines += [
            f'/* user_va_idx: per-thread L1 slot chosen by '
            f'set_user_va_idx() (4-byte int) */',
            f'#define OPTEE_USER_VA_IDX_LINK   '
            f'UINT64_C({user_va_idx_pa:#010x})',
            '',
        ]

    if 'memset' in syms:
        memset_pa = runtime_pa(syms['memset'])
        memset_size = extract_symbol_size(elf_path, 'memset')
        lines += [
            f'/* memset: L2 whitelist for lazy write-protection */',
            f'#define OPTEE_MEMSET_LINK  UINT64_C({memset_pa:#010x})',
            f'#define OPTEE_MEMSET_SIZE  UINT64_C({memset_size:#x})',
            '',
        ]

    # Page-table allocations (statically allocated by OP-TEE at boot).
    # The defense uses these to identify the L1, the kernel L2/L3 pool, and
    # the per-thread L2 by exact PA — no walking-based guessing needed.
    # The static qualifier is intentionally removed from these arrays in
    # core_mmu_lpae.c so nm can extract them. These symbols are REQUIRED;
    # if they are missing it usually means OP-TEE was not rebuilt after
    # the source change.
    PT_SYMBOLS = (
        ('base_xlation_table',
         'OPTEE_BASE_TABLE',
         'kernel L1 (TTBR0 base table)'),
        ('xlat_tables',
         'OPTEE_XLAT_TABLES',
         'kernel L2 + L3 pool (single pool, OP-TEE allocates pages within)'),
        ('xlat_tables_ul1',
         'OPTEE_XLAT_TABLES_UL1',
         'per-thread L2 (one per thread)'),
        ('pgt_tables.1',
         'OPTEE_PGT_TABLES',
         'TA L3 cache — S2-RO trap surface for every per-thread L3 write'),
    )
    missing_pt = [sym for sym, _, _ in PT_SYMBOLS if sym not in syms]
    if missing_pt:
        print(f'ERROR: missing page-table symbols: {missing_pt}\n'
              f'  Did you remove `static` from those arrays in '
              f'core_mmu_lpae.c AND rebuild OP-TEE?',
              file=sys.stderr)
        sys.exit(1)
    # Apply the same +3-page shift here as for text-region symbols.
    # These page-table backing arrays live in .nozi.mmu.* sub-sections
    # of kernel-rw, and empirically their runtime PAs are nm + 0x3000
    # (per kernel L1 / walker observation). Without this shift,
    # introspection.c's thread_l2_pa = OPTEE_XLAT_TABLES_UL1_LINK + 0
    # would point 3 pages below the actual per-thread L2, and the
    # bootstrap_l3 walk would read garbage memory (FVP cci550 fault).
    for sym, macro_prefix, comment in PT_SYMBOLS:
        sym_pa = syms[sym] + 3 * PAGE_SIZE
        sym_size = extract_symbol_size(elf_path, sym)
        sym_pages = (sym_size + PAGE_SIZE - 1) // PAGE_SIZE
        lines += [
            f'/* {sym}: {comment} ({sym_size} bytes, {sym_pages} pages) */',
            f'#define {macro_prefix}_LINK   UINT64_C({sym_pa:#010x})',
            f'#define {macro_prefix}_PAGES  {sym_pages}U',
            '',
        ]

    with open(header_path, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    print(f'Wrote section header to {header_path}')


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(1)

    elf_path      = sys.argv[1]
    manifest_path = sys.argv[2]
    header_path   = sys.argv[3]

    print(f'Extracting symbols from {elf_path}...')
    syms = extract_symbols(elf_path)

    missing = [s for s in SYMBOLS if s not in syms]
    if missing:
        print(f'ERROR: missing symbols: {missing}', file=sys.stderr)
        sys.exit(1)

    partition_mem_end = extract_partition_mem_end(manifest_path)
    regions = build_memory_regions(syms, partition_mem_end)

    # --- Raw symbols from nm ---
    print()
    print('Raw linker symbols (from nm):')
    sym_display_order = [
        '__flatmap_unpg_rx_start',
        '__flatmap_unpg_ro_start',
        '__flatmap_unpg_rw_start',
        '__flatmap_free_start',
        '__vcore_free_end',
    ]
    for s in sym_display_order:
        if s in syms:
            print(f'  {s:<28} = {syms[s]:#010x}')
    print(f'  partition_mem_end (from manifest) = {partition_mem_end:#010x}')

    # --- Derived section layout ---
    print()
    print('Derived section layout (runtime PAs, post-SP-image-pre-text-adjustment):')
    print(f'  {"section":<20} {"PA range":<28} {"pages":>5}   contents')
    sub_section_summary = {
        'optee-vcore-free':      'SP manifest header (1pp) + boot scratch (3pp); recycled as kernel heap',
        'optee-tee-ram-rx': '.text + .identity_map.* + .text.init + .text.*  (RX kernel code)',
        'optee-tee-ram-ro': '.rodata + .got + .plt + .ctors/.dtors + .ARM.exidx/.extab + .data.rel.ro (RO)',
        'optee-tee-ram-rw': '.data + .bss + .heap1 + .nozi (page-table backing + thread stacks) + VCORE_FREE reserve',
        'optee-ta-ram':     'nex_ta_pool / nex_core_pool allocator working memory (TA .text/.data, ad-hoc kernel allocations)',
    }
    for name, base, count in regions:
        end = base + count * PAGE_SIZE
        rng = f'[{base:#010x}, {end:#010x})'
        sub = sub_section_summary.get(name, '')
        print(f'  {name:<20} {rng:<28} {count:>5}   {sub}')

    # --- Note about __text_start vs runtime ---
    print()
    print('Note: __text_start nm value differs from runtime PA by +0x3000:')
    print(f'  nm     __flatmap_unpg_rx_start  = {syms["__flatmap_unpg_rx_start"]:#010x}  (linker placement)')
    print(f'  runtime text starts at = {regions[1][1]:#010x}  (after 4-page VCORE_FREE prefix)')
    print('  Other section nm addresses match runtime PAs (modulo ASLR offset applied')
    print('  at boot via pa_shift in vmi_protect_sections()).')

    generate_header(regions, header_path, syms, elf_path)


if __name__ == '__main__':
    main()
