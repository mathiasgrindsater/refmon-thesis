#!/usr/bin/env python3
"""Measure the ta_invoke_bench loop instruction count + defense trap/L3 stats.

Iris breakpoints on bench_start_marker / bench_end_marker halt the FVP at the
exact loop boundaries. At each boundary we sample the CPU instruction counter
and — if a defense build is loaded — the vmi_stats counters from secure memory.
The per-bracket deltas give the loop instruction count plus the trap-channel
breakdown and the cumulative L3 protect/revalidate cycle count.

Usage:
  1. boot the FVP (defense or baseline build)
  2. run this script — it arms the breakpoints and waits
  3. in the FVP:  ta_invoke_bench <ta> M K S
  4. the script prints the loop instruction count (+ traps on defense builds)
  It loops, so you can measure several runs in one session.
  per-invocation = delta / (M*K)
"""
import struct
import subprocess
import sys

sys.path.insert(0, '/home/mathias/ARM/FVP_RevC_11.30/Base_RevC_AEMvA_pkg/Iris/Python')
import iris.debug

PORT = 7100  # FVP picks a port in 7100-7200 — check the FVP startup banner
CPU = 'component.FVP_Base_RevC_2xAEMvA.cluster0.cpu0'
CA_BINARY = '/home/mathias/thesis/ca/ta_invoke_bench'
HAFNIUM_ELF = ('/home/mathias/.shrinkwrap/build/build/ffa-hafnium-optee/'
               'hafnium/secure_aem_v8a_fvp_vhe_clang/hafnium.elf')
SECURE_MEM = 'Physical Memory (Secure)'

# vmi_stats field order — MUST match the struct in introspection.c.
STAT_NAMES = ['l1_write', 'l2_write', 'l3_write', 'ttbr0_write', 'sctlr_write',
              'tcr_write', 'mair_write', 'breakpoint', 'single_step',
              'fp_l3_cycles']


def marker_addrs(binary):
    """Read the two marker addresses from the -no-pie binary via nm."""
    out = subprocess.check_output(['nm', binary]).decode()
    addrs = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) == 3 and f[2] in ('bench_start_marker', 'bench_end_marker'):
            addrs[f[2]] = int(f[0], 16)
    if len(addrs) != 2:
        sys.exit('marker symbols not found — build -no-pie and not stripped?')
    return addrs['bench_start_marker'], addrs['bench_end_marker']


def vmi_stats_base(elf):
    """Return (base_pa, n_fields) of vmi_stats, or (None, 0) if absent
    (e.g. a baseline build with no defense). The compiler emits one symbol
    per field: vmi_stats.0 .. vmi_stats.N — base is the lowest address.
    NOTE: this is the link address; it equals the runtime PA only if Hafnium
    is not physically relocated. Sanity-check with a crypt run (breakpoint and
    fp_l3_cycles deltas must be nonzero)."""
    try:
        out = subprocess.check_output(['nm', elf]).decode()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None, 0
    addrs = [int(line.split()[0], 16) for line in out.splitlines()
             if len(line.split()) == 3 and line.split()[2].startswith('vmi_stats.')]
    if not addrs:
        return None, 0
    return min(addrs), len(addrs)


start_addr, end_addr = marker_addrs(CA_BINARY)
print(f'markers: start=0x{start_addr:x}  end=0x{end_addr:x}')

stats_base, n_stats = vmi_stats_base(HAFNIUM_ELF)
if stats_base:
    print(f'vmi_stats: base=0x{stats_base:x}  fields={n_stats}')
else:
    print('vmi_stats: not found (baseline build?) — instruction count only')

model = iris.debug.NetworkModel('localhost', PORT)
cpu = model.get_target(CPU)
bp_start = cpu.add_bpt_prog(start_addr)
bp_end = cpu.add_bpt_prog(end_addr)


def read_stats():
    if not stats_base:
        return None
    raw = cpu.read_memory(stats_base, memory_space=SECURE_MEM, size=8,
                          count=n_stats)
    return [struct.unpack_from('<Q', raw, i * 8)[0] for i in range(n_stats)]


if not model.is_running:
    model.run(blocking=False)

print('breakpoints armed.  In the FVP run:  ta_invoke_bench <ta> M K S')
print('(Ctrl-C here to quit)\n')

try:
    while True:
        bp_start.wait()                   # FVP halts at loop start
        a_icount = cpu.get_instruction_count()
        a_stats = read_stats()
        hits = model.run(blocking=True)   # run on to loop end
        b_icount = cpu.get_instruction_count()
        b_stats = read_stats()
        model.run(blocking=False)         # resume the FVP
        if bp_end not in hits:
            print(f'  warning: unexpected stop at {hits}')
        print(f'loop instructions = {b_icount - a_icount:,}')
        if a_stats and b_stats:
            deltas = [b - a for a, b in zip(a_stats, b_stats)]
            parts = [f'{STAT_NAMES[i] if i < len(STAT_NAMES) else f"stat{i}"}'
                     f'={deltas[i]}'
                     for i in range(len(deltas)) if deltas[i] != 0]
            print('  traps: ' + (', '.join(parts) if parts else '(none)'))
except KeyboardInterrupt:
    print('\nremoving breakpoints, resuming FVP')
    bp_start.delete()
    bp_end.delete()
    if not model.is_running:
        model.run(blocking=False)
