#include <tee_internal_api.h>
#include <utee_syscalls.h>
#include <trace.h>
#include "pgtable_attack_ta.h"

/* Page-aligned TA-local buffers, mirroring the core attack buffers. Used to
 * drive a malicious PTE write into this TA's own (per-thread) L3 table: the
 * handler hands the buffer's VA to the syscall, and core walks the TA user
 * map (live in TTBR0 during the syscall) down to the thread L3 entry that
 * maps it. RW lands in .bss, RO (const) in .rodata. */
static uint8_t ta_rw_page[4096] __attribute__((aligned(4096)));
static const uint8_t ta_ro_page[4096] __attribute__((aligned(4096))) = { 1 };

TEE_Result TA_CreateEntryPoint(void) { return TEE_SUCCESS; }
void TA_DestroyEntryPoint(void) {}
void TA_CloseSessionEntryPoint(void *sess __unused) {}
TEE_Result TA_OpenSessionEntryPoint(uint32_t pt __unused,
                                    TEE_Param p[4] __unused,
                                    void **sess __unused)
{
    return TEE_SUCCESS;
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess __unused,
                                      uint32_t cmd_id,
                                      uint32_t pt __unused,
                                      TEE_Param p[4] __unused)
{
    /* cmd_id → A# mapping (a/b companions numbered adjacent):
     *   1 = A1        (SYNTHETIC, P1)
     *   2 = A2        (P2, user_map)
     *   3-8 = A3-A8   (P2, L1)
     *   9 = A9a       (P2, ISV=0 gate)
     *   10 = A9b      (P2, dispatcher ordering)
     *   11 = A10      (P2, L2 BLOCK)
     *   12 = A11a     (P2, user L2 NSTable)
     *   13 = A11b     (P2, kernel L2 NSTable)
     *   14 = A12      (P2, L2 target outside pgt_tables)
     *   15 = A13      (P2, kernel L2 target outside xlat_tables)
     *   16-19 = A14-A17 (P3, execute axis)
     *   20-24 = A18-A22 (P4, access axis)
     *   25-26 = A23-A24 (fast-path)
     * Some attacks need a TA user VA in target_va so the syscall's
     * live-TTBR0 walk resolves to this TA's per-thread L2 / L3. */
    unsigned long va;

    switch (cmd_id) {
    /* RO-target: A15 at cmd_id 17. */
    case 17:
        va = (unsigned long)ta_ro_page;
        break;

    /* RW-target attacks + fast-path probes. */
    case 11:  /* A10  — L2 BLOCK in thread L2 */
    case 12:  /* A11a — L2 NSTable in thread L2 */
    case 14:  /* A12  — L2 TABLE target outside pgt_tables */
    case 16:  /* A14  — TA L3 W^X */
    case 21:  /* A19  — TA L3 GLOBAL */
    case 22:  /* A20  — TA L3 NS + landing probe */
    case 23:  /* A21  — TA L3 MEM-TYPE */
    case 24:  /* A22  — TA L3 SHAREABILITY */
    case 25:  /* A23  — memset forged LR at thread L2 */
    case 26:  /* A24  — memset non-zero fill at thread L2 */
        va = (unsigned long)ta_rw_page;
        break;

    /* Kernel-only attacks — no TA VA hint needed. */
    case 1:   /* A1  — synthetic MSR-to-TTBR0 (P1) */
    case 2:   /* A2  — user_map indirect */
    case 3:   /* A3  — L1 attacker-L2 in user slot */
    case 4:   /* A4  — L1 1 GiB BLOCK in user slot */
    case 5:   /* A5  — L1 thread_l2_desc into kernel slot */
    case 6:   /* A6  — L1 Meltdown-side user slot */
    case 7:   /* A7  — L1 Meltdown-side non-user slot */
    case 8:   /* A8  — L1 SAS gate */
    case 9:   /* A9a — dispatcher ISV=0 gate */
    case 10:  /* A9b — dispatcher ordering probe */
    case 13:  /* A11b — kernel L2 NSTable */
    case 15:  /* A13 — kernel L2 target outside xlat_tables */
    case 18:  /* A16 — EL0-EXEC on kernel .rodata */
    case 19:  /* A17 — CODE-WRITE on kernel .rodata */
    case 20:  /* A18 — kernel L3 EL0-ACCESS */
    default:
        va = 0;
        break;
    }

    /* Fault the target page in before its L3 entry is walked (only for TA
     * VA hints — kernel targets are always mapped). */
    if (va)
        (void)*(volatile uint8_t *)va;

    DMSG("cmd_id %u dispatched, target %s", cmd_id, va ? "TA" : "core");
    return _utee_pgtable_attack(cmd_id, va);
}
