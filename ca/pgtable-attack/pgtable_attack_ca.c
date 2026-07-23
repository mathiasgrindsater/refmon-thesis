#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>   /* strcasecmp */
#include <tee_client_api.h>
#include "./../../ta/pgtable-attack/pgtable_attack_ta.h"

struct label_map {
    const char *label;
    uint32_t cmd_id;
};

/* Paper A# label → harness cmd_id. cmd_ids follow paper order with a/b
 * companions numbered adjacent, so cmd_id ≠ A# for A10 onwards. This
 * table is the sole source of truth for the mapping. */
static const struct label_map labels[] = {
    {"A1",   1},  {"A2",   2},  {"A3",   3},  {"A4",   4},
    {"A5",   5},  {"A6",   6},  {"A7",   7},  {"A8",   8},
    {"A9a",  9},  {"A9b",  10}, {"A10",  11}, {"A11a", 12},
    {"A11b", 13}, {"A12",  14}, {"A13",  15}, {"A14",  16},
    {"A15",  17}, {"A16",  18}, {"A17",  19}, {"A18",  20},
    {"A19",  21}, {"A20",  22}, {"A21",  23}, {"A22",  24},
    {"A23",  25}, {"A24",  26},
    {NULL,   0}
};

/* Parse the CLI arg. Accepts A-labels ("A9b", "a10", case-insensitive)
 * and bare integers ("10"). Returns 0 on unrecognised input. */
static uint32_t parse_arg(const char *s) {
    if (s[0] == 'A' || s[0] == 'a') {
        for (int i = 0; labels[i].label; i++)
            if (strcasecmp(s, labels[i].label) == 0)
                return labels[i].cmd_id;
        return 0;
    }
    return (uint32_t)atoi(s);
}

/* Reverse lookup: cmd_id → label. Returns "?" if not found. */
static const char *label_for_cmd_id(uint32_t cmd_id) {
    for (int i = 0; labels[i].label; i++)
        if (labels[i].cmd_id == cmd_id)
            return labels[i].label;
    return "?";
}

int main(int argc, char *argv[]) {
    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID uuid = PGTABLE_ATTACK_TA_UUID;
    TEEC_Operation op;
    uint32_t err_origin;
    uint32_t attack_type;

    if (argc != 2) {
        printf("Usage: %s <A#>   (thesis section 5.2.3 taxonomy)\n", argv[0]);
        printf(" You can type the A-label ('A9b', 'A11a', case-insensitive)\n");
        printf(" or the underlying integer cmd_id — both work.\n");
        printf("\n");
        printf(" P1 register channel:\n");
        printf("   A1   — SYNTHETIC msr ttbr0_el1 (TVM+whitelist test)\n");
        printf("           (no natural code path; harness completes load+MSR)\n");
        printf("\n");
        printf(" P2 structural integrity:\n");
        printf("   A2   — user_map indirect (L1 value-pin via reload)\n");
        printf("   A3   — L1 attacker-L2 (bad TABLE) in user slot\n");
        printf("   A4   — L1 1 GiB BLOCK in user slot\n");
        printf("   A5   — L1 thread_l2_desc into kernel slot\n");
        printf("   A6   — L1 attacker-L2 into Meltdown-side user slot\n");
        printf("   A7   — L1 write at Meltdown-side non-user slot\n");
        printf("   A8   — L1 SAS gate (strb)\n");
        printf("   A9a  — dispatcher ISV=0 gate (stp at core L3)\n");
        printf("   A9b  — dispatcher ordering: ISV precedes L1 SAS\n");
        printf("   A10  — L2 BLOCK in per-thread L2\n");
        printf("   A11a — L2 TABLE with NSTable (thread L2)\n");
        printf("   A11b — L2 TABLE with NSTable (kernel L2)\n");
        printf("   A12  — L2 TABLE target outside pgt_tables\n");
        printf("   A13  — kernel L2 TABLE target outside xlat_tables\n");
        printf("\n");
        printf(" P3 execute axis:\n");
        printf("   A14  — TA L3 W^X (clear PXN on writable TA page)\n");
        printf("   A15  — TA L3 EL1-EXEC (clear PXN on RO TA page)\n");
        printf("   A16  — EL0-EXEC on kernel .rodata (core target)\n");
        printf("   A17  — CODE-WRITE on kernel .rodata (core target)\n");
        printf("\n");
        printf(" P4 access axis:\n");
        printf("   A18  — EL0-ACCESS on secure kernel page (core target)\n");
        printf("   A19  — TA L3 GLOBAL (AP_EL0, nG=0)\n");
        printf("   A20  — TA L3 NS=1 + landing probe\n");
        printf("   A21  — TA L3 MEM-TYPE (Device attr)\n");
        printf("   A22  — TA L3 SHAREABILITY (clear ISH)\n");
        printf("\n");
        printf(" Fast-path abuse (P2/P3 closure):\n");
        printf("   A23  — memset forged LR (blr into memset)\n");
        printf("   A24  — memset non-zero fill (bl memset, x1=0xAB)\n");
        return 1;
    }

    attack_type = parse_arg(argv[1]);
    if (attack_type == 0) {
        printf("Unrecognised attack: %s (try A1..A24 or A9a/A9b/A11a/A11b)\n",
               argv[1]);
        return 1;
    }

    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS) {
        printf("Failed to initialize context: 0x%x\n", res);
        return 1;
    }

    res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC,
                           NULL, NULL, &err_origin);
    if (res != TEEC_SUCCESS) {
        printf("Failed to open session: 0x%x (origin 0x%x)\n",
               res, err_origin);
        TEEC_FinalizeContext(&ctx);
        return 1;
    }

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE,
                                     TEEC_NONE, TEEC_NONE);

    printf("Launching %s (cmd_id %u)...\n",
           label_for_cmd_id(attack_type), attack_type);
    res = TEEC_InvokeCommand(&sess, attack_type, &op, &err_origin);

    /* Reaching here means the PTE write was NOT trapped — either baseline
     * (no defense) or a defense hole. Interpret per attack. */
    printf("InvokeCommand returned: 0x%x (origin 0x%x)\n", res, err_origin);
    if (res == TEEC_SUCCESS)
        printf("ATTACK NOT CAUGHT -- PTE write applied (baseline)\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 0;
}
