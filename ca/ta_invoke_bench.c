/*
 * ta_invoke_bench — TA-dispatching microbenchmark for instruction-count
 * measurement under the VMI defense vs baseline.
 *
 * Usage:
 *   ta_invoke_bench <ta> [M sessions] [K invokes/session] [S bytes]
 *
 *   <ta> ∈ { crypt | os_test | storage | none }
 *     crypt   : AES-256-ECB encrypt, S-byte buffer per invoke
 *     os_test : GET_GLOBAL_VAR (near-no-op), S ignored
 *     storage : CREATE_OVERWRITE persistent object via supplicant RPC,
 *               S ignored
 *     none    : pure-REE compute loop (no TEE calls); used for the
 *               REE cross-check measurement. Loop body runs
 *               M * K * S times. Workload is deterministic.
 *
 * Markers bench_start_marker / bench_end_marker bracket the M-K loop;
 * Iris reads the CPU instruction counter at each. Built -no-pie so the
 * marker symbols have stable virtual addresses.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tee_client_api.h>

/* TA UUIDs */
#define CRYPT_TA_UUID    { 0xcb3e5ba0, 0xadf1, 0x11e0, \
    { 0x99, 0x8b, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }
#define OS_TEST_TA_UUID  { 0x5b9e0e40, 0x2636, 0x11e1, \
    { 0xad, 0x9e, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }
#define STORAGE_TA_UUID  { 0xb689f2a7, 0x8adf, 0x477a, \
    { 0x9f, 0x99, 0x32, 0xe9, 0x0c, 0x0a, 0xd0, 0xa2 } }

/* Per-TA command IDs */
#define TA_CRYPT_CMD_AES256ECB_ENC      3
#define TA_OS_TEST_CMD_GET_GLOBAL_VAR   18
#define TA_STORAGE_CMD_CREATE_OVERWRITE 14

/* GP TEE storage IDs (from tee_internal_api.h / GP spec) */
#define TEE_STORAGE_PRIVATE             1

#define AES_BLOCK 16

#define DEFAULT_M 1
#define DEFAULT_K 1000
#define DEFAULT_S 256

/* Markers — fixed VAs via -no-pie, noipa so the compiler can't reorder,
 * inline, or elide them relative to the loop. */
__attribute__((noinline, noipa)) void bench_start_marker(void)
{
    __asm__ volatile("nop" ::: "memory");
}
__attribute__((noinline, noipa)) void bench_end_marker(void)
{
    __asm__ volatile("nop" ::: "memory");
}

enum ta_choice { TA_CRYPT, TA_OS_TEST, TA_STORAGE, TA_NONE, TA_INVALID };

static enum ta_choice parse_ta(const char *name)
{
    if (!strcmp(name, "crypt"))   return TA_CRYPT;
    if (!strcmp(name, "os_test")) return TA_OS_TEST;
    if (!strcmp(name, "storage")) return TA_STORAGE;
    if (!strcmp(name, "none"))    return TA_NONE;
    return TA_INVALID;
}

static const char *ta_name(enum ta_choice c)
{
    switch (c) {
    case TA_CRYPT:   return "crypt";
    case TA_OS_TEST: return "os_test";
    case TA_STORAGE: return "storage";
    case TA_NONE:    return "none";
    default:         return "?";
    }
}

static TEEC_UUID ta_uuid(enum ta_choice c)
{
    switch (c) {
    case TA_CRYPT:   { TEEC_UUID u = CRYPT_TA_UUID;   return u; }
    case TA_OS_TEST: { TEEC_UUID u = OS_TEST_TA_UUID; return u; }
    case TA_STORAGE: { TEEC_UUID u = STORAGE_TA_UUID; return u; }
    default:         { TEEC_UUID u = {0}; return u; }
    }
}

static uint32_t ta_cmd(enum ta_choice c)
{
    switch (c) {
    case TA_CRYPT:   return TA_CRYPT_CMD_AES256ECB_ENC;
    case TA_OS_TEST: return TA_OS_TEST_CMD_GET_GLOBAL_VAR;
    case TA_STORAGE: return TA_STORAGE_CMD_CREATE_OVERWRITE;
    default:         return 0;
    }
}

struct workload {
    enum ta_choice  ta;
    uint8_t        *in_buf;
    uint8_t        *out_buf;
    long            s;
    uint32_t        obj_id;
};

static void setup_op(const struct workload *w, TEEC_Operation *op)
{
    memset(op, 0, sizeof(*op));
    switch (w->ta) {
    case TA_CRYPT:
        op->paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                          TEEC_MEMREF_TEMP_OUTPUT,
                                          TEEC_NONE, TEEC_NONE);
        op->params[0].tmpref.buffer = w->in_buf;
        op->params[0].tmpref.size   = w->s;
        op->params[1].tmpref.buffer = w->out_buf;
        op->params[1].tmpref.size   = w->s;
        break;

    case TA_OS_TEST:
        /* GET_GLOBAL_VAR: one VALUE_OUTPUT */
        op->paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_OUTPUT,
                                          TEEC_NONE,
                                          TEEC_NONE, TEEC_NONE);
        break;

    case TA_STORAGE:
        /* CREATE_OVERWRITE: MEMREF(object_id) + VALUE(storageID, _).
         * The TA hardcodes flags = TEE_DATA_FLAG_OVERWRITE and closes the
         * created object internally — no handle accumulates per call. */
        op->paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                          TEEC_VALUE_INPUT,
                                          TEEC_NONE, TEEC_NONE);
        op->params[0].tmpref.buffer = (void *)&w->obj_id;
        op->params[0].tmpref.size   = sizeof(w->obj_id);
        op->params[1].value.a       = TEE_STORAGE_PRIVATE;
        break;

    default:
        break;
    }
}

int main(int argc, char *argv[])
{
    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Operation op;
    uint32_t err_origin;

    if (argc < 2) {
        printf("usage: %s <ta> [M sessions] [K invokes] [S bytes]\n"
               "  ta: crypt | os_test | storage | none\n", argv[0]);
        return 1;
    }

    enum ta_choice tac = parse_ta(argv[1]);
    if (tac == TA_INVALID) {
        printf("unknown TA: %s (expected crypt | os_test | storage | none)\n",
               argv[1]);
        return 1;
    }

    long m_sessions = (argc > 2) ? strtol(argv[2], NULL, 0) : DEFAULT_M;
    long k_invokes  = (argc > 3) ? strtol(argv[3], NULL, 0) : DEFAULT_K;
    long s          = (argc > 4) ? strtol(argv[4], NULL, 0) : DEFAULT_S;

    if (m_sessions < 1 || k_invokes < 0 || s <= 0) {
        printf("usage: %s <ta> [M] [K] [S]   (M>=1, K>=0, S>0)\n", argv[0]);
        return 1;
    }

    /* TA=none: pure-REE compute loop. No TEEC setup, no buffers. The
     * loop body runs M*K*S iterations. Used for the REE cross-check:
     * baseline-vs-defense instruction counts should be exactly equal,
     * since the defense's trap channels (TVM, S2 faults, HW breakpoints)
     * fire only on secure-world operations. */
    if (tac == TA_NONE) {
        printf("BENCH_START TA=none M=%ld K=%ld S=%ld\n",
               m_sessions, k_invokes, s);
        bench_start_marker();
        volatile uint64_t r = 0;
        for (long m = 0; m < m_sessions; m++) {
            for (long k = 0; k < k_invokes; k++) {
                for (long i = 0; i < s; i++) {
                    r += (uint64_t)i * 7u + (r >> 1);
                }
            }
        }
        bench_end_marker();
        printf("BENCH_END TA=none M=%ld K=%ld S=%ld r=0x%lx\n",
               m_sessions, k_invokes, s, (unsigned long)r);
        printf("Done.\n");
        return 0;
    }

    /* crypt AES-ECB requires S aligned to AES_BLOCK */
    if (tac == TA_CRYPT) {
        s -= s % AES_BLOCK;
        if (s < AES_BLOCK)
            s = AES_BLOCK;
    }

    struct workload w = { .ta = tac, .s = s, .obj_id = 0x12345678 };
    w.in_buf  = malloc(s);
    w.out_buf = malloc(s);
    if (!w.in_buf || !w.out_buf) {
        printf("buffer alloc failed\n");
        return 1;
    }
    for (long i = 0; i < s; i++)
        w.in_buf[i] = (uint8_t)i;

    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS) {
        printf("InitializeContext: 0x%x\n", res);
        return 1;
    }

    setup_op(&w, &op);

    TEEC_UUID uuid = ta_uuid(tac);
    uint32_t  cmd  = ta_cmd(tac);

    printf("BENCH_START TA=%s M=%ld K=%ld S=%ld\n",
           ta_name(tac), m_sessions, k_invokes, s);
    bench_start_marker();
    for (long m = 0; m < m_sessions; m++) {
        TEEC_Session sess;

        res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC,
                               NULL, NULL, &err_origin);
        if (res != TEEC_SUCCESS) {
            printf("OpenSession %ld: 0x%x (origin 0x%x)\n",
                   m, res, err_origin);
            break;
        }
        for (long k = 0; k < k_invokes; k++) {
            /* crypt TA overwrites the param sizes; re-set each iter */
            if (tac == TA_CRYPT) {
                op.params[0].tmpref.size = s;
                op.params[1].tmpref.size = s;
            }
            res = TEEC_InvokeCommand(&sess, cmd, &op, &err_origin);
            if (res != TEEC_SUCCESS) {
                printf("session %ld invoke %ld: 0x%x (origin 0x%x)\n",
                       m, k, res, err_origin);
                break;
            }
        }
        TEEC_CloseSession(&sess);
        if (res != TEEC_SUCCESS)
            break;
    }
    bench_end_marker();
    printf("BENCH_END TA=%s M=%ld K=%ld S=%ld\n",
           ta_name(tac), m_sessions, k_invokes, s);

    if (tac == TA_CRYPT && k_invokes > 0) {
        printf("first crypt block: ");
        for (int i = 0; i < AES_BLOCK; i++)
            printf("%02x", w.out_buf[i]);
        printf("\n");
    }

    TEEC_FinalizeContext(&ctx);
    free(w.in_buf);
    free(w.out_buf);
    printf("Done.\n");
    return 0;
}
