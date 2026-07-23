#pragma once

#define PGTABLE_ATTACK_TA_UUID \
    { 0xdeadbeef, 0x3337, 0x4242, \
    { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x33 } }

/* Command IDs are the A# taxonomy from thesis section 5.2.3.
 * cmd_id == A# for A3..A25 (register-channel A1/A2 live in reg-attack).
 * Annex probes at 26/27/28 share A#s with parent attacks:
 *   26 = A9-order (dispatcher ordering, sibling of A9)
 *   27 = A11b     (kernel-L2 NSTable, sibling of A11)
 *   28 = A12b     (in-pool aliasing RESIDUAL — 5.2.5, not attack table)
 */
