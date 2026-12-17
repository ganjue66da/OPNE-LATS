/*
 * SPDX-FileCopyrightText: 2026 LATX Project Authors
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _REG_MAP_H_
#define _REG_MAP_H_

#include "ir1.h"

#define REG_MAP_DEF(x86_index, la_index) [x86_index] = la_index

#ifdef TARGET_X86_64
#define GPR_NUM 16
#define XMM_NUM 16
#else
#define GPR_NUM 8
#define XMM_NUM 8
#endif

#define NOT_DEF -1

#ifndef riz_index
#define riz_index 16
#endif

#define STATIC_NUM 4
#define S_UD0 0
#define S_UD1 1
#define S_UD2 2
#define S_ENV 3
#define S_EFLAGS 4

#define TRACE 0

#define INVALID_TEMP -1
#define ITEMP0 0
#define ITEMP1 1
#define ITEMP2 2
#define ITEMP3 3
#define ITEMP4 4
#define ITEMP5 5
#define ITEMP6 6
#define ITEMP7 7
#define ITEMP8 8
#define ITEMP9 9
#define ITEMP10 10
#define FTEMP0 0
#define FTEMP1 1
#define FTEMP2 2
#define FTEMP3 3
#define FTEMP4 4
#define FTEMP5 5
#define FTEMP6 6
#define FTEMP7 7

#define XMM0_MAPS 16
#define XMM1_MAPS 17
#define XMM2_MAPS 18
#define XMM3_MAPS 19
#define XMM4_MAPS 20
#define XMM5_MAPS 21
#define XMM6_MAPS 22
#define XMM7_MAPS 23
#define XMM8_MAPS 24
#define XMM9_MAPS 25
#define XMM10_MAPS 26
#define XMM11_MAPS 27
#define XMM12_MAPS 28
#define XMM13_MAPS 29
#define XMM14_MAPS 30
#define XMM15_MAPS 31

#ifdef la_zero
#undef la_zero
#endif
#ifdef la_ra
#undef la_ra
#endif
#ifdef la_tp
#undef la_tp
#endif
#ifdef la_sp
#undef la_sp
#endif
#ifdef la_a0
#undef la_a0
#endif
#ifdef la_a1
#undef la_a1
#endif
#ifdef la_a2
#undef la_a2
#endif
#ifdef la_a3
#undef la_a3
#endif
#ifdef la_a4
#undef la_a4
#endif
#ifdef la_a5
#undef la_a5
#endif
#ifdef la_a6
#undef la_a6
#endif
#ifdef la_a7
#undef la_a7
#endif
#ifdef la_t0
#undef la_t0
#endif
#ifdef la_t1
#undef la_t1
#endif
#ifdef la_t2
#undef la_t2
#endif
#ifdef la_t3
#undef la_t3
#endif
#ifdef la_t4
#undef la_t4
#endif
#ifdef la_t5
#undef la_t5
#endif
#ifdef la_t6
#undef la_t6
#endif
#ifdef la_t7
#undef la_t7
#endif
#ifdef la_t8
#undef la_t8
#endif
#ifdef la_r21
#undef la_r21
#endif
#ifdef la_fp
#undef la_fp
#endif
#ifdef la_s0
#undef la_s0
#endif
#ifdef la_s1
#undef la_s1
#endif
#ifdef la_s2
#undef la_s2
#endif
#ifdef la_s3
#undef la_s3
#endif
#ifdef la_s4
#undef la_s4
#endif
#ifdef la_s5
#undef la_s5
#endif
#ifdef la_s6
#undef la_s6
#endif
#ifdef la_s7
#undef la_s7
#endif
#ifdef la_s8
#undef la_s8
#endif

#define la_zero 0
#define la_ra 1
#define la_tp 2
#define la_sp 3
#define la_a0 4
#define la_a1 5
#define la_a2 6
#define la_a3 7
#define la_a4 8
#define la_a5 9
#define la_a6 10
#define la_a7 11
/*
 * This header adapts quicktrans' logical scratch names to the lats ABI.
 * In lats, physical $t0-$t7 are guest r8-r15 static registers, so
 * the quicktrans scratch aliases used by fast_translator must not use
 * registers 12-19 directly.
 */
#define la_t0 8
#define la_t1 9
#define la_t2 11
#define la_t3 20
#define la_t4 22
#define la_t5 17
#define la_t6 18
#define la_t7 19
#define la_t8 22
#define la_r21 21
#define la_fp 22
#define la_s0 23
#define la_s1 24
#define la_s2 25
#define la_s3 26
#define la_s4 27
#define la_s5 28
#define la_s6 29
#define la_s7 30
#define la_s8 31

extern const int reg_gpr_map[];
extern const int reg_fpr_map[];
extern const int reg_xmm_map[];
extern const int reg_statics_map[];
extern const int reg_itemp_map[];
extern const int reg_ftemp_map[];
extern const int reg_itemp_reverse_map[];
extern const int reg_ftemp_reverse_map[];

#endif
