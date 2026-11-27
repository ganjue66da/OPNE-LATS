/*
 * SPDX-FileCopyrightText: 2024-2026 LATS Project Authors
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "common.h"
#include "reg-alloc.h"
#include "ir2.h"
#include "latx-options.h"
#include "lsenv.h"
#include "translate.h"
#include "sys-excp.h"
#include "latx-sys-hamt-dmw.h"
#include "sys-aot.h"
#include "latxs-imm-cache.h"
#include "latx-ghbr.h"

bool si12_overflow(long si12)
{
    if (si12 >= -2048 && si12 <= 2047) {
        return false;
    }
    return true;
}

/**
* @brief la_ld_by_op_size - load by opnd size
*
* @param rd
* @param rj
* @param imm_si12
* @param op_size
*/
void la_ld_by_op_size(IR2_OPND rd, IR2_OPND rj, int imm_si12, int op_size, EXMode em)
{
    IR2_OPCODE mem_opcode = LISA_INVALID;

    bool is_zero = em == EXMode_Z;

    switch (op_size) {
    case 128:
        mem_opcode = LISA_LD_D;
        break;
    case 64:
        mem_opcode = LISA_LD_D;
        break;
    case 32:
        mem_opcode = is_zero ? LISA_LD_WU : LISA_LD_W;
        break;
    case 16:
        mem_opcode = is_zero ? LISA_LD_HU : LISA_LD_H;
        break;
    case 8:
        mem_opcode = is_zero ? LISA_LD_BU : LISA_LD_B;
        break;
    default:
        lsassertm(0, "load ir1 mem to ir2 should not reach here.\n");
        break;
    }

    gen_ldst_softmmu_helper(mem_opcode, &rd, &rj, imm_si12, true);
}

/**
* @brief la_st_by_op_size - store by opnd size
*
* @param rd
* @param rj
* @param imm_si12
* @param op_size
*/
void la_st_by_op_size(IR2_OPND rd, IR2_OPND rj, int imm_si12, int op_size)
{
    IR2_OPCODE mem_opcode = LISA_INVALID;

    switch (op_size) {
    case 128:
        mem_opcode = LISA_ST_D;
        break;
    case 64:
        mem_opcode = LISA_ST_D;
        break;
    case 32:
        mem_opcode = LISA_ST_W;
        break;
    case 16:
        mem_opcode = LISA_ST_H;
        break;
    case 8:
        mem_opcode = LISA_ST_B;
        break;
    default:
        lsassertm(0, "store ir2 to ir1 mem should not reach here.\n");
        break;
    }

    gen_ldst_softmmu_helper(mem_opcode, &rd, &rj, imm_si12, true);
}

void latxs_load_imm64(IR2_OPND *opnd2, int64_t value)
{
    IR2_OPND *zero = &latxs_zero_ir2_opnd;
    if (value >> 11 == -1 || value >> 11 == 0) {
        latxs_append_ir2_opnd2i(LISA_ADDI_D, opnd2, zero, value);
    } else if (value >> 12 == 0) {
        latxs_append_ir2_opnd2i(LISA_ORI, opnd2, zero, value);
    } else if (value >> 31 == -1 || value >> 31 == 0) {
        latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
        if (value & 0xfff) {
            latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, value & 0xfff);
        }
    } else if (value >> 32 == 0) {
        latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
        if (value & 0xfff) {
            latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, value & 0xfff);
        }
        latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, 0);
    } else if (value >> 51 == -1 || value >> 51 == 0) {
        if ((value & 0xffffffff) == 0) {
            latxs_append_ir2_opnd3(LISA_OR, opnd2, zero, zero);
        } else if ((value & 0xfff) == 0) {
            latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
        } else {
            latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
            latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, value & 0xfff);
        }
        latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, value << 12 >> 44);
    } else {
        if ((value & 0xfffffffffffff) == 0) {
            latxs_append_ir2_opnd2i(LISA_LU52I_D, opnd2,
                    zero, (uint64_t)value >> 52);
        } else if ((value & 0xffffffff) == 0) {
            latxs_append_ir2_opnd3(LISA_OR, opnd2, zero, zero);
            latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, value << 12 >> 44);
            latxs_append_ir2_opnd2i(LISA_LU52I_D,
                    opnd2, opnd2, (uint64_t)value >> 52);
        } else if ((value & 0xfff) == 0) {
            latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
            latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, value << 12 >> 44);
            latxs_append_ir2_opnd2i(LISA_LU52I_D,
                    opnd2, opnd2, (uint64_t)value >> 52);
        } else {
            latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
            latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, value & 0xfff);
            latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, value << 12 >> 44);
            latxs_append_ir2_opnd2i(LISA_LU52I_D,
                    opnd2, opnd2, (uint64_t)value >> 52);
        }
    }
}

void latxs_load_imm32_to_ir2(IR2_OPND *opnd2, uint32_t value, EXMode em)
{
    lsassertm(latxs_ir2_opnd_is_gpr(opnd2),
            "load imm 32 to ir2: IR2 OPND is not GPR\n");
    if (em == EXMode_S) {
        latxs_load_imm64(opnd2, (int32_t)value);
    } else {
        latxs_load_imm64(opnd2, value);
    }
}

/* TODO: remove this function, work was done by latxs_load_imm64*/
void latxs_load_imm64_to_ir2(IR2_OPND *opnd2, uint64_t value)
{
    lsassertm(latxs_ir2_opnd_is_gpr(opnd2),
            "load imm 64 to ir2: IR2 OPND is not GPR\n");

    int32 high_32_bits = value >> 32;
    int32 low_32_bits = value;

    if (high_32_bits == 0) {
        /* 1. 0000 0000 xxxx xxxx */
        latxs_load_imm32_to_ir2(opnd2, low_32_bits, EXMode_Z);
        return;
    } else if (high_32_bits == -1) {
        /* 2. ffff ffff xxxx xxxx */
        if (low_32_bits < 0) {
            latxs_load_imm64(opnd2, value);
            return;
        } else {
            latxs_load_imm32_to_ir2(opnd2, ~low_32_bits, EXMode_Z);
            latxs_append_ir2_opnd3(LISA_NOR, opnd2, opnd2, opnd2);
            return;
        }
    } else {
        /* 3. xxxx xxxx xxxx xxxx */
        latxs_load_imm64(opnd2, value);
        return;
    }
}

void aot_load_host_addr_to_ir2(IR2_OPND *opnd2, uint64_t value, int addr_kind)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    TranslationBlock *tb = td->curr_tb;
    if (!tb) {
        /* fprintf(stderr, "????????? tb is null\n"); */
        latxs_load_imm64_to_ir2(opnd2, value);
        return;
    }
    /* if (value >> 52) { */
        /* fprintf(stderr, "======== bad addr \n"); */
        /* exit(0); */
    /* } */
    int tc_offset = td->ir2_asm_nr << 2;
    add_curr_rel_entry(tb, addr_kind, tc_offset, 3, -1, -1);
    /* latxs_load_imm64_to_ir2(opnd2, value); */
    int32 high_32_bits = value >> 32;
    int32 low_32_bits = value & 0xffffffff;
    latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, low_32_bits >> 12);
    latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, low_32_bits & 0xfff);
    latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, high_32_bits & 0xfffff);

}

void aot_load_guest_addr_to_ir2(IR2_OPND *opnd2, uint64_t value, int addr_kind)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    TranslationBlock *tb = td->curr_tb;
    if (!tb) {
        /* fprintf(stderr, "????????? tb is null\n"); */
        if (addr_kind == LOAD_GUEST_ADDR32) {
            latxs_load_imm32_to_ir2(opnd2, (uint32_t)value, EXMode_Z);
        } else {
            latxs_load_imm64_to_ir2(opnd2, value);
        }
        return;
    }
    /* if (value >> 52) { */
        /* fprintf(stderr, "======== bad addr \n"); */
        /* exit(0); */
    /* } */

    /* latxs_load_imm64_to_ir2(opnd2, value); */
    int tc_offset = td->ir2_asm_nr << 2;
    if (addr_kind == LOAD_GUEST_ADDR32) {
        uint32_t value32 = value;
        int rel_slots_num = (value32 >> 31) ? 3 : 2;

        add_curr_rel_entry(tb, addr_kind, tc_offset, rel_slots_num, -1,
                           (uint64_t)value32 - tb->pc);
        latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value32 >> 12);
        latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2,
                                value32 & 0xfff);
        if (rel_slots_num == 3) {
            /* lu12i.w sign-extends bit 31; lu32i.d clears it again. */
            latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, 0);
        }
        return;
    }

    if (aot_guest_addr_fits_s32(value)) {
        add_curr_rel_entry(tb, addr_kind, tc_offset, 2, -1, value - tb->pc);
        latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, value << 32 >> 44);
        latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, value & 0xfff);
    } else {
        add_curr_rel_entry(tb, addr_kind, tc_offset, 3, -1, value - tb->pc);
        int32 high_32_bits = value >> 32;
        int32 low_32_bits = value & 0xffffffff;
        latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, low_32_bits >> 12);
        latxs_append_ir2_opnd2i(LISA_ORI, opnd2, opnd2, low_32_bits & 0xfff);
        latxs_append_ir2_opnd1i(LISA_LU32I_D, opnd2, high_32_bits & 0xfffff);
    }

}

void latxs_load_addrx_to_ir2(IR2_OPND *opnd, ADDRX addrx)
{
    if (latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst) == 8) {
        latxs_load_imm64_to_ir2(opnd, addrx);
    } else {
        latxs_load_imm32_to_ir2(opnd, (uint32_t)addrx, EXMode_Z);
    }
}

void latxs_load_eip_to_ir2(IR2_OPND *opnd, ADDRX addrx)
{
    if (option_aot_save) {
        aot_load_guest_addr_to_ir2(opnd, addrx, LOAD_GUEST_ADDR);
    } else if (lsenv->tr_data->sys.code64) {
        latxs_load_imm64_to_ir2(opnd, addrx);
    } else {
        if (latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst) == 2) {
            addrx &= 0xffff;
        }
        latxs_load_imm32_to_ir2(opnd, (uint32_t)addrx, EXMode_Z);
    }
}

void latxs_load_addr_to_ir2(IR2_OPND *opnd, ADDR addr, int addr_kind)
{
    /* No longer relocate helper function. */
    if (option_aot_save &&
            (addr_kind < LOAD_HELPER_BEGIN || addr_kind > LOAD_HELPER_END)) {
        aot_load_host_addr_to_ir2(opnd, (uint64_t)addr, addr_kind);
    } else {
        latxs_load_imm64_to_ir2(opnd, (uint64_t)addr);
    }
}

/*
 * Calculate the memory address value of IR1_OPND to IR2_OPND
 * Effective Address = disp + [base + index << scale]
 *
 * @value_opnd : IR2_OPND_IREG
 * @opnd1 : IR1_OPND_MEM
 */
void latxs_load_ir1_mem_addr_to_ir2(IR2_OPND *value_opnd,
        IR1_OPND *opnd1, int addr_size)
{
    /* x86_64 : RIP/EIP relative addressing */
    int is_pc_r = ir1_opnd_is_pc_relative(opnd1);
    if (is_pc_r) {
        TRANSLATION_DATA *td = lsenv->tr_data;
        TranslationBlock *tb __attribute__((unused)) = lsenv->tr_data->curr_tb;
        // CPUArchState *env = (CPUArchState *) lsenv->cpu_state;
        int64_t offset;
        /* PCREL */
        if (option_tb_pcrel) {
            /* offset is based on tb_pc_save */
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) - td->pc_save;
        } else if (option_page_pcrel) {
            /* offset is based on page_num */
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) -
                     td->curr_page + ir1_opnd_simm(opnd1);
        } else {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) + ir1_opnd_simm(opnd1);
        }
        if (option_aot_save) {
            aot_load_guest_addr_to_ir2(value_opnd, offset,
                    is_pc_r == 2 ? LOAD_GUEST_ADDR32 : LOAD_GUEST_ADDR);
        } else {
            if (is_pc_r == 1) latxs_load_imm64_to_ir2(value_opnd, offset);
            if (is_pc_r == 2) latxs_load_imm32_to_ir2(value_opnd, (uint32_t)offset, EXMode_Z);
        }

        IR2_OPND tmp_eip = latxs_ra_alloc_itemp();
        if (option_tb_pcrel) {
            latxs_append_ir2_opnd2i(LISA_LD_D, &tmp_eip, &latxs_env_ir2_opnd,
                        lsenv_offset_of_eip(lsenv));
            latxs_append_ir2_opnd3(LISA_ADD_D, value_opnd, value_opnd, &tmp_eip);
        } else if (option_page_pcrel) {
            latxs_append_ir2_opnd2i(LISA_LD_D, &tmp_eip, &latxs_env_ir2_opnd,
                        lsenv_offset_of_eip(lsenv));
            /* clear page offset */
            latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &tmp_eip, &latxs_zero_ir2_opnd, 11, 0);
            latxs_append_ir2_opnd3(LISA_ADD_D, value_opnd, value_opnd, &tmp_eip);
        }
        latxs_ra_free_temp(&tmp_eip);
        return;
    }

    IR2_OPND ea = latxs_ra_alloc_itemp();
    int ea_valid = 0;
    int ea_base_only = 0;
    IR2_OPND ea_base;
    /* 1. ea = disp + [base + index << scale] */
    if (ir1_opnd_has_index(opnd1)) {
        /* 1.1 ea = base + index << scale */
        int ir1_reg_index = ir1_opnd_index_reg_num(opnd1);
        IR2_OPND index = latxs_ra_alloc_gpr(ir1_reg_index);
        switch (ir1_opnd_scale(opnd1)) {
        case 1:
            latxs_append_ir2_opnd2_(lisa_mov, &ea, &index);
            break;
        case 2:
            latxs_append_ir2_opnd2i(LISA_SLLI_D, &ea, &index, 1);
            break;
        case 4:
            latxs_append_ir2_opnd2i(LISA_SLLI_D, &ea, &index, 2);
            break;
        case 8:
            latxs_append_ir2_opnd2i(LISA_SLLI_D, &ea, &index, 3);
            break;
        default:
            lsassertm(0, "unknown scale %d of ir1 opnd.\n",
                    ir1_opnd_scale(opnd1));
            break;
        }
        if (ir1_opnd_has_base(opnd1)) {
            int ir1_reg_base = ir1_opnd_base_reg_num(opnd1);
            IR2_OPND base = latxs_ra_alloc_gpr(ir1_reg_base);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &base);
        }
        ea_valid = 1;
    } else if (ir1_opnd_has_base(opnd1)) {
        /* 1.2 ea = base */
        int ir1_reg_base = ir1_opnd_base_reg_num(opnd1);
        ea_base = latxs_ra_alloc_gpr(ir1_reg_base);
        ea_base_only = 1;
        ea_valid = 1;
    }

    if (!ea_valid) {
        /* 1.3 ea = disp */
        longx offset = ir1_opnd_simm(opnd1);
        latxs_load_imm64_to_ir2(&ea, offset);
    } else if (ir1_opnd_simm(opnd1) != 0) {
        /* 1.4 ea = disp + ea */
        longx offset = ir1_opnd_simm(opnd1);
        if (int32_in_int12(offset)) {
            latxs_append_ir2_opnd2i(LISA_ADDI_D, &ea,
                    ea_base_only ? &ea_base : &ea, offset);
        } else {
            IR2_OPND offset_opnd = latxs_ra_alloc_itemp();
            latxs_load_imm64_to_ir2(&offset_opnd, offset);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea,
                    ea_base_only ? &ea_base : &ea, &offset_opnd);
            latxs_ra_free_temp(&offset_opnd);
        }
        ea_base_only = 0;
    } else if (ea_base_only) {
        latxs_ra_free_temp(&ea);
        ea = ea_base;
        ea_base_only = 0;
    }

    /* 2. apply address size to get final result */
    switch (addr_size) {
    case 2:
        latxs_append_ir2_opnd2_(lisa_mov16z, value_opnd, &ea);
        break;
    case 4:
        latxs_append_ir2_opnd2_(lisa_mov32z, value_opnd, &ea);
        break;
    case 8:
        latxs_append_ir2_opnd2_(lisa_mov, value_opnd, &ea);
        break;
    default:
        lsassertm(0, "unknown addr size %d in convert mem opnd.\n", addr_size);
        break;
    }
}

void latxs_convert_mem_opnd(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int addr_size)
{
    if (addr_size < 0) {
        addr_size = latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst);
    }
    latxs_convert_mem_opnd_with_bias(mem_base, mem_offset, opnd1, 0, addr_size);
}

/*
 * Convert IR1_OPND_MEM to IR2_OPND_REG without offset
 */
void latxs_convert_mem_opnd_no_offset(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    IR2_OPND mem_base;
    int mem_offset = 0;
    latxs_convert_mem_opnd_with_bias(&mem_base, &mem_offset, opnd1, 0, -1);
    latxs_append_ir2_opnd2i(LISA_ADDI_D, opnd2, &mem_base, mem_offset);
    latxs_ra_free_temp(&mem_base);
}

/*
 * int64_t latxs_load_imm32_ret_12(IR2_OPND *opnd2, int64_t value)
 * {
 *     long long high = ((value + (1 << 11)) >> 12 ) & 0xfffff;
 *     long long low = value & 0xfff;
 *
 *     if (value >> 11 == -1 || value >> 11 == 0) {
 *         return low & 0xFFF;
 *     } else {
 *         latxs_append_ir2_opnd1i(LISA_LU12I_W, opnd2, high);
 *         return low & 0xFFF;
 *     }
 * }
 *
 * int64_t latxs_load_imm64_ret_12(IR2_OPND *opnd2, int64_t value)
 * {
 *
 *     if (value >> 31 == -1 || value >> 31 == 0) {
 *         return latxs_load_imm32_ret_12(opnd2, value);
 *     } else {
 *         latxs_load_imm64(opnd2, value);
 *         return 0;
 *     }
 * }
 */


static bool aot_can_fold_rip(const TranslationBlock *tb)
{
#if defined(CONFIG_SOFTMMU) && defined(CONFIG_LATX_TU)
    /* A page-aligned rebase preserves the scalar access displacement. */
    return tb && option_sys_aot && option_aot_save && in_aot_translate &&
           !option_tb_pcrel && !option_page_pcrel && tb_is_tu(tb);
#else
    return false;
#endif
}

static void aot_load_guest_page_to_ir2(IR2_OPND *dst, uint64_t addr,
                                       unsigned slots)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    TranslationBlock *tb = td->curr_tb;

    add_curr_rel_entry(tb, LOAD_GUEST_PAGE_ADDR, td->ir2_asm_nr << 2,
                       slots, -1, addr - tb->pc);
    latxs_append_ir2_opnd1i(LISA_LU12I_W, dst, (addr >> 12) & 0xfffff);
    if (slots == 2) {
        latxs_append_ir2_opnd1i(LISA_LU32I_D, dst, (addr >> 32) & 0xfffff);
    }
}

static void convert_mem_opnd_selected(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int bias, int addr_size, bool fold_rip);

void latxs_convert_mem_opnd_opt(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int addr_size)
{
    if (addr_size < 0) {
        addr_size = latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst);
    }
    latxs_convert_mem_opnd_with_bias_opt(mem_base, mem_offset, opnd1, 0, addr_size);
}

static bool segment_base_applied(IR1_OPND *opnd1)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    int seg_num;

    if (!ir1_opnd_has_seg(opnd1)) {
        return false;
    }

    seg_num = ir1_opnd_get_seg_index(opnd1);
    if (seg_num == ss_index || seg_num == ds_index || seg_num == es_index) {
        return td->sys.addseg;
    }
    return true;
}

void latxs_convert_mem_opnd_with_bias_opt(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int bias, int addr_size)
{
    /* Public address consumers may modify the returned base in place. */
    convert_mem_opnd_selected(mem_base, mem_offset, opnd1, bias, addr_size, false);
}

static void convert_mem_opnd_selected(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int bias, int addr_size, bool fold_rip)
{
    if (addr_size < 0) {
        addr_size = latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst);
    }

#ifdef LATXS_IMM_CACHE_ENABLE
    IMM_CACHE *imm_cache = lsenv->tr_data->imm_cache;
    /* Only this conversion may authorize a following addi cache update. */
    imm_cache->opt_take_effect = false;
    imm_cache->curr_opt_cache_id = -1;
    IR2_OPND ea;
#else
    IR2_OPND ea = latxs_ra_alloc_itemp();
#endif

    int ea_valid = 0;
    int ea_base_only = 0;
    IR2_OPND ea_base;

    int disp_only = 0;
    uint64_t disp_value = 0;
    int ea_ir1_reg = 0;
    int ea_off = 0;

    /* x86_64 : RIP/EIP relative addressing */
    int is_pc_r = ir1_opnd_is_pc_relative(opnd1);
    if (is_pc_r) {
        TRANSLATION_DATA *td = lsenv->tr_data;
        TranslationBlock *tb __attribute__((unused)) = lsenv->tr_data->curr_tb;
        int64_t offset;
        int rip_disp = 0;
        unsigned page_slots = 0;
        bool fold_aot = fold_rip && aot_can_fold_rip(tb);
#ifdef LATXS_IMM_CACHE_ENABLE
        bool new_rip_cache = false;
#endif
        /* offset = next_IP + offset */
        if (option_tb_pcrel) {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) + bias - td->pc_save;
        } else if (option_page_pcrel) {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) + bias - td->curr_page;
        } else {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) + bias;
        }

#ifdef LATXS_IMM_CACHE_ENABLE
        if (!can_do_imm() || !option_imm_rip || addr_size != 8 ||
            segment_base_applied(opnd1) ||
            imm_cache_skip_for_instptr()) {
            ea = latxs_ra_alloc_itemp();
            goto imm_cache_exit_rip_opt;
        }
        // if (ir1_opnd_has_seg(opnd1)) {
        //     // printf("has segment\n");
        // }
        IMM_CACHE_RES response = imm_cache_allocate(-100, -1, -1, offset);
        ea = latxs_ra_alloc_imm_reg(response.itemp_index);
        if (latxs_ir2_opnd_is_label(&ea)) {
            // imm reg is occupied
            imm_cache_free_itemp(response.itemp_index);
            ea = latxs_ra_alloc_itemp();
            imm_cache->itemp_allocated = true;
            if (response.cached) {
                imm_log("[Result] cached not used(hamt).\n");
            } else {
                imm_log("[Result] init not used(hamt).\n");
            }
        } else {
            if (response.cached) {
                if (si12_overflow(response.diff)) {
                    printf("res.diff overflow!\n");
                    lsassertm(0, "%s:%d res.diff overflow(rip)\n", __func__, __LINE__);
                    abort();
                }
                imm_cache->opt_take_effect = true;
                imm_cache->curr_opt_cache_id = response.cache_id;
                *mem_offset = response.diff;
                *mem_base = ea;
                if (option_imm_debug) {
                    imm_trace("use imm cache rip\n");
                    imm_log("[Result] use imm cache rip(hamt)\n");
                }
                return;
            } else {
                new_rip_cache = true;
                if (option_imm_debug) {
                    imm_log("[Result] init imm cache rip(hamt)\n");
                }
            }
        }
        /* Cache hits, including pre-cache entries, returned unchanged. */
    imm_cache_exit_rip_opt:
#endif

        if (fold_rip && addr_size == 8 && is_pc_r == 1 &&
            ((!option_aot_save && !in_aot_translate) || fold_aot) &&
            !segment_base_applied(opnd1)) {
            int low = (uint64_t)offset & 0xfff;
            int disp = (low ^ 0x800) - 0x800;
            uint64_t base = (uint64_t)offset - disp;
            unsigned slots = fold_aot ? aot_guest_page_reloc_slots(base) : 0;
            bool can_fold = !fold_aot || slots;
#ifdef LATXS_IMM_CACHE_ENABLE
            /* The existing cache updater adds signed int64 values. Avoid
             * crossing its signed range; address arithmetic itself is u64. */
            if (new_rip_cache &&
                ((disp < 0 && offset > INT64_MAX + disp) ||
                 (disp > 0 && offset < INT64_MIN + disp))) {
                can_fold = false;
            }
#endif
            if (can_fold) {
                offset = base;
                rip_disp = disp;
                page_slots = slots;
#ifdef LATXS_IMM_CACHE_ENABLE
                if (new_rip_cache) {
                    imm_cache_update_by_diff(imm_cache->curr_opt_cache_id, -disp);
                    /* The scalar access uses an immediate, not an in-place
                     * ADDI. Do not authorize updates by later consumers. */
                }
#endif
            }
        }

        if (page_slots) {
            /* A rebase preserves the guest page offset, so the signed
             * displacement in the scalar access needs no patch. */
            aot_load_guest_page_to_ir2(&ea, offset, page_slots);
        } else if (option_aot_save) {
            aot_load_guest_addr_to_ir2(&ea, offset,
                    is_pc_r == 2 ? LOAD_GUEST_ADDR32 : LOAD_GUEST_ADDR);
        } else {
            if (is_pc_r == 1) latxs_load_imm64_to_ir2(&ea, offset);
            if (is_pc_r == 2) latxs_load_imm32_to_ir2(&ea, (uint32_t)offset, EXMode_Z);
        }

        /* PCREL */
        IR2_OPND tmp_eip;
        if (option_tb_pcrel || option_page_pcrel) {
            tmp_eip = latxs_ra_alloc_itemp();
        }
        if (option_tb_pcrel) {
            latxs_append_ir2_opnd2i(LISA_LD_D, &tmp_eip, &latxs_env_ir2_opnd,
                        lsenv_offset_of_eip(lsenv));
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &tmp_eip);
        } else if (option_page_pcrel) {
            latxs_append_ir2_opnd2i(LISA_LD_D, &tmp_eip, &latxs_env_ir2_opnd,
                        lsenv_offset_of_eip(lsenv));
            latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &tmp_eip, &latxs_zero_ir2_opnd, 11, 0);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &tmp_eip);
        }
        if (option_tb_pcrel || option_page_pcrel) {
        latxs_ra_free_temp(&tmp_eip);
        }

        /* addr32 truncates the effective offset before adding FS/GS.base. */
        if (addr_size == 4) {
#ifdef CONFIG_LATX_PRINT
            ir1_dump(lsenv->tr_data->curr_ir1_inst);
            fprintf(stderr, "%s pcrel %d addr size %d\n", __func__, is_pc_r,
                    addr_size);
#endif
            latxs_append_ir2_opnd2_(lisa_mov32z, &ea, &ea);
        }
        if (ir1_opnd_has_seg(opnd1)) {
            int seg_reg = ir1_opnd_get_seg_index(opnd1);
            if (seg_reg != gs_index && seg_reg != fs_index) {
                lsassert(!lsenv->tr_data->sys.addseg);
            } else {
                IR2_OPND seg_base = latxs_ra_alloc_itemp();
                /* TODO */
                latxs_append_ir2_opnd2i(LISA_LD_D, &seg_base,
                        &latxs_env_ir2_opnd,
                        lsenv_offset_of_seg_base(lsenv, seg_reg));

                latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &seg_base);
                latxs_ra_free_temp(&seg_base);
            }
        }

        /* construct IR2_OPND_MEM */
        *mem_base = ea;
        *mem_offset = rip_disp;
        return;
    }

    bool added_offset = false;
    /* has index or base reg */
    longx offset = ir1_opnd_simm(opnd1) + bias;
    bool has_index = ir1_opnd_has_index(opnd1);
    bool has_base = ir1_opnd_has_base(opnd1);
#ifdef LATXS_IMM_CACHE_ENABLE
    // imm cache should skip：
    // [base only]
    // [display only]
    // [push pop]
    // [should skip]

    bool skip_imm_opt = false;
    if (!has_index) {
        if (has_base) {
            //base only
            if (ir1_opnd_simm(opnd1) == 0 && bias == 0) {
                skip_imm_opt = true;
            }
        } else {
            //display only
            skip_imm_opt = true;
        }
    }
    if (imm_cache_skip_curr_ir1()) {
        skip_imm_opt = true;
    }
    if (lsenv->tr_data->sys.popl_esp_hack)
        skip_imm_opt = true;
    if (!si12_overflow(offset)) {
        skip_imm_opt = true;
    }
    if (!can_do_imm() || !option_imm_pattern || skip_imm_opt || addr_size != 8 ||
        segment_base_applied(opnd1) ||
        imm_cache_skip_for_instptr()) {
        ea = latxs_ra_alloc_itemp();
        goto imm_cache_exit_pattern_opt;
    }

    int base_num = -1;
    int index_num = -1;
    int scale = -1;

    if (has_index) {
        index_num = ir1_opnd_index_reg_num(opnd1);
        scale = ir1_opnd_scale(opnd1);
        if (scale == 1)
            imm_trace("scale=1\n");
        //scale should be 1/2/4/8
        lsassertm((scale == 1 || scale == 2 || scale == 4 || scale == 8),
                  "%s:%d wrong scale\n",
                  __func__,
                  __LINE__);
        if (has_base) {
            base_num = ir1_opnd_base_reg_num(opnd1);
        }
    } else {
        if (has_base) {
            base_num = ir1_opnd_base_reg_num(opnd1);
        }
    }

    //imm cache take effects
    IMM_CACHE_RES response = imm_cache_allocate(base_num, index_num, scale, offset);
    ea = latxs_ra_alloc_imm_reg(response.itemp_index);
    if (latxs_ir2_opnd_is_label(&ea)) {
        imm_cache_free_itemp(response.itemp_index);
        ea = latxs_ra_alloc_itemp();
        imm_cache->itemp_allocated = true;
        if (response.cached) {
            imm_log("[Result] cached not used.(hamt)\n");
        } else {
            imm_log("[Result] init not used.(hamt)\n");
        }
    } else {
        if (response.cached) {
            if (si12_overflow(response.diff)) {
                lsassertm(0, "%s:%d res.diff overflow(pattern)\n", __func__, __LINE__);
            }
            imm_cache->opt_take_effect = true;
            imm_cache->curr_opt_cache_id = response.cache_id;
            *mem_offset = response.diff;
            *mem_base = ea;
            if (option_imm_debug) {
                imm_trace("use imm cache pattern\n");
                imm_log("[Result] use imm cache pattern(hamt)\n");
            }
            return;
        } else {
            if (option_imm_debug) {
                imm_log("[Result] init imm cache pattern(hamt)\n");
            }
        }
    }

imm_cache_exit_pattern_opt:
#endif

    // bool added_offset = false;
    /* 1. ea = disp + [base + index << scale] */
    if (has_index) {
        IR2_OPND index = latxs_ra_alloc_gpr(ir1_opnd_index_reg_num(opnd1));
        /* 1.1 ea = base + index << scale */
        IR2_OPND base;
        if (has_base) {
            base = latxs_ra_alloc_gpr(ir1_opnd_base_reg_num(opnd1));
        } else if (ir1_opnd_simm(opnd1) != 0 || bias != 0) {
            longx offset = ir1_opnd_simm(opnd1) + bias;
            base = latxs_ra_alloc_itemp();
            latxs_load_imm64_to_ir2(&base, offset);
            added_offset = true;
        } else {
            base = latxs_zero_ir2_opnd;
        }

        switch (ir1_opnd_scale(opnd1)) {
        case 1: latxs_append_ir2_opnd3(LISA_ADD_D, &ea,
                        &base, &index); break;
        case 2: latxs_append_ir2_opnd3i(LISA_ALSL_D, &ea,
                        &index, &base, 0); break;
        case 4: latxs_append_ir2_opnd3i(LISA_ALSL_D, &ea,
                        &index, &base, 1); break;
        case 8: latxs_append_ir2_opnd3i(LISA_ALSL_D, &ea,
                        &index, &base, 2); break;
        default:
            lsassertm(0, "%s:%d wrong scale\n", __func__, __LINE__);
            break;
        }
        latxs_ra_free_temp(&base);
        ea_valid = 1;
    } else if (ir1_opnd_has_base(opnd1)) {
        /* 1.2 ea = base */
        ea_ir1_reg = ir1_opnd_base_reg_num(opnd1);
        ea_base = latxs_ra_alloc_gpr(ea_ir1_reg);
        ea_base_only = 1;
        ea_valid = 1;
    }

    if (!ea_valid) {
        /* 1.3 ea = disp */
        longx offset = ir1_opnd_simm(opnd1) + bias;
        latxs_load_imm64_to_ir2(&ea, offset);
        disp_only = 1;
        disp_value = offset;
    } else if (!added_offset && (ir1_opnd_simm(opnd1) != 0 || bias != 0)) {
        /* 1.4 ea = disp + ea */
        longx offset = ir1_opnd_simm(opnd1) + bias;
        if (int32_in_int12(offset)) {
            if (option_risk_mem_offset) {
                ea_off = offset;
            } else {
                latxs_append_ir2_opnd2i(LISA_ADDI_D, &ea,
                        ea_base_only ? &ea_base : &ea, offset);
                ea_base_only = 0;
            }
        } else {
            IR2_OPND offset_opnd = latxs_ra_alloc_itemp();
            // 3
            latxs_load_imm64_to_ir2(&offset_opnd, offset);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea,
                    ea_base_only ? &ea_base : &ea, &offset_opnd);
            latxs_ra_free_temp(&offset_opnd);
            ea_base_only = 0;
        }
    }

    /*
     * At here, 3 situations:
     * > ea_base_only = 1 with no ea_off
     * > ea_base_only = 0 with no ea_off
     * > ea_base_only = 1 with ea_off (risky)
     */

    /* 1.1 fix pop (esp) address */
    TRANSLATION_DATA *td = lsenv->tr_data;
    if (td->sys.popl_esp_hack) {
        latxs_append_ir2_opnd2i(LISA_ADDI_D, &ea,
                ea_base_only ? &ea_base : &ea,
                td->sys.popl_esp_hack);
        ea_base_only = 0;
    }

    /* 2.0 apply address size */
    switch (addr_size) {
    case 2:
        if (!disp_only || (disp_value >> 16))
        latxs_append_ir2_opnd2_(lisa_mov16z, &ea,
                ea_base_only ? &ea_base : &ea);
        ea_base_only = 0;
        break;
    case 4:
        if (!disp_only || (disp_value >> 32))
        latxs_append_ir2_opnd2_(lisa_mov32z, &ea,
                ea_base_only ? &ea_base : &ea);
        ea_base_only = 0;
        break;
    case 8:
        /* no need apply address size */
        break;
    default:
        lsassertm(0, "unknown addr size %d in %s.\n",
                addr_size, __func__);
        break;
    }

    /* 2.1 apply segment base */
    int seg_num = -1;
    if (ir1_opnd_has_seg(opnd1)) {
        seg_num = ir1_opnd_get_seg_index(opnd1);
    }
    if (seg_num >= 0 &&
        ((seg_num == ss_index ||
         seg_num == ds_index ||
         seg_num == es_index) ? td->sys.addseg : 1))
    {
        /* check ea base in x86_64 */
        if (ea_base_only) {
            latxs_append_ir2_opnd2_(lisa_mov, &ea, &ea_base);
            ea_base_only = 0;
        }

        /* 2.1 need segment base */
        IR2_OPND seg_base = latxs_ra_alloc_itemp();
        int seg_reg = ir1_opnd_get_seg_index(opnd1);
        latxs_append_ir2_opnd2i(LISA_LD_D, &seg_base,
                &latxs_env_ir2_opnd,
                lsenv_offset_of_seg_base(lsenv, seg_reg));

        latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &seg_base);
        latxs_ra_free_temp(&seg_base);
        if (addr_size != 8) {
            latxs_append_ir2_opnd2_(lisa_mov32z, &ea, &ea);
        }
    }

    /* 3. construct IR2_OPND_MEM */
    if (ea_base_only) {
        *mem_base = ea_base;
        *mem_offset = ea_off;
        latxs_ra_free_temp(&ea);
        return;
    }

    *mem_base = ea;
    *mem_offset = ea_off;
}

/*
 * Convert IR1_OPND_MEM to IR2_OPND_MEM
 * > Temp register might be used.
 * > The IR2_OPND_MEM's base will always be temp register !!!
 *
 * @opnd1 : IR1_OPND_MEM
 * @bias  : bias will be plused on offset
 */
void latxs_convert_mem_opnd_with_bias(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int bias, int addr_size)
{
    if (addr_size < 0) {
        addr_size = latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst);
    }

#ifdef LATXS_IMM_CACHE_ENABLE
    IMM_CACHE *imm_cache = lsenv->tr_data->imm_cache;
    /* Only this conversion may authorize a following addi cache update. */
    imm_cache->opt_take_effect = false;
    imm_cache->curr_opt_cache_id = -1;
    IR2_OPND ea;
#else
    IR2_OPND ea = latxs_ra_alloc_itemp();
#endif

    int ea_valid = 0;
    int ea_base_only = 0;
    IR2_OPND ea_base;

    int disp_only = 0;
    uint64_t disp_value = 0;
    int ea_ir1_reg = 0;
    int ea_off = 0;

    /* x86_64 : RIP/EIP relative addressing */
    int is_pc_r = ir1_opnd_is_pc_relative(opnd1);
    if (is_pc_r) {
        TRANSLATION_DATA *td = lsenv->tr_data;
        TranslationBlock *tb __attribute__((unused)) = lsenv->tr_data->curr_tb;
        // CPUArchState *env = (CPUArchState *) lsenv->cpu_state;
        int64_t offset;
        /* offset = next_IP + offset */
        if (option_tb_pcrel) {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) + bias - td->pc_save;
        } else if (option_page_pcrel) {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) + bias - td->curr_page;
        } else {
            offset = ir1_addr_next(lsenv->tr_data->curr_ir1_inst) +
                     ir1_opnd_simm(opnd1) + bias;
        }

#ifdef LATXS_IMM_CACHE_ENABLE
        IMM_CACHE_RES response = {0};
        if (!can_do_imm() || !option_imm_rip || addr_size != 8 ||
            segment_base_applied(opnd1) ||
            imm_cache_skip_for_instptr()) {
            ea = latxs_ra_alloc_itemp();
            goto imm_cache_exit_rip;
        }
        // if (ir1_opnd_has_seg(opnd1)) {
        //     // printf("has segment\n");
        // }
        response = imm_cache_allocate(-100, -1, -1, offset);
        ea = latxs_ra_alloc_imm_reg(response.itemp_index);
        if (latxs_ir2_opnd_is_label(&ea)) {
            // imm reg is occupied
            imm_cache_free_itemp(response.itemp_index);
            ea = latxs_ra_alloc_itemp();
            imm_cache->itemp_allocated = true;
            if (response.cached) {
                imm_log("[Result] cached not used.\n");
            } else {
                imm_log("[Result] init not used.\n");
            }
        } else {
            if (response.cached) {
                if (si12_overflow(response.diff)) {
                    printf("res.diff overflow!\n");
                    lsassertm(0, "%s:%d res.diff overflow(rip)\n", __func__, __LINE__);
                    abort();
                }
                imm_cache->opt_take_effect = true;
                imm_cache->curr_opt_cache_id = response.cache_id;
                *mem_offset = response.diff;
                *mem_base = ea;
                if (option_imm_debug) {
                    imm_trace("use imm cache rip\n");
                    imm_log("[Result] use imm cache rip\n");
                }
                return;
            } else {
                if (option_imm_debug) {
                    imm_log("[Result] init imm cache rip\n");
                }
            }
        }
    imm_cache_exit_rip:
#endif

        if (option_aot_save) {
            aot_load_guest_addr_to_ir2(&ea, offset,
                    is_pc_r == 2 ? LOAD_GUEST_ADDR32 : LOAD_GUEST_ADDR);
        } else {
            if (is_pc_r == 1) latxs_load_imm64_to_ir2(&ea, offset);
            if (is_pc_r == 2) latxs_load_imm32_to_ir2(&ea, (uint32_t)offset, EXMode_Z);
        }

        /* PCREL */
        IR2_OPND tmp_eip;
        if (option_tb_pcrel || option_page_pcrel) {
            tmp_eip = latxs_ra_alloc_itemp();
        }

        if (option_tb_pcrel) {
            latxs_append_ir2_opnd2i(LISA_LD_D, &tmp_eip, &latxs_env_ir2_opnd,
                        lsenv_offset_of_eip(lsenv));
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &tmp_eip);
        } else if (option_page_pcrel) {
            latxs_append_ir2_opnd2i(LISA_LD_D, &tmp_eip, &latxs_env_ir2_opnd,
                        lsenv_offset_of_eip(lsenv));
            latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &tmp_eip, &latxs_zero_ir2_opnd, 11, 0);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &tmp_eip);
        }
        if (option_tb_pcrel || option_page_pcrel) {
            latxs_ra_free_temp(&tmp_eip);
        }

        /* addr32 truncates the effective offset before adding FS/GS.base. */
        if (addr_size == 4) {
#ifdef CONFIG_LATX_PRINT
            ir1_dump(lsenv->tr_data->curr_ir1_inst);
            fprintf(stderr, "%s pcrel %d addr size %d\n", __func__, is_pc_r,
                    addr_size);
#endif
            latxs_append_ir2_opnd2_(lisa_mov32z, &ea, &ea);
        }
        if (ir1_opnd_has_seg(opnd1)) {
            int seg_reg = ir1_opnd_get_seg_index(opnd1);
            if (seg_reg != gs_index && seg_reg != fs_index) {
                lsassert(!lsenv->tr_data->sys.addseg);
            } else {
                IR2_OPND seg_base = latxs_ra_alloc_itemp();
                /* TODO */
                latxs_append_ir2_opnd2i(LISA_LD_D, &seg_base,
                        &latxs_env_ir2_opnd,
                        lsenv_offset_of_seg_base(lsenv, seg_reg));

                latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &seg_base);
                latxs_ra_free_temp(&seg_base);
            }
        }

        /* construct IR2_OPND_MEM */
        *mem_base = ea;
        *mem_offset = 0;
        return;
    }

    bool added_offset = false;
    /* has index or base reg */
    longx offset = ir1_opnd_simm(opnd1) + bias;
    bool has_index = ir1_opnd_has_index(opnd1);
    bool has_base = ir1_opnd_has_base(opnd1);
#ifdef LATXS_IMM_CACHE_ENABLE
    // imm cache should skip：
    // [base only]
    // [display only]
    // [push pop]
    // [should skip]

    IMM_CACHE_RES response = {0};
    bool skip_imm_opt = false;
    if (!has_index) {
        if (has_base) {
            //base only
            if (ir1_opnd_simm(opnd1) == 0 && bias == 0) {
                skip_imm_opt = true;
            }
        } else {
            //display only
            skip_imm_opt = true;
        }
    }
    if (imm_cache_skip_curr_ir1()) {
        skip_imm_opt = true;
    }
    if (lsenv->tr_data->sys.popl_esp_hack)
        skip_imm_opt = true;
    if (!si12_overflow(offset)) {
        skip_imm_opt = true;
    }
    if (!can_do_imm() || !option_imm_pattern || skip_imm_opt || addr_size != 8 ||
        segment_base_applied(opnd1) ||
        imm_cache_skip_for_instptr()) {
        ea = latxs_ra_alloc_itemp();
        goto imm_cache_exit_pattern;
    }

    int base_num = -1;
    int index_num = -1;
    int scale = -1;

    if (has_index) {
        index_num = ir1_opnd_index_reg_num(opnd1);
        scale = ir1_opnd_scale(opnd1);
        if (scale == 1)
            imm_trace("scale=1\n");
        //scale should be 1/2/4/8
        lsassertm((scale == 1 || scale == 2 || scale == 4 || scale == 8),
                  "%s:%d wrong scale\n",
                  __func__,
                  __LINE__);
        if (has_base) {
            base_num = ir1_opnd_base_reg_num(opnd1);
        }
    } else {
        if (has_base) {
            base_num = ir1_opnd_base_reg_num(opnd1);
        }
    }

    //imm cache take effects
    response = imm_cache_allocate(base_num, index_num, scale, offset);
    ea = latxs_ra_alloc_imm_reg(response.itemp_index);
    if (latxs_ir2_opnd_is_label(&ea)) {
        imm_cache_free_itemp(response.itemp_index);
        ea = latxs_ra_alloc_itemp();
        imm_cache->itemp_allocated = true;
        if (response.cached) {
            imm_log("[Result] cached not used.\n");
        } else {
            imm_log("[Result] init not used.\n");
        }
    } else {
        if (response.cached) {
            if (si12_overflow(response.diff)) {
                lsassertm(0, "%s:%d res.diff overflow(pattern)\n", __func__, __LINE__);
            }
            imm_cache->opt_take_effect = true;
            imm_cache->curr_opt_cache_id = response.cache_id;
            *mem_offset = response.diff;
            *mem_base = ea;
            if (option_imm_debug) {
                imm_trace("use imm cache pattern\n");
                imm_log("[Result] use imm cache pattern\n");
            }
            return;
        } else {
            if (option_imm_debug) {
                imm_log("[Result] init imm cache pattern\n");
            }
        }
    }

imm_cache_exit_pattern:
#endif

    // bool added_offset = false;
    /* 1. ea = disp + [base + index << scale] */
    if (has_index) {
        IR2_OPND index = latxs_ra_alloc_gpr(ir1_opnd_index_reg_num(opnd1));
        /* 1.1 ea = base + index << scale */
        IR2_OPND base;
        if (has_base) {
            base = latxs_ra_alloc_gpr(ir1_opnd_base_reg_num(opnd1));
        } else if (ir1_opnd_simm(opnd1) != 0 || bias != 0) {
            longx offset = ir1_opnd_simm(opnd1) + bias;
            base = latxs_ra_alloc_itemp();
            latxs_load_imm64_to_ir2(&base, offset);
            added_offset = true;
        } else {
            base = latxs_zero_ir2_opnd;
        }

        switch (ir1_opnd_scale(opnd1)) {
        case 1: latxs_append_ir2_opnd3(LISA_ADD_D, &ea,
                        &base, &index); break;
        case 2: latxs_append_ir2_opnd3i(LISA_ALSL_D, &ea,
                        &index, &base, 0); break;
        case 4: latxs_append_ir2_opnd3i(LISA_ALSL_D, &ea,
                        &index, &base, 1); break;
        case 8: latxs_append_ir2_opnd3i(LISA_ALSL_D, &ea,
                        &index, &base, 2); break;
        default:
            lsassertm(0, "%s:%d wrong scale\n", __func__, __LINE__);
            break;
        }
        latxs_ra_free_temp(&base);
        ea_valid = 1;
    } else if (has_base) {
        /* 1.2 ea = base */
        ea_ir1_reg = ir1_opnd_base_reg_num(opnd1);
        ea_base = latxs_ra_alloc_gpr(ea_ir1_reg);
        ea_base_only = 1;
        ea_valid = 1;
    }

    if (!ea_valid) {
        /* 1.3 ea = disp */
        longx offset = ir1_opnd_simm(opnd1) + bias;
        latxs_load_imm64_to_ir2(&ea, offset);
        disp_only = 1;
        disp_value = offset;
    } else if (!added_offset && (ir1_opnd_simm(opnd1) != 0 || bias != 0)) {
        /* 1.4 ea = disp + ea */
        longx offset = ir1_opnd_simm(opnd1) + bias;
        if (int32_in_int12(offset)) {
            latxs_append_ir2_opnd2i(LISA_ADDI_D, &ea,
                    ea_base_only ? &ea_base : &ea, offset);
            ea_base_only = 0;
        } else {
            IR2_OPND offset_opnd = latxs_ra_alloc_itemp();
            latxs_load_imm64_to_ir2(&offset_opnd, offset);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea,
                    ea_base_only ? &ea_base : &ea, &offset_opnd);
            latxs_ra_free_temp(&offset_opnd);
            ea_base_only = 0;
        }
    }

    /*
     * ea_base_only = 1 : eg.[esp]
     * At here, 3 situations:
     * > ea_base_only = 1 with no ea_off
     * > ea_base_only = 0 with no ea_off
     * > ea_base_only = 1 with ea_off (risky)
     */

    /* 1.1 fix pop (esp) address */
    TRANSLATION_DATA *td = lsenv->tr_data;
    if (td->sys.popl_esp_hack) {
        latxs_append_ir2_opnd2i(LISA_ADDI_D, &ea,
                ea_base_only ? &ea_base : &ea,
                td->sys.popl_esp_hack);
        ea_base_only = 0;
    }

    /* 2.0 apply address size */
    switch (addr_size) {
    case 2:
        if (!disp_only || (disp_value >> 16))
        latxs_append_ir2_opnd2_(lisa_mov16z, &ea,
                ea_base_only ? &ea_base : &ea);
        ea_base_only = 0;
        break;
    case 4:
        if (!disp_only || (disp_value >> 32))
        latxs_append_ir2_opnd2_(lisa_mov32z, &ea,
                ea_base_only ? &ea_base : &ea);
        ea_base_only = 0;
        break;
    case 8:
        /* no need apply address size */
        break;
    default:
        lsassertm(0, "unknown addr size %d in %s.\n",
                addr_size, __func__);
        break;
    }

    /* 2.1 apply segment base */
    int seg_num = -1;
    if (ir1_opnd_has_seg(opnd1)) {
        seg_num = ir1_opnd_get_seg_index(opnd1);
    }
    if (seg_num >= 0 &&
        ((seg_num == ss_index ||
         seg_num == ds_index ||
         seg_num == es_index) ? td->sys.addseg : 1))
    {
        /* check ea base in x86_64 */
        if (ea_base_only) {
            latxs_append_ir2_opnd2_(lisa_mov, &ea, &ea_base);
            ea_base_only = 0;
        }

        /* 2.1 need segment base */
        IR2_OPND seg_base = latxs_ra_alloc_itemp();
        int seg_reg = ir1_opnd_get_seg_index(opnd1);
        latxs_append_ir2_opnd2i(LISA_LD_D, &seg_base,
                &latxs_env_ir2_opnd,
                lsenv_offset_of_seg_base(lsenv, seg_reg));

        if (addr_size == 8) {
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &seg_base);
        } else if (td->sys.code64) {
            latxs_append_ir2_opnd2_(lisa_mov32z, &ea, &ea);
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &seg_base);
        } else {
            latxs_append_ir2_opnd3(LISA_ADD_D, &ea, &ea, &seg_base);
            latxs_append_ir2_opnd2_(lisa_mov32z, &ea, &ea);
        }
        latxs_ra_free_temp(&seg_base);
    }

    /* 3. construct IR2_OPND_MEM */
    if (ea_base_only) {
        latxs_append_ir2_opnd2_(lisa_mov, &ea, &ea_base);
        ea_base_only = 0;
    }

    *mem_base = ea;
    *mem_offset = ea_off;
}

void latxs_load_ir1_imm_to_ir2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, EXMode em)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));
    lsassert(ir1_opnd_is_imm(opnd1));

    uint32_t value = 0;
    if (em == EXMode_Z) {
        value = ir1_opnd_uimm(opnd1);
    } else {
        value = ir1_opnd_simm(opnd1);
    }
    if (lsenv->tr_data->sys.code64) {
        latxs_load_imm64_to_ir2(opnd2, ir1_opnd_simm(opnd1));
    } else {
        latxs_load_imm32_to_ir2(opnd2, value, em);
    }
}

void latxs_load_ir1_seg_to_ir2(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));
    lsassert(ir1_opnd_is_seg(opnd1));
    int seg_num = ir1_opnd_base_reg_num(opnd1);

    TRANSLATION_DATA *td = lsenv->tr_data;
    IR1_INST *pir1 = td->curr_ir1_inst;
    if (ir1_opcode(pir1) == X86_INS_MOV) {
        CHECK_EXCP_MOV_FROM_SEG(pir1, seg_num);
    }

    latxs_append_ir2_opnd2i(LISA_LD_HU, opnd2,
            &latxs_env_ir2_opnd,
            lsenv_offset_of_seg_selector(lsenv, seg_num));
}

void latxs_get_mem_opnd(IR2_OPND *mem_base, int *mem_offset,
        IR1_OPND *opnd1, int addr_size)
{
    if (addr_size < 0) {
        /* Use instruction's default address size */
        addr_size = latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst);
    }

#ifdef CONFIG_SOFTMMU
    if (can_do_hamt(lsenv->cpu_state)) {
        latxs_convert_mem_opnd_opt(mem_base, mem_offset, opnd1, addr_size);
    } else {
        latxs_convert_mem_opnd(mem_base, mem_offset, opnd1, addr_size);
    }
#else
    /*latxs_convert_mem_opnd(mem_base, mem_offset, opnd1, addr_size);*/
    latxs_convert_mem_opnd_opt(mem_base, mem_offset, opnd1, addr_size);
#endif
}

/*
 * Load data from the memory specified by IR1_OPND_MEM to IR2_OPND_IREG
 * > If you want to obtain the memory addrss, use conver_mem_opnd
 * > Softmmu helper might be called if QEMU TLB miss in system-mode
 * > Base reg will not always be tmp.
 *
 * TODO remove xmm hi
 */

void latxs_load_ir1_mem_to_ir2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, EXMode em, int addr_size)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));
    lsassert(ir1_opnd_is_mem(opnd1));

    if (addr_size < 0) {
        /* Use instruction's default address size */
        addr_size = latxs_ir1_addr_size(lsenv->tr_data->curr_ir1_inst);
    }

    IR2_OPND mem_base;
    int mem_offset;

#ifdef CONFIG_SOFTMMU
    if (can_do_hamt(lsenv->cpu_state)) {
        convert_mem_opnd_selected(&mem_base, &mem_offset, opnd1,
                                  0, addr_size, true);
    } else {
        latxs_convert_mem_opnd(&mem_base, &mem_offset, opnd1, addr_size);
    }
#else
    /*latxs_convert_mem_opnd(&mem_base, &mem_offset, opnd1, addr_size);*/
    convert_mem_opnd_selected(&mem_base, &mem_offset, opnd1,
                                  0, addr_size, true);
#endif

    IR2_OPCODE mem_opcode = LISA_INVALID;

    bool is_zero = em == EXMode_Z;

    int opnd_size = ir1_opnd_size(opnd1);
    switch (opnd_size) {
    case 128:
        mem_opcode = LISA_LD_D;
        break;
    case 64:
        mem_opcode = LISA_LD_D;
        break;
    case 32:
        mem_opcode = is_zero ? LISA_LD_WU : LISA_LD_W;
        break;
    case 16:
        mem_opcode = is_zero ? LISA_LD_HU : LISA_LD_H;
        break;
    case 8:
        mem_opcode = is_zero ? LISA_LD_BU : LISA_LD_B;
        break;
    default:
        lsassertm(0, "load ir1 mem to ir2 should not reach here.\n");
        break;
    }

    gen_ldst_softmmu_helper(mem_opcode, opnd2, &mem_base, mem_offset, 1);

    latxs_ra_free_temp(&mem_base);
}

/*
 * Load the data in IR1_OPND_GPR to IR2_OPND_IREG
 * > Unlike convert_gpr_opnd, we put the data to the given IR2_OPND_IREG here
 *   > The given IR2_OPND_IREG should not be mapping register
 *   > Always use IR1_OPND to operate the mapping registers
 * > Convert according to IR1_OPND's attribute
 *   eg. AL/AH  8-bit to 64-bit
 *       AX    16-bit to 64-bit
 *       EAX   32-bit to 64-bit
 * > Extend according to EXTENSION_MODE (sign or unsign)
 */
void latxs_load_ir1_gpr_to_ir2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, EXMode em)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));
    lsassert(ir1_opnd_is_gpr(opnd1));

    int gpr_num = ir1_opnd_base_reg_num(opnd1);
    IR2_OPND gpr_opnd = latxs_ra_alloc_gpr(gpr_num);

    int opnd_size = ir1_opnd_size(opnd1);

    /* 1. 32 bits gpr needs SHIFT operation to handle the extension mode */
    if (opnd_size == 32) {
        if (em == EXMode_S) {
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_W,
                    opnd2, &gpr_opnd, 31, 0);
        } else {
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    opnd2, &gpr_opnd, 31, 0);
        }
    } else if (opnd_size == 64) {
        /* 2. 64 bits gpr needs no extension */
        latxs_append_ir2_opnd2_(lisa_mov, opnd2, &gpr_opnd);
    } else if (opnd_size == 16) {
        /* 3. 16 bits gpr */
        if (em == EXMode_S) {
            latxs_append_ir2_opnd2(LISA_EXT_W_H, opnd2, &gpr_opnd);
        } else {
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    opnd2, &gpr_opnd, 15, 0);
        }
    } else if (ir1_opnd_is_8h(opnd1)) {
        /* 4. 8 bits gpr high */
        if (em == EXMode_S) {
            latxs_append_ir2_opnd2i(LISA_SRLI_D, opnd2, &gpr_opnd, 8);
            latxs_append_ir2_opnd2(LISA_EXT_W_B, opnd2, opnd2);
        } else {
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    opnd2, &gpr_opnd, 15, 8);
        }
    } else {
        /* 5. 8 bits gpr low */
        if (em == EXMode_S) {
            latxs_append_ir2_opnd2(LISA_EXT_W_B, opnd2, &gpr_opnd);
        } else {
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    opnd2, &gpr_opnd, 7, 0);
        }
    }
}

void latxs_load_ir1_mmx_to_ir2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, EXMode em)
{
    lsassertm(0, "OPND: load ir1 mmx to be implemented in LoongArch.\n");
}

void latxs_load_ir1_xmm_to_ir2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, EXMode em)
{
    lsassertm(0, "OPND: load ir1 xmm to be implemented in LoongArch.\n");
}

/*
 * This function should be used ONLY in 'mov from control register
 * Previous chechking guarantees that opnd1 is control register
 */
void latxs_load_ir1_cr_to_ir2(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    IR1_INST *pir1 = td->curr_ir1_inst;
    CHECK_EXCP_MOV_CR(pir1);

    int flag = 0;
    int crn = latxs_ir1_opnd_get_cr_num(opnd1, &flag);
    if (!flag) {
        latxs_tr_gen_excp_illegal_op(pir1, 1);
        return;
    }

    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    if (crn == 8) {
        int off_tpr = lsenv_offset_of_tpr(lsenv);
        IR2_OPND tpr = latxs_ra_alloc_itemp();
        latxs_append_ir2_opnd2i(LISA_LD_BU, &tpr, &latxs_env_ir2_opnd, off_tpr);
        latxs_append_ir2_opnd2i(LISA_SRLI_D, opnd2, &tpr, 4);
        return;
    } else if (crn==0 || crn==1 || crn==2 || crn==3|| crn==4) {
        int off_crN = lsenv_offset_of_cr(lsenv, crn);
        IR2_OPND crN = latxs_ra_alloc_itemp();
        latxs_append_ir2_opnd2i(LISA_LD_D, &crN, &latxs_env_ir2_opnd, off_crN);
        latxs_append_ir2_opnd3(LISA_OR, opnd2,
                &crN, &latxs_zero_ir2_opnd);
        return;
    } else {
#ifdef CONFIG_LATX_PRINT
        printf("cr %d\n", crn);
#endif
    }

    /* 0. save current instruciton's EIP to env */
    latxs_tr_gen_save_curr_eip();

    /* 1. call helper_read_crN */
    latxs_tr_gen_call_to_helper_prologue_cfg(default_helper_cfg);

    /*
     * target/i386/misc_helper.c
     *
     * target_ulong helper_read_crN(CPUX86State *env, int reg)
     *
     * arg0 : CPUX86State *env
     * arg1 : control register number
     */

    /* arg0 : env */
    latxs_append_ir2_opnd3(LISA_OR, &latxs_arg0_ir2_opnd,
            &latxs_env_ir2_opnd, &latxs_zero_ir2_opnd);
    if (hamt_enabled()) {
        latxs_tr_dmw_out_fix_mem(&latxs_arg0_ir2_opnd);
    }

    /* arg1 : crn */
    latxs_append_ir2_opnd2i(LISA_ORI, &latxs_arg1_ir2_opnd,
            &latxs_zero_ir2_opnd, crn);

#ifdef CONFIG_SOFTMMU
    latxs_tr_gen_call_to_helper((ADDR)helper_read_crN, HELPER_READ_CRN);
#else
    assert(0);
#endif

    latxs_tr_gen_call_to_helper_epilogue_cfg(default_helper_cfg);

    /* move $v0 to the correct destination */
    latxs_append_ir2_opnd3(LISA_OR, opnd2,
            &latxs_ret0_ir2_opnd, &latxs_zero_ir2_opnd);
}

/*
 * This function should be used ONLY in 'mov to control register
 * Previous chechking guarantees that opnd1 is control register
 */
void latxs_store_ir2_to_ir1_cr(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    IR1_INST *pir1 = td->curr_ir1_inst;
    CHECK_EXCP_MOV_CR(pir1);
    IR2_OPND label_exit = latxs_ir2_opnd_new_label();

    int flag = 0;
    int crn = latxs_ir1_opnd_get_cr_num(opnd1, &flag);
    if (!flag) {
        latxs_tr_gen_excp_illegal_op(pir1, 1);
        return;
    }

    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    /* 0. save current instruciton's EIP to env */
    latxs_tr_gen_save_curr_eip();

#if 1
    if (crn == 8) {
        IR2_OPND label_slow = latxs_ir2_opnd_new_label();
        int off_tpr = lsenv_offset_of_tpr(lsenv);
        IR2_OPND tpr = latxs_ra_alloc_itemp();
        IR2_OPND t0 = latxs_ra_alloc_itemp();
        IR2_OPND isrv = latxs_ra_alloc_itemp();
        IR2_OPND irrv = latxs_ra_alloc_itemp();
        latxs_append_ir2_opnd2i(LISA_SLLI_W, &tpr, opnd2, 0x4);
        latxs_append_ir2_opnd2i(LISA_ST_B, &tpr, &latxs_env_ir2_opnd, off_tpr);

        latxs_append_ir2_opnd2i(LISA_LD_W, &irrv, &latxs_env_ir2_opnd, lsenv_offset_of_irrv(lsenv));
        latxs_append_ir2_opnd3(LISA_BLT, &irrv, &latxs_zero_ir2_opnd, &label_exit);

        latxs_append_ir2_opnd2i(LISA_LD_W, &isrv, &latxs_env_ir2_opnd, lsenv_offset_of_isrv(lsenv));
        latxs_append_ir2_opnd3(LISA_SLT, &t0, &tpr, &isrv);
        latxs_append_ir2_opnd3(LISA_MASKEQZ, &isrv, &isrv, &t0);
        latxs_append_ir2_opnd3(LISA_MASKNEZ, &t0, &tpr, &t0);
        latxs_append_ir2_opnd3(LISA_OR, &isrv, &isrv, &t0);
        latxs_append_ir2_opnd3(LISA_BEQ, &isrv, &latxs_zero_ir2_opnd, &label_slow);

        latxs_append_ir2_opnd2i(LISA_ANDI, &isrv, &isrv, 0xf0);
        latxs_append_ir2_opnd2i(LISA_ANDI, &t0, &irrv, 0xf0);
        latxs_append_ir2_opnd3(LISA_BGE, &isrv, &t0, &label_exit);
        latxs_append_ir2_opnd1(LISA_LABEL, &label_slow);

        latxs_ra_free_temp(&tpr);
        latxs_ra_free_temp(&t0);
        latxs_ra_free_temp(&isrv);
        latxs_ra_free_temp(&irrv);
    }
#endif
    /* 1. call helper_write_crN */
    latxs_tr_gen_call_to_helper_prologue_cfg(default_helper_cfg);

    /*
     * target/i386/misc_helper.c
     *
     * void helper_write_crN(CPUX86State *env, int reg, target_ulong t0)
     *
     * arg0 : CPUX86State *env
     * arg1 : control register number
     * arg2 : data to store
     */

    /* 0. arg3: data to store */
    /* opnd2 might be temp regsiter, so do this fitst */
    latxs_append_ir2_opnd3(LISA_OR, &latxs_arg2_ir2_opnd,
            opnd2, &latxs_zero_ir2_opnd);

    /* 1. arg1: env */
    latxs_append_ir2_opnd3(LISA_OR, &latxs_arg0_ir2_opnd,
            &latxs_env_ir2_opnd, &latxs_zero_ir2_opnd);
    if (hamt_enabled()) {
        latxs_tr_dmw_out_fix_mem(&latxs_arg0_ir2_opnd);
    }

    /* 2. arg2: control register number */
    latxs_append_ir2_opnd2i(LISA_ORI, &latxs_arg1_ir2_opnd,
            &latxs_zero_ir2_opnd, crn);

#ifdef CONFIG_SOFTMMU
    latxs_tr_gen_call_to_helper((ADDR)helper_write_crN, HELPER_WRITE_CRN);
#else
    assert(0);
#endif

    latxs_tr_gen_call_to_helper_epilogue_cfg(default_helper_cfg);

    latxs_append_ir2_opnd1(LISA_LABEL, &label_exit);
}

/*
 * This function should be used ONLY in 'mov from debug register
 * Previous chechking guarantees that opnd1 is debug register
 */
void latxs_load_ir1_dr_to_ir2(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    IR1_INST *pir1 = td->curr_ir1_inst;
    CHECK_EXCP_MOV_DR(pir1);

    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    /* 1. save context */
    helper_cfg_t cfg = default_helper_cfg;
    latxs_tr_gen_call_to_helper_prologue_cfg(cfg);

    /*
     * 2. call helper_get_dr
     *
     * target/i386/bpt_helper.c
     * target_ulong helper_get_dr(
     *      CPUX86State *env,
     *      int         reg)
     * >> might generate exception
     */

    /* 2.1 arg0 : env */
    latxs_append_ir2_opnd3(LISA_OR, &latxs_arg0_ir2_opnd,
            &latxs_env_ir2_opnd, &latxs_zero_ir2_opnd);
    if (hamt_enabled()) {
        latxs_tr_dmw_out_fix_mem(&latxs_arg0_ir2_opnd);
    }

    /* 2.2 arg1 : drn */
    int drn = latxs_ir1_opnd_get_dr_num(opnd1);
    latxs_append_ir2_opnd2i(LISA_ORI, &latxs_arg1_ir2_opnd,
            &latxs_zero_ir2_opnd, drn);

    /* 2.3 call helper */
#ifdef CONFIG_SOFTMMU
    latxs_tr_gen_call_to_helper((ADDR)helper_get_dr, HELPER_GET_DR);
#else
    assert(0);
#endif

    /* 3. restore context */
    latxs_tr_gen_call_to_helper_epilogue_cfg(cfg);

    /* 4. move $v0 to the correct destination */
    latxs_append_ir2_opnd3(LISA_OR, opnd2,
            &latxs_ret0_ir2_opnd, &latxs_zero_ir2_opnd);
}

/*
 * This function should be used ONLY in 'mov to debug register
 * Previous chechking guarantees that opnd1 is debug register
 */
void latxs_store_ir2_to_ir1_dr(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    TRANSLATION_DATA *td = lsenv->tr_data;
    IR1_INST *pir1 = td->curr_ir1_inst;
    CHECK_EXCP_MOV_DR(pir1);

    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    /* 1. save context */
    helper_cfg_t cfg = default_helper_cfg;
    latxs_tr_gen_call_to_helper_prologue_cfg(cfg);

    /*
     * 2. call helper_set_dr
     *
     * target/i386/bpt_helper.c
     * void helper_set_dr(
     *      CPUX86State *env,
     *      int reg,
     *      target_ulong t0)
     * >> might generate exception
     */

    /* 2.1. arg2: data to store */
    /* opnd2 might be temp regsiter, so do this fitst */
    latxs_append_ir2_opnd3(LISA_OR, &latxs_arg2_ir2_opnd,
            opnd2, &latxs_zero_ir2_opnd);

    /* 2.2. arg0: env */
    latxs_append_ir2_opnd3(LISA_OR, &latxs_arg0_ir2_opnd,
            &latxs_env_ir2_opnd, &latxs_zero_ir2_opnd);
    if (hamt_enabled()) {
        latxs_tr_dmw_out_fix_mem(&latxs_arg0_ir2_opnd);
    }

    /* 2.3 arg1: debug register number */
    int drn = latxs_ir1_opnd_get_dr_num(opnd1);
    latxs_append_ir2_opnd2i(LISA_ORI, &latxs_arg1_ir2_opnd,
            &latxs_zero_ir2_opnd, drn);

    /* 2.4 call helper */
#ifdef CONFIG_SOFTMMU
    latxs_tr_gen_call_to_helper((ADDR)helper_set_dr, HELPER_SET_DR);
#else
    assert(0);
#endif

    /* 3. restore context */
    latxs_tr_gen_call_to_helper_epilogue_cfg(cfg);
}

/*
 * Load the value from IR1_OPND to IR2_OPND
 *
 * @opnd2: IR2_OPND_IREG
 * @opnd1: chould be - immediate
 *                   - GPR
 *                   - Segment selector
 *                   - CR, DR
 *                   - MMX, XMM
 *                   - Memory
 * @em: sign, zero or unknown
 *      Used only for imm, gpr, mem, mmx, xmm
 */
void latxs_load_ir1_to_ir2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, EXMode em)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    switch (ir1_opnd_type(opnd1)) {
    case X86_OP_IMM:
        latxs_load_ir1_imm_to_ir2(opnd2, opnd1, em);
        break;
    case X86_OP_REG:  {
        if (ir1_opnd_is_gpr(opnd1)) {
            latxs_load_ir1_gpr_to_ir2(opnd2, opnd1, em);
            break;
        } else if (ir1_opnd_is_seg(opnd1)) {
            latxs_load_ir1_seg_to_ir2(opnd2, opnd1);
            break;
        } else if (latxs_ir1_opnd_is_cr(opnd1)) {
            latxs_load_ir1_cr_to_ir2(opnd2, opnd1);
            break;
        } else if (latxs_ir1_opnd_is_dr(opnd1)) {
            latxs_load_ir1_dr_to_ir2(opnd2, opnd1);
            break;
        } else if (ir1_opnd_is_mmx(opnd1)) {
            latxs_load_ir1_mmx_to_ir2(opnd2, opnd1, em);
            break;
        } else if (ir1_opnd_is_xmm(opnd1)) {
            latxs_load_ir1_xmm_to_ir2(opnd2, opnd1, em);
            break;
        } else {
            lsassert(0);
        }
        break;
    }
    case X86_OP_MEM:
        latxs_load_ir1_mem_to_ir2(opnd2, opnd1, em, -1);
        break;
    default:
        lsassert(0);
        break;
    }

    return;
}

/**
@convert an ir1 register operand to an ir2 register operand.
@param the ir1 register operand
@return the ir2 register operand. it can be temp register or a mapped register
*/
IR2_OPND convert_gpr_opnd(IR1_OPND *opnd1, EXMode em)
{
    lsassert(ir1_opnd_is_gpr(opnd1));
    int gpr_num = ir1_opnd_base_reg_num(opnd1);
    int opnd_size = ir1_opnd_size(opnd1);
    IR2_OPND gpr_opnd = latxs_ra_alloc_gpr(gpr_num);
    IR2_OPND ret_opnd;

    /* 1. 32 bits gpr needs SHIFT operation to handle the extension mode */
    if (opnd_size == 32) {
        if (em == EXMode_S) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_W,
                    &ret_opnd, &gpr_opnd, 31, 0);
        } else if (em == EXMode_N) {
            ret_opnd = gpr_opnd;
        } else {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    &ret_opnd, &gpr_opnd, 31, 0);
        }
    } else if (opnd_size == 64) {
        /* 2. 64 bits gpr needs no extension */
        if (em == EXMode_N) {
            ret_opnd = gpr_opnd;
        } else {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2_(lisa_mov, &ret_opnd, &gpr_opnd);
        }
    } else if (opnd_size == 16) {
        /* 3. 16 bits gpr */
        if (em == EXMode_S) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2(LISA_EXT_W_H, &ret_opnd, &gpr_opnd);
        } else if (em == EXMode_N) {
            ret_opnd = gpr_opnd;
        } else {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    &ret_opnd, &gpr_opnd, 15, 0);
        }
    } else if (ir1_opnd_is_8h(opnd1)) {
        /* 4. 8 bits gpr high */
        if (em == EXMode_S) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2i(LISA_SRLI_D, &ret_opnd, &gpr_opnd, 8);
            latxs_append_ir2_opnd2(LISA_EXT_W_B, &ret_opnd, &ret_opnd);
        } else {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    &ret_opnd, &gpr_opnd, 15, 8);
        }
    } else {
        /* 5. 8 bits gpr low */
        if (em == EXMode_S) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2(LISA_EXT_W_B, &ret_opnd, &gpr_opnd);
        } else if (em == EXMode_N) {
            ret_opnd = gpr_opnd;
        } else {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D,
                    &ret_opnd, &gpr_opnd, 7, 0);
        }
    }

    return ret_opnd;
}

/**
@load the value of an ir1 operand to an ir2 register operand
@param the ir1 operand (any type is ok)
@param the extension mode
@return the ir2 register operand. it can be temp register or a mapped register
*/
IR2_OPND latxs_load_ireg_from_ir1(IR1_OPND *opnd1, EXMode em)
{
    IR2_OPND ret_opnd;
    switch (ir1_opnd_type(opnd1)) {
    case X86_OP_IMM:
        if (ir1_opnd_simm(opnd1) == 0)
            ret_opnd = latxs_zero_ir2_opnd;
        else {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_load_ir1_imm_to_ir2(&ret_opnd, opnd1, em);
        }
        break;
    case X86_OP_REG:  {
        if (ir1_opnd_is_gpr(opnd1)) {
            ret_opnd = convert_gpr_opnd(opnd1, em);
            break;
        } else if (ir1_opnd_is_seg(opnd1)) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_load_ir1_seg_to_ir2(&ret_opnd, opnd1);
            break;
        } else if (latxs_ir1_opnd_is_cr(opnd1)) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_load_ir1_cr_to_ir2(&ret_opnd, opnd1);
            break;
        } else if (latxs_ir1_opnd_is_dr(opnd1)) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_load_ir1_dr_to_ir2(&ret_opnd, opnd1);
            break;
        } else if (ir1_opnd_is_mmx(opnd1)) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_load_ir1_mmx_to_ir2(&ret_opnd, opnd1, em);
            break;
        } else if (ir1_opnd_is_xmm(opnd1)) {
            ret_opnd = latxs_ra_alloc_itemp();
            latxs_load_ir1_xmm_to_ir2(&ret_opnd, opnd1, em);
            break;
        } else {
            lsassert(0);
        }
        break;
    }
    case X86_OP_MEM:
        ret_opnd = latxs_ra_alloc_itemp();
        latxs_load_ir1_mem_to_ir2(&ret_opnd, opnd1, em, -1);
        break;
    default:
        lsassert(0);
        break;
    }
    return ret_opnd;
}

void latxs_load_eflags_cf_to_ir2(IR2_OPND *opnd2)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    latxs_append_ir2_opnd1i(LISA_X86MFFLAG, opnd2, 0x1);

    return;
}

void latxs_store_ir2_to_ir1_gpr(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(ir1_opnd_is_gpr(opnd1) && latxs_ir2_opnd_is_gpr(opnd2));

    int gpr_num = ir1_opnd_base_reg_num(opnd1);
    IR2_OPND gpr_opnd = latxs_ra_alloc_gpr(gpr_num);

    /* 1. 32 bits gpr needs SHIFT operation to handle the extension mode */
    if (ir1_opnd_size(opnd1) == 32) {
        if (latxs_ghbr_can_elide_write(lsenv->tr_data->curr_ir1_inst,
                                       gpr_num)) {
            if (!latxs_ir2_opnd_cmp(opnd2, &gpr_opnd)) {
                latxs_append_ir2_opnd3(LISA_OR, &gpr_opnd,
                                      opnd2, &latxs_zero_ir2_opnd);
            }
        } else {
            latxs_append_ir2_opnd2_(lisa_mov32z, &gpr_opnd, opnd2);
        }
    } else if (ir1_opnd_size(opnd1) == 64) {
        if (!latxs_ir2_opnd_cmp(opnd2, &gpr_opnd)) {
            latxs_append_ir2_opnd3(LISA_OR, &gpr_opnd,
                    opnd2, &latxs_zero_ir2_opnd);
        }
    } else if (ir1_opnd_size(opnd1) == 16) {
        latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &gpr_opnd, opnd2, 15, 0);
    } else if (ir1_opnd_is_8h(opnd1)) {
        latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &gpr_opnd, opnd2, 15, 8);
    } else {
        latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &gpr_opnd, opnd2,  7, 0);
    }
}

void latxs_store_ir2_to_ir1_mem(IR2_OPND *value_opnd,
        IR1_OPND *opnd1, int addr_size)
{
    lsassert(latxs_ir2_opnd_is_gpr(value_opnd));

    IR2_OPND mem_base;
    int mem_offset;

#ifdef CONFIG_SOFTMMU
    if (can_do_hamt(lsenv->cpu_state)) {
        convert_mem_opnd_selected(&mem_base, &mem_offset, opnd1,
                                  0, addr_size, true);
    } else {
        latxs_convert_mem_opnd(&mem_base, &mem_offset, opnd1, addr_size);
    }
#else
    /*latxs_convert_mem_opnd(&mem_base, &mem_offset, opnd1, addr_size);*/
    convert_mem_opnd_selected(&mem_base, &mem_offset, opnd1,
                                  0, addr_size, true);
#endif

    IR2_OPCODE mem_opcode = LISA_INVALID;

    switch (ir1_opnd_size(opnd1)) {
    case 128:
        mem_opcode = LISA_ST_D;
        break;
    case 64:
        mem_opcode = LISA_ST_D;
        break;
    case 32:
        mem_opcode = LISA_ST_W;
        break;
    case 16:
        mem_opcode = LISA_ST_H;
        break;
    case 8:
        mem_opcode = LISA_ST_B;
        break;
    default:
        lsassertm(0, "store ir2 to ir1 mem should not reach here.\n");
        break;
    }

    gen_ldst_softmmu_helper(mem_opcode, value_opnd, &mem_base, mem_offset, true);

    latxs_ra_free_temp(&mem_base);

    return;
}

/* sys-mode mov to seg */
void latxs_store_ir2_to_ir1_seg(IR2_OPND *seg_value_opnd, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_gpr(seg_value_opnd));

    int seg_num = ir1_opnd_base_reg_num(opnd1);

    TRANSLATION_DATA *td = lsenv->tr_data;

    /*
     * Intel SDM Vol.3A 6.8.3 states;
     * "Any single-step trap that would be delivered following the MOV to SS
     * instruction or POP to SS instruction (because EFLAGS.TF is 1) is
     * suppressed."
     */
    if (seg_num == ss_index) {
        td->sys.tf = 0;
    }

    helper_cfg_t cfg = default_helper_cfg;

    IR1_INST *pir1 = td->curr_ir1_inst;
    if (ir1_opcode(pir1) == X86_INS_MOV) {
        CHECK_EXCP_MOV_TO_SEG(pir1, seg_num);
    }

    /* protected mode */
    if (td->sys.pe && !td->sys.vm86) {
        goto _NORMAL_MODE_;
    }

    /* real-address mode || vm86 mode */
    /* 0.1 selector = 16-bits */
    IR2_OPND _selector_reg = latxs_ra_alloc_itemp();
    latxs_append_ir2_opnd2_(lisa_mov16z, &_selector_reg, seg_value_opnd);
    latxs_append_ir2_opnd2i(LISA_ST_W, &_selector_reg,
            &latxs_env_ir2_opnd,
            lsenv_offset_of_seg_selector(lsenv, seg_num));
    latxs_ra_free_temp(&_selector_reg);

    /* 0.2 base = 20-bits = selector << 4 */
    IR2_OPND _base_reg = latxs_ra_alloc_itemp();
    latxs_append_ir2_opnd2i(LISA_SLLI_D, &_base_reg, &_selector_reg, 0x4);
    latxs_append_ir2_opnd2i(LISA_ST_W, &_base_reg,
            &latxs_env_ir2_opnd,
            lsenv_offset_of_seg_base(lsenv, seg_num));
    latxs_ra_free_temp(&_base_reg);

    goto _GEN_EOB_;

_NORMAL_MODE_:
    /*
     * seg_num = ir1_opnd_base_reg_num(opnd1);
     *
     *      x86tomips          QEMU/target/i386
     *                           typedef enum X86Seg {
     *  #define es_index 0           R_ES = 0,
     *  #define cs_index 1           R_CS = 1,
     *  #define ss_index 2           R_SS = 2,
     *  #define ds_index 3           R_DS = 3,
     *  #define fs_index 4           R_FS = 4,
     *  #define gs_index 5           R_GS = 5,
     *                               R_LDTR = 6
     *                               R_TR = 7, } X86Seg
     */
    lsassert(seg_num != cs_index);

    /* 0. save native context */
    latxs_tr_gen_call_to_helper_prologue_cfg(cfg);

    /*
     * target/i386/seg_helper.c
     * void helper_load_seg(
     *      CPUX86State *env,
     *      int seg_reg,
     *      int selector)
     */

    /* arg2: selector = seg_value_opnd */
    IR2_OPND seg_tmp = latxs_ra_alloc_itemp();
    latxs_append_ir2_opnd2_(lisa_mov16z, &seg_tmp, seg_value_opnd);
    latxs_append_ir2_opnd2_(lisa_mov, &latxs_arg2_ir2_opnd, &seg_tmp);
    latxs_ra_free_temp(&seg_tmp);

    /* arg0: env*/
    latxs_append_ir2_opnd2_(lisa_mov, &latxs_arg0_ir2_opnd,
            &latxs_env_ir2_opnd);

    /* arg1: segment register numeber */
    latxs_append_ir2_opnd2i(LISA_ORI, &latxs_arg1_ir2_opnd,
    /* CS is checked in tr_excp.c */
            &latxs_zero_ir2_opnd, seg_num);

    /* call to helper */
    latxs_tr_gen_call_to_helper((ADDR)helper_load_seg, HELPER_LOAD_SEG);

    /* 8. restore native context */
    latxs_tr_gen_call_to_helper_epilogue_cfg(cfg);

_GEN_EOB_:

    if (inhibit_irq_hflags()) {
        if (seg_num == ss_index) {
            td->recheck_tf  = 0;
            td->inhibit_irq_in_hflags = 1;
        }
    }

    return;
}

/*
 * Store the value from IR2_OPND to IR1_OPND
 *
 * @opnd2: IR2_OPND_IREG
 * @opnd1: chould be - GPR
 *                   - Segment selector
 *                   - CR, DR
 *                   - MMX, XMM
 *                   - Memory
 *
 * TODO remove xmm hi
 */
void latxs_store_ir2_to_ir1(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_gpr(opnd2));

    switch (ir1_opnd_type(opnd1)) {
    case X86_OP_REG:  {
        if (ir1_opnd_is_gpr(opnd1)) {
            latxs_store_ir2_to_ir1_gpr(opnd2, opnd1);
            break;
        } else if (ir1_opnd_is_seg(opnd1)) {
            latxs_store_ir2_to_ir1_seg(opnd2, opnd1);
            break;
        } else if (latxs_ir1_opnd_is_cr(opnd1)) {
            latxs_store_ir2_to_ir1_cr(opnd2, opnd1);
            break;
        } else if (latxs_ir1_opnd_is_dr(opnd1)) {
            latxs_store_ir2_to_ir1_dr(opnd2, opnd1);
            break;
        } else if (ir1_opnd_is_mmx(opnd1)) {
            int ir1_reg = ir1_opnd_base_reg_num(opnd1);
            IR2_OPND mmx_opnd = latxs_ra_alloc_mmx(ir1_reg);
            latxs_append_ir2_opnd2(LISA_MOVGR2FR_D, &mmx_opnd, opnd2);
            break;
        } else if (ir1_opnd_is_xmm(opnd1)) {
            lsassertm(0, "%s to be implemented in LoongArch.\n", __func__);
            break;
        } else {
            lsassert(0);
        }
        break;
    }
    case X86_OP_MEM:
        latxs_store_ir2_to_ir1_mem(opnd2, opnd1, -1);
        break;
    default:
        lsassert(0);
        break;
    }

    return;
}

static void latxs_load_64_bit_freg_from_ir1_80_bit_mem(
        IR2_OPND *opnd2, IR2_OPND *mem_base, int mem_offset)
{
    /* 1. load sign and exponent */
    IR2_OPND ir2_sign_exp = latxs_ra_alloc_itemp();
    IR2_OPND ir2_fraction = latxs_ra_alloc_itemp();

    gen_ldst_softmmu_helper(LISA_LD_D,  &ir2_fraction, mem_base, mem_offset,     1);
    gen_ldst_softmmu_helper(LISA_LD_HU, &ir2_sign_exp, mem_base, mem_offset + 8, 1);

    IR2_OPND f_ir2_sign_exp = latxs_ra_alloc_ftemp();
    IR2_OPND f_ir2_fraction = latxs_ra_alloc_ftemp();
    latxs_append_ir2_opnd2(LISA_MOVGR2FR_W, &f_ir2_sign_exp, &ir2_sign_exp);
    latxs_append_ir2_opnd2(LISA_MOVGR2FR_D, &f_ir2_fraction, &ir2_fraction);
    latxs_ra_free_temp(&ir2_sign_exp);
    latxs_ra_free_temp(&ir2_fraction);

    latxs_append_ir2_opnd3(LISA_FCVT_D_LD, opnd2,
            &f_ir2_fraction, &f_ir2_sign_exp);
    latxs_ra_free_temp(&f_ir2_sign_exp);
    latxs_ra_free_temp(&f_ir2_fraction);

    IR2_OPND flag_san = latxs_ra_alloc_itemp();
    IR2_OPND label_exit = latxs_ir2_opnd_new_label();
    latxs_append_ir2_opnd2(LISA_MOVFCSR2GR, &flag_san, &latxs_fcsr_ir2_opnd);
    latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D, &flag_san,
            &flag_san, 28, 28);

    latxs_append_ir2_opnd3(LISA_BEQ, &flag_san,
            &latxs_zero_ir2_opnd, &label_exit);
    latxs_append_ir2_opnd2(LISA_MOVFR2GR_D, &flag_san, opnd2);
    latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &flag_san,
            &latxs_zero_ir2_opnd, 51, 51);
    latxs_append_ir2_opnd2(LISA_MOVGR2FR_D, opnd2, &flag_san);
    latxs_ra_free_temp(&flag_san);

    latxs_append_ir2_opnd1(LISA_LABEL, &label_exit);
}

static void latxs_load_freg_from_ir1_mem(IR2_OPND *opnd2,
        IR1_OPND *opnd1, bool is_convert)
{
    IR2_OPND mem_base;
    int mem_offset;
    latxs_convert_mem_opnd_opt(&mem_base, &mem_offset, opnd1, -1);

    if (ir1_opnd_size(opnd1) == 32) {
        gen_ldst_c1_softmmu_helper(LISA_FLD_S, opnd2, &mem_base, mem_offset, 1);
        if (is_convert) {
            latxs_append_ir2_opnd2(LISA_FCVT_D_S, opnd2, opnd2);
        }
    } else if (ir1_opnd_size(opnd1) == 64) {
        gen_ldst_c1_softmmu_helper(LISA_FLD_D, opnd2, &mem_base, mem_offset, 1);
    } else if (ir1_opnd_size(opnd1) == 16) {
        IR2_OPND itemp = latxs_ra_alloc_itemp();
        gen_ldst_softmmu_helper(LISA_LD_H, &itemp, &mem_base, mem_offset, 1);
        latxs_append_ir2_opnd2(LISA_MOVGR2FR_D, opnd2, &itemp);
        latxs_ra_free_temp(&itemp);
        lsassertm(!is_convert, "convert 16-bit floating point?\n");
    } else if (ir1_opnd_size(opnd1) == 8) {
        IR2_OPND itemp = latxs_ra_alloc_itemp();
        gen_ldst_softmmu_helper(LISA_LD_B, &itemp, &mem_base, mem_offset, 1);
        latxs_append_ir2_opnd2(LISA_MOVGR2FR_D, opnd2, &itemp);
        latxs_ra_free_temp(&itemp);
        lsassertm(!is_convert, "convert 8-bit floating point?\n");
    } else if (ir1_opnd_size(opnd1) == 128) {
        latxs_load_freg128_from_ir1_mem(opnd2, opnd1);
    } else {
        latxs_load_64_bit_freg_from_ir1_80_bit_mem(opnd2, &mem_base, mem_offset);
    }

    latxs_ra_free_temp(&mem_base);
}

static void latxs_load_freg_from_ir1_fpr(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));
    lsassert(ir1_opnd_is_fpr(opnd1));

    int ir1_reg = ir1_opnd_base_reg_num(opnd1);
    IR2_OPND value_opnd = latxs_ra_alloc_st(ir1_reg);

    if (!latxs_ir2_opnd_cmp(opnd2, &value_opnd)) {
        latxs_append_ir2_opnd2(LISA_FMOV_D, opnd2, &value_opnd);
    }
}

#ifndef CONFIG_LATX_OPT_NOFP
/* Clear lsenv->mode_trans_mmx_fpu to transfer to MMX mode */
void latxs_transfer_to_mmx_mode(void)
{
    latxs_append_ir2_opnd2i(LISA_ST_B, &latxs_zero_ir2_opnd,
                            &latxs_env_ir2_opnd, lsenv_offset_of_mode_fpu(lsenv));
}

/* Set lsenv->mode_trans_mmx_fpu to transfer to FPU mode */
void latxs_transfer_to_fpu_mode(void)
{
    IR2_OPND temp = latxs_ra_alloc_itemp();
    latxs_append_ir2_opnd2i(LISA_ORI,
                            &temp, &latxs_zero_ir2_opnd, 1);
    latxs_append_ir2_opnd2i(LISA_ST_B,
                            &temp, &latxs_env_ir2_opnd, lsenv_offset_of_mode_fpu(lsenv));
    latxs_ra_free_temp(&temp);
}
#endif

static void latxs_load_freg_from_ir1_mmx(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));
    lsassert(ir1_opnd_is_mmx(opnd1));

    int ir1_reg = ir1_opnd_base_reg_num(opnd1);
    IR2_OPND mmx_opnd = latxs_ra_alloc_mmx(ir1_reg);

    if (!latxs_ir2_opnd_cmp(opnd2, &mmx_opnd)) {
        latxs_append_ir2_opnd2(LISA_FMOV_D, opnd2, &mmx_opnd);
    }
}

static void latxs_load_freg_from_ir1_xmm(IR2_OPND *opnd2,
        IR1_OPND *opnd1)
{
    lsassertm(0, "%s to be implemented in LoongArch.\n", __func__);
}

IR2_OPND latxs_load_freg_from_ir1_1(IR1_OPND *opnd1, bool is_convert)
{
    switch (ir1_opnd_type(opnd1)) {
    case X86_OP_REG: {
        if (ir1_opnd_is_fpr(opnd1)) {
            int ir1_reg = ir1_opnd_base_reg_num(opnd1);
            return latxs_ra_alloc_st(ir1_reg);
        } else if (ir1_opnd_is_mmx(opnd1)) {
            int ir1_reg = ir1_opnd_base_reg_num(opnd1);
            return latxs_ra_alloc_mmx(ir1_reg);
        } else if (ir1_opnd_is_xmm(opnd1)) {
            int ir1_reg = ir1_opnd_base_reg_num(opnd1);
            return latxs_ra_alloc_xmm(ir1_reg);
        } else if (ir1_opnd_is_ymm(opnd1)) {
            lsassert(0);
        } else {
            lsassert(0);
        }
        break;
    }
    case X86_OP_MEM: {
        IR2_OPND ret_opnd = latxs_ra_alloc_ftemp();
        latxs_load_freg_from_ir1_mem(&ret_opnd, opnd1, is_convert);
        return ret_opnd;
    }
    default:
        lsassert(0);
    }
    return latxs_invalid_ir2_opnd;
}

void latxs_load_freg_from_ir1_2(IR2_OPND *opnd2,
        IR1_OPND *opnd1, bool is_convert)
{
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));

    switch (ir1_opnd_type(opnd1)) {
    case X86_OP_REG: {
        if (ir1_opnd_is_fpr(opnd1)) {
            latxs_load_freg_from_ir1_fpr(opnd2, opnd1);
            return;
        } else if (ir1_opnd_is_mmx(opnd1)) {
            latxs_load_freg_from_ir1_mmx(opnd2, opnd1);
            return;
        } else if (ir1_opnd_is_xmm(opnd1)) {
            latxs_load_freg_from_ir1_xmm(opnd2, opnd1);
            return;
        } else if (ir1_opnd_is_ymm(opnd1)) {
            lsassert(0);
        }
        lsassertm(0, "REG:%s in %s\n", ir1_reg_name(opnd1->reg), __func__);
        break;
    }
    case X86_OP_MEM:
        latxs_load_freg_from_ir1_mem(opnd2, opnd1, is_convert);
        break;
    default:
        lsassert(0);
        break;
    }

    return;
}

void latxs_load_singles_from_ir1_pack(IR2_OPND *single0,
        IR2_OPND *single1, IR1_OPND *opnd1)
{
    lsassertm(0, "%s to be implemented in LoongArch.\n", __func__);
}

void latxs_store_singles_to_ir2_pack(IR2_OPND *single0,
        IR2_OPND *single1, IR2_OPND *pack)
{
    lsassert(latxs_ir2_opnd_is_fpr(single0) &&
             latxs_ir2_opnd_is_fpr(single1) &&
             latxs_ir2_opnd_is_fpr(pack));

    lsassertm(0, "%s to be implemented in LoongArch.\n", __func__);
    return;
}

void latxs_store_64_bit_freg_to_ir1_80_bit_mem(
        IR2_OPND *opnd2, IR2_OPND *mem_base, int mem_offset)
{
    IR2_OPND *zero = &latxs_zero_ir2_opnd;

    IR2_OPND f_ir2_sign_exp = latxs_ra_alloc_ftemp();
    IR2_OPND f_ir2_fraction = latxs_ra_alloc_ftemp();

    IR2_OPND flag_san = latxs_ra_alloc_itemp();
    IR2_OPND ir2_sign_exp = latxs_ra_alloc_itemp();
    IR2_OPND ir2_fraction = latxs_ra_alloc_itemp();
    IR2_OPND label_ok = latxs_ir2_opnd_new_label();

    latxs_append_ir2_opnd2(LISA_FCVT_LD_D, &f_ir2_fraction, opnd2);
    latxs_append_ir2_opnd2(LISA_FCVT_UD_D, &f_ir2_sign_exp, opnd2);

    latxs_append_ir2_opnd2(LISA_MOVFCSR2GR, &flag_san, &latxs_fcsr_ir2_opnd);
    latxs_append_ir2_opnd2ii(LISA_BSTRPICK_D, &flag_san,
            &flag_san, 28, 28);

    latxs_append_ir2_opnd2(LISA_MOVFR2GR_S, &ir2_sign_exp, &f_ir2_sign_exp);
    latxs_append_ir2_opnd2(LISA_MOVFR2GR_D, &ir2_fraction, &f_ir2_fraction);
    latxs_ra_free_temp(&f_ir2_sign_exp);
    latxs_ra_free_temp(&f_ir2_fraction);

    /* Identify SNAN and write snan to opnd2 */
    latxs_append_ir2_opnd3(LISA_BEQ, &flag_san, zero, &label_ok);
    latxs_append_ir2_opnd2ii(LISA_BSTRINS_D, &ir2_fraction, zero, 62, 62);
    latxs_append_ir2_opnd1(LISA_LABEL, &label_ok);
    latxs_ra_free_temp(&flag_san);

    gen_ldst_softmmu_helper(LISA_ST_H, &ir2_sign_exp, mem_base, mem_offset + 8, 1);
    gen_ldst_softmmu_helper(LISA_ST_D, &ir2_fraction, mem_base, mem_offset,     1);

    latxs_ra_free_temp(&ir2_sign_exp);
    latxs_ra_free_temp(&ir2_fraction);
}

static void latxs_store_freg_to_ir1_mem(IR2_OPND *opnd2,
        IR1_OPND *opnd1, bool is_convert)
{
    IR2_OPND mem_base;
    int mem_offset;
    latxs_convert_mem_opnd_opt(&mem_base, &mem_offset, opnd1, -1);

    int save_temp = 1;

    if (ir1_opnd_size(opnd1) == 32) {
        IR2_OPND ftemp = latxs_ra_alloc_ftemp();
        if (is_convert) {
            latxs_append_ir2_opnd2(LISA_FCVT_S_D, &ftemp, opnd2);
            gen_ldst_c1_softmmu_helper(LISA_FST_S, &ftemp,
                    &mem_base, mem_offset, save_temp);
        } else {
            gen_ldst_c1_softmmu_helper(LISA_FST_S, opnd2,
                    &mem_base, mem_offset, save_temp);
        }
        latxs_ra_free_temp(&ftemp);
    } else if (ir1_opnd_size(opnd1) == 64) {
        gen_ldst_c1_softmmu_helper(LISA_FST_D, opnd2, &mem_base, mem_offset, save_temp);
    } else if (ir1_opnd_size(opnd1) == 128) {
        latxs_store_freg128_to_ir1_mem(opnd2, opnd1);
    } else {
        latxs_store_64_bit_freg_to_ir1_80_bit_mem(opnd2, &mem_base, mem_offset);
    }

    latxs_ra_free_temp(&mem_base);
}

static void latxs_store_freg_to_ir1_fpr(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));

    int ir1_reg = ir1_opnd_base_reg_num(opnd1);
    IR2_OPND target_opnd = latxs_ra_alloc_st(ir1_reg);

    if (!latxs_ir2_opnd_cmp(opnd2, &target_opnd)) {
        latxs_append_ir2_opnd2(LISA_FMOV_D, &target_opnd, opnd2);
    }
}

static void latxs_store_freg_to_ir1_mmx(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));
    lsassert(ir1_opnd_is_mmx(opnd1));

    int ir1_reg = ir1_opnd_base_reg_num(opnd1);

    IR2_OPND mmx_opnd = latxs_ra_alloc_mmx(ir1_reg);

    if (latxs_ir2_opnd_cmp(opnd2, &mmx_opnd)) {
        latxs_append_ir2_opnd2(LISA_FMOV_D, &mmx_opnd, opnd2);
    }
}

static void latxs_store_freg_to_ir1_xmm(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassertm(0, "%s to be implemented in LoongArch.\n", __func__);
}

void latxs_store_freg_to_ir1(IR2_OPND *opnd2,
        IR1_OPND *opnd1, bool is_convert)
{
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));

    switch (ir1_opnd_type(opnd1)) {
    case X86_OP_REG:  {
        if (ir1_opnd_is_fpr(opnd1)) {
            latxs_store_freg_to_ir1_fpr(opnd2, opnd1);
            return;
        } else if (ir1_opnd_is_mmx(opnd1)) {
            latxs_store_freg_to_ir1_mmx(opnd2, opnd1);
            return;
        } else if (ir1_opnd_is_xmm(opnd1)) {
            latxs_store_freg_to_ir1_xmm(opnd2, opnd1);
            return;
        } else if (ir1_opnd_is_ymm(opnd1)) {
            lsassert(0);
        }
        lsassertm(0, "REG:%s\n", ir1_reg_name(opnd1->reg));
        break;
    }
    case X86_OP_MEM:
        latxs_store_freg_to_ir1_mem(opnd2, opnd1, is_convert);
        return;
    default:
        lsassert(0);
        return;
    }
}

void latxs_load_freg128_from_ir1_mem(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(ir1_opnd_is_mem(opnd1));
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));

    IR2_OPND mem_base;
    int mem_offset = 0;
    latxs_convert_mem_opnd_opt(&mem_base, &mem_offset, opnd1, -1);


    if (option_fast_fpr_ldst) {
        gen_ldst_softmmu_helper(LISA_VLD, opnd2, &mem_base, mem_offset, 1);
        if (latxs_ir2_opnd_is_reg_temp(&mem_base)) {
            la_tmp_free(mem_base);
        }
        return;
    }

    if (mem_offset != 0) {
        latxs_append_ir2_opnd2i(LISA_ADDI_D, &mem_base, &mem_base, mem_offset);
#ifdef LATXS_IMM_CACHE_ENABLE
        imm_cache_addi_update(mem_offset);
#endif

    }

    IR2_OPND data64 = latxs_ra_alloc_itemp();
    gen_ldst_softmmu_helper(LISA_LD_D, &data64, &mem_base, 0, 1);
    latxs_append_ir2_opnd2i(LISA_ST_D, &data64, &latxs_env_ir2_opnd,
                            offsetof(CPUX86State, temp128));
    latxs_append_ir2_opnd2i(LISA_ADDI_D, &mem_base, &mem_base, 8);

    gen_ldst_softmmu_helper(LISA_LD_D, &data64, &mem_base, 0, 1);
    latxs_append_ir2_opnd2i(LISA_ST_D, &data64, &latxs_env_ir2_opnd,
                            offsetof(CPUX86State, temp128) + 8);
    latxs_ra_free_temp(&data64);

    latxs_append_ir2_opnd2i(LISA_VLD, opnd2, &latxs_env_ir2_opnd,
                            offsetof(CPUX86State, temp128));

    if (latxs_ir2_opnd_is_reg_temp(&mem_base)) {
        la_tmp_free(mem_base);
    }
}

void latxs_store_freg128_to_ir1_mem_idx(IR2_OPND *opnd2, IR1_OPND *opnd1, int idx)
{
    lsassert(ir1_opnd_is_mem(opnd1));
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));

    IR2_OPND mem_base;
    IR2_OPND temp = latxs_ra_alloc_itemp();
    int mem_offset;
    latxs_convert_mem_opnd_opt(&mem_base, &mem_offset, opnd1, -1);
    if (mem_offset != 0) {
#ifdef CONFIG_SOFTMMU
        if ((can_do_hamt(lsenv->cpu_state)) &&
            ((mem_offset & 0x7) || !int32_in_int11(mem_offset))) {
            // sanity check for vstelm_d
            latxs_append_ir2_opnd2i(LISA_ADDI_D, &temp, &mem_base, mem_offset);
            mem_offset = 0;
            if (latxs_ir2_opnd_is_reg_temp(&mem_base)) la_tmp_free(mem_base);
            mem_base = temp;
        }
#endif
    }

    if (option_fast_fpr_ldst) {
#ifdef CONFIG_SOFTMMU
        if (can_do_hamt(lsenv->cpu_state)) {
            latxs_append_ir2_opnd2ii(LISA_VSTELM_D, opnd2, &mem_base, mem_offset >> 3, idx);
        } else {
            //no hamt, temp not used
            latxs_append_ir2_opnd2i(LISA_VPICKVE2GR_D, &temp, opnd2, idx);
            gen_ldst_softmmu_helper(LISA_ST_D, &temp, &mem_base, mem_offset, 1);
        }
#else
        /* VSTELM_D encodes offset in 8-byte units.  Keep the extract+store
         * fallback for unaligned or out-of-range offsets. */
        if (!(mem_offset & 0x7) && int32_in_int8(mem_offset >> 3)) {
            latxs_append_ir2_opnd2ii(LISA_VSTELM_D, opnd2, &mem_base,
                                     mem_offset >> 3, idx);
        } else {
            latxs_append_ir2_opnd2i(LISA_VPICKVE2GR_D, &temp, opnd2, idx);
            gen_ldst_softmmu_helper(LISA_ST_D, &temp, &mem_base, mem_offset, 1);
        }
#endif
    }
    latxs_ra_free_temp(&temp);

}

void latxs_store_freg128_to_ir1_mem(IR2_OPND *opnd2, IR1_OPND *opnd1)
{
    lsassert(ir1_opnd_is_mem(opnd1));
    lsassert(latxs_ir2_opnd_is_fpr(opnd2));

    IR2_OPND mem_base;
    int mem_offset;
    latxs_convert_mem_opnd_opt(&mem_base, &mem_offset, opnd1, -1);

    if (option_fast_fpr_ldst) {
        gen_ldst_softmmu_helper(LISA_VST, opnd2, &mem_base, mem_offset, 1);
        return;
    }

    if (mem_offset != 0) {
        latxs_append_ir2_opnd2i(LISA_ADDI_D, &mem_base, &mem_base, mem_offset);
#ifdef LATXS_IMM_CACHE_ENABLE
        imm_cache_addi_update(mem_offset);
#endif

    }

    latxs_append_ir2_opnd2i(LISA_VST, opnd2, &latxs_env_ir2_opnd,
                            offsetof(CPUX86State, temp128));

    IR2_OPND data64 = latxs_ra_alloc_itemp();
    latxs_append_ir2_opnd2i(LISA_LD_D, &data64, &latxs_env_ir2_opnd,
                            offsetof(CPUX86State, temp128));
    gen_ldst_softmmu_helper(LISA_ST_D, &data64, &mem_base, 0, 1);
    latxs_append_ir2_opnd2i(LISA_ADDI_D, &mem_base, &mem_base, 8);

    latxs_append_ir2_opnd2i(LISA_LD_D, &data64, &latxs_env_ir2_opnd,
                            offsetof(CPUX86State, temp128) + 8);
    gen_ldst_softmmu_helper(LISA_ST_D, &data64, &mem_base, 0, 1);

    latxs_ra_free_temp(&data64);
}

IR2_OPND latxs_load_freg128_from_ir1(IR1_OPND *opnd1)
{
    lsassert(ir1_opnd_is_xmm(opnd1) || ir1_opnd_is_mem(opnd1));

    if (ir1_opnd_is_xmm(opnd1)) {
        return latxs_ra_alloc_xmm(ir1_opnd_base_reg_num(opnd1));
    } else if (ir1_opnd_is_mem(opnd1)) {
        IR2_OPND ret_opnd = latxs_ra_alloc_ftemp();
        if (ir1_opnd_size(opnd1) == 128) {
            latxs_load_freg128_from_ir1_mem(&ret_opnd, opnd1);
        } else {
            latxs_load_freg_from_ir1_mem(&ret_opnd, opnd1, false);
        }
        return ret_opnd;
    }

    lsassert(0);
    return latxs_invalid_ir2_opnd;
}

void latxs_reverse_ir2_ireg_opnd_endian(IR2_OPND *opnd, int size_in_bit)
{
    lsassertm(0, "%s to be implemented in LoongArch.\n", __func__);
}
