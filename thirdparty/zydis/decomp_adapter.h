/* The adapter copies decoder output into a stable, pointer-free ABI.
 * Zydis never retains pointers to the caller's instruction bytes. */
#ifndef DECOMP_ZYDIS_ADAPTER_H
#define DECOMP_ZYDIS_ADAPTER_H
#include "Zydis.h"
#include <stdint.h>
#include <string.h>

typedef struct fd_x86_operand {
    int kind, width, reg, segment, base, index, scale;
    int read, write, conditional_read, conditional_write, visible;
    int is_signed, is_relative, has_absolute, has_constant_offset, address_only;
    uint64_t immediate, absolute;
    int64_t displacement;
} fd_x86_operand;

typedef struct fd_x86_instruction {
    int length, count, visible_count, category, operand_width, address_width;
    int rep, repne, locked, encoding, evex_sae, evex_zeroing;
    int displacement_offset, displacement_size, immediate_offset, immediate_size;
    uint32_t flags_read, flags_written, flags_undefined;
    char mnemonic[32];
    char text[256];
    fd_x86_operand operands[ZYDIS_MAX_OPERAND_COUNT];
} fd_x86_instruction;

static int fd_x86_decode(const uint8_t *bytes, size_t count, uint64_t address,
                         fd_x86_instruction *out) {
    ZydisDecoder decoder;
    ZydisDecodedInstruction instruction;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    ZydisFormatter formatter;
    memset(out, 0, sizeof(*out));
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                                      ZYDIS_STACK_WIDTH_64))) return 0;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes, count,
                                            &instruction, operands))) return 0;
    out->length = instruction.length;
    out->count = instruction.operand_count;
    out->visible_count = instruction.operand_count_visible;
    out->operand_width = instruction.operand_width;
    out->address_width = instruction.address_width;
    out->encoding = instruction.encoding;
    out->evex_sae = instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX && instruction.avx.has_sae;
    out->evex_zeroing = instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX &&
        instruction.avx.mask.mode == ZYDIS_MASK_MODE_ZEROING;
    out->displacement_offset = instruction.raw.disp.offset;
    out->displacement_size = instruction.raw.disp.size / 8;
    out->immediate_offset = instruction.raw.imm[0].offset;
    out->immediate_size = instruction.raw.imm[0].size / 8;
    out->rep = !!(instruction.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE));
    out->repne = !!(instruction.attributes & ZYDIS_ATTRIB_HAS_REPNE);
    out->locked = !!(instruction.attributes & ZYDIS_ATTRIB_HAS_LOCK);
    switch (instruction.meta.category) {
        case ZYDIS_CATEGORY_CALL: out->category = 1; break;
        case ZYDIS_CATEGORY_UNCOND_BR: out->category = 2; break;
        case ZYDIS_CATEGORY_COND_BR: out->category = 3; break;
        case ZYDIS_CATEGORY_RET: out->category = 4; break;
        case ZYDIS_CATEGORY_INTERRUPT: out->category = 5; break;
        case ZYDIS_CATEGORY_X87_ALU:
        case ZYDIS_CATEGORY_FCMOV: out->category = 6; break;
        default: break;
    }
    if (instruction.cpu_flags) {
        out->flags_read = instruction.cpu_flags->tested;
        out->flags_written = instruction.cpu_flags->modified |
            instruction.cpu_flags->set_0 | instruction.cpu_flags->set_1;
        out->flags_undefined = instruction.cpu_flags->undefined;
    }
    /* The BMI (VEX) form clears CF/OF. Zydis 4.1.1 groups these with the
     * undefined flags of the XOP form; retain the distinct architectural form. */
    if (instruction.mnemonic == ZYDIS_MNEMONIC_BEXTR &&
        instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX) {
        out->flags_written |= UINT32_C(0x801);
        out->flags_undefined &= ~UINT32_C(0x801);
    }
    const char *mnemonic = ZydisMnemonicGetString(instruction.mnemonic);
    if (mnemonic) strncpy(out->mnemonic, mnemonic, sizeof(out->mnemonic) - 1);
    if (ZYAN_SUCCESS(ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL))) {
        ZydisFormatterFormatInstruction(&formatter, &instruction, operands,
            instruction.operand_count_visible, out->text, sizeof(out->text), address, NULL);
    }
    for (unsigned i = 0; i < instruction.operand_count; ++i) {
        const ZydisDecodedOperand *op = &operands[i];
        fd_x86_operand *dst = &out->operands[i];
        dst->width = op->size;
        dst->read = !!(op->actions & ZYDIS_OPERAND_ACTION_MASK_READ);
        dst->write = !!(op->actions & ZYDIS_OPERAND_ACTION_MASK_WRITE);
        dst->conditional_read = !!(op->actions & ZYDIS_OPERAND_ACTION_CONDREAD);
        dst->conditional_write = !!(op->actions & ZYDIS_OPERAND_ACTION_CONDWRITE);
        dst->visible = i < instruction.operand_count_visible;
        switch (op->type) {
            case ZYDIS_OPERAND_TYPE_REGISTER:
                dst->kind = 1; dst->reg = op->reg.value;
                /* Zydis reports the disabled EVEX writemask as a K0 operand. */
                if (i == 1 && instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX &&
                    instruction.avx.mask.mode == ZYDIS_MASK_MODE_DISABLED &&
                    op->reg.value == ZYDIS_REGISTER_K0) dst->read = 0;
                break;
            case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                dst->kind = 2; dst->immediate = op->imm.value.u;
                dst->is_signed = op->imm.is_signed; dst->is_relative = op->imm.is_relative;
                if (op->imm.is_relative && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                        &instruction, op, address, &dst->absolute))) dst->has_absolute = 1;
                break;
            case ZYDIS_OPERAND_TYPE_MEMORY:
                dst->kind = 3; dst->segment = op->mem.segment; dst->base = op->mem.base;
                dst->index = op->mem.index; dst->scale = op->mem.scale;
                /* XLAT's AL index is implicit and omitted from Zydis's memory
                 * descriptor. Expose it for both effective addresses and use sets. */
                if (instruction.mnemonic == ZYDIS_MNEMONIC_XLAT) {
                    dst->index = ZYDIS_REGISTER_AL;
                    dst->scale = 1;
                }
                dst->displacement = op->mem.disp.value;
                dst->address_only = op->mem.type == ZYDIS_MEMOP_TYPE_AGEN ||
                                    op->mem.type == ZYDIS_MEMOP_TYPE_MIB;
                /* Zydis resolves the address-size-adjusted offset, without an
                 * FS/GS base. Keep that useful offset even when the final
                 * linear address is not a constant. LEA ignores segment bases. */
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, op, address,
                                                         &dst->absolute))) {
                    dst->has_constant_offset = 1;
                    dst->has_absolute = dst->address_only ||
                        (op->mem.segment != ZYDIS_REGISTER_FS &&
                         op->mem.segment != ZYDIS_REGISTER_GS);
                }
                break;
            case ZYDIS_OPERAND_TYPE_POINTER:
                dst->kind = 4; dst->immediate = op->ptr.offset;
                dst->displacement = op->ptr.segment; break;
            default: break;
        }
    }
    return 1;
}
#endif
