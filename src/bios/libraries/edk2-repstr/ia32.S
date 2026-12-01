/* Copyright (c) 2006 - 2008, 2016, Intel Corporation. All rights reserved.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 * GAS/COFF adaptation of EDK II MdePkg/Library/BaseMemoryLibRepStr/Ia32.
 * Upstream identity and license in this directory. No vendor binary inclusion.
 */
.intel_syntax noprefix
.macro routine number, name
.section .text$\number,"xr"
.globl _\name
_\name:
.endm

routine 01, InternalMemZeroMem
    push edi
    xor eax, eax
    mov edi, [esp + 8]
    mov ecx, [esp + 12]
    mov edx, ecx
    shr ecx, 2
    and edx, 3
    push edi
    rep stosd
    mov ecx, edx
    rep stosb
    pop eax
    pop edi
    ret

routine 02, InternalMemCopyMem
    push esi
    push edi
    mov esi, [esp + 16]
    mov edi, [esp + 12]
    mov edx, [esp + 20]
    lea eax, [esi + edx - 1]
    cmp esi, edi
    jae .Lforward
    cmp eax, edi
    jae .Lbackward
.Lforward:
    mov ecx, edx
    and edx, 3
    shr ecx, 2
    rep movsd
    jmp .Lbytes
.Lbackward:
    mov esi, eax
    lea edi, [edi + edx - 1]
    std
.Lbytes:
    mov ecx, edx
    rep movsb
    cld
    mov eax, [esp + 12]
    pop edi
    pop esi
    ret

routine 03, InternalMemCompareMem
    push esi
    push edi
    mov esi, [esp + 12]
    mov edi, [esp + 16]
    mov ecx, [esp + 20]
    repe cmpsb
    movzx eax, byte ptr [esi - 1]
    movzx edx, byte ptr [edi - 1]
    sub eax, edx
    pop edi
    pop esi
    ret

routine 04, InternalMemSetMem
    push edi
    mov eax, [esp + 16]
    mov edi, [esp + 8]
    mov ecx, [esp + 12]
    rep stosb
    mov eax, [esp + 8]
    pop edi
    ret

.macro setwide number, name, instruction
routine \number, \name
    push edi
    mov eax, [esp + 16]
    mov edi, [esp + 8]
    mov ecx, [esp + 12]
    rep \instruction
    mov eax, [esp + 8]
    pop edi
    ret
.endm
setwide 05, InternalMemSetMem16, stosw
setwide 06, InternalMemSetMem32, stosd

routine 07, InternalMemSetMem64
    push edi
    mov ecx, [esp + 12]
    mov eax, [esp + 16]
    mov edx, [esp + 20]
    mov edi, [esp + 8]
.Lset64:
    mov [edi + ecx*8 - 8], eax
    mov [edi + ecx*8 - 4], edx
    loop .Lset64
    mov eax, edi
    pop edi
    ret

.macro scanwide number, name, acc, instruction, width
routine \number, \name
    push edi
    mov ecx, [esp + 12]
    mov edi, [esp + 8]
    mov \acc, [esp + 16]
    repne \instruction
    lea eax, [edi - \width]
    jz .Lfound\@
    mov eax, ecx
.Lfound\@:
    pop edi
    ret
.endm
scanwide 08, InternalMemScanMem8, al, scasb, 1
scanwide 09, InternalMemScanMem16, eax, scasw, 2
scanwide 10, InternalMemScanMem32, eax, scasd, 4

routine 11, InternalMemScanMem64
    push edi
    mov ecx, [esp + 12]
    mov eax, [esp + 16]
    mov edx, [esp + 20]
    mov edi, [esp + 8]
.Lscan64:
    cmp eax, [edi]
    lea edi, [edi + 8]
    loopne .Lscan64
    jne .Lscan64_end
    cmp edx, [edi - 4]
    jecxz .Lscan64_end
    jne .Lscan64
.Lscan64_end:
    lea eax, [edi - 8]
    jz .Lscan64_found
    mov eax, ecx
.Lscan64_found:
    pop edi
    ret

routine 12, InternalMemIsZeroBuffer
    push edi
    mov edi, [esp + 8]
    mov ecx, [esp + 12]
    mov edx, ecx
    shr ecx, 2
    and edx, 3
    xor eax, eax
    repe scasd
    jnz .Lfalse
    mov ecx, edx
    repe scasb
    jnz .Lfalse
    pop edi
    mov eax, 1
    ret
.Lfalse:
    pop edi
    xor eax, eax
    ret
