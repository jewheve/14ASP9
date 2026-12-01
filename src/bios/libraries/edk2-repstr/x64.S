/* Copyright (c) 2006 - 2008, 2016, Intel Corporation. All rights reserved.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 * GAS/COFF adaptation of EDK II MdePkg/Library/BaseMemoryLibRepStr/X64.
 * Upstream identity and license in this directory. No vendor binary inclusion.
 */
.intel_syntax noprefix
.macro routine number, name
.section .text$\number,"xr"
.globl \name
\name:
.endm

routine 01, InternalMemZeroMem
    push rdi
    push rcx
    xor rax, rax
    mov rdi, rcx
    mov rcx, rdx
    shr rcx, 3
    and rdx, 7
    rep stosq
    mov ecx, edx
    rep stosb
    pop rax
    pop rdi
    ret

routine 02, InternalMemCopyMem
    push rsi
    push rdi
    mov rsi, rdx
    mov rdi, rcx
    lea r9, [rsi + r8 - 1]
    cmp rsi, rdi
    mov rax, rdi
    jae .Lforward
    cmp r9, rdi
    jae .Lbackward
.Lforward:
    mov rcx, r8
    and r8, 7
    shr rcx, 3
    rep movsq
    jmp .Lbytes
.Lbackward:
    mov rsi, r9
    lea rdi, [rdi + r8 - 1]
    std
.Lbytes:
    mov rcx, r8
    rep movsb
    cld
    pop rdi
    pop rsi
    ret

routine 03, InternalMemCompareMem
    push rsi
    push rdi
    mov rsi, rcx
    mov rdi, rdx
    mov rcx, r8
    repe cmpsb
    movzx rax, byte ptr [rsi - 1]
    movzx rdx, byte ptr [rdi - 1]
    sub rax, rdx
    pop rdi
    pop rsi
    ret

routine 04, InternalMemSetMem
    push rdi
    mov rax, r8
    mov rdi, rcx
    xchg rcx, rdx
    rep stosb
    mov rax, rdx
    pop rdi
    ret

.macro setwide number, name, instruction
routine \number, \name
    push rdi
    mov rdi, rcx
    mov rax, r8
    xchg rcx, rdx
    rep \instruction
    mov rax, rdx
    pop rdi
    ret
.endm
setwide 05, InternalMemSetMem16, stosw
setwide 06, InternalMemSetMem32, stosd
setwide 07, InternalMemSetMem64, stosq

routine 08, InternalMemScanMem8
    push rdi
    mov rdi, rcx
    mov rcx, rdx
    mov rax, r8
    repne scasb
    lea rax, [rdi - 1]
    cmovnz rax, rcx
    pop rdi
    ret

.macro scanwide number, name, instruction, width
routine \number, \name
    push rdi
    mov rdi, rcx
    mov rax, r8
    mov rcx, rdx
    repne \instruction
    lea rax, [rdi - \width]
    cmovnz rax, rcx
    pop rdi
    ret
.endm
scanwide 09, InternalMemScanMem16, scasw, 2
scanwide 10, InternalMemScanMem32, scasd, 4
scanwide 11, InternalMemScanMem64, scasq, 8

routine 12, InternalMemIsZeroBuffer
    push rdi
    mov rdi, rcx
    mov rcx, rdx
    shr rcx, 3
    and rdx, 7
    xor rax, rax
    repe scasq
    jnz .Lfalse
    mov rcx, rdx
    repe scasb
    jnz .Lfalse
    pop rdi
    mov rax, 1
    ret
.Lfalse:
    pop rdi
    xor rax, rax
    ret
