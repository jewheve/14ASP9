.text
.globl original_selector
original_selector:
    mov %edi,%eax
    mov %esi,%ecx
    xor %edx,%edx
    jmp selector_bytes
.globl original_hob
original_hob:
    mov %edi,%edx
    jmp hob_bytes
selector_bytes:
    .incbin "selector.bin"
    ret
hob_bytes:
    .incbin "hob.bin"
.section .note.GNU-stack,"",@progbits
