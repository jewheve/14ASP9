.text
.globl original_fan_read
.type original_fan_read,@function
original_fan_read:
.incbin "fan-original.bin"
.size original_fan_read, .-original_fan_read
.section .note.GNU-stack,"",@progbits
