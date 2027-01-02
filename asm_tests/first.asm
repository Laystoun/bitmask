global _start

section .text
_start:
    mov rbx, test_fun
    jmp rbx
    mov rbx, -10
    ret
test_fun:
    mov rax, 1488
    ret