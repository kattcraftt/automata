/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
.intel_syntax noprefix
.global mem_diff_count_asm
.text
mem_diff_count_asm:
    /* rdi = a, rsi = b, rdx = size; return differing byte count in rax */
    xor rax, rax
    test rdx, rdx
    jz .Lend
.Lloop:
    movzx rcx, byte ptr [rdi]
    movzx r8, byte ptr [rsi]
    cmp rcx, r8
    je .Lnext
    inc rax
.Lnext:
    inc rdi
    inc rsi
    dec rdx
    jnz .Lloop
.Lend:
    ret

.section .note.GNU-stack,"",@progbits
