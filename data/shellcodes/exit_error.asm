; Windows x64 shellcode: terminate the current process with exit code 42.
;
; Position-independent, resolves WinAPI through kernel32/GetProcAddress.
; Does not return when ExitProcess is resolved successfully.

BITS 64
default rel

EXIT_CODE equ 42

start:
    push rbx
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0x20                   ; shadow space, keep stack 16-byte aligned

    call find_kernel32
    test rbx, rbx
    jz .failed

    mov r14d, HASH_GETPROCADDRESS
    call resolve_export
    test rax, rax
    jz .failed
    mov r12, rax                    ; GetProcAddress

    mov rcx, rbx
    lea rdx, [rel name_ExitProcess]
    call r12
    test rax, rax
    jz .failed

    mov ecx, EXIT_CODE
    call rax                        ; ExitProcess(42)

.failed:
    add rsp, 0x20
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    ret

name_ExitProcess: db "ExitProcess", 0

%include "win64_api.inc"
