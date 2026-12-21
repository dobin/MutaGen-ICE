; Windows x64 shellcode: write "MutaGen-ICE\n" to stdout.
;
; Position-independent, resolves WinAPI through kernel32/GetProcAddress.
; Returns cleanly to the caller after WriteFile.

BITS 64
default rel

start:
    push rbx
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0x30                   ; shadow space + 5th arg slot + local DWORD

    call find_kernel32
    test rbx, rbx
    jz .done

    mov r14d, HASH_GETPROCADDRESS
    call resolve_export
    test rax, rax
    jz .done
    mov r12, rax                    ; GetProcAddress

    mov rcx, rbx
    lea rdx, [rel name_GetStdHandle]
    call r12
    test rax, rax
    jz .done
    mov r13, rax                    ; GetStdHandle

    mov rcx, rbx
    lea rdx, [rel name_WriteFile]
    call r12
    test rax, rax
    jz .done
    mov r14, rax                    ; WriteFile

    mov ecx, 0xFFFFFFF5             ; STD_OUTPUT_HANDLE (-11)
    call r13
    mov rcx, rax                    ; hFile

    lea rdx, [rel message]
    mov r8d, message_len
    lea r9, [rsp + 0x28]            ; lpNumberOfBytesWritten
    mov qword [rsp + 0x20], 0       ; lpOverlapped = NULL
    call r14

.done:
    add rsp, 0x30
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    ret

name_GetStdHandle: db "GetStdHandle", 0
name_WriteFile:    db "WriteFile", 0
message:           db "MutaGen-ICE", 10
message_len        equ $ - message

%include "win64_api.inc"
