; Windows x64 shellcode: create %TEMP%\<pid>.txt (empty file).
;
; Position-independent, resolves WinAPI through kernel32/GetProcAddress.
; Returns cleanly to the caller after closing the file.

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
    sub rsp, 0x250                  ; shadow, CreateFile args, digit scratch, path[512]

    call find_kernel32
    test rbx, rbx
    jz .done

    mov r14d, HASH_GETPROCADDRESS
    call resolve_export
    test rax, rax
    jz .done
    mov r12, rax                    ; GetProcAddress

    mov rcx, rbx
    lea rdx, [rel name_GetTempPathA]
    call r12
    test rax, rax
    jz .done
    mov r13, rax                    ; GetTempPathA

    mov rcx, rbx
    lea rdx, [rel name_GetCurrentProcessId]
    call r12
    test rax, rax
    jz .done
    mov r14, rax                    ; GetCurrentProcessId

    mov rcx, rbx
    lea rdx, [rel name_CreateFileA]
    call r12
    test rax, rax
    jz .done
    mov r15, rax                    ; CreateFileA

    mov rcx, rbx
    lea rdx, [rel name_CloseHandle]
    call r12
    test rax, rax
    jz .done
    mov rbx, rax                    ; CloseHandle (kernel32 base no longer needed)

    mov ecx, 0x200                  ; nBufferLength
    lea rdx, [rsp + 0x50]           ; lpBuffer (path buffer)
    call r13
    test eax, eax
    jz .done
    mov r13d, eax                   ; path length, including trailing backslash

    call r14                        ; GetCurrentProcessId -> eax
    mov ecx, eax                    ; pid
    lea rdi, [rsp + 0x44]           ; end of decimal scratch buffer
    mov r9d, 10
.convert_pid:
    xor edx, edx
    mov eax, ecx
    div r9d                         ; eax = quotient, edx = remainder
    add dl, '0'
    dec rdi
    mov [rdi], dl
    mov ecx, eax
    test ecx, ecx
    jnz .convert_pid

    ; Copy decimal pid after the temp directory path.
    lea rsi, [rsp + 0x44]
    sub rsi, rdi                    ; digit count
    mov rcx, rsi
    mov rsi, rdi
    lea rdi, [rsp + 0x50]
    add rdi, r13
    cld
    rep movsb                       ; rdi now points after the digits

    mov dword [rdi], 0x7478742E     ; ".txt"
    mov byte [rdi + 4], 0

    lea rcx, [rsp + 0x50]           ; lpFileName (start of path buffer)
    mov edx, 0x40000000             ; GENERIC_WRITE
    xor r8d, r8d                    ; dwShareMode = 0
    xor r9d, r9d                    ; lpSecurityAttributes = NULL
    mov dword [rsp + 0x20], 2       ; CREATE_ALWAYS
    mov dword [rsp + 0x28], 0x80    ; FILE_ATTRIBUTE_NORMAL
    mov qword [rsp + 0x30], 0       ; hTemplateFile = NULL
    call r15
    cmp rax, -1                     ; INVALID_HANDLE_VALUE?
    je .done
    mov rcx, rax
    call rbx                        ; CloseHandle

.done:
    add rsp, 0x250
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    ret

name_GetTempPathA:       db "GetTempPathA", 0
name_GetCurrentProcessId: db "GetCurrentProcessId", 0
name_CreateFileA:        db "CreateFileA", 0
name_CloseHandle:        db "CloseHandle", 0

%include "win64_api.inc"
