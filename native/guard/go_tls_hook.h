/* Go crypto/tls x86_64 ABIInternal auxiliary-stack hook backend.
 *
 * Included by native/guard/agent_guard.c when TTRACE_TLS_GOTLS=1.
 * Key invariants:
 *   1. Go goroutine stacks start at 2 KiB; all C/Win32 policy & HTTP/2 work
 *      runs on a dedicated 256 KiB heap auxiliary stack from a 64-slot pool.
 *   2. Every hook exits via a pure tail-jump (`jmp`) back to the original Go
 *      function with exact original Go RSP so zero non-Go return PCs ever
 *      appear on a Go goroutine stack (100% GC & runtime.morestack safe).
 *   3. Multi-chunk HTTP/1.1 & HTTP/2/gRPC frames hold encrypted ApplicationData
 *      records (0x17) at Layer 2 WinSock (`SEAL_HOLD`) until approved, releasing
 *      in exact TLS sequence order on ALLOW and wiping + resetting on DENY.
 */
#ifndef TTRACE_GO_TLS_HOOK_H
#define TTRACE_GO_TLS_HOOK_H

#include <stddef.h>

#define GO_AUX_STACK_SLOTS 64u
#define GO_AUX_STACK_BYTES (256u * 1024u)

typedef struct {
    uint64_t rax;       /* 0x00 */
    uint64_t rbx;       /* 0x08 */
    uint64_t rcx;       /* 0x10 */
    uint64_t rdx;       /* 0x18 */
    uint64_t rsi;       /* 0x20 */
    uint64_t rdi;       /* 0x28 */
    uint64_t rbp;       /* 0x30 */
    uint64_t r8;        /* 0x38 */
    uint64_t r9;        /* 0x40 */
    uint64_t r10;       /* 0x48 */
    uint64_t r11;       /* 0x50 */
    uint64_t r12;       /* 0x58 */
    uint64_t r13;       /* 0x60 */
    uint64_t r14;       /* 0x68 */
    uint64_t r15;       /* 0x70 */
    uint64_t orig_rsp;  /* 0x78 */
    unsigned char xmm[16 * 16]; /* 0x80..0x17f */
    uint64_t slot_idx;  /* 0x180 */
    uint64_t target_fn; /* 0x188 */
    uint64_t flags;     /* 0x190 */
    uint64_t pad;       /* 0x198 */
} GoCallCtx;

_Static_assert(offsetof(GoCallCtx, orig_rsp)  == 0x78, "orig_rsp offset");
_Static_assert(offsetof(GoCallCtx, xmm)       == 0x80, "xmm offset");
_Static_assert(offsetof(GoCallCtx, slot_idx)  == 0x180, "slot_idx offset");
_Static_assert(offsetof(GoCallCtx, target_fn) == 0x188, "target_fn offset");
_Static_assert(sizeof(GoCallCtx)              == 0x1A0, "GoCallCtx size");

/* Symbols referenced directly by the x86_64 assembly trampolines */
__attribute__((used)) volatile LONG go_stack_busy[GO_AUX_STACK_SLOTS];
__attribute__((used)) GoCallCtx *go_stack_ctxs[GO_AUX_STACK_SLOTS];
static void *go_stack_bases[GO_AUX_STACK_SLOTS];

__attribute__((used)) void *original_go_tls_write;
__attribute__((used)) void *original_go_tls_raw_write;
__attribute__((used)) void *original_go_tls_close;

static unsigned char go_dummy_zero_byte[1] = {0};

static int go_aux_stacks_init(void) {
    for (size_t i = 0; i < GO_AUX_STACK_SLOTS; ++i) {
        unsigned char *mem = (unsigned char *)VirtualAlloc(
            NULL, GO_AUX_STACK_BYTES, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem) return 0;
        go_stack_bases[i] = mem;
        /* Place GoCallCtx at top of stack on a 16-byte aligned boundary */
        uintptr_t top = (uintptr_t)(mem + GO_AUX_STACK_BYTES - sizeof(GoCallCtx));
        top &= ~(uintptr_t)0xFu;
        go_stack_ctxs[i] = (GoCallCtx *)top;
        go_stack_busy[i] = 0;
    }
    return 1;
}

typedef struct {
    int denied;
    size_t emitted;
} GoEvalCtx;

static size_t go_eval_emit(void *vctx, const unsigned char *buf, size_t len) {
    (void)buf;
    GoEvalCtx *ctx = (GoEvalCtx *)vctx;
    ctx->emitted += len;
    return len;
}

static int go_eval_deny(void *vctx, int mode, size_t chunk_len, size_t policy_len) {
    (void)chunk_len;
    GoEvalCtx *ctx = (GoEvalCtx *)vctx;
    if (mode == DENY_KILL) fail_stop_len("policy_denied", policy_len);
    ctx->denied = 1;
    return -1;
}

static int conn_has_pending_unapproved(const ConnSlot *c) {
    if (!c) return 0;
    if (c->state == CONN_HTTP_HDR || c->state == CONN_HTTP_BODY ||
        c->state == CONN_HTTP_CHUNKED || c->state == CONN_HTTP2_PREFACE)
        return 1;
    if (c->state == CONN_HTTP2 && c->h2 && h2_has_pending_unapproved((const H2State *)c->h2))
        return 1;
    return 0;
}

__attribute__((used)) void go_tls_write_c(GoCallCtx *ctx) {
    ctx->target_fn = (uint64_t)(uintptr_t)original_go_tls_write;
    void *conn = (void *)(uintptr_t)ctx->rax;
    const unsigned char *ptr = (const unsigned char *)(uintptr_t)ctx->rbx;
    int64_t slen = (int64_t)ctx->rcx;
    if (!conn || !ptr || slen <= 0) return;
    /* Re-entry after runtime.morestack on a DENY-substituted 1-byte dummy slice:
     * never re-parse; leave go_deny_active=1 so Layer 2 resets the socket. */
    if (ptr == go_dummy_zero_byte && slen == 1) return;
    wbio_register(conn);

    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *ex = conn_acquire(CONN_KIND_SSL, (uintptr_t)conn, 0);
        int busy = ex && ex->state != CONN_IDLE && ex->state != CONN_HTTP2;
        if (ex) { ex->go_hold_cipher = 0; ex->go_deny_active = 0; }
        conn_release(ex);
        if (!busy) return;
    }
    if (lease == LEASE_LOST || (uint64_t)slen > BODY_LIMIT + HEADER_LIMIT) {
        ConnSlot *slot = conn_acquire(CONN_KIND_SSL, (uintptr_t)conn, 1);
        if (slot) { slot->go_deny_active = 1; slot->go_hold_cipher = 0; conn_release(slot); }
        ctx->rbx = (uint64_t)(uintptr_t)go_dummy_zero_byte;
        ctx->rcx = 1;
        ctx->rdi = 1;
        return;
    }

    ConnSlot *slot = conn_acquire(CONN_KIND_SSL, (uintptr_t)conn, 1);
    if (!slot) {
        ctx->rbx = (uint64_t)(uintptr_t)go_dummy_zero_byte;
        ctx->rcx = 1;
        ctx->rdi = 1;
        return;
    }
    uint64_t caller_pc = 0;
    if (ctx->orig_rsp) read_bytes((const void *)(uintptr_t)ctx->orig_rsp, &caller_pc, sizeof(caller_pc));

    unsigned char *copy = HeapAlloc(GetProcessHeap(), 0, (size_t)slen);
    if (!copy || !read_bytes(ptr, copy, (size_t)slen)) {
        if (copy) HeapFree(GetProcessHeap(), 0, copy);
        slot->go_deny_active = 1;
        slot->go_hold_cipher = 0;
        conn_release(slot);
        ctx->rbx = (uint64_t)(uintptr_t)go_dummy_zero_byte;
        ctx->rcx = 1;
        ctx->rdi = 1;
        return;
    }
    /* Guard against Go runtime.morestack jumping back to (*Conn).Write entry on
     * the same goroutine (note: stack growth can relocate stack-backed slices, so
     * match on (g, caller_pc, len, content_hash) and stamp go_last_tick AFTER
     * conn_process_write finishes so policy pipe latency never expires the window). */
    uint64_t h = fnv1a_64(copy, (size_t)slen);
    if (slot->go_pending_morestack && slot->go_last_g == ctx->r14 &&
        slot->go_last_caller_pc == caller_pc && slot->go_last_len == (size_t)slen &&
        slot->go_last_hash == h && (GetTickCount64() - slot->go_last_tick) < 500u) {
        int was_denied = slot->go_deny_active;
        SecureZeroMemory(copy, (size_t)slen);
        HeapFree(GetProcessHeap(), 0, copy);
        conn_release(slot);
        if (was_denied) {
            ctx->rbx = (uint64_t)(uintptr_t)go_dummy_zero_byte;
            ctx->rcx = 1;
            ctx->rdi = 1;
        }
        return;
    }

    GoEvalCtx ectx = {0, 0};
    conn_process_write(slot, copy, (size_t)slen, "tcp", &ectx, go_eval_emit, go_eval_deny);
    SecureZeroMemory(copy, (size_t)slen);
    HeapFree(GetProcessHeap(), 0, copy);

    slot->go_pending_morestack = 1;
    slot->go_last_g = ctx->r14;
    slot->go_last_caller_pc = caller_pc;
    slot->go_last_len = (size_t)slen;
    slot->go_last_hash = h;
    slot->go_last_tick = GetTickCount64();

    if (ectx.denied) {
        slot->go_deny_active = 1;
        slot->go_hold_cipher = 0;
        conn_release(slot);
        ctx->rbx = (uint64_t)(uintptr_t)go_dummy_zero_byte;
        ctx->rcx = 1;
        ctx->rdi = 1;
        return;
    }
    slot->go_deny_active = 0;
    slot->go_hold_cipher = conn_has_pending_unapproved(slot) ? 1 : 0;
    conn_release(slot);
}

__attribute__((used)) void go_tls_raw_write_c(GoCallCtx *ctx) {
    ctx->target_fn = (uint64_t)(uintptr_t)original_go_tls_raw_write;
    void *conn = (void *)(uintptr_t)ctx->rax;
    const unsigned char *ptr = (const unsigned char *)(uintptr_t)ctx->rbx;
    int64_t slen = (int64_t)ctx->rcx;
    if (!conn || !ptr || slen <= 0) return;
    wbio_register(conn);

    int deny_active = 0, hold = 0;
    ConnSlot *slot = conn_acquire(CONN_KIND_SSL, (uintptr_t)conn, 0);
    if (slot) {
        slot->go_pending_morestack = 0;
        deny_active = slot->go_deny_active;
        hold = slot->go_hold_cipher;
        conn_release(slot);
    }
    if (deny_active) {
        /* Refuse to seal denied dummy record so Layer 2 WSASend wipes held_wire & resets socket! */
        return;
    }
    wbio_feed_sealed_ex(conn, ptr, (size_t)slen, hold);
}

__attribute__((used)) void go_tls_close_c(GoCallCtx *ctx) {
    ctx->target_fn = (uint64_t)(uintptr_t)original_go_tls_close;
    void *conn = (void *)(uintptr_t)ctx->rax;
    if (conn) {
        wbio_unregister(conn);
        conn_destroy(CONN_KIND_SSL, (uintptr_t)conn);
    }
}

/* Generate naked x86_64 Go ABIInternal trampoline that switches to a 256 KiB
 * heap auxiliary stack, calls `c_handler(&ctx)`, restores all Go registers and
 * exact original Go RSP, releases the slot, and tail-jumps to `ctx.target_fn`. */
#define DEFINE_GO_TRAMPOLINE(fn_name, c_handler)                               \
    void fn_name(void);                                                        \
    __asm__(                                                                   \
        ".text\n"                                                              \
        ".globl " #fn_name "\n"                                                \
        ".def " #fn_name "; .scl 2; .type 32; .endef\n"                        \
        #fn_name ":\n"                                                         \
        "  pushq %r12\n"                                                       \
        "  pushq %r13\n"                                                       \
        "  pushq %r11\n"                                                       \
        "  xorl %r12d, %r12d\n"                                                \
        "  leaq go_stack_busy(%rip), %r13\n"                                   \
        "1:\n"                                                                 \
        "  movl $1, %r11d\n"                                                   \
        "  xchgl %r11d, (%r13,%r12,4)\n"                                       \
        "  testl %r11d, %r11d\n"                                               \
        "  jz 2f\n"                                                            \
        "  incl %r12d\n"                                                       \
        "  andl $63, %r12d\n"                                                  \
        "  pause\n"                                                            \
        "  jmp 1b\n"                                                           \
        "2:\n"                                                                 \
        "  leaq go_stack_ctxs(%rip), %r11\n"                                   \
        "  movq (%r11,%r12,8), %r13\n"                                         \
        "  movq %rax, 0x00(%r13)\n"                                            \
        "  movq %rbx, 0x08(%r13)\n"                                            \
        "  movq %rcx, 0x10(%r13)\n"                                            \
        "  movq %rdx, 0x18(%r13)\n"                                            \
        "  movq %rsi, 0x20(%r13)\n"                                            \
        "  movq %rdi, 0x28(%r13)\n"                                            \
        "  movq %rbp, 0x30(%r13)\n"                                            \
        "  movq %r8,  0x38(%r13)\n"                                            \
        "  movq %r9,  0x40(%r13)\n"                                            \
        "  movq %r10, 0x48(%r13)\n"                                            \
        "  movq 0x00(%rsp), %r11\n"                                            \
        "  movq %r11, 0x50(%r13)\n"                                            \
        "  movq 0x10(%rsp), %r11\n"                                            \
        "  movq %r11, 0x58(%r13)\n"                                            \
        "  movq 0x08(%rsp), %r11\n"                                            \
        "  movq %r11, 0x60(%r13)\n"                                            \
        "  movq %r14, 0x68(%r13)\n"                                            \
        "  movq %r15, 0x70(%r13)\n"                                            \
        "  leaq 0x18(%rsp), %r11\n"                                            \
        "  movq %r11, 0x78(%r13)\n"                                            \
        "  movq %r12, 0x180(%r13)\n"                                           \
        "  movdqu %xmm0,  0x80(%r13)\n"                                        \
        "  movdqu %xmm1,  0x90(%r13)\n"                                        \
        "  movdqu %xmm2,  0xa0(%r13)\n"                                        \
        "  movdqu %xmm3,  0xb0(%r13)\n"                                        \
        "  movdqu %xmm4,  0xc0(%r13)\n"                                        \
        "  movdqu %xmm5,  0xd0(%r13)\n"                                        \
        "  movdqu %xmm6,  0xe0(%r13)\n"                                        \
        "  movdqu %xmm7,  0xf0(%r13)\n"                                        \
        "  movdqu %xmm8,  0x100(%r13)\n"                                       \
        "  movdqu %xmm9,  0x110(%r13)\n"                                       \
        "  movdqu %xmm10, 0x120(%r13)\n"                                       \
        "  movdqu %xmm11, 0x130(%r13)\n"                                       \
        "  movdqu %xmm12, 0x140(%r13)\n"                                       \
        "  movdqu %xmm13, 0x150(%r13)\n"                                       \
        "  movdqu %xmm14, 0x160(%r13)\n"                                       \
        "  movdqu %xmm15, 0x170(%r13)\n"                                       \
        "  movq %r13, %rsp\n"                                                  \
        "  subq $0x20, %rsp\n"                                                 \
        "  movq %r13, %rcx\n"                                                  \
        "  call " #c_handler "\n"                                              \
        "  movdqu 0x80(%r13),  %xmm0\n"                                        \
        "  movdqu 0x90(%r13),  %xmm1\n"                                        \
        "  movdqu 0xa0(%r13),  %xmm2\n"                                        \
        "  movdqu 0xb0(%r13),  %xmm3\n"                                        \
        "  movdqu 0xc0(%r13),  %xmm4\n"                                        \
        "  movdqu 0xd0(%r13),  %xmm5\n"                                        \
        "  movdqu 0xe0(%r13),  %xmm6\n"                                        \
        "  movdqu 0xf0(%r13),  %xmm7\n"                                        \
        "  movdqu 0x100(%r13), %xmm8\n"                                        \
        "  movdqu 0x110(%r13), %xmm9\n"                                        \
        "  movdqu 0x120(%r13), %xmm10\n"                                       \
        "  movdqu 0x130(%r13), %xmm11\n"                                       \
        "  movdqu 0x140(%r13), %xmm12\n"                                       \
        "  movdqu 0x150(%r13), %xmm13\n"                                       \
        "  movdqu 0x160(%r13), %xmm14\n"                                       \
        "  pxor %xmm15, %xmm15\n"                                              \
        "  movq 0x00(%r13), %rax\n"                                            \
        "  movq 0x08(%r13), %rbx\n"                                            \
        "  movq 0x10(%r13), %rcx\n"                                            \
        "  movq 0x18(%r13), %rdx\n"                                            \
        "  movq 0x20(%r13), %rsi\n"                                            \
        "  movq 0x28(%r13), %rdi\n"                                            \
        "  movq 0x30(%r13), %rbp\n"                                            \
        "  movq 0x38(%r13), %r8\n"                                             \
        "  movq 0x40(%r13), %r9\n"                                             \
        "  movq 0x48(%r13), %r10\n"                                            \
        "  movq 0x68(%r13), %r14\n"                                            \
        "  movq 0x70(%r13), %r15\n"                                            \
        "  movq 0x78(%r13), %rsp\n"                                            \
        "  movq 0x180(%r13), %r12\n"                                           \
        "  movq 0x188(%r13), %r11\n"                                           \
        "  leaq go_stack_busy(%rip), %r13\n"                                   \
        "  movl $0, (%r13,%r12,4)\n"                                           \
        "  jmp *%r11\n"                                                        \
    )

DEFINE_GO_TRAMPOLINE(go_tls_write_trampoline, go_tls_write_c);
DEFINE_GO_TRAMPOLINE(go_tls_raw_write_trampoline, go_tls_raw_write_c);
DEFINE_GO_TRAMPOLINE(go_tls_close_trampoline, go_tls_close_c);

#endif /* TTRACE_GO_TLS_HOOK_H */
