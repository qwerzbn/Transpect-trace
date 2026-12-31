/* Fixed Claude Code 2.1.317 in-process request gate (Windows x64).
 *
 * The pinned Bun writer receives plaintext HTTP bytes before BoringSSL. Its
 * first /v1/messages call contains the headers and the start of the JSON body;
 * the incoming R9 register points inside a separate, contiguous copy of that
 * complete body. A later call on the same thread writes the remainder. This
 * lab gate derives the full body, gets a local decision before the first HTTP
 * byte, and makes every body chunk consume approved snapshot bytes.
 *
 * The controller lease has three states: active asks the local DLP, controlled
 * stop passes through, and lost controller fails closed. An unrecognized
 * writer call, malformed request or DLP denial still terminates the Claude
 * process with code 76; a session-preserving nonretry error ABI has not been
 * validated. CreateProcessW is also gated before tool processes launch.
 * This is intentionally not a general Claude version or provider implementation. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "upload_wait.h"
#include "third_party/minhook/include/MinHook.h"
#define JSMN_STRICT
#include "third_party/jsmn/jsmn.h"
#include "third_party/miniz/miniz.h"

#if defined(SSL_WRITE_RVA) && defined(SSL_WRITE_PREFIX_BYTES) && \
    defined(ERR_PUT_ERROR_RVA) && defined(ERR_PUT_ERROR_PREFIX_BYTES) && \
    defined(TLS_SEAL_RECORD_RVA) && defined(TLS_SEAL_RECORD_PREFIX_BYTES)
#define TTRACE_BORINGSSL_DUAL_LAYER 1
#else
#define TTRACE_BORINGSSL_DUAL_LAYER 0
#ifndef REQUEST_RVA
#error "A validated Claude request RVA or BoringSSL dual-layer RVAs are required"
#endif
#ifndef REQUEST_PREFIX_BYTES
#error "Validated Claude request entry bytes are required"
#endif
#endif
#ifndef TTRACE_EXPECTED_HASH
#error "The exact Claude executable SHA-256 is required"
#endif

#define BODY_LIMIT (16u * 1024u * 1024u)
#define HEADER_LIMIT (64u * 1024u)
#define FRAME_LIMIT (100u * 1024u * 1024u)
/* One minute for content review, including the pipe exchange. Keep the
 * existing short startup handshake independent of long document review. */
#define DECISION_MS 60000u
#define CONTROL_MS 2000u
#define CURSOR_PROBE 24u

/* R9 is an observed, volatile value at this entry. The original function
 * overwrites it immediately. Windows x64's first four register slots let the
 * detour capture it without altering the original three-argument operation. */
typedef uintptr_t (*RequestFn)(void *, const unsigned char *, size_t,
                               const unsigned char *);
static RequestFn original_request;
static const char EXPECTED_HASH[] = TTRACE_EXPECTED_HASH;
static char session_id[96];
static wchar_t pipe_name[128];
static HANDLE lease_mutex;
static HANDLE lease_stop_event;
static HANDLE ready_event;
static volatile LONG sequence;

typedef BOOL (WINAPI *CreateProcessWFn)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                       LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                       LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
static CreateProcessWFn original_create_process;
static _Thread_local int inside_exec_gate;

/* Soft-denial continuation state: after a policy denial that did not stop the
 * process, further writer calls on the same thread carry the remaining body
 * chunks. They are swallowed with the same synthetic result until a fresh
 * request line starts normal gating again. */
static _Thread_local int denying;
static _Thread_local int deny_return;

/* Historical synthetic-403 experiment, disabled at runtime. Frida showed
 * READ_RVA is poll_cb and its third argument is an event bitmask (1 or 2),
 * not a uv_buf_t pointer. No read hook is installed. */
volatile LONG synthetic_pending;
unsigned char synthetic_response[1024];
size_t synthetic_length;

typedef struct {
    unsigned char *body;
    unsigned char *first_chunk;
    const unsigned char *original_body;
    size_t length;
    size_t sent;
    size_t first_length;
    /* Buffering path: accumulate wire bytes across writer calls, decide when
     * the complete body has arrived, then flush or soft-deny. Note: Bun's
     * NewSocketHandler<true>::write receives a stack-temporary socket wrapper
     * in RCX whose address changes across chunks of the same request, so
     * continuation tracking stays thread-local rather than keyed by RCX. */
    int buffering;
    int gzip_encoding;
    unsigned char *wire;
    size_t wire_length;
    size_t wire_capacity;
} Pending;
static _Thread_local Pending pending;

/* Termination records carry a reason code and no request content: the file
 * lives under %LOCALAPPDATA%\TranspectTrace\claude-guard\terminations and is
 * the diagnosis anchor for any hard stop this fixed-version gate performs. */
static void record_termination(const char *reason, size_t detail_length,
                               int detail_prefix_ok) {
    wchar_t root[32768];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", root, 32768);
    if (!n || n >= 32768) return;
    wchar_t dir[32800], path[32900];
    swprintf(dir, 32800, L"%ls\\TranspectTrace\\claude-guard\\terminations", root);
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(dir, NULL);
    swprintf(path, 32900, L"%ls\\terminations.jsonl", dir);
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    char line[512];
    int wrote = snprintf(line, sizeof(line),
        "{\"reason\":\"%s\",\"pid\":%lu,\"tick\":%llu,\"length\":%llu,"
        "\"prefix_ok\":%s}\n",
        reason, GetCurrentProcessId(), (unsigned long long)GetTickCount64(),
        (unsigned long long)detail_length, detail_prefix_ok ? "true" : "false");
    if (wrote > 0 && wrote < (int)sizeof(line)) {
        DWORD done = 0;
        WriteFile(file, line, (DWORD)wrote, &done, NULL);
    }
    CloseHandle(file);
}

__declspec(noreturn) static void fail_stop(const char *reason) {
    record_termination(reason, 0, 0);
    TerminateProcess(GetCurrentProcess(), 76);
    ExitProcess(76);
    for (;;) {}
}

/* Same hard stop, with the observed request length and whether the buffer
 * started with a request line (no content is ever recorded). */
__declspec(noreturn) static void fail_stop_len(const char *reason, size_t length,
                                               int prefix_ok) {
    record_termination(reason, length, prefix_ok);
    TerminateProcess(GetCurrentProcess(), 76);
    ExitProcess(76);
    for (;;) {}
}

/* Non-fatal diagnostic for pass-through decisions: records the request line
 * (first CR/LF, at most 64 bytes, never the body) so unexpected first-chunk
 * shapes on the pinned writer can be classified. */
static size_t quote(char *output, const unsigned char *data, size_t length);
static void record_diag(const char *tag, const unsigned char *data, size_t length) {
    wchar_t root[32768];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", root, 32768);
    if (!n || n >= 32768) return;
    wchar_t dir[32800], path[32900];
    swprintf(dir, 32800, L"%ls\\TranspectTrace\\claude-guard", root);
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(dir, NULL);
    swprintf(path, 32900, L"%ls\\diagnostics.jsonl", dir);
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    size_t cut = 0;
    while (cut < length && cut < 64 && data[cut] != '\r' && data[cut] != '\n') ++cut;
    char line[256];
    int wrote = snprintf(line, sizeof(line), "{\"tag\":\"%s\",\"pid\":%lu,\"tick\":%llu,\"line\":",
                         tag, GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    if (wrote > 0 && wrote < (int)sizeof(line)) {
        DWORD done = 0;
        WriteFile(file, line, (DWORD)wrote, &done, NULL);
    }
    char buffer[160];
    int quoted = quote(buffer, data, cut);
    if (quoted > 0 && quoted < (int)sizeof(buffer)) {
        DWORD done = 0;
        WriteFile(file, buffer, (DWORD)quoted, &done, NULL);
    }
    static const char tail[] = "}\n";
    DWORD done = 0;
    WriteFile(file, tail, sizeof(tail) - 1, &done, NULL);
    CloseHandle(file);
}

/* Length-only diagnostic for wire rebuilds: never records body bytes. */
static void record_diag_sizes(const char *tag, size_t original, size_t rebuilt,
                              size_t body_start) {
    char line[256];
    int wrote = snprintf(line, sizeof(line),
                         "{\"tag\":\"%s\",\"pid\":%lu,\"tick\":%llu,"
                         "\"original\":%llu,\"rebuilt\":%llu,\"body_start\":%llu}\n",
                         tag, GetCurrentProcessId(), (unsigned long long)GetTickCount64(),
                         (unsigned long long)original, (unsigned long long)rebuilt,
                         (unsigned long long)body_start);
    if (wrote <= 0 || wrote >= (int)sizeof(line)) return;
    /* 固定路径双写：实验室子进程的环境变量被 Bun 重写，固定路径不受影响。 */
    HANDLE fixed = CreateFileW(L"D:\\rea-tools\\guard-diag.jsonl", FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fixed != INVALID_HANDLE_VALUE) {
        DWORD done = 0;
        WriteFile(fixed, line, (DWORD)wrote, &done, NULL);
        CloseHandle(fixed);
    }
    wchar_t root[32768];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", root, 32768);
    if (!n || n >= 32768) return;
    wchar_t dir[32800], path[32900];
    swprintf(dir, 32800, L"%ls\\TranspectTrace\\claude-guard", root);
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(dir, NULL);
    swprintf(path, 32900, L"%ls\\diagnostics.jsonl", dir);
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, line, (DWORD)wrote, &written, NULL);
    CloseHandle(file);
}

static int read_bytes(const void *source, void *target, size_t length) {
    SIZE_T copied = 0;
    return source && target && length <= BODY_LIMIT + HEADER_LIMIT &&
           ReadProcessMemory(GetCurrentProcess(), source, target, length,
                             &copied) && copied == length;
}

static int same_binary(void) {
    wchar_t path[32768];
    if (!GetModuleFileNameW(NULL, path, 32768)) return 0;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    BCRYPT_ALG_HANDLE algorithm = NULL; BCRYPT_HASH_HANDLE hash = NULL;
    DWORD size = 0, written = 0, count;
    unsigned char digest[32], block[65536];
    int ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                         NULL, 0) == 0;
    if (ok) ok = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&size,
                                  sizeof(size), &written, 0) == 0;
    unsigned char *object = ok ? HeapAlloc(GetProcessHeap(), 0, size) : NULL;
    if (ok) ok = object && BCryptCreateHash(algorithm, &hash, object, size,
                                           NULL, 0, 0) == 0;
    while (ok) {
        if (!ReadFile(file, block, sizeof(block), &count, NULL)) { ok = 0; break; }
        if (!count) break;
        if (BCryptHashData(hash, block, count, 0) != 0) ok = 0;
    }
    if (ok) ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0;
    char hex[65];
    if (ok) {
        for (int i = 0; i < 32; ++i) sprintf(hex + 2 * i, "%02x", digest[i]);
        hex[64] = 0;
        ok = strcmp(hex, EXPECTED_HASH) == 0;
    }
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (object) HeapFree(GetProcessHeap(), 0, object);
    CloseHandle(file);
    return ok;
}

static int io(HANDLE pipe, void *buffer, DWORD bytes, int writing,
              ULONGLONG deadline) {
    DWORD offset = 0;
    while (offset < bytes) {
        if (GetTickCount64() >= deadline) return 0;
        OVERLAPPED ov = {0};
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return 0;
        DWORD moved = 0;
        BOOL ok = writing
            ? WriteFile(pipe, (char *)buffer + offset, bytes - offset, &moved, &ov)
            : ReadFile(pipe, (char *)buffer + offset, bytes - offset, &moved, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            ULONGLONG now = GetTickCount64();
            DWORD remaining = now < deadline ? (DWORD)(deadline - now) : 0;
            if (WaitForSingleObject(ov.hEvent, remaining) == WAIT_OBJECT_0)
                ok = GetOverlappedResult(pipe, &ov, &moved, FALSE);
            else {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &moved, TRUE);
                ok = FALSE;
            }
        }
        CloseHandle(ov.hEvent);
        if (!ok || !moved) return 0;
        offset += moved;
    }
    return 1;
}

static int json_field(const char *json, const jsmntok_t *tokens, int count,
                      const char *key, char *output, size_t capacity) {
    if (count < 1 || tokens[0].type != JSMN_OBJECT) return 0;
    int found = 0;
    for (int i = 1; i + 1 < count; ++i) {
        if (tokens[i].parent != 0 || tokens[i].type != JSMN_STRING) continue;
        int length = tokens[i].end - tokens[i].start;
        if ((size_t)length != strlen(key) ||
            memcmp(json + tokens[i].start, key, length)) continue;
        if (found++ || tokens[i + 1].type != JSMN_STRING) return 0;
        length = tokens[i + 1].end - tokens[i + 1].start;
        if (length < 0 || (size_t)length >= capacity) return 0;
        memcpy(output, json + tokens[i + 1].start, length);
        output[length] = 0;
    }
    return found == 1;
}

/* The redacted body is a JSON string inside the pipe reply. Copying its raw
 * token would forward JSON escape bytes instead of the approved wire body. */
static int json_body_field(const char *json, const jsmntok_t *tokens, int count,
                           const char *key, char *output, size_t capacity,
                           size_t *decoded_length) {
    int found = 0;
    for (int t = 1; t + 1 < count; t += 2) {
        int key_len = tokens[t].end - tokens[t].start;
        if (key_len != (int)strlen(key) ||
            memcmp(json + tokens[t].start, key, (size_t)key_len)) continue;
        if (found++ || tokens[t + 1].type != JSMN_STRING) return 0;
        size_t n = 0;
        for (int p = tokens[t + 1].start; p < tokens[t + 1].end; ++p) {
            unsigned char value = (unsigned char)json[p];
            if (value == '\\') {
                if (++p >= tokens[t + 1].end) return 0;
                value = (unsigned char)json[p];
                if (value == 'n') value = '\n';
                else if (value == 'r') value = '\r';
                else if (value == 't') value = '\t';
                else if (value == 'b') value = '\b';
                else if (value == 'f') value = '\f';
                else if (value == 'u') {
                    if (p + 4 >= tokens[t + 1].end) return 0;
                    unsigned int codepoint = 0;
                    for (int k = 0; k < 4; ++k) {
                        unsigned char digit = (unsigned char)json[++p];
                        if (digit >= '0' && digit <= '9') digit -= '0';
                        else if (digit >= 'a' && digit <= 'f') digit = digit - 'a' + 10;
                        else if (digit >= 'A' && digit <= 'F') digit = digit - 'A' + 10;
                        else return 0;
                        codepoint = (codepoint << 4) | digit;
                    }
                    /* json.dumps(ensure_ascii=False) emits Unicode directly;
                     * only ASCII control escapes should reach this branch. */
                    if (!codepoint || codepoint > 0x7f) return 0;
                    value = (unsigned char)codepoint;
                } else if (value != '"' && value != '\\' && value != '/') return 0;
            }
            if (n + 1 >= capacity) return 0;
            output[n++] = (char)value;
        }
        output[n] = 0;
        *decoded_length = n;
    }
    return found == 1;
}

static int whitespace(char value) {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

/* Exactly six unique string fields (13 tokens), or seven when an optional
 * redacted_payload is present (15 tokens), with no trailing JSON. */
static int decision_shape(const char *json, size_t bytes,
                          const jsmntok_t *tokens, int count) {
    if ((count != 13 && count != 15) || tokens[0].type != JSMN_OBJECT) return 0;
    size_t p = 0;
    while (p < bytes && whitespace(json[p])) ++p;
    if (p != (size_t)tokens[0].start || json[p++] != '{') return 0;
    for (int i = 1; i < count; i += 2) {
        if (tokens[i].type != JSMN_STRING || tokens[i].parent != 0 ||
            tokens[i + 1].type != JSMN_STRING ||
            tokens[i + 1].parent != i) return 0;
        while (p < bytes && whitespace(json[p])) ++p;
        if (p != (size_t)tokens[i].start - 1 || json[p] != '"') return 0;
        p = (size_t)tokens[i].end + 1;
        while (p < bytes && whitespace(json[p])) ++p;
        if (p >= bytes || json[p++] != ':') return 0;
        while (p < bytes && whitespace(json[p])) ++p;
        if (p != (size_t)tokens[i + 1].start - 1 || json[p] != '"') return 0;
        p = (size_t)tokens[i + 1].end + 1;
        while (p < bytes && whitespace(json[p])) ++p;
        if (i + 2 < count && (p >= bytes || json[p++] != ',')) return 0;
    }
    if (p >= bytes || json[p++] != '}' || p != (size_t)tokens[0].end) return 0;
    while (p < bytes && whitespace(json[p])) ++p;
    return p == bytes;
}

static size_t quote(char *output, const unsigned char *data, size_t length) {
    static const char hex[] = "0123456789abcdef";
    size_t n = 0;
    output[n++] = '"';
    for (size_t i = 0; i < length; ++i) {
        unsigned char value = data[i];
        if (value == '"' || value == '\\') {
            output[n++] = '\\'; output[n++] = value;
        } else if (value < 32) {
            output[n++] = '\\'; output[n++] = 'u';
            output[n++] = '0'; output[n++] = '0';
            output[n++] = hex[value >> 4]; output[n++] = hex[value & 15];
        } else output[n++] = value;
    }
    output[n++] = '"';
    output[n] = 0;
    return n;
}

/* The controller owns the lease while it answers requests. A controlled stop
 * sets the event before releasing it; an abandoned lease without that event
 * means the controller disappeared and must not turn into direct sending. */
enum { LEASE_ACTIVE, LEASE_STOPPED, LEASE_LOST };

static int lease_state(void) {
    if (!lease_mutex) return LEASE_LOST;
    DWORD state = WaitForSingleObject(lease_mutex, 0);
    if (state == WAIT_TIMEOUT) return LEASE_ACTIVE;
    if (state != WAIT_OBJECT_0 && state != WAIT_ABANDONED_0)
        return LEASE_LOST;
    ReleaseMutex(lease_mutex);
    if (lease_stop_event &&
        WaitForSingleObject(lease_stop_event, 0) == WAIT_OBJECT_0)
        return LEASE_STOPPED;
    return LEASE_LOST;
}

static int controller_active(void) {
    return lease_state() == LEASE_ACTIVE;
}

#define REDACTED_LIMIT (18u * 1024u * 1024u)

static int policy_ex(const char *kind, const char *protocol,
                     const unsigned char *body, size_t body_length,
                     ULONGLONG deadline, char **redacted_out, size_t *redacted_len_out) {
    if (redacted_out) *redacted_out = NULL;
    if (redacted_len_out) *redacted_len_out = 0;
    if (!controller_active() || body_length > BODY_LIMIT) return 0;
    DWORD id = (DWORD)InterlockedIncrement(&sequence);
    char request_id[64];
    snprintf(request_id, sizeof(request_id), "%lu-%lu", GetCurrentProcessId(), id);
    size_t capacity = body_length * 6 + 4096;
    if (capacity > FRAME_LIMIT) return 0;
    char *frame = HeapAlloc(GetProcessHeap(), 0, capacity);
    if (!frame) return 0;
    LARGE_INTEGER tick, frequency;
    QueryPerformanceCounter(&tick);
    QueryPerformanceFrequency(&frequency);
    const char *proto = protocol ? protocol
        : (!strcmp(kind, "tool.exec") ? "process" : body ? "http" : "control");
    int prefix = snprintf(frame, 2048,
        "{\"schema\":\"transpect.guard.request/1.0\",\"request_id\":\"%s\","
        "\"guard_session_id\":\"%s\",\"pid\":%lu,\"tid\":%lu,"
        "\"kind\":\"%s\",\"protocol\":\"%s\",\"destination\":null,"
        "\"completeness\":\"complete\",\"captured_qpc\":%lld,"
        "\"qpc_frequency\":%lld,\"payload_utf8\":",
        request_id, session_id, GetCurrentProcessId(), GetCurrentThreadId(),
        kind, proto, tick.QuadPart, frequency.QuadPart);
    if (prefix <= 0 || prefix >= 2048) {
        HeapFree(GetProcessHeap(), 0, frame); return 0;
    }
    size_t length = (size_t)prefix;
    length += quote(frame + length, body ? body : (const unsigned char *)"",
                    body_length);
    frame[length++] = '}';
    if (length > FRAME_LIMIT || GetTickCount64() >= deadline) {
        SecureZeroMemory(frame, capacity);
        HeapFree(GetProcessHeap(), 0, frame); return 0;
    }
    HANDLE pipe = INVALID_HANDLE_VALUE;
    do {
        pipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) break;
        ULONGLONG now = GetTickCount64();
        if (now >= deadline ||
            !WaitNamedPipeW(pipe_name, (DWORD)(deadline - now))) break;
    } while (GetTickCount64() < deadline);
    int allowed = 0;
    if (pipe != INVALID_HANDLE_VALUE) {
        uint32_t size = (uint32_t)length, reply_length = 0;
        char *reply = HeapAlloc(GetProcessHeap(), 0, REDACTED_LIMIT + 65536);
        if (reply &&
            io(pipe, &size, 4, 1, deadline) &&
            io(pipe, frame, size, 1, deadline) &&
            io(pipe, &reply_length, 4, 0, deadline) &&
            reply_length && reply_length <= REDACTED_LIMIT + 65536 &&
            io(pipe, reply, reply_length, 0, deadline)) {
            reply[reply_length] = 0;
            jsmn_parser parser; jsmntok_t tokens[128];
            jsmn_init(&parser);
            int count = jsmn_parse(&parser, reply, reply_length, tokens, 128);
            char schema[80], matched_id[64], decision[32], action[32];
            char reason[1024], version[128];
            allowed = GetTickCount64() < deadline &&
                controller_active() &&
                decision_shape(reply, reply_length, tokens, count) &&
                json_field(reply, tokens, count, "reason", reason,
                           sizeof(reason)) &&
                json_field(reply, tokens, count, "policy_version", version,
                           sizeof(version)) &&
                json_field(reply, tokens, count, "schema", schema,
                           sizeof(schema)) &&
                !strcmp(schema, "transpect.guard.decision/1.0") &&
                json_field(reply, tokens, count, "request_id", matched_id,
                           sizeof(matched_id)) && !strcmp(matched_id, request_id) &&
                json_field(reply, tokens, count, "decision", decision,
                           sizeof(decision)) &&
                json_field(reply, tokens, count, "action", action,
                           sizeof(action)) &&
                !strcmp(decision, "allow") && !strcmp(action, "none");
            if (allowed && count == 15) {
                char *redacted = HeapAlloc(GetProcessHeap(), 0, REDACTED_LIMIT);
                size_t decoded_length = 0;
                if (redacted_out && redacted &&
                    json_body_field(reply, tokens, count, "redacted_payload", redacted,
                                    REDACTED_LIMIT, &decoded_length) && decoded_length) {
                    *redacted_out = redacted;
                    if (redacted_len_out) *redacted_len_out = decoded_length;
                } else if (redacted) {
                    allowed = 0; /* never send the original on a bad payload */
                    HeapFree(GetProcessHeap(), 0, redacted);
                } else {
                    allowed = 0;
                }
            }
        }
        if (reply) { SecureZeroMemory(reply, REDACTED_LIMIT + 65536);
                     HeapFree(GetProcessHeap(), 0, reply); }
        CloseHandle(pipe);
    }
    SecureZeroMemory(frame, capacity);
    HeapFree(GetProcessHeap(), 0, frame);
    return allowed;
}

static int policy(const char *kind, const unsigned char *body, size_t body_length,
                  ULONGLONG deadline, char **redacted_out, size_t *redacted_len_out) {
    return policy_ex(kind, NULL, body, body_length, deadline, redacted_out, redacted_len_out);
}

static int header_key(const unsigned char *line, size_t length, const char *key) {
    size_t n = strlen(key);
    if (length <= n || line[n] != ':') return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char a = line[i], b = (unsigned char)key[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (a != b) return 0;
    }
    return 1;
}

static int header_value(const unsigned char *line, size_t length,
                        const char *expected) {
    size_t n = strlen(expected);
    while (length && (*line == ' ' || *line == '\t')) { ++line; --length; }
    if (length < n) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char a = line[i], b = (unsigned char)expected[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (a != b) return 0;
    }
    return length == n || line[n] == ';';
}

/* Inflate a gzip-wrapped body (the client compresses model requests by
 * default). miniz 3.x has no gzip wrapper support, so RFC 1952 is parsed
 * here and the inner raw deflate stream is inflated. Fail closed: anything
 * that is not a complete gzip stream is rejected rather than forwarded
 * uninspected. */
static int gzip_decompress(const unsigned char *src, size_t src_len,
                           unsigned char **out, size_t *out_len) {
    if (src_len < 18) return 0;
    size_t p = 0;
    if (src[p] != 0x1f || src[p + 1] != 0x8b || src[p + 2] != 8) return 0;
    unsigned int flg = src[3];
    if (flg & 0xe0) return 0; /* reserved flag bits set */
    p += 10; /* magic, CM, FLG, MTIME(4), XFL, OS */
    if (flg & 4) { /* FEXTRA */
        if (p + 2 > src_len) return 0;
        size_t xlen = src[p] | ((size_t)src[p + 1] << 8);
        p += 2 + xlen;
        if (p > src_len) return 0;
    }
    if (flg & 8) { /* FNAME */
        while (p < src_len && src[p]) ++p;
        if (++p > src_len) return 0;
    }
    if (flg & 16) { /* FCOMMENT */
        while (p < src_len && src[p]) ++p;
        if (++p > src_len) return 0;
    }
    if (flg & 2) { /* FHCRC */
        if (p + 2 > src_len) return 0;
        p += 2;
    }
    if (p + 8 > src_len) return 0; /* raw deflate + CRC32 + ISIZE */
    size_t deflate_len = src_len - p - 8;
    if (!deflate_len) return 0;
    mz_stream stream;
    memset(&stream, 0, sizeof(stream));
    if (mz_inflateInit2(&stream, -MZ_DEFAULT_WINDOW_BITS) != MZ_OK) return 0;
    size_t capacity = deflate_len * 16 + 65536;
    if (capacity > 96u * 1024u * 1024u) capacity = 96u * 1024u * 1024u;
    unsigned char *buffer = HeapAlloc(GetProcessHeap(), 0, capacity);
    if (!buffer) { mz_inflateEnd(&stream); return 0; }
    stream.next_in = src + p;
    stream.avail_in = (mz_uint32)deflate_len;
    stream.next_out = buffer;
    stream.avail_out = (mz_uint32)capacity;
    int status = mz_inflate(&stream, MZ_FINISH);
    int ok = (status == MZ_STREAM_END);
    size_t produced = stream.total_out;
    mz_inflateEnd(&stream);
    if (!ok || !produced) {
        SecureZeroMemory(buffer, capacity);
        HeapFree(GetProcessHeap(), 0, buffer);
        return 0;
    }
    *out = buffer;
    *out_len = produced;
    return 1;
}

/* gzip-compress a redacted payload so the wire keeps the client's declared
 * Content-Encoding. miniz 3.x has no gzip wrapper support, so RFC 1952 is
 * written here around a raw deflate stream. */
static int gzip_compress_exact(const unsigned char *src, size_t src_len,
                               size_t target_len, unsigned char **out) {
    if (!src_len || src_len > REDACTED_LIMIT) return 0;
    mz_stream stream;
    memset(&stream, 0, sizeof(stream));
    if (mz_deflateInit2(&stream, 6, MZ_DEFLATED, -MZ_DEFAULT_WINDOW_BITS,
                        8, MZ_DEFAULT_STRATEGY) != MZ_OK) return 0;
    size_t capacity = src_len + src_len / 2 + 128;
    unsigned char *buffer = HeapAlloc(GetProcessHeap(), 0, capacity);
    if (!buffer) { mz_deflateEnd(&stream); return 0; }
    stream.next_in = (const unsigned char *)src;
    stream.avail_in = (mz_uint32)src_len;
    stream.next_out = buffer;
    stream.avail_out = (mz_uint32)capacity;
    int status = mz_deflate(&stream, MZ_FINISH);
    size_t raw_len = stream.total_out;
    mz_deflateEnd(&stream);
    if (status != MZ_STREAM_END) {
        SecureZeroMemory(buffer, capacity);
        HeapFree(GetProcessHeap(), 0, buffer);
        return 0;
    }
    size_t total = 10 + raw_len + 8;
    if (total > target_len) {
        SecureZeroMemory(buffer, capacity);
        HeapFree(GetProcessHeap(), 0, buffer);
        return 0;
    }
    size_t padding = target_len - total;
    unsigned char *gz = HeapAlloc(GetProcessHeap(), 0, target_len);
    if (!gz) {
        SecureZeroMemory(buffer, capacity);
        HeapFree(GetProcessHeap(), 0, buffer);
        return 0;
    }
    gz[0] = 0x1f; gz[1] = 0x8b; gz[2] = 8;
    gz[3] = padding ? 8 : 0; /* FNAME safely pads to the exact wire length. */
    gz[4] = gz[5] = gz[6] = gz[7] = 0; gz[8] = 0; gz[9] = 3;
    if (padding) {
        memset(gz + 10, 'X', padding - 1);
        gz[10 + padding - 1] = 0;
    }
    memcpy(gz + 10 + padding, buffer, raw_len);
    SecureZeroMemory(buffer, capacity);
    HeapFree(GetProcessHeap(), 0, buffer);
    uint32_t crc = mz_crc32(0, src, src_len);
    gz[10 + padding + raw_len] = (unsigned char)(crc & 0xff);
    gz[11 + padding + raw_len] = (unsigned char)((crc >> 8) & 0xff);
    gz[12 + padding + raw_len] = (unsigned char)((crc >> 16) & 0xff);
    gz[13 + padding + raw_len] = (unsigned char)((crc >> 24) & 0xff);
    uint32_t isize = (uint32_t)src_len;
    gz[14 + padding + raw_len] = (unsigned char)(isize & 0xff);
    gz[15 + padding + raw_len] = (unsigned char)((isize >> 8) & 0xff);
    gz[16 + padding + raw_len] = (unsigned char)((isize >> 16) & 0xff);
    gz[17 + padding + raw_len] = (unsigned char)((isize >> 24) & 0xff);
    *out = gz;
    return 1;
}

/* Rebuild only when the entire wire stays exactly the same length. */
static int rebuild_redacted_wire(const unsigned char *wire, size_t wire_length,
                                 size_t body_start, int gzip,
                                 const unsigned char *redacted, size_t redacted_len,
                                 unsigned char **out, size_t *out_len) {
    if (body_start > wire_length) return 0;
    size_t original_body_len = wire_length - body_start;
    unsigned char *body = NULL;
    if (gzip) {
        if (!gzip_compress_exact(redacted, redacted_len,
                                 original_body_len, &body)) return 0;
    } else {
        if (redacted_len != original_body_len) return 0;
        body = HeapAlloc(GetProcessHeap(), 0, original_body_len);
        if (!body) return 0;
        memcpy(body, redacted, redacted_len);
    }
    unsigned char *new_wire = HeapAlloc(GetProcessHeap(), 0, wire_length);
    if (!new_wire) {
        SecureZeroMemory(body, original_body_len);
        HeapFree(GetProcessHeap(), 0, body);
        return 0;
    }
    memcpy(new_wire, wire, body_start);
    memcpy(new_wire + body_start, body, original_body_len);
    SecureZeroMemory(body, original_body_len);
    HeapFree(GetProcessHeap(), 0, body);
    *out = new_wire;
    *out_len = wire_length;
    return 1;
}

/* Model requests this gate inspects: any POST whose path ends with
 * /v1/messages or /v1/messages/count_tokens. Relay/session path prefixes
 * drift across builds (observed: /v1/messages, /anthropic/v1/messages,
 * /apps/anthropic/v1/messages), so suffix matching is the durable shape.
 * Everything else on the writer is outside the model hook's scope and passes
 * through unchanged. */
static int model_request_line(const unsigned char *data, size_t length) {
    if (length < 18 || memcmp(data, "POST ", 5)) return 0;
    size_t start = 5, end = 5;
    while (end < length && data[end] != ' ' && data[end] != '?') {
        if (data[end] == '\r' || data[end] == '\n') return 0;
        ++end;
    }
    size_t path_len = end - start;
    if (path_len < 12) return 0;
    const unsigned char *path = data + start;
    if (!memcmp(path + path_len - 12, "/v1/messages", 12)) return 1;
    if (path_len >= 25 &&
        !memcmp(path + path_len - 25, "/v1/messages/count_tokens", 25)) return 1;
    return 0;
}

static int parse_headers(const unsigned char *buffer, size_t length,
                         size_t *body_offset, size_t *body_length,
                         int *gzip_encoding) {
    if (length < 28 || length > BODY_LIMIT + HEADER_LIMIT ||
        !model_request_line(buffer, length)) return 0;
    size_t p = 5;
    while (p < length && buffer[p] != ' ') {
        if (buffer[p] == '\r' || buffer[p] == '\n') return 0;
        ++p;
    }
    if (p + 11 >= length || memcmp(buffer + p, " HTTP/1.1\r\n", 11)) return 0;
    p += 11;
    int seen_length = 0, seen_type = 0, seen_encoding = 0;
    while (p + 1 < length && p < HEADER_LIMIT) {
        if (buffer[p] == '\r' && buffer[p + 1] == '\n') {
            *body_offset = p + 2;
            return seen_length && seen_type && *body_offset <= length;
        }
        size_t start = p;
        while (p + 1 < length && p < HEADER_LIMIT &&
               !(buffer[p] == '\r' && buffer[p + 1] == '\n')) ++p;
        if (p + 1 >= length || p >= HEADER_LIMIT) return 0;
        size_t size = p - start;
        const unsigned char *line = buffer + start;
        if (header_key(line, size, "content-length")) {
            if (seen_length++) return 0;
            size_t q = strlen("content-length") + 1;
            while (q < size && (line[q] == ' ' || line[q] == '\t')) ++q;
            size_t number = 0, digits = 0;
            while (q < size && line[q] >= '0' && line[q] <= '9') {
                number = number * 10 + (line[q] - '0');
                if (number > BODY_LIMIT) return 0;
                ++q; ++digits;
            }
            while (q < size && (line[q] == ' ' || line[q] == '\t')) ++q;
            if (!digits || q != size || !number) return 0;
            *body_length = number;
        } else if (header_key(line, size, "content-type")) {
            if (seen_type++) return 0;
            size_t q = strlen("content-type") + 1;
            if (!header_value(line + q, size - q, "application/json")) return 0;
        } else if (header_key(line, size, "content-encoding")) {
            /* The client compresses request bodies by default. Only gzip is
             * understood; the decoded form is inspected while the wire keeps
             * the compressed bytes. Anything else fails closed. */
            if (seen_encoding++) return 0;
            size_t q = strlen("content-encoding") + 1;
            if (!header_value(line + q, size - q, "gzip")) return 0;
            if (gzip_encoding) *gzip_encoding = 1;
        } else if (header_key(line, size, "transfer-encoding")) {
            return 0; /* Fixed-length bodies only. */
        }
        p += 2;
    }
    return 0;
}

static unsigned char *capture_body(const unsigned char *first, size_t first_len,
                                   size_t body_offset, size_t body_len,
                                   const unsigned char *cursor,
                                   const unsigned char **original_body) {
    size_t prefix_len = first_len - body_offset;
    if (prefix_len > body_len) return NULL;
    unsigned char *body = HeapAlloc(GetProcessHeap(), 0, body_len);
    if (!body) return NULL;
    if (prefix_len == body_len) {
        memcpy(body, first + body_offset, body_len);
        *original_body = NULL;
        return body;
    }
    unsigned char probe[CURSOR_PROBE];
    if (!read_bytes(cursor, probe, sizeof(probe))) goto invalid;
    /* Repeated prompt padding can make the bytes at R9 appear hundreds of
     * times in the first chunk. Disambiguate using the JSON body's beginning,
     * rather than requiring this interior probe itself to be unique. */
    size_t matches = 0;
    const unsigned char *start = NULL;
    size_t compare_length = prefix_len < 128 ? prefix_len : 128;
    unsigned char beginning[128];
    for (size_t p = body_offset; p + sizeof(probe) <= first_len; ++p) {
        if (!memcmp(first + p, probe, sizeof(probe))) {
            size_t displacement = p - body_offset;
            if ((uintptr_t)cursor < displacement) continue;
            const unsigned char *candidate = cursor - displacement;
            if (!read_bytes(candidate, beginning, compare_length) ||
                memcmp(beginning, first + body_offset, compare_length)) continue;
            start = candidate;
            if (++matches > 1) goto invalid;
        }
    }
    SecureZeroMemory(beginning, sizeof(beginning));
    SecureZeroMemory(probe, sizeof(probe));
    if (matches != 1) goto invalid;
    if (!read_bytes(start, body, body_len) ||
        memcmp(body, first + body_offset, prefix_len)) goto invalid;
    *original_body = start;
    return body;
invalid:
    SecureZeroMemory(probe, sizeof(probe));
    SecureZeroMemory(beginning, sizeof(beginning));
    SecureZeroMemory(body, body_len);
    HeapFree(GetProcessHeap(), 0, body);
    return NULL;
}

static char *utf8_of(LPCWSTR value, int *length) {
    *length = 0;
    if (!value) return NULL;
    int required = WideCharToMultiByte(CP_UTF8, 0, value, -1, NULL, 0, NULL, NULL);
    if (required <= 0) return NULL;
    char *result = HeapAlloc(GetProcessHeap(), 0, (size_t)required);
    if (!result) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, value, -1, result, required,
                            NULL, NULL) != required) {
        HeapFree(GetProcessHeap(), 0, result);
        return NULL;
    }
    *length = required - 1;
    return result;
}

/* Command inspection supplements the VM's actual network boundary. It does
 * not claim to see the payload a launched program will send later. */
static int tool_exec_policy(LPCWSTR application, LPCWSTR command,
                            LPCWSTR directory) {
    int app_length, cmd_length, dir_length;
    char *app = utf8_of(application, &app_length);
    char *cmd = utf8_of(command, &cmd_length);
    char *dir = utf8_of(directory, &dir_length);
    int allowed = 0;
    size_t capacity = ((size_t)app_length + cmd_length + dir_length) * 6 + 128;
    char *payload = HeapAlloc(GetProcessHeap(), 0, capacity);
    if (payload && (!application || app) && (!command || cmd) &&
        (!directory || dir)) {
        static const char a[] = "{\"application\":";
        static const char c[] = ",\"command_line\":";
        static const char d[] = ",\"cwd\":";
        size_t n = 0;
        memcpy(payload + n, a, sizeof(a) - 1); n += sizeof(a) - 1;
        n += quote(payload + n, (const unsigned char *)(app ? app : ""),
                   (size_t)app_length);
        memcpy(payload + n, c, sizeof(c) - 1); n += sizeof(c) - 1;
        n += quote(payload + n, (const unsigned char *)(cmd ? cmd : ""),
                   (size_t)cmd_length);
        memcpy(payload + n, d, sizeof(d) - 1); n += sizeof(d) - 1;
        n += quote(payload + n, (const unsigned char *)(dir ? dir : ""),
                   (size_t)dir_length);
        payload[n++] = '}'; payload[n] = 0;
        allowed = policy("tool.exec", (const unsigned char *)payload, n,
                         GetTickCount64() + upload_reply_wait_ms(payload, n, DECISION_MS), NULL, NULL);
    }
    if (payload) { SecureZeroMemory(payload, capacity); HeapFree(GetProcessHeap(), 0, payload); }
    if (app) { SecureZeroMemory(app, (size_t)app_length); HeapFree(GetProcessHeap(), 0, app); }
    if (cmd) { SecureZeroMemory(cmd, (size_t)cmd_length); HeapFree(GetProcessHeap(), 0, cmd); }
    if (dir) { SecureZeroMemory(dir, (size_t)dir_length); HeapFree(GetProcessHeap(), 0, dir); }
    return allowed;
}

static BOOL WINAPI create_process_gate(LPCWSTR application, LPWSTR command,
                                       LPSECURITY_ATTRIBUTES process_attributes,
                                       LPSECURITY_ATTRIBUTES thread_attributes,
                                       BOOL inherit, DWORD flags, LPVOID environment,
                                       LPCWSTR directory, LPSTARTUPINFOW startup,
                                       LPPROCESS_INFORMATION information) {
    if (inside_exec_gate) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    int lease = lease_state();
    if (lease == LEASE_STOPPED)
        return original_create_process(application, command, process_attributes,
                                       thread_attributes, inherit, flags, environment,
                                       directory, startup, information);
    int allowed = 0;
    if (lease == LEASE_ACTIVE) {
        inside_exec_gate = 1;
        allowed = tool_exec_policy(application, command, directory);
        inside_exec_gate = 0;
    }
    if (allowed)
        return original_create_process(application, command, process_attributes,
                                       thread_attributes, inherit, flags, environment,
                                       directory, startup, information);
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
}

/* Policy denial of a model request. The default is session-preserving soft
 * denial: nothing reaches the writer and a synthetic write failure tells the
 * Bun caller the request failed immediately (ECONNRESET surfaces in seconds,
 * no wait for the provider watchdog), so the terminal stays alive.
 * TTRACE_DENY_MODE overrides the action:
 *   returnfail  - default; return (uintptr_t)-1 (immediate local write failure)
 *   return0     - claim zero bytes were written
 *   returnlen   - claim the full length was written (client waits for a
 *                 response that never comes; provider watchdog then errors)
 *   kill        - TerminateProcess(76) (legacy fail-stop) */
enum { DENY_KILL, DENY_RETURN0, DENY_RETURNFAIL, DENY_RETURNLEN };

static int deny_mode(void) {
    char mode[32] = {0};
    DWORD got = GetEnvironmentVariableA("TTRACE_DENY_MODE", mode, sizeof(mode));
    if (got == 0 || got >= sizeof(mode)) return DENY_RETURNFAIL;
    if (!strcmp(mode, "kill")) return DENY_KILL;
    if (!strcmp(mode, "return0")) return DENY_RETURN0;
    if (!strcmp(mode, "returnfail")) return DENY_RETURNFAIL;
    if (!strcmp(mode, "returnlen")) return DENY_RETURNLEN;
    /* The pinned read RVA is poll_cb(uv_poll_t *, int status, int events).
     * Its third argument is an event bitmask, not a response buffer. Keep
     * synthetic 403 disabled until a plaintext delivery ABI is proven. */
    if (!strcmp(mode, "synthesize")) return DENY_RETURNFAIL;
    return DENY_RETURNFAIL;
}

/* 合成 403 响应模板：完整 HTTP 响应 + Anthropic SSE error 事件。
 * 文案来自 TTRACE_DENY_MESSAGE（默认英文，规则名之外的正文由部署方提供）。 */
static void prepare_synthetic(void) {
    char message[256] = "DLP blocked: sensitive content matched; the request was not sent.";
    DWORD got = GetEnvironmentVariableA("TTRACE_DENY_MESSAGE", message, sizeof(message));
    if (got == 0 || got >= sizeof(message))
        strcpy(message, "DLP blocked: sensitive content matched; the request was not sent.");
    char escaped[512];
    size_t n = 0;
    for (size_t i = 0; message[i] && n + 2 < sizeof(escaped); ++i) {
        if (message[i] == '"' || message[i] == '\\') escaped[n++] = '\\';
        escaped[n++] = message[i];
    }
    escaped[n] = 0;
    int written = snprintf((char *)synthetic_response, sizeof(synthetic_response),
        "HTTP/1.1 403 Forbidden\r\n"
        "content-type: text/event-stream\r\n"
        "cache-control: no-cache, no-transform\r\n"
        "\r\n"
        "event: error\r\n"
        "data: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"%s\"}}\r\n"
        "\r\n", escaped);
    synthetic_length = (written > 0 && (size_t)written < sizeof(synthetic_response))
        ? (size_t)written : 0;
}

/* Inactive historical hypothesis. The actual poll_cb ABI differs. Do not
 * install this hook without a newly proven plaintext delivery ABI. */
typedef uintptr_t (*ReadCbFn)(void *, int32_t, void *);
static ReadCbFn original_readcb;

static uintptr_t read_cb_gate(void *stream, int32_t nread, void *buf) {
    if (nread <= 0 && InterlockedCompareExchange(&synthetic_pending, 0, 1) == 1) {
        record_diag_sizes("read_synth_hit", synthetic_length, 0, 0);
        /* 读驱动（0x3654cd0）同款结构关系：
         * inner = *stream；while ([inner+0x1a] & 0x40) inner = [inner+0x38]；
         * consumer = [inner+0x18]，调用 (inner, &uv_buf_t, len)。
         * read_cb 也服务 TTY 等非 socket 流：消费者必须落在主模块映像内，
         * 否则放弃本次注入（置回标志），绝不放行原文。 */
        unsigned char *image = (unsigned char *)GetModuleHandleW(NULL);
        void *inner = stream ? *(void **)stream : NULL;
        int guard = 0;
        while (inner && (*(unsigned char *)((unsigned char *)inner + 0x1a) & 0x40)
               && guard++ < 16)
            inner = *(void **)((unsigned char *)inner + 0x38);
        void (*consumer)(void *, void *, uint32_t) = NULL;
        if (inner)
            consumer = *(void (**)(void *, void *, uint32_t))((unsigned char *)inner + 0x18);
        MEMORY_BASIC_INFORMATION info = {0};
        if (consumer && VirtualQuery(consumer, &info, sizeof(info)) == sizeof(info)
            && info.State == MEM_COMMIT
            && (unsigned char *)consumer >= image
            && (unsigned char *)consumer < image + 0x6000000) {
            struct { void *base; size_t len; } synth_buf =
                { synthetic_response, synthetic_length };
            consumer(inner, &synth_buf, (uint32_t)synthetic_length);
            record_diag_sizes("read_synth_done", synthetic_length, 0, 0);
            return 0;
        }
        record_diag_sizes("read_synth_noc", (size_t)consumer, (size_t)inner,
                          (size_t)stream);
        /* 消费链不可解析：置回标志，留待下一次机会；绝不放行原文。 */
        InterlockedExchange(&synthetic_pending, 1);
    }
    return original_readcb(stream, nread, buf);
}

/* Complete-buffer decision: run the local DLP on the assembled body, then
 * flush the (possibly redacted) wire once, or apply the soft-deny ABI.
 * Consumes and clears `pending`; returns the synthetic writer result for the
 * chunk that completed the request. */
static uintptr_t buffered_decide(void *context, const unsigned char *cursor,
                                 size_t chunk_length) {
    ULONGLONG deadline = GetTickCount64() + DECISION_MS;
    unsigned char *decoded = NULL;
    size_t decoded_length = 0;
    size_t body_start = pending.wire_length - pending.length;
    if (pending.gzip_encoding &&
        !gzip_decompress(pending.wire + body_start, pending.length,
                         &decoded, &decoded_length))
        fail_stop_len("gzip_decode", pending.length, 1);
    const unsigned char *policy_body = decoded ? decoded : pending.wire + body_start;
    size_t policy_length = decoded ? decoded_length : pending.length;
    char *redacted = NULL;
    size_t redacted_len = 0;
    int allowed = policy("model.request", policy_body, policy_length, deadline,
                         &redacted, &redacted_len);
    if (decoded) {
        SecureZeroMemory(decoded, decoded_length);
        HeapFree(GetProcessHeap(), 0, decoded);
    }
    unsigned char *wire = pending.wire;
    size_t wire_length = pending.wire_length;
    int wire_gzip = pending.gzip_encoding;
    memset(&pending, 0, sizeof(pending));
    if (allowed || lease_state() == LEASE_STOPPED) {
        unsigned char *send = wire;
        size_t send_len = wire_length;
        if (allowed && redacted && redacted_len) {
            record_diag_sizes("redact_lens", policy_length, redacted_len, wire_gzip);
            if (!wire_gzip && redacted_len == policy_length) {
                /* 长度保持型红action：原地替换正文，线材字节数不变，
                 * 客户端 TLS 写计数不会失配。 */
                memcpy(wire + body_start, redacted, redacted_len);
                record_diag_sizes("redact_inplace", wire_length, wire_length,
                                  body_start);
            } else {
                if (redacted_len != policy_length ||
                    !rebuild_redacted_wire(wire, wire_length, body_start, wire_gzip,
                                           (const unsigned char *)redacted,
                                           redacted_len, &send, &send_len))
                    goto redaction_denied;
                /* 长度对照诊断（不记录正文字节），供真实链路排障。 */
                record_diag_sizes("redact_sizes", wire_length, send_len, body_start);
                SecureZeroMemory(wire, wire_length);
                HeapFree(GetProcessHeap(), 0, wire);
            }
        }
        original_request(context, send, send_len, cursor);
        SecureZeroMemory(send, send_len);
        HeapFree(GetProcessHeap(), 0, send);
        if (redacted) {
            SecureZeroMemory(redacted, redacted_len);
            HeapFree(GetProcessHeap(), 0, redacted);
        }
        return (uintptr_t)chunk_length;
    }
redaction_denied:
    if (redacted) {
        SecureZeroMemory(redacted, redacted_len);
        HeapFree(GetProcessHeap(), 0, redacted);
    }
    SecureZeroMemory(wire, wire_length);
    HeapFree(GetProcessHeap(), 0, wire);
    int mode = deny_mode();
    if (mode != DENY_KILL) {
        denying = 1;
        deny_return = mode;
        return mode == DENY_RETURN0 ? 0
             : mode == DENY_RETURNFAIL ? (uintptr_t)-1
             : (uintptr_t)chunk_length;
    }
    fail_stop_len("policy_denied", policy_length, 1);
}

static int request_prefix_ok(const unsigned char *data, size_t length) {
    return (length >= 5 && (!memcmp(data, "POST ", 5) ||
                            !memcmp(data, "HEAD ", 5) ||
                            !memcmp(data, "GET /", 5)))
        || (length >= 4 && !memcmp(data, "PUT ", 4))
        || (length >= 6 && !memcmp(data, "PATCH ", 6))
        || (length >= 7 && !memcmp(data, "DELETE ", 7))
        || (length >= 8 && !memcmp(data, "OPTIONS ", 8));
}

static uintptr_t request_gate(void *context, const unsigned char *data,
                              size_t length, const unsigned char *cursor) {
    int lease = lease_state();
    if (lease == LEASE_STOPPED && !pending.body && !pending.buffering)
        return original_request(context, data, length, cursor);
    if (lease == LEASE_LOST)
        fail_stop_len("lease_lost", length, request_prefix_ok(data, length));
    if (denying) {
        /* Continuation chunks of a soft-denied request carry no request line.
         * A fresh request on this thread restarts normal gating. */
        if (request_prefix_ok(data, length)) {
            denying = 0;
        } else {
            return deny_return == DENY_RETURN0 ? 0
                 : deny_return == DENY_RETURNFAIL ? (uintptr_t)-1
                 : (uintptr_t)length;
        }
    }
    if (!length || length > BODY_LIMIT + HEADER_LIMIT)
        fail_stop_len("bad_length", length, request_prefix_ok(data, length));
    if (pending.buffering) {
        /* Allow non-POST background probes (GET/HEAD) to pass through without
         * disturbing an in-flight buffered model POST; interleaved POSTs still
         * fail closed. */
        if (request_prefix_ok(data, length)) {
            if (length >= 5 && !memcmp(data, "POST ", 5))
                fail_stop_len("buffering_new_request", length, 1);
            record_diag("pass_through_mid_buffer", data, length);
            return original_request(context, data, length, cursor);
        }
        size_t remaining = pending.length - pending.sent;
        if (!length || length > remaining)
            fail_stop_len("buffering_overflow", length, 0);
        unsigned char *actual = HeapAlloc(GetProcessHeap(), 0, length);
        if (!actual || !read_bytes(data, actual, length)) {
            if (actual) {
                SecureZeroMemory(actual, length);
                HeapFree(GetProcessHeap(), 0, actual);
            }
            fail_stop_len("buffering_read", length, 0);
        }
        if (pending.wire_length + length > pending.wire_capacity) {
            SecureZeroMemory(actual, length);
            HeapFree(GetProcessHeap(), 0, actual);
            fail_stop_len("buffering_capacity", length, 0);
        }
        memcpy(pending.wire + pending.wire_length, actual, length);
        pending.wire_length += length;
        pending.sent += length;
        SecureZeroMemory(actual, length);
        HeapFree(GetProcessHeap(), 0, actual);
        if (pending.sent < pending.length)
            return (uintptr_t)length;  /* keep buffering; nothing forwarded yet */
        return buffered_decide(context, cursor, length);
    }
    if (pending.body) {
        if (length > pending.length - pending.sent ||
            data != pending.original_body + pending.sent)
            fail_stop_len("continuation_bounds", length, 0);
        unsigned char *actual = HeapAlloc(GetProcessHeap(), 0, length);
        if (!actual || !read_bytes(data, actual, length) ||
            memcmp(actual, pending.body + pending.sent, length)) {
            if (actual) {
                SecureZeroMemory(actual, length);
                HeapFree(GetProcessHeap(), 0, actual);
            }
            fail_stop_len("continuation_bytes", length, 0);
        }
        SecureZeroMemory(actual, length);
        HeapFree(GetProcessHeap(), 0, actual);
        const unsigned char *approved = pending.body + pending.sent;
        pending.sent += length;
        uintptr_t result = original_request(context, approved, length, cursor);
        if (pending.sent == pending.length) {
            SecureZeroMemory(pending.first_chunk, pending.first_length);
            HeapFree(GetProcessHeap(), 0, pending.first_chunk);
            SecureZeroMemory(pending.body, pending.length);
            HeapFree(GetProcessHeap(), 0, pending.body);
            memset(&pending, 0, sizeof(pending));
        }
        return result;
    }
    unsigned char *first = HeapAlloc(GetProcessHeap(), 0, length);
    if (!first || !read_bytes(data, first, length))
        fail_stop_len("first_read", length, request_prefix_ok(data, length));
    if (!model_request_line(first, length)) {
        /* The pinned writer also carries provider-specific POST paths. Until
         * their body shape has an accepted parser, forwarding one would be a
         * silent model-data bypass. Unknown POSTs fail closed. */
        if (length >= 5 && !memcmp(first, "POST ", 5))
            fail_stop_len("unsupported_post_route", length, 1);
        /* Feature-flag fetches, token refresh and other non-model traffic
         * are outside this hook's scope; forward them unchanged. A record
         * classifies unexpected first-chunk shapes for the TUI path. */
        record_diag("pass_through", first, length);
        SecureZeroMemory(first, length);
        HeapFree(GetProcessHeap(), 0, first);
        return original_request(context, data, length, cursor);
    }
    size_t offset = 0, body_length = 0;
    int gzip_encoding = 0;
    if (!parse_headers(first, length, &offset, &body_length, &gzip_encoding))
        fail_stop_len("parse_headers", length, request_prefix_ok(first, length));
    /* Every model request is buffered: the body accumulates across writer
     * calls and is forwarded only after the local decision, so both the
     * print-mode and interactive writer ABIs share one validated path and
     * redaction can replace the body before anything leaves. */
    if (!body_length || length - offset > body_length)
        fail_stop_len("capture_body", body_length, 1);
    size_t wire_capacity = length + body_length + 4096;
    unsigned char *wire = HeapAlloc(GetProcessHeap(), 0, wire_capacity);
    if (!wire) fail_stop_len("capture_body_alloc", body_length, 1);
    memcpy(wire, first, length);
    pending.buffering = 1;
    pending.gzip_encoding = gzip_encoding;
    pending.length = body_length;
    pending.sent = length - offset;
    pending.wire = wire;
    pending.wire_length = length;
    pending.wire_capacity = wire_capacity;
    SecureZeroMemory(first, length);
    HeapFree(GetProcessHeap(), 0, first);
    if (pending.sent < pending.length)
        return (uintptr_t)length;  /* wait for the remaining body chunks */
    return buffered_decide(context, cursor, length);
}

#if TTRACE_BORINGSSL_DUAL_LAYER

/* ==========================================================================
 * Dual-Layer BoringSSL (SSL_write + tls_seal_record + SSL_free) + WinSock
 * (send / WSASend / sendto / WSASendTo / closesocket) Full-Egress Gate
 * ========================================================================== */

typedef int (*SslWriteFn)(void *ssl, const void *buf, int num);
typedef void (*ErrPutErrorFn)(int lib, int func, int reason, const char *file, int line);
typedef uint8_t (*TlsSealRecordFn)(void *ssl, unsigned char *out, size_t *out_len,
                                   size_t max_out, uint8_t type,
                                   const unsigned char *in, size_t in_len);
typedef void (*SslFreeFn)(void *ssl);

typedef int (WSAAPI *SendFn)(SOCKET s, const char *buf, int len, int flags);
typedef int (WSAAPI *WsaSendFn)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                                LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
                                LPWSAOVERLAPPED lpOverlapped,
                                LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef int (WSAAPI *SendToFn)(SOCKET s, const char *buf, int len, int flags,
                               const struct sockaddr *to, int tolen);
typedef int (WSAAPI *WsaSendToFn)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                                  LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
                                  const struct sockaddr *lpTo, int iTolen,
                                  LPWSAOVERLAPPED lpOverlapped,
                                  LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef int (WSAAPI *CloseSocketFn)(SOCKET s);
typedef int (WSAAPI *ShutdownFn)(SOCKET s, int how);
typedef void (WSAAPI *WsaSetLastErrorFn)(int iError);
typedef int (WSAAPI *WsaGetLastErrorFn)(void);

static SslWriteFn original_ssl_write;
static ErrPutErrorFn boringssl_err_put_error;
static TlsSealRecordFn original_tls_seal_record;
static SslFreeFn original_ssl_free;

static SendFn original_send;
static WsaSendFn original_wsasend;
static SendToFn original_sendto;
static WsaSendToFn original_wsasendto;
static CloseSocketFn original_closesocket;
static ShutdownFn ws2_shutdown;
static WsaSetLastErrorFn ws2_set_last_error;
static WsaGetLastErrorFn ws2_get_last_error;

/* ---- Cryptographic bridge: tls_seal_record -> ws2_32!send / WSASend ---- */

#define SEAL_SLOTS 4096u
#define SEAL_FIFO_CAP 2048u

typedef struct {
    uint64_t hash;
    uint32_t len;
    uint32_t count;
} SealEntry;

typedef struct {
    uint64_t hash;
    uint32_t len;
} SealKey;

static SRWLOCK seal_lock = SRWLOCK_INIT;
static SealEntry seal_table[SEAL_SLOTS];
static SealKey seal_fifo[SEAL_FIFO_CAP];
static uint32_t seal_fifo_head;
static uint32_t seal_fifo_count;

static uint64_t fnv1a_64(const unsigned char *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

static void seal_dec_locked(uint64_t hash, uint32_t len) {
    uint32_t mask = SEAL_SLOTS - 1u;
    uint32_t idx = (uint32_t)(hash ^ ((uint64_t)len * 2654435761ULL)) & mask;
    for (uint32_t step = 0; step < SEAL_SLOTS; ++step) {
        SealEntry *e = &seal_table[(idx + step) & mask];
        if (!e->hash) return;
        if (e->hash == hash && e->len == len) {
            if (e->count > 0) e->count--;
            return;
        }
    }
}

static void seal_inc_locked(uint64_t hash, uint32_t len) {
    uint32_t mask = SEAL_SLOTS - 1u;
    uint32_t idx = (uint32_t)(hash ^ ((uint64_t)len * 2654435761ULL)) & mask;
    SealEntry *reuse = NULL;
    for (uint32_t step = 0; step < SEAL_SLOTS; ++step) {
        SealEntry *e = &seal_table[(idx + step) & mask];
        if (!e->hash) {
            SealEntry *dst = reuse ? reuse : e;
            dst->hash = hash;
            dst->len = len;
            dst->count = 1;
            return;
        }
        if (e->hash == hash && e->len == len) {
            e->count++;
            return;
        }
        if (e->count == 0 && !reuse) reuse = e;
    }
    if (reuse) {
        reuse->hash = hash;
        reuse->len = len;
        reuse->count = 1;
    }
}

static uint32_t seal_lookup_locked(uint64_t hash, uint32_t len) {
    uint32_t mask = SEAL_SLOTS - 1u;
    uint32_t idx = (uint32_t)(hash ^ ((uint64_t)len * 2654435761ULL)) & mask;
    for (uint32_t step = 0; step < SEAL_SLOTS; ++step) {
        SealEntry *e = &seal_table[(idx + step) & mask];
        if (!e->hash) return 0;
        if (e->hash == hash && e->len == len) return e->count;
    }
    return 0;
}

static void seal_register(const unsigned char *rec, size_t len) {
    if (!rec || len < 5 || len > 65541u) return;
    uint64_t h = fnv1a_64(rec, len);
    uint32_t rlen = (uint32_t)len;
    AcquireSRWLockExclusive(&seal_lock);
    if (seal_fifo_count == SEAL_FIFO_CAP) {
        SealKey old = seal_fifo[seal_fifo_head];
        seal_dec_locked(old.hash, old.len);
        seal_fifo[seal_fifo_head].hash = h;
        seal_fifo[seal_fifo_head].len = rlen;
        seal_fifo_head = (seal_fifo_head + 1u) & (SEAL_FIFO_CAP - 1u);
    } else {
        uint32_t pos = (seal_fifo_head + seal_fifo_count) & (SEAL_FIFO_CAP - 1u);
        seal_fifo[pos].hash = h;
        seal_fifo[pos].len = rlen;
        seal_fifo_count++;
    }
    seal_inc_locked(h, rlen);
    ReleaseSRWLockExclusive(&seal_lock);
}

static int seal_verify_and_consume(const SealKey *keys, size_t n) {
    if (!n) return 1;
    AcquireSRWLockExclusive(&seal_lock);
    for (size_t i = 0; i < n; ++i) {
        uint32_t needed = 1;
        for (size_t j = 0; j < i; ++j) {
            if (keys[j].hash == keys[i].hash && keys[j].len == keys[i].len)
                needed++;
        }
        if (seal_lookup_locked(keys[i].hash, keys[i].len) < needed) {
            ReleaseSRWLockExclusive(&seal_lock);
            return 0;
        }
    }
    for (size_t i = 0; i < n; ++i)
        seal_dec_locked(keys[i].hash, keys[i].len);
    ReleaseSRWLockExclusive(&seal_lock);
    return 1;
}

static uint8_t tls_seal_record_gate(void *ssl, unsigned char *out, size_t *out_len,
                                    size_t max_out, uint8_t type,
                                    const unsigned char *in, size_t in_len) {
    uint8_t ok = original_tls_seal_record(ssl, out, out_len, max_out, type, in, in_len);
    if ((ok & 1u) && out && out_len && *out_len >= 5 && *out_len <= max_out) {
        seal_register(out, *out_len);
    }
    return ok;
}

/* ---- Per-SOCKET TLS tracking table ---- */

#define SOCK_SLOTS 512u

typedef struct {
    SOCKET sock;
    int in_use;
    int is_tls;
    size_t tls_verified_rem;
    ULONGLONG last_tick;
} SockMeta;

static SRWLOCK sock_lock = SRWLOCK_INIT;
static SockMeta sock_table[SOCK_SLOTS];

static SockMeta *sock_find_locked(SOCKET s, int create) {
    SockMeta *empty = NULL;
    SockMeta *oldest = NULL;
    for (size_t i = 0; i < SOCK_SLOTS; ++i) {
        SockMeta *m = &sock_table[i];
        if (m->in_use && m->sock == s) {
            m->last_tick = GetTickCount64();
            return m;
        }
        if (!m->in_use && !empty) empty = m;
        if (m->in_use && (!oldest || m->last_tick < oldest->last_tick)) oldest = m;
    }
    if (!create) return NULL;
    SockMeta *dst = empty ? empty : oldest;
    memset(dst, 0, sizeof(*dst));
    dst->sock = s;
    dst->in_use = 1;
    dst->last_tick = GetTickCount64();
    return dst;
}

static void sock_remove(SOCKET s) {
    AcquireSRWLockExclusive(&sock_lock);
    SockMeta *m = sock_find_locked(s, 0);
    if (m) memset(m, 0, sizeof(*m));
    ReleaseSRWLockExclusive(&sock_lock);
}

static int ws2_try_consume_tls(SOCKET s, const unsigned char *buf, size_t len,
                               size_t *out_skip, int *out_was_tls) {
    *out_skip = 0;
    *out_was_tls = 0;
    if (!len) return 1;
    size_t rem = 0;
    AcquireSRWLockShared(&sock_lock);
    SockMeta *m = sock_find_locked(s, 0);
    if (m) {
        rem = m->tls_verified_rem;
        *out_was_tls = m->is_tls;
    }
    ReleaseSRWLockShared(&sock_lock);

    size_t skip = len < rem ? len : rem;
    *out_skip = skip;
    if (skip == len) return 1;

    /* Parse all complete TLS records in buf[skip..len) and verify against tls_seal_record */
    SealKey stack_keys[64];
    SealKey *keys = stack_keys;
    size_t key_cap = 64;
    size_t nkeys = 0;
    size_t off = skip;
    int parse_ok = 1;
    while (off < len) {
        if (off + 5 > len) { parse_ok = 0; break; }
        unsigned char rtype = buf[off];
        unsigned char maj = buf[off + 1];
        if (rtype < 0x14 || rtype > 0x17 || maj != 0x03) { parse_ok = 0; break; }
        size_t rlen = ((size_t)buf[off + 3] << 8) | (size_t)buf[off + 4];
        size_t total = 5 + rlen;
        if (off + total > len) { parse_ok = 0; break; }
        if (nkeys == key_cap) {
            size_t new_cap = key_cap * 2;
            SealKey *grown = HeapAlloc(GetProcessHeap(), 0, new_cap * sizeof(SealKey));
            if (!grown) { parse_ok = 0; break; }
            memcpy(grown, keys, nkeys * sizeof(SealKey));
            if (keys != stack_keys) HeapFree(GetProcessHeap(), 0, keys);
            keys = grown;
            key_cap = new_cap;
        }
        keys[nkeys].hash = fnv1a_64(buf + off, total);
        keys[nkeys].len = (uint32_t)total;
        nkeys++;
        off += total;
    }
    int matched = parse_ok && (nkeys > 0) && seal_verify_and_consume(keys, nkeys);
    if (keys != stack_keys) HeapFree(GetProcessHeap(), 0, keys);
    return matched;
}

static void ws2_update_tls_after_send(SOCKET s, size_t skip, size_t len, size_t actually_sent) {
    AcquireSRWLockExclusive(&sock_lock);
    SockMeta *m = sock_find_locked(s, 1);
    if (m) {
        m->is_tls = 1;
        size_t prev_unconsumed = m->tls_verified_rem > skip ? (m->tls_verified_rem - skip) : 0;
        size_t total_avail = prev_unconsumed + len;
        m->tls_verified_rem = actually_sent < total_avail ? (total_avail - actually_sent) : 0;
    }
    ReleaseSRWLockExclusive(&sock_lock);
}

/* ---- Unified per-connection stream table (keyed by SSL* or SOCKET) ---- */

#define CONN_SLOTS 256u
enum { CONN_KIND_SSL = 1, CONN_KIND_SOCK = 2 };
enum { CONN_IDLE = 0, CONN_HTTP_HDR = 1, CONN_HTTP_BODY = 2, CONN_HTTP_CHUNKED = 3,
       CONN_WEBSOCKET = 4, CONN_DENYING = 5 };

typedef struct {
    SRWLOCK lock;
    volatile LONG refcount;
    int in_use;
    int kind;
    uintptr_t handle;
    int state;
    int is_model;
    int is_gzip;
    int unknown_encoding;
    int is_chunked;
    int is_ws_upgrade;
    int deny_return_mode;
    unsigned char *wire;
    size_t wire_len;
    size_t wire_cap;
    size_t body_start;
    size_t content_length;
    size_t target_off;
    size_t target_len;
    size_t host_off;
    size_t host_len;
    ULONGLONG last_tick;
} ConnSlot;

static SRWLOCK conn_table_lock = SRWLOCK_INIT;
static ConnSlot conn_table[CONN_SLOTS];

static void conn_reset_buffer(ConnSlot *c) {
    if (c->wire) {
        SecureZeroMemory(c->wire, c->wire_cap);
        HeapFree(GetProcessHeap(), 0, c->wire);
        c->wire = NULL;
    }
    c->wire_len = 0;
    c->wire_cap = 0;
    c->body_start = 0;
    c->content_length = 0;
    c->is_model = 0;
    c->is_gzip = 0;
    c->unknown_encoding = 0;
    c->is_chunked = 0;
    c->is_ws_upgrade = 0;
    c->target_off = c->target_len = 0;
    c->host_off = c->host_len = 0;
}

static ConnSlot *conn_acquire(int kind, uintptr_t handle, int create) {
    AcquireSRWLockExclusive(&conn_table_lock);
    ConnSlot *empty = NULL;
    ConnSlot *oldest = NULL;
    for (size_t i = 0; i < CONN_SLOTS; ++i) {
        ConnSlot *c = &conn_table[i];
        if (c->in_use && c->kind == kind && c->handle == handle) {
            c->last_tick = GetTickCount64();
            InterlockedIncrement(&c->refcount);
            ReleaseSRWLockExclusive(&conn_table_lock);
            AcquireSRWLockExclusive(&c->lock);
            return c;
        }
        if (!c->in_use && c->refcount == 0 && !empty) empty = c;
        if (c->in_use && c->refcount == 0 && (!oldest || c->last_tick < oldest->last_tick))
            oldest = c;
    }
    if (!create) {
        ReleaseSRWLockExclusive(&conn_table_lock);
        return NULL;
    }
    ConnSlot *dst = empty ? empty : oldest;
    if (!dst) {
        ReleaseSRWLockExclusive(&conn_table_lock);
        return NULL;
    }
    dst->in_use = 1;
    dst->kind = kind;
    dst->handle = handle;
    dst->last_tick = GetTickCount64();
    InterlockedIncrement(&dst->refcount);
    ReleaseSRWLockExclusive(&conn_table_lock);
    AcquireSRWLockExclusive(&dst->lock);
    conn_reset_buffer(dst);
    dst->state = CONN_IDLE;
    dst->deny_return_mode = DENY_RETURNFAIL;
    return dst;
}

static void conn_release(ConnSlot *c) {
    if (!c) return;
    ReleaseSRWLockExclusive(&c->lock);
    InterlockedDecrement(&c->refcount);
}

static void conn_destroy(int kind, uintptr_t handle) {
    AcquireSRWLockExclusive(&conn_table_lock);
    ConnSlot *found = NULL;
    for (size_t i = 0; i < CONN_SLOTS; ++i) {
        if (conn_table[i].in_use && conn_table[i].kind == kind && conn_table[i].handle == handle) {
            found = &conn_table[i];
            found->in_use = 0;
            InterlockedIncrement(&found->refcount);
            break;
        }
    }
    ReleaseSRWLockExclusive(&conn_table_lock);
    if (found) {
        AcquireSRWLockExclusive(&found->lock);
        conn_reset_buffer(found);
        found->state = CONN_IDLE;
        found->handle = 0;
        found->kind = 0;
        ReleaseSRWLockExclusive(&found->lock);
        InterlockedDecrement(&found->refcount);
    }
}

static int conn_append(ConnSlot *c, const unsigned char *data, size_t len) {
    if (!len) return 1;
    if (c->wire_len + len > BODY_LIMIT + HEADER_LIMIT) return 0;
    if (c->wire_len + len > c->wire_cap) {
        size_t need = c->wire_len + len + 4096u;
        size_t doubled = c->wire_cap ? c->wire_cap * 2u : 16384u;
        size_t new_cap = doubled > need ? doubled : need;
        if (new_cap > BODY_LIMIT + HEADER_LIMIT + 4096u)
            new_cap = BODY_LIMIT + HEADER_LIMIT + 4096u;
        if (new_cap < c->wire_len + len) return 0;
        unsigned char *grown = HeapAlloc(GetProcessHeap(), 0, new_cap);
        if (!grown) return 0;
        if (c->wire && c->wire_len) memcpy(grown, c->wire, c->wire_len);
        if (c->wire) {
            SecureZeroMemory(c->wire, c->wire_cap);
            HeapFree(GetProcessHeap(), 0, c->wire);
        }
        c->wire = grown;
        c->wire_cap = new_cap;
    }
    memcpy(c->wire + c->wire_len, data, len);
    c->wire_len += len;
    return 1;
}

/* ---- UTF-8 sanitization & HTTP/1.1 / Chunked / WebSocket / DNS parsers ---- */

static int sanitize_utf8_for_dlp(const unsigned char *src, size_t len,
                                 unsigned char **out, size_t *out_len,
                                 size_t *non_printable_count) {
    unsigned char *dst = HeapAlloc(GetProcessHeap(), 0, len + 1);
    if (!dst) return 0;
    size_t i = 0, w = 0, bad = 0;
    while (i < len) {
        unsigned char b = src[i];
        if (b == '\t' || b == '\r' || b == '\n' || (b >= 0x20 && b < 0x7f)) {
            dst[w++] = b;
            i++;
        } else if (b >= 0xc2 && b <= 0xdf && i + 1 < len && (src[i + 1] & 0xc0) == 0x80) {
            dst[w++] = src[i++]; dst[w++] = src[i++];
        } else if (b >= 0xe0 && b <= 0xef && i + 2 < len &&
                   (src[i + 1] & 0xc0) == 0x80 && (src[i + 2] & 0xc0) == 0x80) {
            dst[w++] = src[i++]; dst[w++] = src[i++]; dst[w++] = src[i++];
        } else if (b >= 0xf0 && b <= 0xf4 && i + 3 < len &&
                   (src[i + 1] & 0xc0) == 0x80 && (src[i + 2] & 0xc0) == 0x80 &&
                   (src[i + 3] & 0xc0) == 0x80) {
            dst[w++] = src[i++]; dst[w++] = src[i++]; dst[w++] = src[i++]; dst[w++] = src[i++];
        } else {
            dst[w++] = ' ';
            bad++;
            i++;
        }
    }
    dst[w] = 0;
    *out = dst;
    *out_len = w;
    if (non_printable_count) *non_printable_count = bad;
    return 1;
}

/* Text-only HTTP events must represent the whole decoded body. Never
 * approve binary data based on a view where bytes were replaced by spaces. */
static int complete_http_text(const unsigned char *src, size_t len,
                              unsigned char **out, size_t *out_len) {
    size_t replaced = 0;
    if (len > INT_MAX || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            (const char *)src, (int)len, NULL, 0)) return 0;
    if (!sanitize_utf8_for_dlp(src, len, out, out_len, &replaced)) return 0;
    if (!replaced) return 1;
    SecureZeroMemory(*out, *out_len);
    HeapFree(GetProcessHeap(), 0, *out);
    *out = NULL;
    *out_len = 0;
    return 0;
}

static int find_header_end(const unsigned char *buf, size_t len, size_t *out_end) {
    if (len < 4) return 0;
    size_t limit = len < HEADER_LIMIT ? len : HEADER_LIMIT;
    for (size_t i = 0; i + 3 < limit; ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            *out_end = i;
            return 1;
        }
    }
    return 0;
}

static int ascii_icontains(const unsigned char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (!nlen || nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        size_t k = 0;
        for (; k < nlen; ++k) {
            unsigned char a = hay[i + k], b = (unsigned char)needle[k];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
        }
        if (k == nlen) return 1;
    }
    return 0;
}

static int parse_http1_general(ConnSlot *c, size_t hdr_end) {
    const unsigned char *buf = c->wire;
    size_t line_end = 0;
    while (line_end + 1 < hdr_end && !(buf[line_end] == '\r' && buf[line_end + 1] == '\n'))
        ++line_end;
    if (line_end < 12) return 0;
    /* Request line: METHOD SP TARGET SP HTTP/1.x */
    size_t sp1 = 0;
    while (sp1 < line_end && buf[sp1] != ' ') ++sp1;
    if (sp1 == 0 || sp1 + 1 >= line_end) return 0;
    size_t sp2 = sp1 + 1;
    while (sp2 < line_end && buf[sp2] != ' ') ++sp2;
    if (sp2 <= sp1 + 1 || sp2 + 9 != line_end || memcmp(buf + sp2, " HTTP/1.", 8)) return 0;

    c->target_off = 0;
    c->target_len = sp2; /* "METHOD TARGET" */
    c->body_start = hdr_end + 4;
    c->content_length = 0;
    c->is_gzip = 0;
    c->unknown_encoding = 0;
    c->is_chunked = 0;
    c->is_ws_upgrade = 0;
    c->host_off = c->host_len = 0;
    c->is_model = model_request_line(buf, c->wire_len);

    size_t p = line_end + 2;
    int seen_cl = 0;
    while (p < hdr_end) {
        size_t start = p;
        while (p + 1 < hdr_end && !(buf[p] == '\r' && buf[p + 1] == '\n')) ++p;
        size_t size = (p + 1 < hdr_end) ? (p - start) : (hdr_end - start);
        const unsigned char *line = buf + start;
        if (header_key(line, size, "content-length")) {
            if (seen_cl++) return 0;
            size_t q = strlen("content-length") + 1;
            while (q < size && (line[q] == ' ' || line[q] == '\t')) ++q;
            size_t number = 0, digits = 0;
            while (q < size && line[q] >= '0' && line[q] <= '9') {
                number = number * 10 + (line[q] - '0');
                if (number > BODY_LIMIT) return 0;
                ++q; ++digits;
            }
            while (q < size && (line[q] == ' ' || line[q] == '\t')) ++q;
            if (!digits || q != size) return 0;
            c->content_length = number;
        } else if (header_key(line, size, "content-encoding")) {
            size_t q = strlen("content-encoding") + 1;
            if (header_value(line + q, size - q, "gzip")) c->is_gzip = 1;
            else if (!header_value(line + q, size - q, "identity")) c->unknown_encoding = 1;
        } else if (header_key(line, size, "transfer-encoding")) {
            size_t q = strlen("transfer-encoding") + 1;
            if (ascii_icontains(line + q, size - q, "chunked")) c->is_chunked = 1;
            else return 0;
        } else if (header_key(line, size, "upgrade")) {
            size_t q = strlen("upgrade") + 1;
            if (ascii_icontains(line + q, size - q, "websocket")) c->is_ws_upgrade = 1;
        } else if (header_key(line, size, "host")) {
            size_t q = strlen("host") + 1;
            while (q < size && (line[q] == ' ' || line[q] == '\t')) ++q;
            c->host_off = start + q;
            c->host_len = size - q;
        }
        p = (p + 1 < hdr_end) ? (p + 2) : hdr_end;
    }
    return 1;
}

/* Returns: 1 = complete and decoded into *out and *out_len, 0 = need more bytes, -1 = malformed */
static int dechunk_http_body(const unsigned char *src, size_t len,
                             unsigned char **out, size_t *out_len) {
    size_t p = 0, total = 0;
    /* Pass 1: validate framing & measure decoded size */
    while (1) {
        size_t line_start = p;
        while (p + 1 < len && !(src[p] == '\r' && src[p + 1] == '\n')) ++p;
        if (p + 1 >= len) return 0;
        size_t hex_end = line_start;
        size_t chunk_sz = 0, digits = 0;
        while (hex_end < p && src[hex_end] != ';') {
            unsigned char ch = src[hex_end++];
            unsigned int v;
            if (ch >= '0' && ch <= '9') v = ch - '0';
            else if (ch >= 'a' && ch <= 'f') v = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') v = ch - 'A' + 10;
            else if (ch == ' ' || ch == '\t') continue;
            else return -1;
            if (chunk_sz > (BODY_LIMIT >> 4)) return -1;
            chunk_sz = (chunk_sz << 4) | v;
            digits++;
        }
        if (!digits) return -1;
        p += 2;
        if (chunk_sz == 0) {
            /* Consume optional trailers up to \r\n */
            if (p + 2 <= len && src[p] == '\r' && src[p + 1] == '\n') break;
            int found_end = 0;
            for (size_t k = p; k + 3 < len; ++k) {
                if (src[k] == '\r' && src[k + 1] == '\n' &&
                    src[k + 2] == '\r' && src[k + 3] == '\n') {
                    found_end = 1;
                    break;
                }
            }
            if (!found_end) return 0;
            break;
        }
        if (total + chunk_sz > BODY_LIMIT) return -1;
        if (p + chunk_sz + 2 > len) return 0;
        if (src[p + chunk_sz] != '\r' || src[p + chunk_sz + 1] != '\n') return -1;
        total += chunk_sz;
        p += chunk_sz + 2;
    }
    unsigned char *buf = HeapAlloc(GetProcessHeap(), 0, total + 1);
    if (!buf) return -1;
    p = 0;
    size_t w = 0;
    while (1) {
        size_t line_start = p;
        while (!(src[p] == '\r' && src[p + 1] == '\n')) ++p;
        size_t hex_end = line_start, chunk_sz = 0;
        while (hex_end < p && src[hex_end] != ';') {
            unsigned char ch = src[hex_end++];
            if (ch >= '0' && ch <= '9') chunk_sz = (chunk_sz << 4) | (ch - '0');
            else if (ch >= 'a' && ch <= 'f') chunk_sz = (chunk_sz << 4) | (ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') chunk_sz = (chunk_sz << 4) | (ch - 'A' + 10);
        }
        p += 2;
        if (chunk_sz == 0) break;
        memcpy(buf + w, src + p, chunk_sz);
        w += chunk_sz;
        p += chunk_sz + 2;
    }
    buf[w] = 0;
    *out = buf;
    *out_len = w;
    return 1;
}

typedef int (*EmitFn)(void *emit_ctx, const unsigned char *buf, size_t len);
typedef int (*DenyFn)(void *emit_ctx, int mode, size_t chunk_len, size_t policy_len);

static int conn_decide_http(ConnSlot *c, size_t chunk_len, void *emit_ctx,
                            EmitFn emit_fn, DenyFn deny_fn) {
    ULONGLONG deadline = GetTickCount64() + DECISION_MS;
    if (c->is_model) {
        /* Strict model route: identical checks & redaction semantics to legacy gate */
        size_t offset = 0, body_length = 0;
        int gzip_enc = 0;
        if (!parse_headers(c->wire, c->wire_len, &offset, &body_length, &gzip_enc) ||
            c->wire_len != offset + body_length) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, body_length);
        }
        unsigned char *decoded = NULL;
        size_t decoded_len = 0;
        if (gzip_enc && !gzip_decompress(c->wire + offset, body_length, &decoded, &decoded_len)) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, body_length);
        }
        const unsigned char *policy_body = decoded ? decoded : c->wire + offset;
        size_t policy_len = decoded ? decoded_len : body_length;
        char *redacted = NULL;
        size_t redacted_len = 0;
        int allowed = policy_ex("model.request", "http", policy_body, policy_len,
                                deadline, &redacted, &redacted_len);
        if (decoded) {
            SecureZeroMemory(decoded, decoded_len);
            HeapFree(GetProcessHeap(), 0, decoded);
        }
        if (allowed || lease_state() == LEASE_STOPPED) {
            unsigned char *send_buf = c->wire;
            size_t send_len = c->wire_len;
            unsigned char *rebuilt = NULL;
            if (allowed && redacted && redacted_len) {
                record_diag_sizes("redact_lens", policy_len, redacted_len, gzip_enc);
                if (!gzip_enc && redacted_len == policy_len) {
                    memcpy(c->wire + offset, redacted, redacted_len);
                    record_diag_sizes("redact_inplace", c->wire_len, c->wire_len, offset);
                } else {
                    if (redacted_len != policy_len ||
                        !rebuild_redacted_wire(c->wire, c->wire_len, offset, gzip_enc,
                                               (const unsigned char *)redacted,
                                               redacted_len, &rebuilt, &send_len)) {
                        SecureZeroMemory(redacted, redacted_len);
                        HeapFree(GetProcessHeap(), 0, redacted);
                        conn_reset_buffer(c);
                        c->state = CONN_DENYING;
                        return deny_fn(emit_ctx, deny_mode(), chunk_len, policy_len);
                    }
                    send_buf = rebuilt;
                    record_diag_sizes("redact_sizes", c->wire_len, send_len, offset);
                }
            }
            int emitted = emit_fn(emit_ctx, send_buf, send_len);
            if (rebuilt) {
                SecureZeroMemory(rebuilt, send_len);
                HeapFree(GetProcessHeap(), 0, rebuilt);
            }
            if (redacted) {
                SecureZeroMemory(redacted, redacted_len);
                HeapFree(GetProcessHeap(), 0, redacted);
            }
            conn_reset_buffer(c);
            c->state = CONN_IDLE;
            return emitted ? (int)chunk_len : -1;
        }
        if (redacted) {
            SecureZeroMemory(redacted, redacted_len);
            HeapFree(GetProcessHeap(), 0, redacted);
        }
        conn_reset_buffer(c);
        c->state = CONN_DENYING;
        c->deny_return_mode = deny_mode();
        return deny_fn(emit_ctx, c->deny_return_mode, chunk_len, policy_len);
    }

    /* Non-model HTTP/1.1 (GET / HEAD / DELETE / OPTIONS / PUT / PATCH / non-model POST):
     * Inspect request line + Host + decoded body (explicitly excluding auth headers). */
    if (c->unknown_encoding) {
        conn_reset_buffer(c);
        c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), chunk_len, c->wire_len);
    }
    const unsigned char *raw_body = c->wire + c->body_start;
    size_t raw_body_len = c->wire_len > c->body_start ? (c->wire_len - c->body_start) : 0;
    unsigned char *dechunked = NULL;
    size_t dechunked_len = 0;
    if (c->is_chunked && raw_body_len > 0) {
        int dc = dechunk_http_body(raw_body, raw_body_len, &dechunked, &dechunked_len);
        if (dc <= 0) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
        }
        raw_body = dechunked;
        raw_body_len = dechunked_len;
    }
    unsigned char *inflated = NULL;
    size_t inflated_len = 0;
    if (c->is_gzip && raw_body_len > 0) {
        if (!gzip_decompress(raw_body, raw_body_len, &inflated, &inflated_len)) {
            if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
        }
        raw_body = inflated;
        raw_body_len = inflated_len;
    }
    unsigned char *clean_body = NULL;
    size_t clean_body_len = 0;
    if (raw_body_len > 0) {
        if (!complete_http_text(raw_body, raw_body_len, &clean_body, &clean_body_len)) {
            if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
            if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
        }
    }
    size_t insp_cap = c->target_len + c->host_len + clean_body_len + 32u;
    unsigned char *insp = HeapAlloc(GetProcessHeap(), 0, insp_cap);
    int allowed = 0;
    if (insp) {
        size_t n = 0;
        memcpy(insp + n, c->wire + c->target_off, c->target_len); n += c->target_len;
        if (c->host_len) {
            memcpy(insp + n, "\nHost: ", 7); n += 7;
            memcpy(insp + n, c->wire + c->host_off, c->host_len); n += c->host_len;
        }
        if (clean_body_len) {
            memcpy(insp + n, "\n\n", 2); n += 2;
            memcpy(insp + n, clean_body, clean_body_len); n += clean_body_len;
        }
        allowed = policy_ex("network.egress", "http", insp, n, deadline, NULL, NULL);
        SecureZeroMemory(insp, insp_cap);
        HeapFree(GetProcessHeap(), 0, insp);
    }
    if (clean_body) { SecureZeroMemory(clean_body, clean_body_len); HeapFree(GetProcessHeap(), 0, clean_body); }
    if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
    if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }

    if (allowed || lease_state() == LEASE_STOPPED) {
        int ws_next = c->is_ws_upgrade;
        int emitted = emit_fn(emit_ctx, c->wire, c->wire_len);
        conn_reset_buffer(c);
        c->state = ws_next ? CONN_WEBSOCKET : CONN_IDLE;
        return emitted ? (int)chunk_len : -1;
    }
    size_t denied_len = c->wire_len;
    conn_reset_buffer(c);
    c->state = CONN_DENYING;
    c->deny_return_mode = deny_mode();
    return deny_fn(emit_ctx, c->deny_return_mode, chunk_len, denied_len);
}

/* RFC 6455 client WebSocket frame unmasking & DLP inspection */
static int conn_process_websocket(ConnSlot *c, const unsigned char *data, size_t len,
                                  void *emit_ctx, EmitFn emit_fn, DenyFn deny_fn) {
    if (!conn_append(c, data, len)) {
        conn_reset_buffer(c);
        c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), len, len);
    }
    size_t off = 0;
    while (off < c->wire_len) {
        if (off + 2 > c->wire_len) break;
        unsigned char b0 = c->wire[off];
        unsigned char b1 = c->wire[off + 1];
        unsigned char opcode = b0 & 0x0f;
        int masked = (b1 & 0x80) != 0;
        uint64_t plen = b1 & 0x7f;
        size_t hdr = 2;
        if (plen == 126) {
            if (off + 4 > c->wire_len) break;
            plen = ((uint64_t)c->wire[off + 2] << 8) | c->wire[off + 3];
            hdr = 4;
        } else if (plen == 127) {
            if (off + 10 > c->wire_len) break;
            plen = 0;
            for (int k = 0; k < 8; ++k) plen = (plen << 8) | c->wire[off + 2 + k];
            hdr = 10;
        }
        if (plen > BODY_LIMIT) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, (size_t)plen);
        }
        size_t mask_off = off + hdr;
        size_t payload_off = mask_off + (masked ? 4u : 0u);
        size_t frame_end = payload_off + (size_t)plen;
        if (frame_end > c->wire_len) break; /* partial frame; wait for rest */

        if (plen > 0 || (opcode != 0x8 && opcode != 0x9 && opcode != 0xa)) {
            if (plen > 0) {
                unsigned char *unmasked = HeapAlloc(GetProcessHeap(), 0, (size_t)plen + 1);
                if (!unmasked) {
                    conn_reset_buffer(c);
                    c->state = CONN_DENYING;
                    return deny_fn(emit_ctx, deny_mode(), len, (size_t)plen);
                }
                if (masked) {
                    for (size_t i = 0; i < (size_t)plen; ++i)
                        unmasked[i] = c->wire[payload_off + i] ^ c->wire[mask_off + (i & 3u)];
                } else {
                    memcpy(unmasked, c->wire + payload_off, (size_t)plen);
                }
                unsigned char *clean = NULL;
                size_t clean_len = 0;
                int ok_san = sanitize_utf8_for_dlp(unmasked, (size_t)plen, &clean, &clean_len, NULL);
                SecureZeroMemory(unmasked, (size_t)plen);
                HeapFree(GetProcessHeap(), 0, unmasked);
                int allowed = 0;
                if (ok_san && clean) {
                    allowed = policy_ex("network.egress", "wss", clean, clean_len,
                                        GetTickCount64() + DECISION_MS, NULL, NULL);
                    SecureZeroMemory(clean, clean_len);
                    HeapFree(GetProcessHeap(), 0, clean);
                }
                if (!allowed && lease_state() != LEASE_STOPPED) {
                    conn_reset_buffer(c);
                    c->state = CONN_DENYING;
                    c->deny_return_mode = deny_mode();
                    return deny_fn(emit_ctx, c->deny_return_mode, len, (size_t)plen);
                }
            }
        }
        off = frame_end;
    }
    if (off > 0) {
        int emitted = emit_fn(emit_ctx, c->wire, off);
        if (off == c->wire_len) {
            conn_reset_buffer(c);
        } else {
            size_t rem = c->wire_len - off;
            memmove(c->wire, c->wire + off, rem);
            c->wire_len = rem;
        }
        if (!emitted) return -1;
    }
    return (int)len;
}

static int conn_process_write(ConnSlot *c, const unsigned char *data, size_t len,
                              const char *raw_proto, void *emit_ctx,
                              EmitFn emit_fn, DenyFn deny_fn) {
    if (c->state == CONN_DENYING) {
        if (request_prefix_ok(data, len)) {
            conn_reset_buffer(c);
            c->state = CONN_IDLE;
        } else {
            return deny_fn(emit_ctx, c->deny_return_mode, len, len);
        }
    }
    if (c->state == CONN_WEBSOCKET) {
        return conn_process_websocket(c, data, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->state == CONN_HTTP_BODY) {
        if (!conn_append(c, data, len)) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        size_t have = c->wire_len - c->body_start;
        if (have < c->content_length) return (int)len;
        if (have > c->content_length) {
            /* Pipelined/malformed overflow: fail closed */
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, have);
        }
        return conn_decide_http(c, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->state == CONN_HTTP_CHUNKED) {
        if (!conn_append(c, data, len)) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        unsigned char *probe = NULL;
        size_t probe_len = 0;
        int dc = dechunk_http_body(c->wire + c->body_start, c->wire_len - c->body_start,
                                   &probe, &probe_len);
        if (probe) { SecureZeroMemory(probe, probe_len); HeapFree(GetProcessHeap(), 0, probe); }
        if (dc == 0) return (int)len; /* keep buffering chunked body */
        if (dc < 0) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        return conn_decide_http(c, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->state == CONN_IDLE && !request_prefix_ok(data, len)) {
        /* Raw non-HTTP/1.1 TCP / TLS / HTTP2 payload: inspect plaintext directly via DLP! */
        unsigned char *clean = NULL;
        size_t clean_len = 0;
        size_t non_print = 0;
        int allowed = 0;
        if (sanitize_utf8_for_dlp(data, len, &clean, &clean_len, &non_print)) {
            allowed = policy_ex("network.egress", raw_proto, clean, clean_len,
                                GetTickCount64() + DECISION_MS, NULL, NULL);
            SecureZeroMemory(clean, clean_len);
            HeapFree(GetProcessHeap(), 0, clean);
        }
        if (allowed || lease_state() == LEASE_STOPPED) {
            return emit_fn(emit_ctx, data, len) ? (int)len : -1;
        }
        c->state = CONN_DENYING;
        c->deny_return_mode = deny_mode();
        return deny_fn(emit_ctx, c->deny_return_mode, len, len);
    }

    /* CONN_IDLE with HTTP/1.1 method prefix, or CONN_HTTP_HDR continuation */
    if (!conn_append(c, data, len)) {
        conn_reset_buffer(c);
        c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), len, len);
    }
    size_t hdr_end = 0;
    if (!find_header_end(c->wire, c->wire_len, &hdr_end)) {
        if (c->wire_len >= HEADER_LIMIT) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, c->wire_len);
        }
        c->state = CONN_HTTP_HDR;
        return (int)len;
    }
    if (!parse_http1_general(c, hdr_end)) {
        conn_reset_buffer(c);
        c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), len, c->wire_len);
    }
    size_t body_have = c->wire_len - c->body_start;
    if (c->is_chunked) {
        unsigned char *probe = NULL;
        size_t probe_len = 0;
        int dc = dechunk_http_body(c->wire + c->body_start, body_have, &probe, &probe_len);
        if (probe) { SecureZeroMemory(probe, probe_len); HeapFree(GetProcessHeap(), 0, probe); }
        if (dc == 0) { c->state = CONN_HTTP_CHUNKED; return (int)len; }
        if (dc < 0) {
            conn_reset_buffer(c);
            c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        return conn_decide_http(c, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->content_length > 0 && body_have < c->content_length) {
        c->state = CONN_HTTP_BODY;
        return (int)len;
    }
    return conn_decide_http(c, len, emit_ctx, emit_fn, deny_fn);
}

/* ---- Layer 1: BoringSSL SSL_write + SSL_free gates ---- */

static int ssl_emit(void *ctx, const unsigned char *buf, size_t len) {
    void *ssl = ctx;
    size_t off = 0;
    while (off < len) {
        size_t step = len - off;
        if (step > 16384u) step = 16384u;
        int w = original_ssl_write(ssl, buf + off, (int)step);
        if (w <= 0) return 0;
        off += (size_t)w;
    }
    return 1;
}

static int ssl_deny(void *ctx, int mode, size_t chunk_len, size_t policy_len) {
    (void)ctx;
    if (mode == DENY_KILL) fail_stop_len("policy_denied", policy_len, 1);
    if (mode == DENY_RETURN0) return 0;
    if (mode == DENY_RETURNLEN) return (int)chunk_len;
    /* Push ERR_LIB_SSL(0x10) / SSL_R_BAD_LENGTH(0x6f) so SSL_get_error() returns SSL_ERROR_SSL(1)
     * and Bun aborts the request immediately with ECONNRESET and zero retries. */
    if (boringssl_err_put_error)
        boringssl_err_put_error(0x10, 0, 0x6f, "ttrace_guard", 1);
    return -1;
}

static int ssl_write_gate(void *ssl, const void *buf, int num) {
    if (!ssl || !buf || num <= 0)
        return original_ssl_write(ssl, buf, num);
    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *existing = conn_acquire(CONN_KIND_SSL, (uintptr_t)ssl, 0);
        int busy = existing && existing->state != CONN_IDLE;
        conn_release(existing);
        if (!busy) return original_ssl_write(ssl, buf, num);
    }
    if (lease == LEASE_LOST) {
        if (boringssl_err_put_error)
            boringssl_err_put_error(0x10, 0, 0x6f, "ttrace_guard_lease_lost", 1);
        return -1;
    }
    ConnSlot *slot = conn_acquire(CONN_KIND_SSL, (uintptr_t)ssl, 1);
    if (!slot) {
        if (boringssl_err_put_error)
            boringssl_err_put_error(0x10, 0, 0x6f, "ttrace_guard_oom", 1);
        return -1;
    }
    unsigned char *copy = HeapAlloc(GetProcessHeap(), 0, (size_t)num);
    if (!copy || !read_bytes(buf, copy, (size_t)num)) {
        if (copy) HeapFree(GetProcessHeap(), 0, copy);
        conn_release(slot);
        if (boringssl_err_put_error)
            boringssl_err_put_error(0x10, 0, 0x6f, "ttrace_guard_read", 1);
        return -1;
    }
    int rc = conn_process_write(slot, copy, (size_t)num, "tcp", ssl, ssl_emit, ssl_deny);
    SecureZeroMemory(copy, (size_t)num);
    HeapFree(GetProcessHeap(), 0, copy);
    conn_release(slot);
    return rc;
}

static void ssl_free_gate(void *ssl) {
    if (ssl) conn_destroy(CONN_KIND_SSL, (uintptr_t)ssl);
    original_ssl_free(ssl);
}

/* ---- Layer 2: WinSock (send / WSASend / sendto / WSASendTo / closesocket) ---- */

typedef struct {
    SOCKET s;
    int flags;
    LPWSABUF orig_bufs;
    DWORD orig_count;
    LPDWORD orig_sent;
    LPWSAOVERLAPPED orig_ov;
    LPWSAOVERLAPPED_COMPLETION_ROUTINE orig_cr;
    int is_wsasend;
    int wsasend_rc;
} SockEmitCtx;

static int sock_emit(void *vctx, const unsigned char *buf, size_t len) {
    SockEmitCtx *ctx = (SockEmitCtx *)vctx;
    if (ctx->is_wsasend && ctx->orig_ov != NULL) {
        /* Preserve libuv IOCP completion semantics on overlapped sockets */
        size_t total_orig = 0;
        for (DWORD i = 0; i < ctx->orig_count; ++i) total_orig += ctx->orig_bufs[i].len;
        if (len == total_orig && ctx->orig_count == 1 &&
            !memcmp(buf, ctx->orig_bufs[0].buf, len)) {
            ctx->wsasend_rc = original_wsasend(ctx->s, ctx->orig_bufs, ctx->orig_count,
                                               ctx->orig_sent, (DWORD)ctx->flags,
                                               ctx->orig_ov, ctx->orig_cr);
            return ctx->wsasend_rc == 0 ||
                   (ctx->wsasend_rc == SOCKET_ERROR && ws2_get_last_error &&
                    ws2_get_last_error() == WSA_IO_PENDING);
        }
    }
    size_t off = 0;
    while (off < len) {
        int chunk = (len - off > 65536u) ? 65536 : (int)(len - off);
        int w = original_send(ctx->s, (const char *)(buf + off), chunk,
                              ctx->is_wsasend ? 0 : ctx->flags);
        if (w <= 0) {
            if (w == SOCKET_ERROR && ws2_get_last_error &&
                ws2_get_last_error() == WSAEWOULDBLOCK) {
                Sleep(1);
                continue;
            }
            return 0;
        }
        off += (size_t)w;
    }
    if (ctx->is_wsasend) {
        if (ctx->orig_sent) *ctx->orig_sent = (DWORD)len;
        ctx->wsasend_rc = 0;
    }
    return 1;
}

static int sock_deny(void *vctx, int mode, size_t chunk_len, size_t policy_len) {
    SockEmitCtx *ctx = (SockEmitCtx *)vctx;
    if (mode == DENY_KILL) fail_stop_len("policy_denied", policy_len, 1);
    if (mode == DENY_RETURNLEN) return (int)chunk_len;
    /* shutdown(SD_BOTH) stops uSockets/libuv WRITABLE event loops from spinning */
    if (ws2_shutdown) ws2_shutdown(ctx->s, SD_BOTH);
    if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
    ctx->wsasend_rc = SOCKET_ERROR;
    return SOCKET_ERROR;
}

static int WSAAPI ws2_send_gate(SOCKET s, const char *buf, int len, int flags) {
    if (!buf || len <= 0) return original_send(s, buf, len, flags);
    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *ex = conn_acquire(CONN_KIND_SOCK, (uintptr_t)s, 0);
        int busy = ex && ex->state != CONN_IDLE;
        conn_release(ex);
        if (!busy) return original_send(s, buf, len, flags);
    }
    if (lease == LEASE_LOST) {
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    size_t skip = 0;
    int was_tls = 0;
    if (ws2_try_consume_tls(s, (const unsigned char *)buf, (size_t)len, &skip, &was_tls)) {
        int sent = original_send(s, buf, len, flags);
        size_t actual = sent > 0 ? (size_t)sent : 0;
        ws2_update_tls_after_send(s, skip, (size_t)len, actual);
        return sent;
    }
    if (was_tls) {
        /* A verified TLS socket attempted to write unsealed/forged bytes: fail closed */
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    /* Plaintext TCP socket (http://, ws://, raw TCP, or spoofed TLS header on raw TCP) */
    ConnSlot *slot = conn_acquire(CONN_KIND_SOCK, (uintptr_t)s, 1);
    if (!slot) {
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    SockEmitCtx ectx = {0};
    ectx.s = s;
    ectx.flags = flags;
    int rc = conn_process_write(slot, (const unsigned char *)buf, (size_t)len,
                                "tcp", &ectx, sock_emit, sock_deny);
    conn_release(slot);
    return rc;
}

static int WSAAPI ws2_wsasend_gate(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                                   LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
                                   LPWSAOVERLAPPED lpOverlapped,
                                   LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!lpBuffers || dwBufferCount == 0)
        return original_wsasend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                dwFlags, lpOverlapped, lpCompletionRoutine);
    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *ex = conn_acquire(CONN_KIND_SOCK, (uintptr_t)s, 0);
        int busy = ex && ex->state != CONN_IDLE;
        conn_release(ex);
        if (!busy)
            return original_wsasend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                    dwFlags, lpOverlapped, lpCompletionRoutine);
    }
    if (lease == LEASE_LOST) {
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    size_t total = 0;
    for (DWORD i = 0; i < dwBufferCount; ++i) total += lpBuffers[i].len;
    if (total == 0)
        return original_wsasend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                dwFlags, lpOverlapped, lpCompletionRoutine);
    if (total > BODY_LIMIT + HEADER_LIMIT) {
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    unsigned char *flat = NULL;
    const unsigned char *view = NULL;
    if (dwBufferCount == 1) {
        view = (const unsigned char *)lpBuffers[0].buf;
    } else {
        flat = HeapAlloc(GetProcessHeap(), 0, total);
        if (!flat) {
            if (ws2_set_last_error) ws2_set_last_error(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        size_t off = 0;
        for (DWORD i = 0; i < dwBufferCount; ++i) {
            if (lpBuffers[i].len) {
                memcpy(flat + off, lpBuffers[i].buf, lpBuffers[i].len);
                off += lpBuffers[i].len;
            }
        }
        view = flat;
    }
    size_t skip = 0;
    int was_tls = 0;
    if (ws2_try_consume_tls(s, view, total, &skip, &was_tls)) {
        if (flat) HeapFree(GetProcessHeap(), 0, flat);
        int rc = original_wsasend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpOverlapped, lpCompletionRoutine);
        size_t actual = 0;
        if (rc == 0) actual = lpNumberOfBytesSent ? *lpNumberOfBytesSent : total;
        else if (rc == SOCKET_ERROR && ws2_get_last_error && ws2_get_last_error() == WSA_IO_PENDING)
            actual = total;
        ws2_update_tls_after_send(s, skip, total, actual);
        return rc;
    }
    if (was_tls) {
        if (flat) HeapFree(GetProcessHeap(), 0, flat);
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    ConnSlot *slot = conn_acquire(CONN_KIND_SOCK, (uintptr_t)s, 1);
    if (!slot) {
        if (flat) HeapFree(GetProcessHeap(), 0, flat);
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    SockEmitCtx ectx = {0};
    ectx.s = s;
    ectx.flags = (int)dwFlags;
    ectx.orig_bufs = lpBuffers;
    ectx.orig_count = dwBufferCount;
    ectx.orig_sent = lpNumberOfBytesSent;
    ectx.orig_ov = lpOverlapped;
    ectx.orig_cr = lpCompletionRoutine;
    ectx.is_wsasend = 1;
    int rc = conn_process_write(slot, view, total, "tcp", &ectx, sock_emit, sock_deny);
    conn_release(slot);
    if (flat) { SecureZeroMemory(flat, total); HeapFree(GetProcessHeap(), 0, flat); }
    if (rc < 0) return SOCKET_ERROR;
    if (lpNumberOfBytesSent && ectx.wsasend_rc == 0) *lpNumberOfBytesSent = (DWORD)total;
    return ectx.wsasend_rc;
}

static uint16_t sockaddr_port_be(const struct sockaddr *to, int tolen) {
    if (!to) return 0;
    if (to->sa_family == AF_INET && tolen >= (int)sizeof(struct sockaddr_in)) {
        const unsigned char *p = (const unsigned char *)&((const struct sockaddr_in *)to)->sin_port;
        return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    }
    if (to->sa_family == AF_INET6 && tolen >= (int)sizeof(struct sockaddr_in6)) {
        const unsigned char *p = (const unsigned char *)&((const struct sockaddr_in6 *)to)->sin6_port;
        return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    }
    return 0;
}

/* Extract DNS QNAME from a standard RFC 1035 DNS query packet (header=12 bytes) */
static size_t extract_dns_qname(const unsigned char *pkt, size_t len, char *out, size_t cap) {
    if (len < 14 || cap < 8) return 0;
    size_t p = 12, w = 0;
    memcpy(out, "DNS ", 4); w = 4;
    int labels = 0;
    while (p < len && labels++ < 64) {
        unsigned char llen = pkt[p++];
        if (llen == 0) break;
        if ((llen & 0xc0) != 0 || p + llen > len) return 0;
        if (w > 4 && w + 1 < cap) out[w++] = '.';
        for (unsigned char k = 0; k < llen && w + 1 < cap; ++k) {
            unsigned char ch = pkt[p + k];
            out[w++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        }
        p += llen;
    }
    out[w] = 0;
    return w > 4 ? w : 0;
}

static int udp_inspect_allowed(const unsigned char *data, size_t len,
                               const struct sockaddr *to, int tolen) {
    uint16_t port = sockaddr_port_be(to, tolen);
    if (port == 443) return 0; /* Block QUIC/HTTP3 UDP to force TLS/TCP via SSL_write */
    if (port == 53) {
        char qname[512];
        size_t qlen = extract_dns_qname(data, len, qname, sizeof(qname));
        if (!qlen) return 0;
        return policy_ex("network.egress", "udp", (const unsigned char *)qname, qlen,
                         GetTickCount64() + DECISION_MS, NULL, NULL);
    }
    unsigned char *clean = NULL;
    size_t clean_len = 0, bad = 0;
    if (!sanitize_utf8_for_dlp(data, len, &clean, &clean_len, &bad)) return 0;
    /* Block opaque/encrypted non-DNS UDP payloads (>35% non-printable bytes) */
    int allowed = 0;
    if (len == 0 || bad * 100u <= len * 35u) {
        allowed = policy_ex("network.egress", "udp", clean, clean_len,
                            GetTickCount64() + DECISION_MS, NULL, NULL);
    }
    SecureZeroMemory(clean, clean_len);
    HeapFree(GetProcessHeap(), 0, clean);
    return allowed;
}

static int WSAAPI ws2_sendto_gate(SOCKET s, const char *buf, int len, int flags,
                                  const struct sockaddr *to, int tolen) {
    if (!buf || len <= 0) return original_sendto(s, buf, len, flags, to, tolen);
    int lease = lease_state();
    if (lease == LEASE_STOPPED) return original_sendto(s, buf, len, flags, to, tolen);
    if (lease == LEASE_LOST || !udp_inspect_allowed((const unsigned char *)buf, (size_t)len, to, tolen)) {
        if (ws2_set_last_error) ws2_set_last_error(WSAEACCES);
        return SOCKET_ERROR;
    }
    return original_sendto(s, buf, len, flags, to, tolen);
}

static int WSAAPI ws2_wsasendto_gate(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                                     LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
                                     const struct sockaddr *lpTo, int iTolen,
                                     LPWSAOVERLAPPED lpOverlapped,
                                     LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!lpBuffers || dwBufferCount == 0)
        return original_wsasendto(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
    int lease = lease_state();
    if (lease == LEASE_STOPPED)
        return original_wsasendto(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
    if (lease == LEASE_LOST) {
        if (ws2_set_last_error) ws2_set_last_error(WSAEACCES);
        return SOCKET_ERROR;
    }
    size_t total = 0;
    for (DWORD i = 0; i < dwBufferCount; ++i) total += lpBuffers[i].len;
    if (total == 0)
        return original_wsasendto(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
    if (total > 65536u) {
        if (ws2_set_last_error) ws2_set_last_error(WSAEACCES);
        return SOCKET_ERROR;
    }
    unsigned char *flat = HeapAlloc(GetProcessHeap(), 0, total);
    if (!flat) {
        if (ws2_set_last_error) ws2_set_last_error(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    size_t off = 0;
    for (DWORD i = 0; i < dwBufferCount; ++i) {
        if (lpBuffers[i].len) {
            memcpy(flat + off, lpBuffers[i].buf, lpBuffers[i].len);
            off += lpBuffers[i].len;
        }
    }
    int allowed = udp_inspect_allowed(flat, total, lpTo, iTolen);
    SecureZeroMemory(flat, total);
    HeapFree(GetProcessHeap(), 0, flat);
    if (!allowed) {
        if (ws2_set_last_error) ws2_set_last_error(WSAEACCES);
        return SOCKET_ERROR;
    }
    return original_wsasendto(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                              dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
}

static int WSAAPI ws2_closesocket_gate(SOCKET s) {
    sock_remove(s);
    conn_destroy(CONN_KIND_SOCK, (uintptr_t)s);
    return original_closesocket(s);
}

#endif /* TTRACE_BORINGSSL_DUAL_LAYER */

static DWORD WINAPI initialize(void *ignored) {
    (void)ignored;
    FILETIME created, exited, kernel, user;
    if (!same_binary() ||
        !GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
        return 1;
    ULARGE_INTEGER birth;
    birth.LowPart = created.dwLowDateTime;
    birth.HighPart = created.dwHighDateTime;
    snprintf(session_id, sizeof(session_id), "%lu-%llu", GetCurrentProcessId(),
             (unsigned long long)birth.QuadPart);
    swprintf(pipe_name, 128, L"\\\\.\\pipe\\ttrace-guard-%lu", GetCurrentProcessId());
    /* A denied request must not be re-sent by the client's retry budget: each
     * retry is re-denied locally, so retries only delay the surfaced error.
     * The guard pins the budget to zero inside the protected process, whatever
     * environment launched it. */
    SetEnvironmentVariableA("CLAUDE_CODE_MAX_RETRIES", "0");
    wchar_t lease_name[160], stop_name[160], ready_name[160];
    swprintf(lease_name, 160, L"Local\\ttrace-guard-lease-%hs", session_id);
    swprintf(stop_name, 160, L"Local\\ttrace-guard-stop-%hs", session_id);
    swprintf(ready_name, 160, L"Local\\ttrace-guard-ready-%hs", session_id);
    lease_mutex = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, lease_name);
    if (!lease_mutex || lease_state() != LEASE_ACTIVE) return 2;
    lease_stop_event = CreateEventW(NULL, TRUE, FALSE, stop_name);
    if (!lease_stop_event || GetLastError() == ERROR_ALREADY_EXISTS) return 10;
    if (!policy("native.initialize", NULL, 0, GetTickCount64() + CONTROL_MS, NULL, NULL))
        return 3;
    unsigned char *base = (unsigned char *)GetModuleHandleW(NULL);
    if (!base) return 4;
#if TTRACE_BORINGSSL_DUAL_LAYER
    const unsigned char ssl_write_prefix[] = SSL_WRITE_PREFIX_BYTES;
    const unsigned char err_put_prefix[] = ERR_PUT_ERROR_PREFIX_BYTES;
    const unsigned char seal_prefix[] = TLS_SEAL_RECORD_PREFIX_BYTES;
    if (memcmp(base + SSL_WRITE_RVA, ssl_write_prefix, sizeof(ssl_write_prefix)) ||
        memcmp(base + ERR_PUT_ERROR_RVA, err_put_prefix, sizeof(err_put_prefix)) ||
        memcmp(base + TLS_SEAL_RECORD_RVA, seal_prefix, sizeof(seal_prefix)))
        return 4;
#if defined(SSL_FREE_RVA) && defined(SSL_FREE_PREFIX_BYTES)
    const unsigned char ssl_free_prefix[] = SSL_FREE_PREFIX_BYTES;
    if (memcmp(base + SSL_FREE_RVA, ssl_free_prefix, sizeof(ssl_free_prefix)))
        return 4;
#endif
    boringssl_err_put_error = (ErrPutErrorFn)(base + ERR_PUT_ERROR_RVA);
    HMODULE ws2 = LoadLibraryW(L"ws2_32.dll");
    if (!ws2) return 4;
    ws2_shutdown = (ShutdownFn)(void *)GetProcAddress(ws2, "shutdown");
    ws2_set_last_error = (WsaSetLastErrorFn)(void *)GetProcAddress(ws2, "WSASetLastError");
    ws2_get_last_error = (WsaGetLastErrorFn)(void *)GetProcAddress(ws2, "WSAGetLastError");
    if (!ws2_shutdown || !ws2_set_last_error || !ws2_get_last_error) return 4;
    prepare_synthetic();
    record_diag_sizes("boringssl_dual_layer", (size_t)deny_mode(), 0, 0);
    if (MH_Initialize() != MH_OK) return 5;
    if (MH_CreateHook(base + SSL_WRITE_RVA, ssl_write_gate,
                      (LPVOID *)&original_ssl_write) != MH_OK ||
        MH_CreateHook(base + TLS_SEAL_RECORD_RVA, tls_seal_record_gate,
                      (LPVOID *)&original_tls_seal_record) != MH_OK ||
#if defined(SSL_FREE_RVA) && defined(SSL_FREE_PREFIX_BYTES)
        MH_CreateHook(base + SSL_FREE_RVA, ssl_free_gate,
                      (LPVOID *)&original_ssl_free) != MH_OK ||
#endif
        MH_CreateHookApi(L"ws2_32", "send", ws2_send_gate,
                         (LPVOID *)&original_send) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASend", ws2_wsasend_gate,
                         (LPVOID *)&original_wsasend) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "sendto", ws2_sendto_gate,
                         (LPVOID *)&original_sendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASendTo", ws2_wsasendto_gate,
                         (LPVOID *)&original_wsasendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "closesocket", ws2_closesocket_gate,
                         (LPVOID *)&original_closesocket) != MH_OK ||
        MH_CreateHookApi(L"kernelbase", "CreateProcessW", create_process_gate,
                         (LPVOID *)&original_create_process) != MH_OK) {
        MH_Uninitialize(); return 6;
    }
#else
    const unsigned char prefix[] = REQUEST_PREFIX_BYTES;
    if (memcmp(base + REQUEST_RVA, prefix, sizeof(prefix))) return 4;
#if defined(READ_RVA) && defined(READ_PREFIX_BYTES)
    const unsigned char read_prefix[] = READ_PREFIX_BYTES;
    if (memcmp(base + READ_RVA, read_prefix, sizeof(read_prefix))) return 4;
#endif
    prepare_synthetic();
    record_diag_sizes("read_gate_disabled", (size_t)deny_mode(), 0, 0);
    if (MH_Initialize() != MH_OK) return 5;
    if (MH_CreateHook(base + REQUEST_RVA, request_gate,
                      (LPVOID *)&original_request) != MH_OK ||
        MH_CreateHookApi(L"kernelbase", "CreateProcessW", create_process_gate,
                         (LPVOID *)&original_create_process) != MH_OK) {
        MH_Uninitialize(); return 6;
    }
#endif
    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        MH_Uninitialize(); return 7;
    }
    if (!policy("native.ready", NULL, 0, GetTickCount64() + CONTROL_MS, NULL, NULL))
        return 8;
    ready_event = CreateEventW(NULL, TRUE, TRUE, ready_name);
    return ready_event ? 0 : 9;
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void *reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        HANDLE thread = CreateThread(NULL, 0, initialize, NULL, 0, NULL);
        if (thread) CloseHandle(thread);
    }
    return TRUE;
}

#ifdef TTRACE_DUAL_LAYER_SELFTEST
#if !TTRACE_BORINGSSL_DUAL_LAYER
#error "TTRACE_DUAL_LAYER_SELFTEST requires dual-layer defines"
#endif
int main(void) {
    /* 1. Cryptographic tls_seal_record bridge: authentic records pass; forged TLS header fails */
    unsigned char rec1[21] = {0x16, 0x03, 0x01, 0x00, 0x10, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    unsigned char rec2[6]  = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
    unsigned char forged[21];
    memcpy(forged, rec1, sizeof(rec1));
    forged[20] ^= 0x55;
    seal_register(rec1, sizeof(rec1));
    seal_register(rec2, sizeof(rec2));
    seal_register(rec2, sizeof(rec2)); /* duplicate CCS record */
    unsigned char batch[27];
    memcpy(batch, rec1, sizeof(rec1));
    memcpy(batch + sizeof(rec1), rec2, sizeof(rec2));
    size_t skip = 0; int was_tls = 0;
    if (!ws2_try_consume_tls((SOCKET)101, batch, sizeof(batch), &skip, &was_tls)) return 11;
    ws2_update_tls_after_send((SOCKET)101, skip, sizeof(batch), 10); /* partial TCP write */
    /* Remaining 17 bytes pass without re-consuming seal table */
    if (!ws2_try_consume_tls((SOCKET)101, batch + 10, 17, &skip, &was_tls) || skip != 17) return 12;
    ws2_update_tls_after_send((SOCKET)101, skip, 17, 17);
    /* Second identical CCS record still matches once, third fails */
    if (!ws2_try_consume_tls((SOCKET)101, rec2, sizeof(rec2), &skip, &was_tls)) return 13;
    if (ws2_try_consume_tls((SOCKET)101, rec2, sizeof(rec2), &skip, &was_tls)) return 14;
    /* Forged TLS header on raw socket MUST be rejected by tls_seal_record bridge */
    if (ws2_try_consume_tls((SOCKET)102, forged, sizeof(forged), &skip, &was_tls)) return 15;
    sock_remove((SOCKET)101);

    /* 2. Transfer-Encoding: chunked dechunker */
    const unsigned char chunked[] = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    unsigned char *dec = NULL; size_t dec_len = 0;
    if (dechunk_http_body(chunked, sizeof(chunked) - 1, &dec, &dec_len) != 1 ||
        dec_len != 11 || memcmp(dec, "hello world", 11)) return 21;
    HeapFree(GetProcessHeap(), 0, dec);

    /* 3. RFC 1035 DNS QNAME extractor */
    const unsigned char dns_pkt[] = {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        3,'a','p','i', 9,'a','n','t','h','r','o','p','i','c', 3,'c','o','m', 0,
        0x00,0x01, 0x00,0x01
    };
    char qname[128] = {0};
    if (!extract_dns_qname(dns_pkt, sizeof(dns_pkt), qname, sizeof(qname)) ||
        strcmp(qname, "DNS api.anthropic.com")) return 31;

    /* 4. UTF-8 sanitization preserves Chinese UTF-8 & neutralizes invalid binary */
    const unsigned char mixed[] = {0xe6,0xb5,0x8b, 0xff, 0xfe, 'O', 'K'};
    unsigned char *san = NULL; size_t san_len = 0, bad = 0;
    if (!sanitize_utf8_for_dlp(mixed, sizeof(mixed), &san, &san_len, &bad) ||
        bad != 2 || san_len != 7 || memcmp(san, "\xe6\xb5\x8b  OK", 7)) return 41;
    HeapFree(GetProcessHeap(), 0, san);

    san = NULL;
    const unsigned char nul_body[] = {'a', 0, 'b'};
    if (complete_http_text(mixed, sizeof(mixed), &san, &san_len) ||
        complete_http_text(nul_body, sizeof(nul_body), &san, &san_len) || san) return 42;
    if (!complete_http_text(mixed, 3, &san, &san_len) || san_len != 3 ||
        memcmp(san, mixed, 3)) return 43;
    HeapFree(GetProcessHeap(), 0, san);

    /* 5. General HTTP/1.1 parser: PUT, GET, Upgrade: websocket, unknown encoding */
    ConnSlot c = {0};
    const unsigned char put_req[] =
        "PUT /upload?k=v HTTP/1.1\r\nHost: ex.local\r\nContent-Length: 4\r\nContent-Encoding: br\r\n\r\ntest";
    if (!conn_append(&c, put_req, sizeof(put_req) - 1)) return 51;
    size_t hend = 0;
    if (!find_header_end(c.wire, c.wire_len, &hend) || !parse_http1_general(&c, hend)) return 52;
    if (c.is_model || c.content_length != 4 || !c.unknown_encoding) return 53;
    conn_reset_buffer(&c);

    const unsigned char ws_req[] =
        "GET /ws HTTP/1.1\r\nHost: ex.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    if (!conn_append(&c, ws_req, sizeof(ws_req) - 1)) return 54;
    if (!find_header_end(c.wire, c.wire_len, &hend) || !parse_http1_general(&c, hend) || !c.is_ws_upgrade)
        return 55;
    conn_reset_buffer(&c);

    puts("{\"result\":\"PASS\",\"checks\":5}");
    return 0;
}
#endif

#ifdef TTRACE_GZIP_PROBE
/* Standalone test entry; the production DLL is built without this define. */
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    unsigned long long target = 0;
    if (sscanf(argv[1], "%llu", &target) != 1) return 2;
    const unsigned char *source = (const unsigned char *)argv[2];
    size_t source_len = strlen(argv[2]);
    unsigned char *wire = NULL, *decoded = NULL;
    size_t decoded_len = 0;
    if (!gzip_compress_exact(source, source_len, (size_t)target, &wire)) return 3;
    int ok = gzip_decompress(wire, (size_t)target, &decoded, &decoded_len)
             && decoded_len == source_len
             && !memcmp(decoded, source, source_len);
    if (decoded) {
        SecureZeroMemory(decoded, decoded_len);
        HeapFree(GetProcessHeap(), 0, decoded);
    }
    SecureZeroMemory(wire, (size_t)target);
    HeapFree(GetProcessHeap(), 0, wire);
    puts(ok ? "{\"result\":\"PASS\"}" : "{\"result\":\"FAIL\"}");
    return ok ? 0 : 1;
}
#endif
