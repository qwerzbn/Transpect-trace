/* Multi-runtime dual-layer native request & egress gate (Windows x64).
 *
 * Supports two statically verified in-process TLS backends:
 *   - TTRACE_TLS_OPENSSL=1   : OpenSSL 3.x (Node.js `node.exe` for Pi / Gemini / etc.)
 *   - TTRACE_TLS_BORINGSSL=1 : BoringSSL   (Bun `bun.exe` / standalone binaries for OMP / Pi / etc.)
 *
 * Layer 1 (TLS plaintext): intercepts SSL_write / SSL_write_ex before encryption,
 *   classifies multi-provider HTTP/1.1 model routes (Anthropic Messages, OpenAI
 *   Chat Completions, OpenAI Responses, Google Gemini generateContent) into
 *   `model.request` and all other HTTP/WS/raw TCP into `network.egress`.
 * Cryptographic bridge: records FNV-1a hashes of sealed TLS records produced by
 *   OpenSSL BIO_write(wbio) or BoringSSL tls_seal_record().
 * Layer 2 (WinSock): intercepts ws2_32!send / WSASend / sendto / WSASendTo /
 *   closesocket. Verified TLS ciphertext passes; forged TLS fails closed; plain
 *   HTTP/WS/TCP/UDP/DNS is inspected via `network.egress`; UDP/443 QUIC is denied.
 * Layer 3 (Tool exec): intercepts kernelbase!CreateProcessW via `tool.exec`.
 *
 * Lease semantics: ACTIVE asks the local pipe, STOPPED passes through, LOST
 * fails closed. Zero network proxies; preserves the client's original TLS. */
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

#if !defined(TTRACE_TLS_OPENSSL)
#define TTRACE_TLS_OPENSSL 0
#endif
#if !defined(TTRACE_TLS_BORINGSSL)
#define TTRACE_TLS_BORINGSSL 0
#endif
#if !defined(TTRACE_TLS_GOTLS)
#define TTRACE_TLS_GOTLS 0
#endif
#if (TTRACE_TLS_OPENSSL + TTRACE_TLS_BORINGSSL + TTRACE_TLS_GOTLS) != 1
#error "Select exactly one TLS backend: TTRACE_TLS_OPENSSL=1, TTRACE_TLS_BORINGSSL=1, or TTRACE_TLS_GOTLS=1"
#endif
#ifndef TTRACE_EXPECTED_HASH
#error "TTRACE_EXPECTED_HASH (exact executable SHA-256) is required"
#endif
#ifndef TTRACE_CLIENT_DIR
#define TTRACE_CLIENT_DIR L"agent-guard"
#endif

#if TTRACE_TLS_OPENSSL
#if !defined(SSL_WRITE_RVA) || !defined(SSL_WRITE_PREFIX_BYTES) || \
    !defined(SSL_FREE_RVA) || !defined(SSL_FREE_PREFIX_BYTES) || \
    !defined(SSL_GET_WBIO_RVA) || !defined(SSL_GET_WBIO_PREFIX_BYTES) || \
    !defined(SSL_SET_BIO_RVA) || !defined(SSL_SET_BIO_PREFIX_BYTES) || \
    !defined(SSL_CONNECT_RVA) || !defined(SSL_CONNECT_PREFIX_BYTES) || \
    !defined(SSL_DO_HANDSHAKE_RVA) || !defined(SSL_DO_HANDSHAKE_PREFIX_BYTES) || \
    !defined(SSL_READ_RVA) || !defined(SSL_READ_PREFIX_BYTES) || \
    !defined(SSL_SHUTDOWN_RVA) || !defined(SSL_SHUTDOWN_PREFIX_BYTES) || \
    !defined(BIO_WRITE_RVA) || !defined(BIO_WRITE_PREFIX_BYTES)
#error "Validated OpenSSL hook RVAs and entry prefixes are required"
#endif
#if !(defined(ERR_NEW_RVA) && defined(ERR_NEW_PREFIX_BYTES) && \
      defined(ERR_SET_ERROR_RVA) && defined(ERR_SET_ERROR_PREFIX_BYTES)) && \
    !(defined(ERR_PUT_ERROR_RVA) && defined(ERR_PUT_ERROR_PREFIX_BYTES))
#error "Validated OpenSSL error reporting RVAs (ERR_new/ERR_set_error or ERR_put_error) are required"
#endif
#endif

#if TTRACE_TLS_BORINGSSL
#if !defined(SSL_WRITE_RVA) || !defined(SSL_WRITE_PREFIX_BYTES) || \
    !defined(ERR_PUT_ERROR_RVA) || !defined(ERR_PUT_ERROR_PREFIX_BYTES) || \
    !defined(TLS_SEAL_RECORD_RVA) || !defined(TLS_SEAL_RECORD_PREFIX_BYTES)
#error "Validated BoringSSL hook RVAs and entry prefixes are required"
#endif
#endif

#if TTRACE_TLS_GOTLS
#if !defined(GO_TLS_WRITE_RVA) || !defined(GO_TLS_WRITE_PREFIX_BYTES) || \
    !defined(GO_TLS_RAW_WRITE_RVA) || !defined(GO_TLS_RAW_WRITE_PREFIX_BYTES) || \
    !defined(GO_TLS_CLOSE_RVA) || !defined(GO_TLS_CLOSE_PREFIX_BYTES)
#error "Validated Go crypto/tls hook RVAs and entry prefixes are required"
#endif
#endif

#define BODY_LIMIT (16u * 1024u * 1024u)
#define HEADER_LIMIT (64u * 1024u)
#define FRAME_LIMIT (100u * 1024u * 1024u)
#define REDACTED_LIMIT (18u * 1024u * 1024u)
#define DECISION_MS 60000u
#define CONTROL_MS 2000u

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

enum { LEASE_ACTIVE, LEASE_STOPPED, LEASE_LOST };
enum { DENY_KILL, DENY_RETURN0, DENY_RETURNFAIL, DENY_RETURNLEN };

/* ---- Content-free diagnostics & process verification ---- */

static void record_diag_sizes(const char *tag, size_t a, size_t b, size_t c) {
    wchar_t root[32768];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", root, 32768);
    if (!n || n >= 32768) return;
    wchar_t base_dir[32800], dir[32840], path[32900];
    swprintf(base_dir, 32800, L"%ls\\TranspectTrace", root);
    swprintf(dir, 32840, L"%ls\\TranspectTrace\\%ls", root, TTRACE_CLIENT_DIR);
    CreateDirectoryW(base_dir, NULL);
    CreateDirectoryW(dir, NULL);
    swprintf(path, 32900, L"%ls\\diagnostics.jsonl", dir);
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    char line[256];
    int wrote = snprintf(line, sizeof(line),
                         "{\"tag\":\"%s\",\"pid\":%lu,\"tick\":%llu,"
                         "\"a\":%llu,\"b\":%llu,\"c\":%llu}\n",
                         tag, GetCurrentProcessId(), (unsigned long long)GetTickCount64(),
                         (unsigned long long)a, (unsigned long long)b, (unsigned long long)c);
    if (wrote > 0 && wrote < (int)sizeof(line)) {
        DWORD done = 0;
        WriteFile(file, line, (DWORD)wrote, &done, NULL);
    }
    CloseHandle(file);
}

__declspec(noreturn) static void fail_stop_len(const char *reason, size_t length) {
    record_diag_sizes(reason, length, 76, 0);
    TerminateProcess(GetCurrentProcess(), 76);
    ExitProcess(76);
    for (;;) {}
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
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    DWORD size = 0, written = 0, count;
    unsigned char digest[32], block[65536];
    int ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0;
    if (ok) ok = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&size,
                                   sizeof(size), &written, 0) == 0;
    unsigned char *object = ok ? HeapAlloc(GetProcessHeap(), 0, size) : NULL;
    if (ok) ok = object && BCryptCreateHash(algorithm, &hash, object, size, NULL, 0, 0) == 0;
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

/* ---- Local named-pipe policy protocol ---- */

static int io(HANDLE pipe, void *buffer, DWORD bytes, int writing, ULONGLONG deadline) {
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
        if ((size_t)length != strlen(key) || memcmp(json + tokens[i].start, key, length)) continue;
        if (found++ || tokens[i + 1].type != JSMN_STRING) return 0;
        length = tokens[i + 1].end - tokens[i + 1].start;
        if (length < 0 || (size_t)length >= capacity) return 0;
        memcpy(output, json + tokens[i + 1].start, length);
        output[length] = 0;
    }
    return found == 1;
}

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

static int decision_shape(const char *json, size_t bytes,
                          const jsmntok_t *tokens, int count) {
    if ((count != 13 && count != 15) || tokens[0].type != JSMN_OBJECT) return 0;
    size_t p = 0;
    while (p < bytes && whitespace(json[p])) ++p;
    if (p != (size_t)tokens[0].start || json[p++] != '{') return 0;
    for (int i = 1; i < count; i += 2) {
        if (tokens[i].type != JSMN_STRING || tokens[i].parent != 0 ||
            tokens[i + 1].type != JSMN_STRING || tokens[i + 1].parent != i) return 0;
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

static int lease_state(void) {
    if (!lease_mutex) return LEASE_LOST;
    DWORD state = WaitForSingleObject(lease_mutex, 0);
    if (state == WAIT_TIMEOUT) return LEASE_ACTIVE;
    if (state != WAIT_OBJECT_0 && state != WAIT_ABANDONED_0) return LEASE_LOST;
    ReleaseMutex(lease_mutex);
    if (lease_stop_event && WaitForSingleObject(lease_stop_event, 0) == WAIT_OBJECT_0)
        return LEASE_STOPPED;
    return LEASE_LOST;
}

static int controller_active(void) {
    return lease_state() == LEASE_ACTIVE;
}

static int deny_mode(void) {
    char mode[32] = {0};
    DWORD got = GetEnvironmentVariableA("TTRACE_DENY_MODE", mode, sizeof(mode));
    if (got == 0 || got >= sizeof(mode)) return DENY_RETURNFAIL;
    if (!strcmp(mode, "kill")) return DENY_KILL;
    if (!strcmp(mode, "return0")) return DENY_RETURN0;
    if (!strcmp(mode, "returnlen")) return DENY_RETURNLEN;
    return DENY_RETURNFAIL;
}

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
        HeapFree(GetProcessHeap(), 0, frame);
        return 0;
    }
    size_t length = (size_t)prefix;
    length += quote(frame + length, body ? body : (const unsigned char *)"", body_length);
    frame[length++] = '}';
    if (length > FRAME_LIMIT || GetTickCount64() >= deadline) {
        SecureZeroMemory(frame, capacity);
        HeapFree(GetProcessHeap(), 0, frame);
        return 0;
    }
    HANDLE pipe = INVALID_HANDLE_VALUE;
    do {
        pipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) break;
        ULONGLONG now = GetTickCount64();
        if (now >= deadline || !WaitNamedPipeW(pipe_name, (DWORD)(deadline - now))) break;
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
            jsmn_parser parser;
            jsmntok_t tokens[128];
            jsmn_init(&parser);
            int count = jsmn_parse(&parser, reply, reply_length, tokens, 128);
            char schema[80], matched_id[64], decision[32], action[32];
            char reason[1024], version[128];
            allowed = GetTickCount64() < deadline &&
                controller_active() &&
                decision_shape(reply, reply_length, tokens, count) &&
                json_field(reply, tokens, count, "reason", reason, sizeof(reason)) &&
                json_field(reply, tokens, count, "policy_version", version, sizeof(version)) &&
                json_field(reply, tokens, count, "schema", schema, sizeof(schema)) &&
                !strcmp(schema, "transpect.guard.decision/1.0") &&
                json_field(reply, tokens, count, "request_id", matched_id, sizeof(matched_id)) &&
                !strcmp(matched_id, request_id) &&
                json_field(reply, tokens, count, "decision", decision, sizeof(decision)) &&
                json_field(reply, tokens, count, "action", action, sizeof(action)) &&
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
                    allowed = 0;
                    HeapFree(GetProcessHeap(), 0, redacted);
                } else {
                    allowed = 0;
                }
            }
        }
        if (reply) {
            SecureZeroMemory(reply, REDACTED_LIMIT + 65536);
            HeapFree(GetProcessHeap(), 0, reply);
        }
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

/* ---- HTTP/1.1 multi-provider routing, gzip & chunked decoding ---- */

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

static int header_value(const unsigned char *line, size_t length, const char *expected) {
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

static int path_ends_with(const unsigned char *path, size_t path_len, const char *suffix) {
    size_t slen = strlen(suffix);
    return path_len >= slen && !memcmp(path + path_len - slen, suffix, slen);
}

static int request_prefix_ok(const unsigned char *data, size_t length) {
    static const char *const methods[] = {
        "POST ", "GET ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); ++i) {
        size_t mlen = strlen(methods[i]);
        if (length >= mlen && !memcmp(data, methods[i], mlen)) return 1;
    }
    return 0;
}

/* Recognize multi-provider HTTP/1.1 model inference endpoints:
 *   - Anthropic Messages : .../v1/messages, .../v1/messages/count_tokens
 *   - OpenAI Chat        : .../v1/chat/completions, .../chat/completions
 *   - OpenAI Responses   : .../v1/responses, .../responses
 *   - Google Gemini/Vtx  : ...:generateContent, ...:streamGenerateContent
 * All other HTTP requests still undergo full `network.egress` DLP inspection. */
static int model_request_line(const unsigned char *data, size_t length) {
    if (length < 16 || memcmp(data, "POST ", 5)) return 0;
    size_t start = 5, end = 5;
    while (end < length && data[end] != ' ' && data[end] != '?') {
        if (data[end] == '\r' || data[end] == '\n') return 0;
        ++end;
    }
    size_t path_len = end - start;
    if (path_len < 10) return 0;
    const unsigned char *path = data + start;
    return path_ends_with(path, path_len, "/v1/messages") ||
           path_ends_with(path, path_len, "/v1/messages/count_tokens") ||
           path_ends_with(path, path_len, "/v1/chat/completions") ||
           path_ends_with(path, path_len, "/chat/completions") ||
           path_ends_with(path, path_len, "/v1/responses") ||
           path_ends_with(path, path_len, "/responses") ||
           path_ends_with(path, path_len, ":generateContent") ||
           path_ends_with(path, path_len, ":streamGenerateContent");
}

static int gzip_decompress(const unsigned char *src, size_t src_len,
                           unsigned char **out, size_t *out_len) {
    if (src_len < 18) return 0;
    size_t p = 0;
    if (src[p] != 0x1f || src[p + 1] != 0x8b || src[p + 2] != 8) return 0;
    unsigned int flg = src[3];
    if (flg & 0xe0) return 0;
    p += 10;
    if (flg & 4) {
        if (p + 2 > src_len) return 0;
        size_t xlen = src[p] | ((size_t)src[p + 1] << 8);
        p += 2 + xlen;
        if (p > src_len) return 0;
    }
    if (flg & 8) { while (p < src_len && src[p]) ++p; if (++p > src_len) return 0; }
    if (flg & 16) { while (p < src_len && src[p]) ++p; if (++p > src_len) return 0; }
    if (flg & 2) { if (p + 2 > src_len) return 0; p += 2; }
    if (p + 8 > src_len) return 0;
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
    stream.next_in = src;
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
    gz[3] = padding ? 8 : 0;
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

static int rebuild_redacted_wire(const unsigned char *wire, size_t wire_length,
                                 size_t body_start, int gzip, int chunked,
                                 const unsigned char *redacted, size_t redacted_len,
                                 unsigned char **out, size_t *out_len) {
    if (body_start > wire_length) return 0;
    if (chunked) {
        if (gzip) return 0;
        char chunk_hdr[32];
        int hlen = snprintf(chunk_hdr, sizeof(chunk_hdr), "%llx\r\n",
                            (unsigned long long)redacted_len);
        if (hlen <= 0 || hlen >= (int)sizeof(chunk_hdr)) return 0;
        size_t total = body_start + (size_t)hlen + redacted_len + 7u;
        unsigned char *rebuilt = HeapAlloc(GetProcessHeap(), 0, total);
        if (!rebuilt) return 0;
        size_t pos = 0;
        memcpy(rebuilt + pos, wire, body_start); pos += body_start;
        memcpy(rebuilt + pos, chunk_hdr, (size_t)hlen); pos += (size_t)hlen;
        memcpy(rebuilt + pos, redacted, redacted_len); pos += redacted_len;
        memcpy(rebuilt + pos, "\r\n0\r\n\r\n", 7); pos += 7;
        *out = rebuilt;
        *out_len = pos;
        return 1;
    }
    size_t original_body_len = wire_length - body_start;
    unsigned char *body = NULL;
    if (gzip) {
        if (!gzip_compress_exact(redacted, redacted_len, original_body_len, &body)) return 0;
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

/* ---- Layer 3: Tool execution gate (CreateProcessW) ---- */

static char *utf8_of(LPCWSTR value, int *length) {
    *length = 0;
    if (!value) return NULL;
    int required = WideCharToMultiByte(CP_UTF8, 0, value, -1, NULL, 0, NULL, NULL);
    if (required <= 0) return NULL;
    char *result = HeapAlloc(GetProcessHeap(), 0, (size_t)required);
    if (!result) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, value, -1, result, required, NULL, NULL) != required) {
        HeapFree(GetProcessHeap(), 0, result);
        return NULL;
    }
    *length = required - 1;
    return result;
}

static int tool_exec_policy(LPCWSTR application, LPCWSTR command, LPCWSTR directory) {
    int app_length, cmd_length, dir_length;
    char *app = utf8_of(application, &app_length);
    char *cmd = utf8_of(command, &cmd_length);
    char *dir = utf8_of(directory, &dir_length);
    int allowed = 0;
    size_t capacity = ((size_t)app_length + cmd_length + dir_length) * 6 + 128;
    char *payload = HeapAlloc(GetProcessHeap(), 0, capacity);
    if (payload && (!application || app) && (!command || cmd) && (!directory || dir)) {
        static const char a[] = "{\"application\":";
        static const char c[] = ",\"command_line\":";
        static const char d[] = ",\"cwd\":";
        size_t n = 0;
        memcpy(payload + n, a, sizeof(a) - 1); n += sizeof(a) - 1;
        n += quote(payload + n, (const unsigned char *)(app ? app : ""), (size_t)app_length);
        memcpy(payload + n, c, sizeof(c) - 1); n += sizeof(c) - 1;
        n += quote(payload + n, (const unsigned char *)(cmd ? cmd : ""), (size_t)cmd_length);
        memcpy(payload + n, d, sizeof(d) - 1); n += sizeof(d) - 1;
        n += quote(payload + n, (const unsigned char *)(dir ? dir : ""), (size_t)dir_length);
        payload[n++] = '}'; payload[n] = 0;
        allowed = policy("tool.exec", (const unsigned char *)payload, n,
                         GetTickCount64() + upload_reply_wait_ms(payload, n, DECISION_MS),
                         NULL, NULL);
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

/* ---- Cryptographic TLS record seal bridge -> WinSock ---- */

#define SEAL_SLOTS 4096u
#define SEAL_FIFO_CAP 2048u

typedef struct { uint64_t hash; uint32_t len; uint32_t count; uint32_t hold; } SealEntry;
typedef struct { uint64_t hash; uint32_t len; } SealKey;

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
            if (e->count == 0) e->hold = 0;
            return;
        }
    }
}

static void seal_inc_locked(uint64_t hash, uint32_t len, uint32_t hold) {
    uint32_t mask = SEAL_SLOTS - 1u;
    uint32_t idx = (uint32_t)(hash ^ ((uint64_t)len * 2654435761ULL)) & mask;
    SealEntry *reuse = NULL;
    for (uint32_t step = 0; step < SEAL_SLOTS; ++step) {
        SealEntry *e = &seal_table[(idx + step) & mask];
        if (!e->hash) {
            SealEntry *dst = reuse ? reuse : e;
            dst->hash = hash; dst->len = len; dst->count = 1; dst->hold = hold;
            return;
        }
        if (e->hash == hash && e->len == len) {
            e->count++;
            e->hold = hold;
            return;
        }
        if (e->count == 0 && !reuse) reuse = e;
    }
    if (reuse) { reuse->hash = hash; reuse->len = len; reuse->count = 1; reuse->hold = hold; }
}

static uint32_t seal_lookup_locked(uint64_t hash, uint32_t len, uint32_t *out_hold) {
    uint32_t mask = SEAL_SLOTS - 1u;
    uint32_t idx = (uint32_t)(hash ^ ((uint64_t)len * 2654435761ULL)) & mask;
    for (uint32_t step = 0; step < SEAL_SLOTS; ++step) {
        SealEntry *e = &seal_table[(idx + step) & mask];
        if (!e->hash) return 0;
        if (e->hash == hash && e->len == len) {
            if (out_hold) *out_hold = e->hold;
            return e->count;
        }
    }
    return 0;
}

static void seal_register_ex(const unsigned char *rec, size_t len, int hold) {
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
    seal_inc_locked(h, rlen, hold ? 1u : 0u);
    ReleaseSRWLockExclusive(&seal_lock);
}

#if TTRACE_TLS_BORINGSSL
static void seal_register(const unsigned char *rec, size_t len) {
    seal_register_ex(rec, len, 0);
}
#endif

static int seal_verify_and_consume(const SealKey *keys, size_t n, int *out_hold) {
    if (out_hold) *out_hold = 0;
    if (!n) return 1;
    int any_hold = 0;
    AcquireSRWLockExclusive(&seal_lock);
    for (size_t i = 0; i < n; ++i) {
        uint32_t needed = 1, hflag = 0;
        for (size_t j = 0; j < i; ++j) {
            if (keys[j].hash == keys[i].hash && keys[j].len == keys[i].len) needed++;
        }
        if (seal_lookup_locked(keys[i].hash, keys[i].len, &hflag) < needed) {
            ReleaseSRWLockExclusive(&seal_lock);
            return 0;
        }
        if (hflag) any_hold = 1;
    }
    for (size_t i = 0; i < n; ++i) seal_dec_locked(keys[i].hash, keys[i].len);
    ReleaseSRWLockExclusive(&seal_lock);
    if (out_hold) *out_hold = any_hold;
    return 1;
}

/* ---- Per-SOCKET TLS tracking table ---- */

#define SOCK_SLOTS 512u

typedef struct {
    SOCKET sock;
    int in_use;
    int is_tls;
    size_t tls_verified_rem;
    unsigned char *held_wire;
    size_t held_len;
    size_t held_cap;
    ULONGLONG last_tick;
} SockMeta;

static SRWLOCK sock_lock = SRWLOCK_INIT;
static SockMeta sock_table[SOCK_SLOTS];

static void sock_free_held_locked(SockMeta *m) {
    if (m->held_wire) {
        SecureZeroMemory(m->held_wire, m->held_cap);
        HeapFree(GetProcessHeap(), 0, m->held_wire);
        m->held_wire = NULL;
    }
    m->held_len = 0;
    m->held_cap = 0;
}

static SockMeta *sock_find_locked(SOCKET s, int create) {
    SockMeta *empty = NULL, *oldest = NULL;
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
    sock_free_held_locked(dst);
    memset(dst, 0, sizeof(*dst));
    dst->sock = s;
    dst->in_use = 1;
    dst->last_tick = GetTickCount64();
    return dst;
}

static void sock_remove(SOCKET s) {
    AcquireSRWLockExclusive(&sock_lock);
    SockMeta *m = sock_find_locked(s, 0);
    if (m) {
        sock_free_held_locked(m);
        memset(m, 0, sizeof(*m));
    }
    ReleaseSRWLockExclusive(&sock_lock);
}

static void sock_discard_held(SOCKET s) {
    AcquireSRWLockExclusive(&sock_lock);
    SockMeta *m = sock_find_locked(s, 0);
    if (m) sock_free_held_locked(m);
    ReleaseSRWLockExclusive(&sock_lock);
}

static int sock_append_held(SOCKET s, const unsigned char *buf, size_t len) {
    AcquireSRWLockExclusive(&sock_lock);
    SockMeta *m = sock_find_locked(s, 1);
    int ok = 0;
    if (m && m->held_len + len <= BODY_LIMIT + HEADER_LIMIT) {
        if (m->held_len + len > m->held_cap) {
            size_t need = m->held_len + len + 4096u;
            size_t dbl = m->held_cap ? (m->held_cap * 2u) : 32768u;
            size_t ncap = dbl > need ? dbl : need;
            if (ncap > BODY_LIMIT + HEADER_LIMIT + 4096u) ncap = BODY_LIMIT + HEADER_LIMIT + 4096u;
            unsigned char *g = HeapAlloc(GetProcessHeap(), 0, ncap);
            if (g) {
                if (m->held_wire && m->held_len) memcpy(g, m->held_wire, m->held_len);
                if (m->held_wire) {
                    SecureZeroMemory(m->held_wire, m->held_cap);
                    HeapFree(GetProcessHeap(), 0, m->held_wire);
                }
                m->held_wire = g;
                m->held_cap = ncap;
            }
        }
        if (m->held_wire && m->held_len + len <= m->held_cap) {
            memcpy(m->held_wire + m->held_len, buf, len);
            m->held_len += len;
            m->is_tls = 1;
            ok = 1;
        }
    }
    ReleaseSRWLockExclusive(&sock_lock);
    return ok;
}

static int sock_take_held(SOCKET s, unsigned char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    AcquireSRWLockExclusive(&sock_lock);
    SockMeta *m = sock_find_locked(s, 0);
    if (m && m->held_wire && m->held_len > 0) {
        *out_buf = m->held_wire;
        *out_len = m->held_len;
        m->held_wire = NULL;
        m->held_len = 0;
        m->held_cap = 0;
    }
    ReleaseSRWLockExclusive(&sock_lock);
    return *out_buf != NULL;
}

static int ws2_try_consume_tls(SOCKET s, const unsigned char *buf, size_t len,
                               size_t *out_skip, int *out_was_tls, int *out_hold) {
    *out_skip = 0;
    *out_was_tls = 0;
    if (out_hold) *out_hold = 0;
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

    SealKey stack_keys[64];
    SealKey *keys = stack_keys;
    size_t key_cap = 64, nkeys = 0, off = skip;
    int parse_ok = 1;
    while (off < len) {
        if (off + 5 > len) { parse_ok = 0; break; }
        unsigned char rtype = buf[off], maj = buf[off + 1];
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
    int matched = parse_ok && (nkeys > 0) && seal_verify_and_consume(keys, nkeys, out_hold);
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
       CONN_WEBSOCKET = 4, CONN_DENYING = 5, CONN_FLUSHING = 6,
       CONN_HTTP2_PREFACE = 7, CONN_HTTP2 = 8 };

struct H2State;
static void h2_state_free(struct H2State *h2);

typedef struct {
    SRWLOCK lock;
    volatile LONG refcount;
    int in_use;
    int kind;
    uintptr_t handle;
    int state;
    int is_model;
    int is_json_ct;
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
    unsigned char *flush_buf;
    size_t flush_len;
    size_t flush_off;
    size_t flush_chunk_len;
    uint64_t flush_chunk_hash;
    int flush_next_state;
    struct H2State *h2;
    int go_deny_active;
    int go_hold_cipher;
    int go_pending_morestack;
    uint64_t go_last_g;
    uint64_t go_last_caller_pc;
    size_t go_last_len;
    uint64_t go_last_hash;
    ULONGLONG go_last_tick;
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
    c->wire_len = 0; c->wire_cap = 0; c->body_start = 0; c->content_length = 0;
    c->is_model = 0; c->is_json_ct = 0; c->is_gzip = 0; c->unknown_encoding = 0;
    c->is_chunked = 0; c->is_ws_upgrade = 0;
    c->target_off = c->target_len = 0; c->host_off = c->host_len = 0;
}

static void conn_reset_flush(ConnSlot *c) {
    if (c->flush_buf) {
        SecureZeroMemory(c->flush_buf, c->flush_len);
        HeapFree(GetProcessHeap(), 0, c->flush_buf);
        c->flush_buf = NULL;
    }
    c->flush_len = 0; c->flush_off = 0;
    c->flush_chunk_len = 0; c->flush_chunk_hash = 0;
    c->flush_next_state = CONN_IDLE;
}

static ConnSlot *conn_acquire(int kind, uintptr_t handle, int create) {
    AcquireSRWLockExclusive(&conn_table_lock);
    ConnSlot *empty = NULL, *oldest = NULL;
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
    if (!create) { ReleaseSRWLockExclusive(&conn_table_lock); return NULL; }
    ConnSlot *dst = empty ? empty : oldest;
    if (!dst) { ReleaseSRWLockExclusive(&conn_table_lock); return NULL; }
    dst->in_use = 1; dst->kind = kind; dst->handle = handle;
    dst->last_tick = GetTickCount64();
    InterlockedIncrement(&dst->refcount);
    ReleaseSRWLockExclusive(&conn_table_lock);
    AcquireSRWLockExclusive(&dst->lock);
    conn_reset_buffer(dst);
    conn_reset_flush(dst);
    if (dst->h2) { h2_state_free(dst->h2); dst->h2 = NULL; }
    dst->go_deny_active = 0; dst->go_hold_cipher = 0; dst->go_pending_morestack = 0;
    dst->go_last_g = 0; dst->go_last_caller_pc = 0; dst->go_last_len = 0; dst->go_last_hash = 0;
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
        conn_reset_flush(found);
        if (found->h2) { h2_state_free(found->h2); found->h2 = NULL; }
        found->go_deny_active = 0; found->go_hold_cipher = 0; found->go_pending_morestack = 0;
        found->state = CONN_IDLE; found->handle = 0; found->kind = 0;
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
            dst[w++] = b; i++;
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
            dst[w++] = ' '; bad++; i++;
        }
    }
    dst[w] = 0;
    *out = dst; *out_len = w;
    if (non_printable_count) *non_printable_count = bad;
    return 1;
}

static int complete_http_text(const unsigned char *src, size_t len,
                              unsigned char **out, size_t *out_len) {
    size_t replaced = 0;
    if (len > INT_MAX || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            (const char *)src, (int)len, NULL, 0)) return 0;
    if (!sanitize_utf8_for_dlp(src, len, out, out_len, &replaced)) return 0;
    if (!replaced) return 1;
    SecureZeroMemory(*out, *out_len);
    HeapFree(GetProcessHeap(), 0, *out);
    *out = NULL; *out_len = 0;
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

static int parse_http1_general(ConnSlot *c, size_t hdr_end) {
    const unsigned char *buf = c->wire;
    size_t line_end = 0;
    while (line_end + 1 < hdr_end && !(buf[line_end] == '\r' && buf[line_end + 1] == '\n'))
        ++line_end;
    if (line_end < 12) return 0;
    size_t sp1 = 0;
    while (sp1 < line_end && buf[sp1] != ' ') ++sp1;
    if (sp1 == 0 || sp1 + 1 >= line_end) return 0;
    size_t sp2 = sp1 + 1;
    while (sp2 < line_end && buf[sp2] != ' ') ++sp2;
    if (sp2 <= sp1 + 1 || sp2 + 9 != line_end || memcmp(buf + sp2, " HTTP/1.", 8)) return 0;

    c->target_off = 0; c->target_len = sp2;
    c->body_start = hdr_end + 4;
    c->content_length = 0; c->is_gzip = 0; c->unknown_encoding = 0;
    c->is_chunked = 0; c->is_ws_upgrade = 0; c->is_json_ct = 0;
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
        } else if (header_key(line, size, "content-type")) {
            size_t q = strlen("content-type") + 1;
            if (header_value(line + q, size - q, "application/json")) c->is_json_ct = 1;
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

static int dechunk_http_body(const unsigned char *src, size_t len,
                             unsigned char **out, size_t *out_len) {
    size_t p = 0, total = 0;
    while (1) {
        size_t line_start = p;
        while (p + 1 < len && !(src[p] == '\r' && src[p + 1] == '\n')) ++p;
        if (p + 1 >= len) return 0;
        size_t hex_end = line_start, chunk_sz = 0, digits = 0;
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
            if (p + 2 <= len && src[p] == '\r' && src[p + 1] == '\n') break;
            int found_end = 0;
            for (size_t k = p; k + 3 < len; ++k) {
                if (src[k] == '\r' && src[k + 1] == '\n' &&
                    src[k + 2] == '\r' && src[k + 3] == '\n') { found_end = 1; break; }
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
    p = 0; size_t w = 0;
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
    *out = buf; *out_len = w;
    return 1;
}

typedef size_t (*EmitFn)(void *emit_ctx, const unsigned char *buf, size_t len);
typedef int (*DenyFn)(void *emit_ctx, int mode, size_t chunk_len, size_t policy_len);

static int conn_emit_or_flush(ConnSlot *c, const unsigned char *send_buf, size_t send_len,
                              int next_state, const unsigned char *orig_chunk, size_t chunk_len,
                              void *emit_ctx, EmitFn emit_fn) {
    size_t wrote = emit_fn(emit_ctx, send_buf, send_len);
    if (wrote == send_len) {
        conn_reset_buffer(c);
        conn_reset_flush(c);
        c->state = next_state;
        return (int)chunk_len;
    }
    if (c->kind == CONN_KIND_SSL && wrote < send_len) {
        size_t rem = send_len - wrote;
        unsigned char *copy = HeapAlloc(GetProcessHeap(), 0, rem);
        if (copy) {
            memcpy(copy, send_buf + wrote, rem);
            conn_reset_buffer(c);
            conn_reset_flush(c);
            c->flush_buf = copy;
            c->flush_len = rem;
            c->flush_off = 0;
            c->flush_chunk_len = chunk_len;
            c->flush_chunk_hash = fnv1a_64(orig_chunk, chunk_len);
            c->flush_next_state = next_state;
            c->state = CONN_FLUSHING;
            return -1;
        }
    }
    conn_reset_buffer(c);
    conn_reset_flush(c);
    c->state = CONN_IDLE;
    return -1;
}

static int conn_decide_http(ConnSlot *c, const unsigned char *chunk_data, size_t chunk_len,
                            void *emit_ctx, EmitFn emit_fn, DenyFn deny_fn) {
    if (c->unknown_encoding) {
        conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), chunk_len, c->wire_len);
    }
    const unsigned char *raw_body = c->wire + c->body_start;
    size_t raw_body_len = c->wire_len > c->body_start ? (c->wire_len - c->body_start) : 0;
    unsigned char *dechunked = NULL;
    size_t dechunked_len = 0;
    if (c->is_chunked && raw_body_len > 0) {
        int dc = dechunk_http_body(raw_body, raw_body_len, &dechunked, &dechunked_len);
        if (dc <= 0) {
            conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
        }
        raw_body = dechunked; raw_body_len = dechunked_len;
    }
    unsigned char *inflated = NULL;
    size_t inflated_len = 0;
    if (c->is_gzip && raw_body_len > 0) {
        if (!gzip_decompress(raw_body, raw_body_len, &inflated, &inflated_len)) {
            if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }
            conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
        }
        raw_body = inflated; raw_body_len = inflated_len;
    }

    if (c->is_model) {
        if (!c->is_json_ct || raw_body_len == 0 ||
            (!c->is_chunked && c->wire_len != c->body_start + c->content_length)) {
            if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
            if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }
            conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
        }
        DWORD wait_ms = model_reply_wait_ms(raw_body, raw_body_len, DECISION_MS);
        char *redacted = NULL;
        size_t redacted_len = 0;
        int allowed = policy_ex("model.request", "http", raw_body, raw_body_len,
                                GetTickCount64() + wait_ms, &redacted, &redacted_len);
        if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
        if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }
        if (allowed || lease_state() == LEASE_STOPPED) {
            unsigned char *send_buf = c->wire;
            size_t send_len = c->wire_len;
            unsigned char *rebuilt = NULL;
            if (allowed && redacted && redacted_len) {
                if (!c->is_gzip && !c->is_chunked && redacted_len == raw_body_len) {
                    memcpy(c->wire + c->body_start, redacted, redacted_len);
                } else {
                    if (!rebuild_redacted_wire(c->wire, c->wire_len, c->body_start,
                                               c->is_gzip, c->is_chunked,
                                               (const unsigned char *)redacted,
                                               redacted_len, &rebuilt, &send_len)) {
                        SecureZeroMemory(redacted, redacted_len);
                        HeapFree(GetProcessHeap(), 0, redacted);
                        conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING;
                        return deny_fn(emit_ctx, deny_mode(), chunk_len, raw_body_len);
                    }
                    send_buf = rebuilt;
                }
            }
            int rc = conn_emit_or_flush(c, send_buf, send_len, CONN_IDLE,
                                        chunk_data, chunk_len, emit_ctx, emit_fn);
            if (rebuilt) { SecureZeroMemory(rebuilt, send_len); HeapFree(GetProcessHeap(), 0, rebuilt); }
            if (redacted) { SecureZeroMemory(redacted, redacted_len); HeapFree(GetProcessHeap(), 0, redacted); }
            return rc;
        }
        if (redacted) { SecureZeroMemory(redacted, redacted_len); HeapFree(GetProcessHeap(), 0, redacted); }
        conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING; c->deny_return_mode = deny_mode();
        return deny_fn(emit_ctx, c->deny_return_mode, chunk_len, raw_body_len);
    }

    /* Non-model HTTP/1.1: inspect request line + Host + complete UTF-8 body. */
    unsigned char *clean_body = NULL;
    size_t clean_body_len = 0;
    if (raw_body_len > 0) {
        if (!complete_http_text(raw_body, raw_body_len, &clean_body, &clean_body_len)) {
            if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
            if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }
            conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING;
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
        allowed = policy_ex("network.egress", "http", insp, n,
                            GetTickCount64() + DECISION_MS, NULL, NULL);
        SecureZeroMemory(insp, insp_cap);
        HeapFree(GetProcessHeap(), 0, insp);
    }
    if (clean_body) { SecureZeroMemory(clean_body, clean_body_len); HeapFree(GetProcessHeap(), 0, clean_body); }
    if (inflated) { SecureZeroMemory(inflated, inflated_len); HeapFree(GetProcessHeap(), 0, inflated); }
    if (dechunked) { SecureZeroMemory(dechunked, dechunked_len); HeapFree(GetProcessHeap(), 0, dechunked); }

    if (allowed || lease_state() == LEASE_STOPPED) {
        int next_state = c->is_ws_upgrade ? CONN_WEBSOCKET : CONN_IDLE;
        return conn_emit_or_flush(c, c->wire, c->wire_len, next_state,
                                  chunk_data, chunk_len, emit_ctx, emit_fn);
    }
    size_t denied_len = c->wire_len;
    conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_DENYING; c->deny_return_mode = deny_mode();
    return deny_fn(emit_ctx, c->deny_return_mode, chunk_len, denied_len);
}

/* RFC 6455 client WebSocket frame unmasking & DLP inspection */
static int conn_process_websocket(ConnSlot *c, const unsigned char *data, size_t len,
                                  void *emit_ctx, EmitFn emit_fn, DenyFn deny_fn) {
    if (!conn_append(c, data, len)) {
        conn_reset_buffer(c); c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), len, len);
    }
    size_t off = 0;
    while (off < c->wire_len) {
        if (off + 2 > c->wire_len) break;
        unsigned char b0 = c->wire[off], b1 = c->wire[off + 1];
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
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, (size_t)plen);
        }
        size_t mask_off = off + hdr;
        size_t payload_off = mask_off + (masked ? 4u : 0u);
        size_t frame_end = payload_off + (size_t)plen;
        if (frame_end > c->wire_len) break;
        if (plen > 0 && opcode != 0x8 && opcode != 0x9 && opcode != 0xa) {
            unsigned char *unmasked = HeapAlloc(GetProcessHeap(), 0, (size_t)plen + 1);
            if (!unmasked) {
                conn_reset_buffer(c); c->state = CONN_DENYING;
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
                conn_reset_buffer(c); c->state = CONN_DENYING; c->deny_return_mode = deny_mode();
                return deny_fn(emit_ctx, c->deny_return_mode, len, (size_t)plen);
            }
        }
        off = frame_end;
    }
    if (off > 0) {
        size_t wrote = emit_fn(emit_ctx, c->wire, off);
        if (wrote == c->wire_len) conn_reset_buffer(c);
        else if (wrote > 0) {
            size_t rem = c->wire_len - wrote;
            memmove(c->wire, c->wire + wrote, rem);
            c->wire_len = rem;
        }
        if (wrote < off) return -1;
    }
    return (int)len;
}

static int conn_process_write(ConnSlot *c, const unsigned char *data, size_t len,
                              const char *raw_proto, void *emit_ctx,
                              EmitFn emit_fn, DenyFn deny_fn);

#include "http2_grpc.h"

static int conn_process_write(ConnSlot *c, const unsigned char *data, size_t len,
                              const char *raw_proto, void *emit_ctx,
                              EmitFn emit_fn, DenyFn deny_fn) {
    if (c->state == CONN_FLUSHING) {
        if (len != c->flush_chunk_len || fnv1a_64(data, len) != c->flush_chunk_hash) {
            conn_reset_buffer(c);
            conn_reset_flush(c);
            c->state = CONN_DENYING;
            c->deny_return_mode = deny_mode();
            return deny_fn(emit_ctx, c->deny_return_mode, len, len);
        }
        size_t rem = c->flush_len - c->flush_off;
        size_t wrote = emit_fn(emit_ctx, c->flush_buf + c->flush_off, rem);
        c->flush_off += wrote;
        if (c->flush_off >= c->flush_len) {
            int next = c->flush_next_state;
            conn_reset_flush(c);
            c->state = next;
            return (int)len;
        }
        return -1;
    }
    if (c->state == CONN_DENYING) {
        if (request_prefix_ok(data, len)) {
            conn_reset_buffer(c); conn_reset_flush(c); c->state = CONN_IDLE;
        } else {
            return deny_fn(emit_ctx, c->deny_return_mode, len, len);
        }
    }
    if (c->state == CONN_WEBSOCKET)
        return conn_process_websocket(c, data, len, emit_ctx, emit_fn, deny_fn);
    if (c->state == CONN_HTTP2 || c->state == CONN_HTTP2_PREFACE)
        return h2_process_write(c, data, len, emit_ctx, emit_fn, deny_fn);
    if (c->state == CONN_IDLE && c->kind == CONN_KIND_SSL && len > 0) {
        size_t chk = len < H2_PREFACE_LEN ? len : H2_PREFACE_LEN;
        if (memcmp(data, H2_PREFACE, chk) == 0) {
            c->state = CONN_HTTP2_PREFACE;
            return h2_process_write(c, data, len, emit_ctx, emit_fn, deny_fn);
        }
    }
    if (c->state == CONN_HTTP_BODY) {
        if (!conn_append(c, data, len)) {
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        size_t have = c->wire_len - c->body_start;
        if (have < c->content_length) return (int)len;
        if (have > c->content_length) {
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, have);
        }
        return conn_decide_http(c, data, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->state == CONN_HTTP_CHUNKED) {
        if (!conn_append(c, data, len)) {
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        unsigned char *probe = NULL;
        size_t probe_len = 0;
        int dc = dechunk_http_body(c->wire + c->body_start, c->wire_len - c->body_start,
                                   &probe, &probe_len);
        if (probe) { SecureZeroMemory(probe, probe_len); HeapFree(GetProcessHeap(), 0, probe); }
        if (dc == 0) return (int)len;
        if (dc < 0) {
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        return conn_decide_http(c, data, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->state == CONN_IDLE && !request_prefix_ok(data, len)) {
        unsigned char *clean = NULL;
        size_t clean_len = 0, non_print = 0;
        int allowed = 0;
        if (sanitize_utf8_for_dlp(data, len, &clean, &clean_len, &non_print)) {
            /* Fail closed on opaque binary / unparsed binary protocols (e.g. forged TLS or HTTP/2). */
            if (len == 0 || non_print * 100u <= len * 35u) {
                allowed = policy_ex("network.egress", raw_proto, clean, clean_len,
                                    GetTickCount64() + DECISION_MS, NULL, NULL);
            }
            SecureZeroMemory(clean, clean_len);
            HeapFree(GetProcessHeap(), 0, clean);
        }
        if (allowed || lease_state() == LEASE_STOPPED)
            return conn_emit_or_flush(c, data, len, CONN_IDLE, data, len, emit_ctx, emit_fn);
        c->state = CONN_DENYING; c->deny_return_mode = deny_mode();
        return deny_fn(emit_ctx, c->deny_return_mode, len, len);
    }

    if (!conn_append(c, data, len)) {
        conn_reset_buffer(c); c->state = CONN_DENYING;
        return deny_fn(emit_ctx, deny_mode(), len, len);
    }
    size_t hdr_end = 0;
    if (!find_header_end(c->wire, c->wire_len, &hdr_end)) {
        if (c->wire_len >= HEADER_LIMIT) {
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, c->wire_len);
        }
        c->state = CONN_HTTP_HDR;
        return (int)len;
    }
    if (!parse_http1_general(c, hdr_end)) {
        conn_reset_buffer(c); c->state = CONN_DENYING;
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
            conn_reset_buffer(c); c->state = CONN_DENYING;
            return deny_fn(emit_ctx, deny_mode(), len, len);
        }
        return conn_decide_http(c, data, len, emit_ctx, emit_fn, deny_fn);
    }
    if (c->content_length > 0 && body_have < c->content_length) {
        c->state = CONN_HTTP_BODY;
        return (int)len;
    }
    return conn_decide_http(c, data, len, emit_ctx, emit_fn, deny_fn);
}

/* ==========================================================================
 * Layer 1: TLS Plaintext Interception (OpenSSL 3.x / BoringSSL / Go crypto/tls)
 * ========================================================================== */

#if TTRACE_TLS_OPENSSL || TTRACE_TLS_GOTLS

/* Per-wbio/conn TLS record framer: extracts complete 5-byte-header TLS records
 * and registers them in seal_table. For Go crypto/tls multi-chunk holds, only
 * ApplicationData records (0x17) are held; handshakes/alerts pass immediately. */
#define WBIO_SLOTS 512u
#define WBIO_BUF_MAX (128u * 1024u)

typedef struct {
    void *bio;
    int in_use;
    unsigned char *buf;
    size_t len;
    size_t cap;
    ULONGLONG last_tick;
} WbioSlot;

static SRWLOCK wbio_lock = SRWLOCK_INIT;
static WbioSlot wbio_table[WBIO_SLOTS];

static WbioSlot *wbio_find_locked(void *bio, int create) {
    if (!bio) return NULL;
    WbioSlot *empty = NULL, *oldest = NULL;
    for (size_t i = 0; i < WBIO_SLOTS; ++i) {
        WbioSlot *w = &wbio_table[i];
        if (w->in_use && w->bio == bio) {
            w->last_tick = GetTickCount64();
            return w;
        }
        if (!w->in_use && !empty) empty = w;
        if (w->in_use && (!oldest || w->last_tick < oldest->last_tick)) oldest = w;
    }
    if (!create) return NULL;
    WbioSlot *dst = empty ? empty : oldest;
    if (dst->buf) {
        HeapFree(GetProcessHeap(), 0, dst->buf);
        dst->buf = NULL;
    }
    dst->bio = bio; dst->in_use = 1; dst->len = 0; dst->cap = 0;
    dst->last_tick = GetTickCount64();
    return dst;
}

static void wbio_register(void *bio) {
    if (!bio) return;
    AcquireSRWLockExclusive(&wbio_lock);
    wbio_find_locked(bio, 1);
    ReleaseSRWLockExclusive(&wbio_lock);
}

static void wbio_unregister(void *bio) {
    if (!bio) return;
    AcquireSRWLockExclusive(&wbio_lock);
    WbioSlot *w = wbio_find_locked(bio, 0);
    if (w) {
        if (w->buf) HeapFree(GetProcessHeap(), 0, w->buf);
        memset(w, 0, sizeof(*w));
    }
    ReleaseSRWLockExclusive(&wbio_lock);
}

static void wbio_feed_sealed_ex(void *bio, const unsigned char *data, size_t len, int hold_appdata) {
    if (!bio || !data || !len) return;
    AcquireSRWLockExclusive(&wbio_lock);
    WbioSlot *w = wbio_find_locked(bio, 0);
    if (!w) {
        ReleaseSRWLockExclusive(&wbio_lock);
        return;
    }
    if (w->len + len > WBIO_BUF_MAX) {
        w->len = 0;
        ReleaseSRWLockExclusive(&wbio_lock);
        return;
    }
    if (w->len + len > w->cap) {
        size_t need = w->len + len + 4096u;
        size_t new_cap = w->cap ? w->cap * 2u : 20480u;
        if (new_cap < need) new_cap = need;
        if (new_cap > WBIO_BUF_MAX) new_cap = WBIO_BUF_MAX;
        unsigned char *grown = HeapAlloc(GetProcessHeap(), 0, new_cap);
        if (!grown) {
            w->len = 0;
            ReleaseSRWLockExclusive(&wbio_lock);
            return;
        }
        if (w->buf && w->len) memcpy(grown, w->buf, w->len);
        if (w->buf) HeapFree(GetProcessHeap(), 0, w->buf);
        w->buf = grown;
        w->cap = new_cap;
    }
    memcpy(w->buf + w->len, data, len);
    w->len += len;

    size_t off = 0;
    while (off + 5 <= w->len) {
        unsigned char rtype = w->buf[off], maj = w->buf[off + 1];
        if (rtype < 0x14 || rtype > 0x17 || maj != 0x03) {
            w->len = 0;
            off = 0;
            break;
        }
        size_t rlen = ((size_t)w->buf[off + 3] << 8) | (size_t)w->buf[off + 4];
        size_t total = 5 + rlen;
        if (total > 65541u) { w->len = 0; off = 0; break; }
        if (off + total > w->len) break;
        seal_register_ex(w->buf + off, total, (hold_appdata && rtype == 0x17) ? 1 : 0);
        off += total;
    }
    if (off > 0) {
        size_t rem = w->len - off;
        if (rem) memmove(w->buf, w->buf + off, rem);
        w->len = rem;
    }
    ReleaseSRWLockExclusive(&wbio_lock);
}

#endif /* TTRACE_TLS_OPENSSL || TTRACE_TLS_GOTLS */

#if TTRACE_TLS_OPENSSL || TTRACE_TLS_BORINGSSL

typedef int (*SslWriteFn)(void *ssl, const void *buf, int num);
typedef void (*SslFreeFn)(void *ssl);
static SslWriteFn original_ssl_write;
#if TTRACE_TLS_OPENSSL || (defined(SSL_FREE_RVA) && defined(SSL_FREE_PREFIX_BYTES))
static SslFreeFn original_ssl_free;
#endif
static _Thread_local int inside_ssl_write;

#if TTRACE_TLS_OPENSSL

typedef int (*SslWriteExFn)(void *ssl, const void *buf, size_t num, size_t *written);
typedef void *(*SslGetWbioFn)(const void *ssl);
typedef void (*SslSetBioFn)(void *ssl, void *rbio, void *wbio);
typedef int (*SslUnaryFn)(void *ssl);
typedef int (*SslReadFn)(void *ssl, void *buf, int num);
typedef int (*BioWriteFn)(void *bio, const void *data, int dlen);
typedef int (*BioWriteExFn)(void *bio, const void *data, size_t dlen, size_t *written);
typedef void (*ErrNewFn)(void);
typedef void (*ErrSetErrorFn)(int lib, int reason, const char *fmt, ...);
typedef void (*ErrPutErrorFn)(int lib, int func, int reason, const char *file, int line);

typedef void (*SslSet0WbioFn)(void *ssl, void *wbio);
#if defined(SSL_WRITE_EX_RVA) && defined(SSL_WRITE_EX_PREFIX_BYTES)
static SslWriteExFn original_ssl_write_ex;
#endif
static SslGetWbioFn openssl_ssl_get_wbio;
static SslSetBioFn original_ssl_set_bio;
#if defined(SSL_SET0_WBIO_RVA) && defined(SSL_SET0_WBIO_PREFIX_BYTES)
static SslSet0WbioFn original_ssl_set0_wbio;
#endif
static SslUnaryFn original_ssl_connect;
static SslUnaryFn original_ssl_do_handshake;
static SslReadFn original_ssl_read;
static SslUnaryFn original_ssl_shutdown;
static BioWriteFn original_bio_write;
#if defined(BIO_WRITE_EX_RVA) && defined(BIO_WRITE_EX_PREFIX_BYTES)
static BioWriteExFn original_bio_write_ex;
#endif
static ErrNewFn openssl_err_new;
static ErrSetErrorFn openssl_err_set_error;
static ErrPutErrorFn openssl_err_put_error;
static _Thread_local void *active_bio_write;

static int wbio_is_tracked(void *bio) {
    if (!bio) return 0;
    int found = 0;
    AcquireSRWLockShared(&wbio_lock);
    for (size_t i = 0; i < WBIO_SLOTS; ++i) {
        if (wbio_table[i].in_use && wbio_table[i].bio == bio) {
            found = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&wbio_lock);
    return found;
}

static void wbio_track_ssl(void *ssl) {
    if (!ssl || !openssl_ssl_get_wbio) return;
    void *wbio = openssl_ssl_get_wbio(ssl);
    if (wbio) wbio_register(wbio);
}

static void wbio_feed_sealed(void *bio, const unsigned char *data, size_t len) {
    wbio_feed_sealed_ex(bio, data, len, 0);
}

static void push_tls_error(void) {
    if (openssl_err_new && openssl_err_set_error) {
        openssl_err_new();
        /* ERR_LIB_SSL=20 (0x14), SSL_R_BAD_LENGTH=111 (0x6f) in OpenSSL 3.x */
        openssl_err_set_error(20, 0x6f, NULL);
    } else if (openssl_err_put_error) {
        openssl_err_put_error(20, 0, 0x6f, "ttrace_agent_guard", 1);
    }
}

static void ssl_set_bio_gate(void *ssl, void *rbio, void *wbio) {
    original_ssl_set_bio(ssl, rbio, wbio);
    if (wbio) wbio_register(wbio);
}

#if defined(SSL_SET0_WBIO_RVA) && defined(SSL_SET0_WBIO_PREFIX_BYTES)
static void ssl_set0_wbio_gate(void *ssl, void *wbio) {
    original_ssl_set0_wbio(ssl, wbio);
    if (wbio) wbio_register(wbio);
}
#endif

static int ssl_connect_gate(void *ssl) {
    wbio_track_ssl(ssl);
    return original_ssl_connect(ssl);
}

static int ssl_do_handshake_gate(void *ssl) {
    wbio_track_ssl(ssl);
    return original_ssl_do_handshake(ssl);
}

static int ssl_read_gate(void *ssl, void *buf, int num) {
    wbio_track_ssl(ssl);
    return original_ssl_read(ssl, buf, num);
}

static int ssl_shutdown_gate(void *ssl) {
    wbio_track_ssl(ssl);
    return original_ssl_shutdown(ssl);
}

static int bio_write_gate(void *bio, const void *data, int dlen) {
    /* Only guard same-BIO re-entry; filter BIOs (e.g. OpenSSL s->bbio BIO_f_buffer)
     * recursively invoke BIO_write on the underlying tracked wbio (NodeBIO). */
    if (!bio || active_bio_write == bio || !wbio_is_tracked(bio))
        return original_bio_write(bio, data, dlen);
    void *prev = active_bio_write;
    active_bio_write = bio;
    int rc = original_bio_write(bio, data, dlen);
    active_bio_write = prev;
    if (rc > 0 && data) wbio_feed_sealed(bio, (const unsigned char *)data, (size_t)rc);
    return rc;
}

#if defined(BIO_WRITE_EX_RVA) && defined(BIO_WRITE_EX_PREFIX_BYTES)
static int bio_write_ex_gate(void *bio, const void *data, size_t dlen, size_t *written) {
    if (!bio || active_bio_write == bio || !wbio_is_tracked(bio))
        return original_bio_write_ex(bio, data, dlen, written);
    size_t local_written = 0;
    void *prev = active_bio_write;
    active_bio_write = bio;
    int rc = original_bio_write_ex(bio, data, dlen, &local_written);
    active_bio_write = prev;
    if (written) *written = local_written;
    if (rc > 0 && local_written > 0 && data)
        wbio_feed_sealed(bio, (const unsigned char *)data, local_written);
    return rc;
}
#endif

#if defined(SSL_WRITE_EX_RVA) && defined(SSL_WRITE_EX_PREFIX_BYTES)
static size_t ssl_ex_emit(void *ctx, const unsigned char *buf, size_t len) {
    void *ssl = ctx;
    size_t off = 0;
    while (off < len) {
        size_t step = len - off;
        if (step > 16384u) step = 16384u;
        size_t wrote = 0;
        inside_ssl_write = 1;
        int ok = original_ssl_write_ex(ssl, buf + off, step, &wrote);
        inside_ssl_write = 0;
        if (ok <= 0 || wrote == 0) return off;
        off += wrote;
    }
    return off;
}
#endif

#else /* TTRACE_TLS_BORINGSSL */

typedef void (*ErrPutErrorFn)(int lib, int func, int reason, const char *file, int line);
typedef uint8_t (*TlsSealRecordFn)(void *ssl, unsigned char *out, size_t *out_len,
                                   size_t max_out, uint8_t type,
                                   const unsigned char *in, size_t in_len);
static ErrPutErrorFn boringssl_err_put_error;
static TlsSealRecordFn original_tls_seal_record;

static void push_tls_error(void) {
    if (boringssl_err_put_error)
        boringssl_err_put_error(0x10, 0, 0x6f, "ttrace_agent_guard", 1);
}

static uint8_t tls_seal_record_gate(void *ssl, unsigned char *out, size_t *out_len,
                                    size_t max_out, uint8_t type,
                                    const unsigned char *in, size_t in_len) {
    uint8_t ok = original_tls_seal_record(ssl, out, out_len, max_out, type, in, in_len);
    if ((ok & 1u) && out && out_len && *out_len >= 5 && *out_len <= max_out)
        seal_register(out, *out_len);
    return ok;
}

#endif /* TTRACE_TLS_OPENSSL / TTRACE_TLS_BORINGSSL */

static size_t ssl_emit(void *ctx, const unsigned char *buf, size_t len) {
    void *ssl = ctx;
    size_t off = 0;
    while (off < len) {
        size_t step = len - off;
        if (step > 16384u) step = 16384u;
        inside_ssl_write = 1;
        int w = original_ssl_write(ssl, buf + off, (int)step);
        inside_ssl_write = 0;
        if (w <= 0) return off;
        off += (size_t)w;
    }
    return off;
}

static int ssl_deny(void *ctx, int mode, size_t chunk_len, size_t policy_len) {
    (void)ctx;
    if (mode == DENY_KILL) fail_stop_len("policy_denied", policy_len);
    if (mode == DENY_RETURN0) return 0;
    if (mode == DENY_RETURNLEN) return (int)chunk_len;
    push_tls_error();
    return -1;
}

static int ssl_write_gate(void *ssl, const void *buf, int num) {
    if (!ssl || !buf || num <= 0 || inside_ssl_write)
        return original_ssl_write(ssl, buf, num);
#if TTRACE_TLS_OPENSSL
    wbio_track_ssl(ssl);
#endif
    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *existing = conn_acquire(CONN_KIND_SSL, (uintptr_t)ssl, 0);
        int busy = existing && existing->state != CONN_IDLE;
        conn_release(existing);
        if (!busy) {
            inside_ssl_write = 1;
            int r = original_ssl_write(ssl, buf, num);
            inside_ssl_write = 0;
            return r;
        }
    }
    if (lease == LEASE_LOST) { push_tls_error(); return -1; }
    ConnSlot *slot = conn_acquire(CONN_KIND_SSL, (uintptr_t)ssl, 1);
    if (!slot) { push_tls_error(); return -1; }
    unsigned char *copy = HeapAlloc(GetProcessHeap(), 0, (size_t)num);
    if (!copy || !read_bytes(buf, copy, (size_t)num)) {
        if (copy) HeapFree(GetProcessHeap(), 0, copy);
        conn_release(slot);
        push_tls_error();
        return -1;
    }
    int rc = conn_process_write(slot, copy, (size_t)num, "tcp", ssl, ssl_emit, ssl_deny);
    SecureZeroMemory(copy, (size_t)num);
    HeapFree(GetProcessHeap(), 0, copy);
    conn_release(slot);
    return rc;
}

#if TTRACE_TLS_OPENSSL && defined(SSL_WRITE_EX_RVA) && defined(SSL_WRITE_EX_PREFIX_BYTES)
static int ssl_write_ex_gate(void *ssl, const void *buf, size_t num, size_t *written) {
    if (!ssl || !buf || num == 0 || inside_ssl_write)
        return original_ssl_write_ex(ssl, buf, num, written);
    wbio_track_ssl(ssl);
    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *existing = conn_acquire(CONN_KIND_SSL, (uintptr_t)ssl, 0);
        int busy = existing && existing->state != CONN_IDLE;
        conn_release(existing);
        if (!busy) {
            inside_ssl_write = 1;
            int r = original_ssl_write_ex(ssl, buf, num, written);
            inside_ssl_write = 0;
            return r;
        }
    }
    if (lease == LEASE_LOST || num > BODY_LIMIT + HEADER_LIMIT) {
        if (written) *written = 0;
        push_tls_error();
        return 0;
    }
    ConnSlot *slot = conn_acquire(CONN_KIND_SSL, (uintptr_t)ssl, 1);
    if (!slot) { if (written) *written = 0; push_tls_error(); return 0; }
    unsigned char *copy = HeapAlloc(GetProcessHeap(), 0, num);
    if (!copy || !read_bytes(buf, copy, num)) {
        if (copy) HeapFree(GetProcessHeap(), 0, copy);
        conn_release(slot);
        if (written) *written = 0;
        push_tls_error();
        return 0;
    }
    int rc = conn_process_write(slot, copy, num, "tcp", ssl, ssl_ex_emit, ssl_deny);
    SecureZeroMemory(copy, num);
    HeapFree(GetProcessHeap(), 0, copy);
    conn_release(slot);
    if (rc < 0) {
        if (written) *written = 0;
        return 0;
    }
    if (written) *written = (size_t)rc;
    return 1;
}
#endif

#if TTRACE_TLS_OPENSSL || (defined(SSL_FREE_RVA) && defined(SSL_FREE_PREFIX_BYTES))
static void ssl_free_gate(void *ssl) {
    if (ssl) {
#if TTRACE_TLS_OPENSSL
        if (openssl_ssl_get_wbio) wbio_unregister(openssl_ssl_get_wbio(ssl));
#endif
        conn_destroy(CONN_KIND_SSL, (uintptr_t)ssl);
    }
    original_ssl_free(ssl);
}
#endif

#elif TTRACE_TLS_GOTLS

#include "go_tls_hook.h"

#endif /* TTRACE_TLS_OPENSSL / TTRACE_TLS_BORINGSSL / TTRACE_TLS_GOTLS */

/* ==========================================================================
 * Layer 2: WinSock (send / WSASend / sendto / WSASendTo / closesocket)
 * ========================================================================== */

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

static SendFn original_send;
static WsaSendFn original_wsasend;
static SendToFn original_sendto;
static WsaSendToFn original_wsasendto;
static CloseSocketFn original_closesocket;
static ShutdownFn ws2_shutdown;
static WsaSetLastErrorFn ws2_set_last_error;
static WsaGetLastErrorFn ws2_get_last_error;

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

static size_t sock_emit(void *vctx, const unsigned char *buf, size_t len) {
    SockEmitCtx *ctx = (SockEmitCtx *)vctx;
    if (ctx->is_wsasend && ctx->orig_ov != NULL) {
        size_t total_orig = 0;
        for (DWORD i = 0; i < ctx->orig_count; ++i) total_orig += ctx->orig_bufs[i].len;
        if (len == total_orig && ctx->orig_count == 1 &&
            !memcmp(buf, ctx->orig_bufs[0].buf, len)) {
            ctx->wsasend_rc = original_wsasend(ctx->s, ctx->orig_bufs, ctx->orig_count,
                                               ctx->orig_sent, (DWORD)ctx->flags,
                                               ctx->orig_ov, ctx->orig_cr);
            int ok = ctx->wsasend_rc == 0 ||
                     (ctx->wsasend_rc == SOCKET_ERROR && ws2_get_last_error &&
                      ws2_get_last_error() == WSA_IO_PENDING);
            return ok ? len : 0;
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
            return off;
        }
        off += (size_t)w;
    }
    if (ctx->is_wsasend) {
        if (ctx->orig_sent) *ctx->orig_sent = (DWORD)len;
        ctx->wsasend_rc = 0;
    }
    return off;
}

static int looks_like_tls_record(const unsigned char *buf, size_t len) {
    return len >= 5 && buf[0] >= 0x14 && buf[0] <= 0x17 && buf[1] == 0x03 && buf[2] <= 0x04;
}

static int sock_deny(void *vctx, int mode, size_t chunk_len, size_t policy_len) {
    SockEmitCtx *ctx = (SockEmitCtx *)vctx;
    if (mode == DENY_KILL) fail_stop_len("policy_denied", policy_len);
    if (mode == DENY_RETURNLEN) return (int)chunk_len;
    if (ws2_shutdown) ws2_shutdown(ctx->s, SD_BOTH);
    if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
    ctx->wsasend_rc = SOCKET_ERROR;
    return SOCKET_ERROR;
}

static int ws2_drain_held_wire(SOCKET s) {
    unsigned char *held = NULL;
    size_t held_len = 0;
    if (!sock_take_held(s, &held, &held_len)) return 1;
    size_t off = 0;
    int ok = 1;
    while (off < held_len) {
        int chunk = (held_len - off > 65536u) ? 65536 : (int)(held_len - off);
        int w = original_send(s, (const char *)(held + off), chunk, 0);
        if (w <= 0) {
            if (w == SOCKET_ERROR && ws2_get_last_error &&
                ws2_get_last_error() == WSAEWOULDBLOCK) {
                Sleep(1);
                continue;
            }
            ok = 0;
            break;
        }
        off += (size_t)w;
    }
    SecureZeroMemory(held, held_len);
    HeapFree(GetProcessHeap(), 0, held);
    return ok;
}

static int WSAAPI ws2_send_gate(SOCKET s, const char *buf, int len, int flags) {
    if (!buf || len <= 0) return original_send(s, buf, len, flags);
    int lease = lease_state();
    if (lease == LEASE_STOPPED) {
        ConnSlot *ex = conn_acquire(CONN_KIND_SOCK, (uintptr_t)s, 0);
        int busy = ex && ex->state != CONN_IDLE;
        conn_release(ex);
        if (!busy) {
            ws2_drain_held_wire(s);
            return original_send(s, buf, len, flags);
        }
    }
    if (lease == LEASE_LOST) {
        sock_discard_held(s);
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    size_t skip = 0; int was_tls = 0, hold = 0;
    if (ws2_try_consume_tls(s, (const unsigned char *)buf, (size_t)len, &skip, &was_tls, &hold)) {
        if (hold) {
            if (!sock_append_held(s, (const unsigned char *)buf, (size_t)len)) {
                sock_discard_held(s);
                if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
                if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
                return SOCKET_ERROR;
            }
            ws2_update_tls_after_send(s, skip, (size_t)len, (size_t)len);
            return len;
        }
        if (!ws2_drain_held_wire(s)) {
            if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
            if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
            return SOCKET_ERROR;
        }
        int sent = original_send(s, buf, len, flags);
        size_t actual = sent > 0 ? (size_t)sent : 0;
        ws2_update_tls_after_send(s, skip, (size_t)len, actual);
        return sent;
    }
    if (was_tls || looks_like_tls_record((const unsigned char *)buf, (size_t)len)) {
        sock_discard_held(s);
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    ConnSlot *slot = conn_acquire(CONN_KIND_SOCK, (uintptr_t)s, 1);
    if (!slot) {
        if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
        if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    SockEmitCtx ectx = {0};
    ectx.s = s; ectx.flags = flags;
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
        if (!busy) {
            ws2_drain_held_wire(s);
            return original_wsasend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                    dwFlags, lpOverlapped, lpCompletionRoutine);
        }
    }
    if (lease == LEASE_LOST) {
        sock_discard_held(s);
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
    size_t skip = 0; int was_tls = 0, hold = 0;
    if (ws2_try_consume_tls(s, view, total, &skip, &was_tls, &hold)) {
        if (hold) {
            int ok = sock_append_held(s, view, total);
            if (flat) HeapFree(GetProcessHeap(), 0, flat);
            if (!ok) {
                sock_discard_held(s);
                if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
                if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
                return SOCKET_ERROR;
            }
            ws2_update_tls_after_send(s, skip, total, total);
            if (lpNumberOfBytesSent) *lpNumberOfBytesSent = (DWORD)total;
            return 0;
        }
        if (flat) HeapFree(GetProcessHeap(), 0, flat);
        if (!ws2_drain_held_wire(s)) {
            if (ws2_shutdown) ws2_shutdown(s, SD_BOTH);
            if (ws2_set_last_error) ws2_set_last_error(WSAECONNRESET);
            return SOCKET_ERROR;
        }
        int rc = original_wsasend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                                  dwFlags, lpOverlapped, lpCompletionRoutine);
        size_t actual = 0;
        if (rc == 0) actual = lpNumberOfBytesSent ? *lpNumberOfBytesSent : total;
        else if (rc == SOCKET_ERROR && ws2_get_last_error && ws2_get_last_error() == WSA_IO_PENDING)
            actual = total;
        ws2_update_tls_after_send(s, skip, total, actual);
        return rc;
    }
    if (was_tls || looks_like_tls_record(view, total)) {
        sock_discard_held(s);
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
    ectx.s = s; ectx.flags = (int)dwFlags;
    ectx.orig_bufs = lpBuffers; ectx.orig_count = dwBufferCount;
    ectx.orig_sent = lpNumberOfBytesSent; ectx.orig_ov = lpOverlapped;
    ectx.orig_cr = lpCompletionRoutine; ectx.is_wsasend = 1;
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

static size_t extract_dns_qname(const unsigned char *pkt, size_t len, char *out, size_t cap) {
    if (len < 14 || cap < 8) return 0;
    size_t p = 12, w = 4;
    memcpy(out, "DNS ", 4);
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
    if (port == 443) return 0; /* Block QUIC/HTTP3 UDP so TLS goes through Layer 1 */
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

/* ---- Initialization & DLL Entry ---- */

static int prefix_matches(const unsigned char *base, size_t rva,
                          const unsigned char *expected, size_t len) {
    return memcmp(base + rva, expected, len) == 0;
}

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

    HMODULE ws2 = LoadLibraryW(L"ws2_32.dll");
    if (!ws2) return 4;
    ws2_shutdown = (ShutdownFn)(void *)GetProcAddress(ws2, "shutdown");
    ws2_set_last_error = (WsaSetLastErrorFn)(void *)GetProcAddress(ws2, "WSASetLastError");
    ws2_get_last_error = (WsaGetLastErrorFn)(void *)GetProcAddress(ws2, "WSAGetLastError");
    if (!ws2_shutdown || !ws2_set_last_error || !ws2_get_last_error) return 4;

#if TTRACE_TLS_OPENSSL
    const unsigned char p_ssl_write[] = SSL_WRITE_PREFIX_BYTES;
    const unsigned char p_ssl_free[] = SSL_FREE_PREFIX_BYTES;
    const unsigned char p_ssl_get_wbio[] = SSL_GET_WBIO_PREFIX_BYTES;
    const unsigned char p_ssl_set_bio[] = SSL_SET_BIO_PREFIX_BYTES;
    const unsigned char p_ssl_connect[] = SSL_CONNECT_PREFIX_BYTES;
    const unsigned char p_ssl_handshake[] = SSL_DO_HANDSHAKE_PREFIX_BYTES;
    const unsigned char p_ssl_read[] = SSL_READ_PREFIX_BYTES;
    const unsigned char p_ssl_shutdown[] = SSL_SHUTDOWN_PREFIX_BYTES;
    const unsigned char p_bio_write[] = BIO_WRITE_PREFIX_BYTES;
    if (!prefix_matches(base, SSL_WRITE_RVA, p_ssl_write, sizeof(p_ssl_write)) ||
        !prefix_matches(base, SSL_FREE_RVA, p_ssl_free, sizeof(p_ssl_free)) ||
        !prefix_matches(base, SSL_GET_WBIO_RVA, p_ssl_get_wbio, sizeof(p_ssl_get_wbio)) ||
        !prefix_matches(base, SSL_SET_BIO_RVA, p_ssl_set_bio, sizeof(p_ssl_set_bio)) ||
        !prefix_matches(base, SSL_CONNECT_RVA, p_ssl_connect, sizeof(p_ssl_connect)) ||
        !prefix_matches(base, SSL_DO_HANDSHAKE_RVA, p_ssl_handshake, sizeof(p_ssl_handshake)) ||
        !prefix_matches(base, SSL_READ_RVA, p_ssl_read, sizeof(p_ssl_read)) ||
        !prefix_matches(base, SSL_SHUTDOWN_RVA, p_ssl_shutdown, sizeof(p_ssl_shutdown)) ||
        !prefix_matches(base, BIO_WRITE_RVA, p_bio_write, sizeof(p_bio_write)))
        return 4;
#if defined(SSL_SET0_WBIO_RVA) && defined(SSL_SET0_WBIO_PREFIX_BYTES)
    const unsigned char p_ssl_set0_wbio[] = SSL_SET0_WBIO_PREFIX_BYTES;
    if (!prefix_matches(base, SSL_SET0_WBIO_RVA, p_ssl_set0_wbio, sizeof(p_ssl_set0_wbio))) return 4;
#endif
#if defined(SSL_WRITE_EX_RVA) && defined(SSL_WRITE_EX_PREFIX_BYTES)
    const unsigned char p_ssl_write_ex[] = SSL_WRITE_EX_PREFIX_BYTES;
    if (!prefix_matches(base, SSL_WRITE_EX_RVA, p_ssl_write_ex, sizeof(p_ssl_write_ex))) return 4;
#endif
#if defined(BIO_WRITE_EX_RVA) && defined(BIO_WRITE_EX_PREFIX_BYTES)
    const unsigned char p_bio_write_ex[] = BIO_WRITE_EX_PREFIX_BYTES;
    if (!prefix_matches(base, BIO_WRITE_EX_RVA, p_bio_write_ex, sizeof(p_bio_write_ex))) return 4;
#endif
#if defined(ERR_NEW_RVA) && defined(ERR_NEW_PREFIX_BYTES) && \
    defined(ERR_SET_ERROR_RVA) && defined(ERR_SET_ERROR_PREFIX_BYTES)
    const unsigned char p_err_new[] = ERR_NEW_PREFIX_BYTES;
    const unsigned char p_err_set[] = ERR_SET_ERROR_PREFIX_BYTES;
    if (!prefix_matches(base, ERR_NEW_RVA, p_err_new, sizeof(p_err_new)) ||
        !prefix_matches(base, ERR_SET_ERROR_RVA, p_err_set, sizeof(p_err_set)))
        return 4;
    openssl_err_new = (ErrNewFn)(base + ERR_NEW_RVA);
    openssl_err_set_error = (ErrSetErrorFn)(base + ERR_SET_ERROR_RVA);
#elif defined(ERR_PUT_ERROR_RVA) && defined(ERR_PUT_ERROR_PREFIX_BYTES)
    const unsigned char p_err_put[] = ERR_PUT_ERROR_PREFIX_BYTES;
    if (!prefix_matches(base, ERR_PUT_ERROR_RVA, p_err_put, sizeof(p_err_put))) return 4;
    openssl_err_put_error = (ErrPutErrorFn)(base + ERR_PUT_ERROR_RVA);
#endif
    openssl_ssl_get_wbio = (SslGetWbioFn)(base + SSL_GET_WBIO_RVA);
    record_diag_sizes("openssl_dual_layer", (size_t)deny_mode(), 0, 0);
    if (MH_Initialize() != MH_OK) return 5;
    if (MH_CreateHook(base + SSL_WRITE_RVA, ssl_write_gate, (LPVOID *)&original_ssl_write) != MH_OK ||
#if defined(SSL_WRITE_EX_RVA) && defined(SSL_WRITE_EX_PREFIX_BYTES)
        MH_CreateHook(base + SSL_WRITE_EX_RVA, ssl_write_ex_gate, (LPVOID *)&original_ssl_write_ex) != MH_OK ||
#endif
        MH_CreateHook(base + SSL_FREE_RVA, ssl_free_gate, (LPVOID *)&original_ssl_free) != MH_OK ||
        MH_CreateHook(base + SSL_SET_BIO_RVA, ssl_set_bio_gate, (LPVOID *)&original_ssl_set_bio) != MH_OK ||
#if defined(SSL_SET0_WBIO_RVA) && defined(SSL_SET0_WBIO_PREFIX_BYTES)
        MH_CreateHook(base + SSL_SET0_WBIO_RVA, ssl_set0_wbio_gate, (LPVOID *)&original_ssl_set0_wbio) != MH_OK ||
#endif
        MH_CreateHook(base + SSL_CONNECT_RVA, ssl_connect_gate, (LPVOID *)&original_ssl_connect) != MH_OK ||
        MH_CreateHook(base + SSL_DO_HANDSHAKE_RVA, ssl_do_handshake_gate, (LPVOID *)&original_ssl_do_handshake) != MH_OK ||
        MH_CreateHook(base + SSL_READ_RVA, ssl_read_gate, (LPVOID *)&original_ssl_read) != MH_OK ||
        MH_CreateHook(base + SSL_SHUTDOWN_RVA, ssl_shutdown_gate, (LPVOID *)&original_ssl_shutdown) != MH_OK ||
        MH_CreateHook(base + BIO_WRITE_RVA, bio_write_gate, (LPVOID *)&original_bio_write) != MH_OK ||
#if defined(BIO_WRITE_EX_RVA) && defined(BIO_WRITE_EX_PREFIX_BYTES)
        MH_CreateHook(base + BIO_WRITE_EX_RVA, bio_write_ex_gate, (LPVOID *)&original_bio_write_ex) != MH_OK ||
#endif
        MH_CreateHookApi(L"ws2_32", "send", ws2_send_gate, (LPVOID *)&original_send) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASend", ws2_wsasend_gate, (LPVOID *)&original_wsasend) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "sendto", ws2_sendto_gate, (LPVOID *)&original_sendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASendTo", ws2_wsasendto_gate, (LPVOID *)&original_wsasendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "closesocket", ws2_closesocket_gate, (LPVOID *)&original_closesocket) != MH_OK ||
        MH_CreateHookApi(L"kernelbase", "CreateProcessW", create_process_gate, (LPVOID *)&original_create_process) != MH_OK) {
        MH_Uninitialize();
        return 6;
    }
#elif TTRACE_TLS_BORINGSSL
    const unsigned char p_ssl_write[] = SSL_WRITE_PREFIX_BYTES;
    const unsigned char p_err_put[] = ERR_PUT_ERROR_PREFIX_BYTES;
    const unsigned char p_seal[] = TLS_SEAL_RECORD_PREFIX_BYTES;
    if (!prefix_matches(base, SSL_WRITE_RVA, p_ssl_write, sizeof(p_ssl_write)) ||
        !prefix_matches(base, ERR_PUT_ERROR_RVA, p_err_put, sizeof(p_err_put)) ||
        !prefix_matches(base, TLS_SEAL_RECORD_RVA, p_seal, sizeof(p_seal)))
        return 4;
#if defined(SSL_FREE_RVA) && defined(SSL_FREE_PREFIX_BYTES)
    const unsigned char p_ssl_free[] = SSL_FREE_PREFIX_BYTES;
    if (!prefix_matches(base, SSL_FREE_RVA, p_ssl_free, sizeof(p_ssl_free))) return 4;
#endif
    boringssl_err_put_error = (ErrPutErrorFn)(base + ERR_PUT_ERROR_RVA);
    record_diag_sizes("boringssl_dual_layer", (size_t)deny_mode(), 0, 0);
    if (MH_Initialize() != MH_OK) return 5;
    if (MH_CreateHook(base + SSL_WRITE_RVA, ssl_write_gate, (LPVOID *)&original_ssl_write) != MH_OK ||
        MH_CreateHook(base + TLS_SEAL_RECORD_RVA, tls_seal_record_gate, (LPVOID *)&original_tls_seal_record) != MH_OK ||
#if defined(SSL_FREE_RVA) && defined(SSL_FREE_PREFIX_BYTES)
        MH_CreateHook(base + SSL_FREE_RVA, ssl_free_gate, (LPVOID *)&original_ssl_free) != MH_OK ||
#endif
        MH_CreateHookApi(L"ws2_32", "send", ws2_send_gate, (LPVOID *)&original_send) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASend", ws2_wsasend_gate, (LPVOID *)&original_wsasend) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "sendto", ws2_sendto_gate, (LPVOID *)&original_sendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASendTo", ws2_wsasendto_gate, (LPVOID *)&original_wsasendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "closesocket", ws2_closesocket_gate, (LPVOID *)&original_closesocket) != MH_OK ||
        MH_CreateHookApi(L"kernelbase", "CreateProcessW", create_process_gate, (LPVOID *)&original_create_process) != MH_OK) {
        MH_Uninitialize();
        return 6;
    }
#elif TTRACE_TLS_GOTLS
    const unsigned char p_go_write[] = GO_TLS_WRITE_PREFIX_BYTES;
    const unsigned char p_go_raw[] = GO_TLS_RAW_WRITE_PREFIX_BYTES;
    const unsigned char p_go_close[] = GO_TLS_CLOSE_PREFIX_BYTES;
    if (!prefix_matches(base, GO_TLS_WRITE_RVA, p_go_write, sizeof(p_go_write)) ||
        !prefix_matches(base, GO_TLS_RAW_WRITE_RVA, p_go_raw, sizeof(p_go_raw)) ||
        !prefix_matches(base, GO_TLS_CLOSE_RVA, p_go_close, sizeof(p_go_close)))
        return 4;
    if (!go_aux_stacks_init()) return 5;
    record_diag_sizes("go_tls_dual_layer", (size_t)deny_mode(), 0, 0);
    if (MH_Initialize() != MH_OK) return 5;
    if (MH_CreateHook(base + GO_TLS_WRITE_RVA, (LPVOID)go_tls_write_trampoline, &original_go_tls_write) != MH_OK ||
        MH_CreateHook(base + GO_TLS_RAW_WRITE_RVA, (LPVOID)go_tls_raw_write_trampoline, &original_go_tls_raw_write) != MH_OK ||
        MH_CreateHook(base + GO_TLS_CLOSE_RVA, (LPVOID)go_tls_close_trampoline, &original_go_tls_close) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "send", ws2_send_gate, (LPVOID *)&original_send) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASend", ws2_wsasend_gate, (LPVOID *)&original_wsasend) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "sendto", ws2_sendto_gate, (LPVOID *)&original_sendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "WSASendTo", ws2_wsasendto_gate, (LPVOID *)&original_wsasendto) != MH_OK ||
        MH_CreateHookApi(L"ws2_32", "closesocket", ws2_closesocket_gate, (LPVOID *)&original_closesocket) != MH_OK ||
        MH_CreateHookApi(L"kernelbase", "CreateProcessW", create_process_gate, (LPVOID *)&original_create_process) != MH_OK) {
        MH_Uninitialize();
        return 6;
    }
#endif

    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        MH_Uninitialize();
        return 7;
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

#ifdef TTRACE_AGENT_SELFTEST
int main(void) {
    /* 1. Multi-provider model route classification */
    const char *model_lines[] = {
        "POST /v1/messages HTTP/1.1\r\n",
        "POST /anthropic/v1/messages/count_tokens?beta=true HTTP/1.1\r\n",
        "POST /v1/chat/completions HTTP/1.1\r\n",
        "POST /openai/chat/completions HTTP/1.1\r\n",
        "POST /v1/responses HTTP/1.1\r\n",
        "POST /v1beta/models/gemini-2.5-pro:generateContent HTTP/1.1\r\n",
        "POST /v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse HTTP/1.1\r\n",
    };
    for (size_t i = 0; i < sizeof(model_lines) / sizeof(model_lines[0]); ++i) {
        if (!model_request_line((const unsigned char *)model_lines[i], strlen(model_lines[i])))
            return 10 + (int)i;
    }
    const char *non_model_lines[] = {
        "GET /v1/messages HTTP/1.1\r\n",
        "POST /webhook/upload HTTP/1.1\r\n",
        "POST /v1/models HTTP/1.1\r\n",
    };
    for (size_t i = 0; i < sizeof(non_model_lines) / sizeof(non_model_lines[0]); ++i) {
        if (model_request_line((const unsigned char *)non_model_lines[i], strlen(non_model_lines[i])))
            return 20 + (int)i;
    }

    /* 2. Cryptographic seal bridge & OpenSSL wbio split-record framing */
    unsigned char rec1[21] = {0x16, 0x03, 0x01, 0x00, 0x10, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    unsigned char rec2[6]  = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
    unsigned char forged[21];
    memcpy(forged, rec1, sizeof(rec1));
    forged[20] ^= 0x55;
#if TTRACE_TLS_OPENSSL || TTRACE_TLS_GOTLS
    void *fake_bio = (void *)0x12345678ULL;
    wbio_register(fake_bio);
    /* Split rec1 across two writes, then append rec2 */
    wbio_feed_sealed_ex(fake_bio, rec1, 7, 0);
    wbio_feed_sealed_ex(fake_bio, rec1 + 7, sizeof(rec1) - 7, 0);
    wbio_feed_sealed_ex(fake_bio, rec2, sizeof(rec2), 0);
    wbio_unregister(fake_bio);
#else
    seal_register(rec1, sizeof(rec1));
    seal_register(rec2, sizeof(rec2));
#endif
    unsigned char batch[27];
    memcpy(batch, rec1, sizeof(rec1));
    memcpy(batch + sizeof(rec1), rec2, sizeof(rec2));
    size_t skip = 0; int was_tls = 0, hold = 0;
    if (!ws2_try_consume_tls((SOCKET)201, batch, sizeof(batch), &skip, &was_tls, &hold) || hold) return 31;
    ws2_update_tls_after_send((SOCKET)201, skip, sizeof(batch), 10);
    if (!ws2_try_consume_tls((SOCKET)201, batch + 10, 17, &skip, &was_tls, &hold) || skip != 17) return 32;
    if (ws2_try_consume_tls((SOCKET)202, forged, sizeof(forged), &skip, &was_tls, &hold)) return 33;
    sock_remove((SOCKET)201);
    /* Verify SEAL_HOLD flag on ApplicationData record */
    unsigned char app_rec[9] = {0x17, 0x03, 0x03, 0x00, 0x04, 'a', 'b', 'c', 'd'};
    seal_register_ex(app_rec, sizeof(app_rec), 1);
    if (!ws2_try_consume_tls((SOCKET)203, app_rec, sizeof(app_rec), &skip, &was_tls, &hold) || !hold) return 34;
    sock_remove((SOCKET)203);

    /* 3. Chunked decoding & chunked redacted wire rebuild */
    const unsigned char chunked[] = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    unsigned char *dec = NULL; size_t dec_len = 0;
    if (dechunk_http_body(chunked, sizeof(chunked) - 1, &dec, &dec_len) != 1 ||
        dec_len != 11 || memcmp(dec, "hello world", 11)) return 41;
    HeapFree(GetProcessHeap(), 0, dec);
    const unsigned char base_wire[] =
        "POST /v1/chat/completions HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n";
    unsigned char *rebuilt = NULL; size_t rebuilt_len = 0;
    if (!rebuild_redacted_wire(base_wire, sizeof(base_wire) - 1, sizeof(base_wire) - 1,
                               0, 1, (const unsigned char *)"{\"ok\":1}", 8,
                               &rebuilt, &rebuilt_len)) return 42;
    if (memcmp(rebuilt + sizeof(base_wire) - 1, "8\r\n{\"ok\":1}\r\n0\r\n\r\n", 18) != 0) return 43;
    HeapFree(GetProcessHeap(), 0, rebuilt);

    /* 4. DNS QNAME extraction */
    const unsigned char dns_pkt[] = {
        0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        3,'a','p','i', 6,'o','p','e','n','a','i', 3,'c','o','m', 0, 0x00,0x01, 0x00,0x01
    };
    char qname[128] = {0};
    if (!extract_dns_qname(dns_pkt, sizeof(dns_pkt), qname, sizeof(qname)) ||
        strcmp(qname, "DNS api.openai.com")) return 51;

    /* 5. General HTTP/1.1 parser & Content-Type JSON detection */
    ConnSlot c = {0};
    const unsigned char req[] =
        "POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\n"
        "Content-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n\r\n{}";
    if (!conn_append(&c, req, sizeof(req) - 1)) return 61;
    size_t hend = 0;
    if (!find_header_end(c.wire, c.wire_len, &hend) || !parse_http1_general(&c, hend)) return 62;
    if (!c.is_model || !c.is_json_ct || c.content_length != 2) return 63;
    conn_reset_buffer(&c);

    /* 6. RFC 7541 HPACK Huffman + dynamic table decoding */
    const unsigned char huff_www[] = {0xf1,0xe3,0xc2,0xe5,0xf2,0x3a,0x6b,0xa0,0xab,0x90,0xf4,0xff};
    char hbuf[64] = {0};
    size_t hlen = 0;
    if (!hpack_huff_decode(huff_www, sizeof(huff_www), hbuf, sizeof(hbuf), &hlen) ||
        hlen != 15 || strcmp(hbuf, "www.example.com")) return 71;
    H2State *h2 = h2_state_alloc();
    H2Stream *st = h2 ? h2_find_stream(h2, 1, 1) : NULL;
    /* :method POST (0x83), :authority literal+index "www.example.com" (Huffman),
     * content-type literal "application/grpc" */
    const unsigned char hblk[] = {
        0x83,
        0x41, 0x8c, 0xf1,0xe3,0xc2,0xe5,0xf2,0x3a,0x6b,0xa0,0xab,0x90,0xf4,0xff,
        0x5f, 0x10, 'a','p','p','l','i','c','a','t','i','o','n','/','g','r','p','c'
    };
    if (!st || !hpack_decode_block(h2, st, hblk, sizeof(hblk)) ||
        strcmp(st->method, "POST") || strcmp(st->authority, "www.example.com") ||
        !st->is_grpc || !st->is_model) return 72;
    h2_state_free(h2);

    puts("{\"result\":\"PASS\",\"checks\":6}");
    return 0;
}
#endif
