#ifndef TTRACE_UPLOAD_WAIT_H
#define TTRACE_UPLOAD_WAIT_H

/* Only a ceiling for waiting on the local decision. The server independently
 * validates a single explicit, regular file and chooses the inspection budget.
 * No client-provided size, wait hint or filename can authorize a transfer. */
static DWORD upload_reply_wait_ms(const void *payload, size_t bytes, DWORD ordinary_ms) {
    const char *s = (const char *)payload;
    int tool = 0, option = 0, plain = 0;
    if (!s) return ordinary_ms;
    for (size_t i = 0; i < bytes; ++i) {
        if (s[i] == '-' && bytes-i >= 2 &&
            (s[i+1] == 'T' || s[i+1] == 'F' || s[i+1] == 'd' ||
             (bytes-i >= 7 && !_strnicmp(s+i, "-InFile", 7)) ||
             (bytes-i >= 6 && (!_strnicmp(s+i, "--data", 6) ||
                              !_strnicmp(s+i, "--json", 6) ||
                              !_strnicmp(s+i, "--form", 6))) ||
             (bytes-i >= 11 && (!_strnicmp(s+i, "--post-file", 11) ||
                               !_strnicmp(s+i, "--body-file", 11))) ||
             (bytes-i >= 13 && !_strnicmp(s+i, "--upload-file", 13)))) option = 1;
        if (s[i] == '.') {
            if ((bytes-i >= 4 && !_strnicmp(s+i, ".txt", 4)) ||
                (bytes-i >= 6 && !_strnicmp(s+i, ".jsonl", 6))) plain = 1;
        }
        if (!tool && bytes-i >= 3) {
            if ((bytes-i >= 4 && (!_strnicmp(s+i, "curl", 4) || !_strnicmp(s+i, "wget", 4))) ||
                (bytes-i >= 7 && !_strnicmp(s+i, "invoke-", 7)) ||
                !_strnicmp(s+i, "iwr", 3) || !_strnicmp(s+i, "irm", 3)) tool = 1;
        }
    }
    if (tool && option && plain) return 121000u;
    /* The controller can only recognize a disguised PDF after reading it.
     * Leave room for that decision even for an extensionless source. */
    if (tool && option) return 61000u;
    return ordinary_ms;
}

/* Model requests that carry inline base64 attachments, Codex Desktop attached
 * local file sections, or zstd-compressed HTTP bodies need room for isolated
 * OCR/document review. Plain text requests keep the short budget. */
static DWORD model_reply_wait_ms(const void *payload, size_t bytes, DWORD ordinary_ms) {
    const unsigned char *u = (const unsigned char *)payload;
    if (!u || !bytes) return ordinary_ms;
    if (bytes >= 4 && u[0] == 0x28 && u[1] == 0xb5 && u[2] == 0x2f && u[3] == 0xfd)
        return 121000u;
    int desktop_files = 0, plain_large = 0;
    for (size_t i = 0; i < bytes; ++i) {
        if (i + 13 <= bytes && (u[i] == 'd' || u[i] == 'D') && !_strnicmp((const char *)u + i, "data:", 5)) {
            size_t limit = i + 160 < bytes ? i + 160 : bytes;
            for (size_t j = i + 5; j + 8 <= limit; ++j) {
                if (u[j] == ';' && !_strnicmp((const char *)u + j, ";base64,", 8))
                    return 61000u;
            }
        }
        if (!desktop_files && u[i] == '#') {
            if ((i + 30 <= bytes && !memcmp(u + i, "# Files mentioned by the user:", 30)) ||
                (i + 27 <= bytes && !memcmp(u + i, "# Files pasted by the user:", 27)))
                desktop_files = 1;
        }
        if (desktop_files && u[i] == '.') {
            if ((i + 4 <= bytes && !_strnicmp((const char *)u + i, ".txt", 4)) ||
                (i + 6 <= bytes && !_strnicmp((const char *)u + i, ".jsonl", 6)))
                plain_large = 1;
        }
    }
    if (desktop_files && plain_large) return 121000u;
    if (desktop_files) return 61000u;
    return ordinary_ms;
}
#endif
