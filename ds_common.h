// ---------------------------------------------------------------------
//  File Sign Tool - driver signing helper: shared core
//
//  Used by driver_sign.cpp (console) and driver_sign_gui.cpp (Win32 GUI).
//  Everything here is header-only so both front ends link the same code.
// ---------------------------------------------------------------------
#ifndef DS_COMMON_H
#define DS_COMMON_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <strsafe.h>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cwctype>

static const wchar_t *DS_TITLE   = L"File Sign Tool - driver signing helper";

/* The release build works on the machine stores (needs administrator, which
   the manifest guarantees). The test build uses the same code against the
   per-user stores so every path can be exercised without UAC. */
#ifdef DS_TEST_NOADMIN
  #define DS_STORE_SCOPE  CERT_SYSTEM_STORE_CURRENT_USER
  #define DS_KEY_SCOPE    ((DWORD)0)
#else
  #define DS_STORE_SCOPE  CERT_SYSTEM_STORE_LOCAL_MACHINE
  #define DS_KEY_SCOPE    CRYPT_MACHINE_KEYSET
#endif

inline bool ds_machine_store() { return DS_STORE_SCOPE == CERT_SYSTEM_STORE_LOCAL_MACHINE; }
static const wchar_t *DS_VERSION = L"1.0";

// ------------------------------------------------------------- reporting
// One line of text, without a trailing newline.
typedef void (*DsLineFn)(void *user, const wchar_t *text, int is_error);

struct DsReporter {
    DsLineFn line;
    void    *user;
    bool     capture;        /* true: GUI, false: console inherits the child handles */
    DsReporter(DsLineFn fn, void *u, bool cap) : line(fn), user(u), capture(cap) {}
    void say(const wchar_t *fmt, ...) const
    {
        if (!line) return;
        wchar_t buf[4096];
        va_list ap;
        va_start(ap, fmt);
        StringCchVPrintfW(buf, 4096, fmt, ap);
        va_end(ap);
        line(user, buf, 0);
    }
    void err(const wchar_t *fmt, ...) const
    {
        if (!line) return;
        wchar_t buf[4096];
        va_list ap;
        va_start(ap, fmt);
        StringCchVPrintfW(buf, 4096, fmt, ap);
        va_end(ap);
        line(user, buf, 1);
    }
};

// ---------------------------------------------------------------- basics
inline std::wstring ds_quote(const std::wstring &s)
{
    std::wstring r = L"\"";
    r += s;
    r += L"\"";
    return r;
}

inline bool ds_file_exists(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool ds_dir_exists(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

inline std::wstring ds_join(const std::wstring &dir, const std::wstring &name)
{
    std::wstring r = dir;
    if (!r.empty() && r.back() != L'\\' && r.back() != L'/') r += L'\\';
    r += name;
    return r;
}

// strip surrounding quotes, blanks and trailing separators
inline std::wstring ds_clean_arg(const std::wstring &in)
{
    std::wstring s = in;
    size_t b = 0;
    while (b < s.size() && (s[b] == L' ' || s[b] == L'\t' || s[b] == L'"')) b++;
    size_t e = s.size();
    while (e > b && (s[e-1] == L' ' || s[e-1] == L'\t' || s[e-1] == L'"')) e--;
    s = s.substr(b, e - b);
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    if (s.size() == 2 && s[1] == L':') s += L'\\';
    return s;
}

inline bool ds_is_admin()
{
#ifdef DS_TEST_NOADMIN
    return true;                 /* test build only */
#endif
    BOOL ok = FALSE;
    PSID admins = NULL;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins)) {
        CheckTokenMembership(NULL, admins, &ok);
        FreeSid(admins);
    }
    return ok != FALSE;
}

// ------------------------------------------- running signtool: two modes
// console front end: child inherits our console, we see its output directly
inline bool ds_run_inherit(const std::wstring &cmdline, DWORD *exit_code)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    if (!CreateProcessW(NULL, buf.data(), NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = code;
    return true;
}

// GUI front end: capture stdout+stderr and feed each line to the reporter
inline bool ds_run_capture(const std::wstring &cmdline, DWORD *exit_code,
                           const DsReporter &rep)
{
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = NULL;
    ZeroMemory(&pi, sizeof(pi));

    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    if (!CreateProcessW(NULL, buf.data(), NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return false;
    }
    CloseHandle(wr);

    std::string acc;
    char chunk[4096];
    DWORD got = 0;
    while (ReadFile(rd, chunk, sizeof(chunk), &got, NULL) && got > 0)
        acc.append(chunk, got);

    // flush whatever is left
    size_t pos = 0;
    while (pos < acc.size()) {
        size_t nl = acc.find('\n', pos);
        std::string raw = acc.substr(pos, (nl == std::string::npos) ? std::string::npos : nl - pos);
        pos = (nl == std::string::npos) ? acc.size() : nl + 1;
        while (!raw.empty() && (raw.back() == '\r' || raw.back() == ' ')) raw.pop_back();
        if (raw.empty()) continue;
        int n = MultiByteToWideChar(CP_OEMCP, 0, raw.c_str(), (int)raw.size(), NULL, 0);
        if (n > 0) {
            std::wstring w((size_t)n, L'\0');
            MultiByteToWideChar(CP_OEMCP, 0, raw.c_str(), (int)raw.size(), &w[0], n);
            if (rep.line) rep.line(rep.user, w.c_str(), 0);
        }
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (exit_code) *exit_code = code;
    return true;
}

// ------------------------------------------------------------- signtool
inline bool ds_version_greater(const std::wstring &a, const std::wstring &b)
{
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        long long va = 0, vb = 0;
        while (i < a.size() && a[i] >= L'0' && a[i] <= L'9') va = va * 10 + (a[i++] - L'0');
        while (j < b.size() && b[j] >= L'0' && b[j] <= L'9') vb = vb * 10 + (b[j++] - L'0');
        if (va != vb) return va > vb;
        if (i < a.size() && a[i] == L'.') i++;
        if (j < b.size() && b[j] == L'.') j++;
    }
    return false;
}

inline std::wstring ds_find_in_kits(const wchar_t *exe, const wchar_t *arch)
{
    std::vector<std::wstring> roots;
    wchar_t env[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramFiles(x86)", env, MAX_PATH);
    if (n > 0 && n < MAX_PATH) roots.push_back(env);
    n = GetEnvironmentVariableW(L"ProgramFiles", env, MAX_PATH);
    if (n > 0 && n < MAX_PATH) roots.push_back(env);

    std::wstring best, best_ver;
    for (size_t r = 0; r < roots.size(); r++) {
        std::wstring bin = ds_join(ds_join(ds_join(roots[r], L"Windows Kits"), L"10"), L"bin");
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(ds_join(bin, L"*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (fd.cFileName[0] == L'.') continue;
            std::wstring ver = fd.cFileName;
            std::wstring cand = ds_join(ds_join(ds_join(bin, ver), arch), exe);
            if (!ds_file_exists(cand.c_str())) continue;
            if (best.empty() || ds_version_greater(ver, best_ver)) {
                best = cand;
                best_ver = ver;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!best.empty()) return best;

    wchar_t found[MAX_PATH * 2];
    DWORD len = SearchPathW(NULL, exe, NULL, MAX_PATH * 2, found, NULL);
    if (len > 0) return std::wstring(found, len);
    return L"";
}

inline std::wstring ds_find_signtool()
{
    std::wstring t = ds_find_in_kits(L"signtool.exe", L"x64");
    if (t.empty()) t = ds_find_in_kits(L"signtool.exe", L"x86");
    return t;
}

inline std::wstring ds_find_inf2cat()
{
    std::wstring t = ds_find_in_kits(L"Inf2Cat.exe", L"x86");
    if (t.empty()) t = ds_find_in_kits(L"Inf2Cat.exe", L"x64");
    if (t.empty()) t = ds_find_in_kits(L"inf2cat.exe", L"x86");
    return t;
}

inline std::wstring ds_find_makecat()
{
    std::wstring t = ds_find_in_kits(L"makecat.exe", L"x86");
    if (t.empty()) t = ds_find_in_kits(L"makecat.exe", L"x64");
    return t;
}

// every regular file below dir (not recursive into .git style folders)
inline void ds_list_files(const std::wstring &dir, std::vector<std::wstring> &out)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(ds_join(dir, L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.' &&
            (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
            continue;
        std::wstring full = ds_join(dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            ds_list_files(full, out);
        } else {
            out.push_back(full);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// ------------------------------------------------------------ cert store
struct DsCert {
    std::wstring thumb;
    std::wstring subject;
    std::wstring expires;
    bool code_signing;
};

inline std::wstring ds_hex(const BYTE *h, DWORD n)
{
    static const wchar_t *d = L"0123456789ABCDEF";
    std::wstring s;
    for (DWORD i = 0; i < n; i++) { s += d[(h[i] >> 4) & 0xF]; s += d[h[i] & 0xF]; }
    return s;
}

inline bool ds_cert_code_signing(PCCERT_CONTEXT c)
{
    DWORD sz = 0;
    if (!CertGetEnhancedKeyUsage(c, 0, NULL, &sz))
        return GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;   /* no EKU: any purpose */
    std::vector<BYTE> buf(sz);
    CERT_ENHKEY_USAGE *eku = (CERT_ENHKEY_USAGE *)buf.data();
    if (!CertGetEnhancedKeyUsage(c, 0, eku, &sz)) return false;
    for (DWORD i = 0; i < eku->cUsageIdentifier; i++)
        if (eku->rgpszUsageIdentifier[i] &&
            strcmp(eku->rgpszUsageIdentifier[i], szOID_PKIX_KP_CODE_SIGNING) == 0) return true;
    return false;
}

inline std::vector<DsCert> ds_list_certs(bool machine)
{
    std::vector<DsCert> out;
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                     CERT_STORE_READONLY_FLAG |
                                     (machine ? CERT_SYSTEM_STORE_LOCAL_MACHINE
                                              : CERT_SYSTEM_STORE_CURRENT_USER),
                                     L"MY");
    if (!store) return out;

    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(store, c)) != NULL; ) {
        DWORD ksz = 0;
        if (!CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, NULL, &ksz)) continue;

        DsCert ci;
        ci.code_signing = ds_cert_code_signing(c);

        BYTE hash[64];
        DWORD hlen = sizeof(hash);
        if (CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, hash, &hlen))
            ci.thumb = ds_hex(hash, hlen);

        wchar_t name[512];
        if (CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 512) > 1)
            ci.subject = name;

        SYSTEMTIME st;
        if (FileTimeToSystemTime(&c->pCertInfo->NotAfter, &st)) {
            wchar_t date[32];
            StringCchPrintfW(date, 32, L"%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
            ci.expires = date;
        }
        out.push_back(ci);
    }
    CertCloseStore(store, 0);
    return out;
}

// ---------------------------------------------------------------- backup
inline std::wstring ds_make_backup(const std::wstring &file, bool *ok)
{
    *ok = false;
    std::wstring backup = file + L".bak";
    if (ds_file_exists(backup.c_str())) {
        for (int n = 1; n < 1000; n++) {
            wchar_t suffix[16];
            StringCchPrintfW(suffix, 16, L".bak%d", n);
            std::wstring cand = file + suffix;
            if (!ds_file_exists(cand.c_str())) { backup = cand; break; }
        }
    }
    if (!CopyFileW(file.c_str(), backup.c_str(), FALSE)) return L"";
    *ok = true;
    return backup;
}

// ------------------------------------------------------- shared actions
inline bool ds_run_cmd(const std::wstring &cmd, DWORD *code, const DsReporter &rep)
{
    if (rep.capture) return ds_run_capture(cmd, code, rep);
    return ds_run_inherit(cmd, code);
}

inline int ds_verify_file(const std::wstring &signtool, const std::wstring &file,
                          const DsReporter &rep)
{
    DWORD code = 1;
    rep.say(L"");
    rep.say(L"[verify] %s", file.c_str());

    if (!ds_run_cmd(ds_quote(signtool) + L" verify /pa " + ds_quote(file), &code, rep)) {
        rep.err(L"  could not start signtool");
        return 1;
    }
    if (code != 0) {
        rep.err(L"verify  : FAILED (Authenticode /pa)");
        return 1;
    }
    rep.say(L"verify  : OK (Authenticode /pa)");

    if (!ds_run_cmd(ds_quote(signtool) + L" verify /kp " + ds_quote(file), &code, rep)) {
        rep.err(L"  could not start signtool");
        return 1;
    }
    if (code == 0) {
        rep.say(L"policy  : accepted by the kernel policy (/kp)");
    } else {
        rep.say(L"policy  : rejected by the kernel policy (/kp)");
        rep.say(L"          normal for a self-signed certificate: Windows loads");
        rep.say(L"          such a driver only in Test Signing mode.");
    }
    return 0;
}

inline int ds_sign_one(const std::wstring &signtool, const std::wstring &thumb,
                       const std::wstring &file, const DsReporter &rep)
{
    rep.say(L"");
    rep.say(L"[sign] %s", file.c_str());

    if (!ds_file_exists(file.c_str())) {
        rep.err(L"ERROR: file not found: %s", file.c_str());
        return 2;
    }
    if (thumb.empty()) {
        rep.err(L"ERROR: no code-signing certificate selected.");
        return 1;
    }

    bool ok = false;
    std::wstring backup = ds_make_backup(file, &ok);
    if (!ok) {
        rep.err(L"ERROR: could not create the backup file.");
        return 1;
    }
    rep.say(L"backup  : %s", backup.c_str());

    DWORD code = 1;
    std::wstring cmd = ds_quote(signtool) + L" sign /v /sm /s My /fd SHA256 /sha1 " +
                       thumb + L" " + ds_quote(file);
    if (!ds_run_cmd(cmd, &code, rep)) {
        rep.err(L"ERROR: could not start signtool.");
        return 1;
    }
    if (code != 0) {
        rep.err(L"ERROR: signing failed.");
        rep.err(L"       Check the thumbprint, and that the program runs as");
        rep.err(L"       administrator so the private key can be read.");
        return 1;
    }
    return ds_verify_file(signtool, file, rep);
}

// ------------------------------------------------------- driver package
// Rebuilds the catalog of a driver folder and signs it, then signes the
// binaries. Order matters: signing a .sys changes its bytes, so the
// catalog has to be built AFTER the binaries are signed.

inline void ds_split_ext(const std::wstring &path, std::wstring *base, std::wstring *ext)
{
    size_t dot = path.find_last_of(L'.');
    size_t sep = path.find_last_of(L"\\/");
    if (dot == std::wstring::npos || (sep != std::wstring::npos && dot < sep)) {
        *base = path; *ext = L"";
    } else {
        *base = path.substr(0, dot); *ext = path.substr(dot);
    }
}

inline std::wstring ds_leaf_name(const std::wstring &folder)
{
    std::wstring f = folder;
    while (!f.empty() && (f.back() == L'\\' || f.back() == L'/')) f.pop_back();
    size_t sep = f.find_last_of(L"\\/");
    return (sep == std::wstring::npos) ? f : f.substr(sep + 1);
}

inline int ds_build_catalog(const std::wstring &folder, const DsReporter &rep,
                            std::vector<std::wstring> *cats_out)
{
    std::vector<std::wstring> files;
    ds_list_files(folder, files);

    std::vector<std::wstring> infs, syss;
    for (size_t i = 0; i < files.size(); i++) {
        std::wstring b, e;
        ds_split_ext(files[i], &b, &e);
        for (size_t k = 0; k < e.size(); k++) e[k] = (wchar_t)towlower(e[k]);
        if (e == L".inf") infs.push_back(files[i]);
        else if (e == L".sys") syss.push_back(files[i]);
    }

    std::wstring catbase = ds_leaf_name(folder);
    if (infs.size() == 1) { std::wstring b, e; ds_split_ext(infs[0], &b, &e); catbase = ds_leaf_name(b); }
    std::wstring catname = catbase + L".cat";
    std::wstring catpath = ds_join(folder, catname);

    std::wstring inf2cat = ds_find_inf2cat();
    if (!inf2cat.empty()) {
        rep.say(L"catalog : %s", inf2cat.c_str());
        DWORD code = 1;
        std::wstring cmd = ds_quote(inf2cat) + L" /driver:" + ds_quote(folder) +
                           L" /os:10_X64 /verbose";
        if (!ds_run_cmd(cmd, &code, rep)) {
            rep.err(L"ERROR: could not start Inf2Cat.");
            return 1;
        }
        if (code != 0) {
            rep.err(L"ERROR: Inf2Cat failed (exit %lu).", (unsigned long)code);
            rep.err(L"       The .inf may be invalid for a 64-bit package.");
            return 1;
        }
    } else {
        std::wstring makecat = ds_find_makecat();
        if (makecat.empty()) {
            rep.err(L"ERROR: neither Inf2Cat.exe (WDK) nor makecat.exe (Windows SDK)");
            rep.err(L"       was found. Install one of them, then run this again.");
            return 1;
        }
        rep.say(L"catalog : %s", makecat.c_str());
        rep.say(L"          (Inf2Cat from the WDK is not installed; makecat is used,");
        rep.say(L"           which produces a plain file catalog for the same files)");

        /* makecat only parses ANSI CDF files: UTF-8 with BOM and UTF-16 are
           both rejected with "tag not found ([CatalogHeader])" */
        std::wstring cdf = ds_join(folder, L"__fst_makecat.cdf");
        std::wstring body;
        body += L"[CatalogHeader]\r\n";
        body += L"Name=" + catname + L"\r\n";
        body += L"ResultDir=" + folder + L"\r\n";
        body += L"CatalogVersion=2\r\n";
        body += L"HashAlgorithms=SHA256\r\n";
        body += L"PageHashes=false\r\n";
        body += L"CATATTR1=0x10010001:OSAttr:2:10.0\r\n";
        body += L"[CatalogFiles]\r\n";
        int idx = 0;
        for (size_t i = 0; i < files.size(); i++) {
            std::wstring b, e;
            ds_split_ext(files[i], &b, &e);
            for (size_t k = 0; k < e.size(); k++) e[k] = (wchar_t)towlower(e[k]);
            if (e == L".cat" || e == L".cdf") continue;
            wchar_t line[64];
            StringCchPrintfW(line, 64, L"<hash>f%d=", ++idx);
            body += line;
            body += files[i];
            body += L"\r\n";
        }

        int need = WideCharToMultiByte(CP_ACP, 0, body.c_str(), (int)body.size(),
                                       NULL, 0, NULL, NULL);
        if (need <= 0) {
            rep.err(L"ERROR: the folder path cannot be represented in the ANSI");
            rep.err(L"       code page that makecat requires.");
            return 1;
        }
        std::string ansi((size_t)need, 0);
        WideCharToMultiByte(CP_ACP, 0, body.c_str(), (int)body.size(), &ansi[0], need, NULL, NULL);

        HANDLE hf = CreateFileW(cdf.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_TEMPORARY, NULL);
        if (hf == INVALID_HANDLE_VALUE) {
            rep.err(L"ERROR: could not write %s", cdf.c_str());
            return 1;
        }
        DWORD wrote = 0;
        WriteFile(hf, ansi.data(), (DWORD)ansi.size(), &wrote, NULL);
        CloseHandle(hf);

        bool non_ascii = false;
        for (size_t i = 0; i < body.size(); i++)
            if (body[i] > 127) { non_ascii = true; break; }

        DWORD code = 1;
        std::wstring cmd = ds_quote(makecat) + L" -v " + ds_quote(cdf);
        bool started = ds_run_cmd(cmd, &code, rep);
        DeleteFileW(cdf.c_str());
        if (!started) {
            rep.err(L"ERROR: could not start makecat.");
            return 1;
        }
        if (code != 0) {
            rep.err(L"ERROR: makecat failed (exit %lu).", (unsigned long)code);
            if (non_ascii) {
                rep.err(L"");
                rep.err(L"       makecat cannot handle non-ASCII paths: it drops the");
                rep.err(L"       characters and then cannot find the files. Two ways out:");
                rep.err(L"         1. install the WDK so Inf2Cat.exe is used instead");
                rep.err(L"            (it handles Unicode paths), or");
                rep.err(L"         2. copy the package to a folder whose full path is ASCII.");
            }
            return 1;
        }
    }

    if (!ds_file_exists(catpath.c_str())) {
        rep.err(L"ERROR: the catalog %s was not produced.", catpath.c_str());
        return 1;
    }
    rep.say(L"catalog : %s", catpath.c_str());

    if (cats_out) {
        cats_out->clear();
        std::vector<std::wstring> now;
        ds_list_files(folder, now);
        for (size_t i = 0; i < now.size(); i++) {
            std::wstring b, e;
            ds_split_ext(now[i], &b, &e);
            for (size_t k = 0; k < e.size(); k++) e[k] = (wchar_t)towlower(e[k]);
            if (e == L".cat") cats_out->push_back(now[i]);
        }
    }
    return 0;
}

inline int ds_sign_package(const std::wstring &signtool, const std::wstring &thumb,
                           const std::wstring &folder, const DsReporter &rep)
{
    if (!ds_dir_exists(folder.c_str())) {
        rep.err(L"ERROR: folder not found: %s", folder.c_str());
        return 2;
    }
    if (thumb.empty()) {
        rep.err(L"ERROR: no code-signing certificate selected.");
        return 1;
    }

    // 1. binaries first (their bytes change when signed)
    std::vector<std::wstring> files;
    ds_list_files(folder, files);
    int syss = 0;
    for (size_t i = 0; i < files.size(); i++) {
        std::wstring b, e;
        ds_split_ext(files[i], &b, &e);
        for (size_t k = 0; k < e.size(); k++) e[k] = (wchar_t)towlower(e[k]);
        if (e != L".sys") continue;
        int rc = ds_sign_one(signtool, thumb, files[i], rep);
        if (rc != 0) return rc;
        syss++;
    }
    if (syss == 0) rep.say(L"note    : no .sys file in this folder");

    // 2. catalog after the binaries are final
    rep.say(L"");
    rep.say(L"[catalog] rebuilding %s", folder.c_str());
    std::vector<std::wstring> cats;
    int rc = ds_build_catalog(folder, rep, &cats);
    if (rc != 0) return rc;
    if (cats.empty()) {
        rep.err(L"ERROR: no .cat file to sign.");
        return 1;
    }

    // 3. sign every catalog
    for (size_t i = 0; i < cats.size(); i++) {
        rep.say(L"");
        rep.say(L"[sign] %s", cats[i].c_str());
        bool ok = false;
        std::wstring backup = ds_make_backup(cats[i], &ok);
        if (!ok) {
            rep.err(L"ERROR: could not create the backup file.");
            return 1;
        }
        rep.say(L"backup  : %s", backup.c_str());
        DWORD code = 1;
        std::wstring cmd = ds_quote(signtool) + L" sign /v /sm /s My /fd SHA256 /sha1 " +
                           thumb + L" " + ds_quote(cats[i]);
        if (!ds_run_cmd(cmd, &code, rep)) {
            rep.err(L"ERROR: could not start signtool.");
            return 1;
        }
        if (code != 0) {
            rep.err(L"ERROR: signing the catalog failed.");
            return 1;
        }
        if (ds_verify_file(signtool, cats[i], rep) != 0) return 1;

        // 4. and check every .inf is covered by that catalog
        for (size_t k = 0; k < files.size(); k++) {
            std::wstring b, e;
            ds_split_ext(files[k], &b, &e);
            for (size_t m = 0; m < e.size(); m++) e[m] = (wchar_t)towlower(e[m]);
            if (e != L".inf") continue;
            rep.say(L"inf     : %s", files[k].c_str());
            std::wstring vcmd = ds_quote(signtool) + L" verify /pa /c " +
                                ds_quote(cats[i]) + L" " + ds_quote(files[k]);
            DWORD vcode = 1;
            if (ds_run_cmd(vcmd, &vcode, rep)) {
                if (vcode == 0) rep.say(L"inf     : matches the catalog");
                else            rep.err(L"inf     : NOT covered by the catalog");
            }
        }
    }
    return 0;
}

// ------------------------------------------------------------- tool root
inline std::wstring ds_tool_root()
{
    wchar_t exe[MAX_PATH];
    exe[0] = 0;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wchar_t *p = wcsrchr(exe, L'\\');
    if (p) *p = 0;
    std::wstring start = exe;
    std::wstring dir = start;

    for (int i = 0; i < 4; i++) {
        const wchar_t *marks[] = { L"build.bat", L"install_shortcuts.bat",
                                   L"DriverSignGUI.exe" };
        for (int m = 0; m < 3; m++) {
            if (ds_file_exists(ds_join(dir, marks[m]).c_str())) return dir;
        }
        wchar_t *q = wcsrchr(&dir[0], L'\\');
        if (!q || q <= &dir[0] + 2) break;
        dir = std::wstring(&dir[0], (size_t)(q - &dir[0]));
    }
    return start;
}

// ------------------------------------------------- create a signing cert
inline std::wstring ds_safe_name(const std::wstring &in)
{
    std::wstring out;
    for (size_t i = 0; i < in.size(); i++) {
        wchar_t c = in[i];
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'|') c = L'_';
        out += c;
    }
    if (out.empty()) out = L"certificate";
    return out;
}

struct DsNewCert {
    std::wstring thumb;
    std::wstring cer_path;
};

inline int ds_create_cert(const std::wstring &cn_in, int days, int bits,
                          const DsReporter &rep, DsNewCert *result)
{
    std::wstring cn = cn_in;
    while (!cn.empty() && (cn.front() == L' ' || cn.back() == L' ')) {
        if (cn.front() == L' ') cn.erase(0, 1);
        if (!cn.empty() && cn.back() == L' ') cn.pop_back();
    }
    if (cn.empty()) {
        rep.err(L"ERROR: the common name cannot be empty.");
        return 2;
    }
    if (bits != 2048 && bits != 3072 && bits != 4096) bits = 3072;
    if (days < 1) days = 3650;
    if (days > 36500) days = 36500;

    /* unique key container so several certificates can live side by side */
    SYSTEMTIME now;
    GetLocalTime(&now);
    wchar_t stamp[64];
    StringCchPrintfW(stamp, 64, L"%04d%02d%02d-%02d%02d%02d",
                     now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    std::wstring container = L"FST-" + ds_safe_name(cn) + L"-" + stamp;

    rep.say(L"key     : %d bit RSA in container %s", bits, container.c_str());

    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, container.c_str(), MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                              CRYPT_NEWKEYSET | DS_KEY_SCOPE)) {
        rep.err(L"ERROR: could not create the key container (error %lu).",
                (unsigned long)GetLastError());
        return 1;
    }

    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_SIGNATURE, ((DWORD)bits << 16) | CRYPT_EXPORTABLE, &key)) {
        rep.err(L"ERROR: could not generate the RSA key (error %lu).",
                (unsigned long)GetLastError());
        CryptReleaseContext(prov, 0);
        return 1;
    }

    std::wstring subject = L"CN=" + cn;
    CERT_NAME_BLOB name_blob;
    ZeroMemory(&name_blob, sizeof(name_blob));
    DWORD cb = 0;
    if (!CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR, NULL,
                        NULL, &cb, NULL)) {
        rep.err(L"ERROR: the common name is not usable (error %lu).",
                (unsigned long)GetLastError());
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return 1;
    }
    std::vector<BYTE> name_buf(cb);
    name_blob.pbData = name_buf.data();
    name_blob.cbData = cb;
    CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR, NULL,
                   name_blob.pbData, &name_blob.cbData, NULL);

    static BYTE eku_code_signing[] = { 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01,
                                       0x05, 0x05, 0x07, 0x03, 0x03 };
    static BYTE ku_digital_signature[] = { 0x03, 0x02, 0x07, 0x80 };
    static BYTE bc_ca_true[] = { 0x30, 0x03, 0x01, 0x01, 0xff };

    CERT_EXTENSION exts[3];
    ZeroMemory(exts, sizeof(exts));
    exts[0].pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
    exts[0].fCritical = FALSE;
    exts[0].Value.cbData = sizeof(eku_code_signing);
    exts[0].Value.pbData = eku_code_signing;
    exts[1].pszObjId = (LPSTR)szOID_KEY_USAGE;
    exts[1].fCritical = TRUE;
    exts[1].Value.cbData = sizeof(ku_digital_signature);
    exts[1].Value.pbData = ku_digital_signature;
    exts[2].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
    exts[2].fCritical = TRUE;
    exts[2].Value.cbData = sizeof(bc_ca_true);
    exts[2].Value.pbData = bc_ca_true;
    CERT_EXTENSIONS ext_list;
    ext_list.cExtension = 3;
    ext_list.rgExtension = exts;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    ZeroMemory(&sig_alg, sizeof(sig_alg));
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    SYSTEMTIME st_start = now;
    SYSTEMTIME st_end = now;
    {
        FILETIME ft1, ft2;
        ULARGE_INTEGER u;
        SystemTimeToFileTime(&now, &ft1);
        u.LowPart = ft1.dwLowDateTime;
        u.HighPart = ft1.dwHighDateTime;
        u.QuadPart += (ULONGLONG)days * 24ULL * 3600ULL * 10000000ULL;
        ft2.dwLowDateTime = u.LowPart;
        ft2.dwHighDateTime = u.HighPart;
        FileTimeToSystemTime(&ft2, &st_end);
    }

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(
        prov, &name_blob, 0, NULL, &sig_alg, &st_start, &st_end, &ext_list);
    if (!cert) {
        rep.err(L"ERROR: could not build the certificate (error %lu).",
                (unsigned long)GetLastError());
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return 1;
    }

    /* the private key handle must live as long as the certificate context */
    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                  DS_STORE_SCOPE, L"MY");
    if (!my) {
        rep.err(L"ERROR: could not open the certificate store (error %lu).",
                (unsigned long)GetLastError());
        CertFreeCertificateContext(cert);
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return 1;
    }

    PCCERT_CONTEXT stored = NULL;
    if (!CertAddCertificateContextToStore(my, cert, CERT_STORE_ADD_NEW, &stored)) {
        DWORD e = GetLastError();
        rep.err(L"ERROR: could not add the certificate to the store (error %lu).", (unsigned long)e);
        CertCloseStore(my, 0);
        CertFreeCertificateContext(cert);
        CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
        return 1;
    }

    BYTE hash[64];
    DWORD hlen = sizeof(hash);
    CertGetCertificateContextProperty(stored, CERT_SHA1_HASH_PROP_ID, hash, &hlen);
    std::wstring thumb = ds_hex(hash, hlen);

    /* export the public part next to the tool */
    std::wstring dir = ds_join(ds_tool_root(), L"MyCertificate");
    CreateDirectoryW(dir.c_str(), NULL);
    std::wstring cer = ds_join(dir, ds_safe_name(cn) + L"-" + thumb.substr(0, 8) + L".cer");
    FILE *f = _wfopen(cer.c_str(), L"wb");
    if (f) {
        fwrite(stored->pbCertEncoded, 1, stored->cbCertEncoded, f);
        fclose(f);
        rep.say(L"export  : %s", cer.c_str());
    } else {
        rep.err(L"WARNING: could not write %s", cer.c_str());
    }

    /* trust it on this machine so drivers install without a publisher warning */
    const wchar_t *trust_stores[2] = { L"TrustedPublisher", L"Root" };
    for (int i = 0; i < 2; i++) {
        HCERTSTORE ts = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                      DS_STORE_SCOPE, trust_stores[i]);
        if (!ts) {
            rep.err(L"WARNING: could not open the %s store.", trust_stores[i]);
            continue;
        }
        if (CertAddCertificateContextToStore(ts, stored, CERT_STORE_ADD_REPLACE_EXISTING, NULL))
            rep.say(L"trust   : added to %s", trust_stores[i]);
        else
            rep.err(L"WARNING: could not add the certificate to %s (error %lu).",
                    trust_stores[i], (unsigned long)GetLastError());
        CertCloseStore(ts, 0);
    }

    if (result) {
        result->thumb = thumb;
        result->cer_path = cer;
    }
    rep.say(L"created : %s", cn.c_str());
    rep.say(L"thumb   : %s", thumb.c_str());

    CertFreeCertificateContext(stored);
    CertCloseStore(my, 0);
    CertFreeCertificateContext(cert);
    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
    return 0;
}

// ------------------------------------------------- cert maintenance
inline bool ds_hex_to_bytes(const std::wstring &hex, BYTE *out, DWORD *len)
{
    DWORD n = (DWORD)(hex.size() / 2);
    if (n == 0 || n > 64) return false;
    for (DWORD i = 0; i < n; i++) {
        int hi = 0, lo = 0;
        for (int k = 0; k < 2; k++) {
            wchar_t c = hex[i * 2 + k];
            int v;
            if (c >= L'0' && c <= L'9') v = c - L'0';
            else if (c >= L'a' && c <= L'f') v = c - L'a' + 10;
            else if (c >= L'A' && c <= L'F') v = c - L'A' + 10;
            else return false;
            if (k == 0) hi = v; else lo = v;
        }
        out[i] = (BYTE)((hi << 4) | lo);
    }
    *len = n;
    return true;
}

inline PCCERT_CONTEXT ds_find_cert(HCERTSTORE store, const std::wstring &thumb)
{
    if (!store) return NULL;
    BYTE hash[64];
    DWORD hlen = 0;
    if (!ds_hex_to_bytes(thumb, hash, &hlen)) return NULL;
    CRYPT_HASH_BLOB blob;
    blob.cbData = hlen;
    blob.pbData = hash;
    return CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                      0, CERT_FIND_SHA1_HASH, &blob, NULL);
}

// Removes the certificate from My, Root and TrustedPublisher and deletes its
// private key container. Everything else (other certificates, other keys) is
// left alone.
inline int ds_delete_cert(const std::wstring &thumb, const DsReporter &rep)
{
    if (thumb.empty()) {
        rep.err(L"ERROR: no certificate selected.");
        return 2;
    }

    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                  DS_STORE_SCOPE, L"MY");
    if (!my) {
        rep.err(L"ERROR: could not open the certificate store (error %lu).",
                (unsigned long)GetLastError());
        return 1;
    }

    PCCERT_CONTEXT cert = ds_find_cert(my, thumb);
    if (!cert) {
        rep.err(L"ERROR: certificate %s is not in the store.", thumb.c_str());
        CertCloseStore(my, 0);
        return 1;
    }

    wchar_t name[512] = L"";
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 512);

    /* remember where the private key lives before the certificate goes away */
    std::wstring container, provname;
    DWORD provtype = PROV_RSA_AES, keyflags = 0;
    DWORD sz = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &sz)) {
        std::vector<BYTE> buf(sz);
        CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)buf.data();
        if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID,
                                              kpi, &sz) && kpi->pwszContainerName) {
            container = kpi->pwszContainerName;
            if (kpi->pwszProvName) provname = kpi->pwszProvName;
            provtype = kpi->dwProvType;
            keyflags = kpi->dwFlags;
        }
    }

    rep.say(L"delete  : %s", name);
    rep.say(L"thumb   : %s", thumb.c_str());

    /* every store that may hold it */
    struct { const wchar_t *n; } stores[3] = { { L"MY" }, { L"Root" }, { L"TrustedPublisher" } };
    for (int i = 0; i < 3; i++) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                      DS_STORE_SCOPE, stores[i].n);
        if (!st) continue;
        PCCERT_CONTEXT c = ds_find_cert(st, thumb);
        if (c) {
            if (CertDeleteCertificateFromStore(c))
                rep.say(L"removed : %s", stores[i].n);
            else
                rep.err(L"WARNING: could not remove it from %s (error %lu).",
                        stores[i].n, (unsigned long)GetLastError());
        }
        CertCloseStore(st, 0);
    }

    /* and the private key container */
    if (!container.empty()) {
        HCRYPTPROV prov = 0;
        if (CryptAcquireContextW(&prov, container.c_str(), provname.empty() ? NULL : provname.c_str(),
                                 provtype, CRYPT_DELETEKEYSET | keyflags)) {
            rep.say(L"key     : container deleted");
        } else {
            DWORD e = GetLastError();
            if (e == (DWORD)NTE_BAD_KEYSET || e == (DWORD)NTE_NO_KEY)
                rep.say(L"key     : container was already gone");
            else
                rep.err(L"WARNING: the key container could not be deleted (error %lu).",
                        (unsigned long)e);
        }
    }

    /* the exported copy next to the tool, if any */
    std::wstring dir = ds_join(ds_tool_root(), L"MyCertificate");
    std::wstring pattern = ds_join(dir, L"*" + thumb.substr(0, 8) + L".cer");
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pattern.c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            std::wstring f = ds_join(dir, fd.cFileName);
            if (DeleteFileW(f.c_str())) rep.say(L"removed : %s", f.c_str());
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }

    CertFreeCertificateContext(cert);
    CertCloseStore(my, 0);
    rep.say(L"done    : the certificate is gone");
    return 0;
}

inline int ds_export_cert(const std::wstring &thumb, const std::wstring &path,
                          const DsReporter &rep)
{
    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                  DS_STORE_SCOPE, L"MY");
    if (!my) {
        rep.err(L"ERROR: could not open the certificate store.");
        return 1;
    }
    PCCERT_CONTEXT cert = ds_find_cert(my, thumb);
    if (!cert) {
        rep.err(L"ERROR: certificate not found.");
        CertCloseStore(my, 0);
        return 1;
    }
    FILE *f = _wfopen(path.c_str(), L"wb");
    if (!f) {
        rep.err(L"ERROR: could not write %s", path.c_str());
        CertFreeCertificateContext(cert);
        CertCloseStore(my, 0);
        return 1;
    }
    fwrite(cert->pbCertEncoded, 1, cert->cbCertEncoded, f);
    fclose(f);
    rep.say(L"export  : %s", path.c_str());
    CertFreeCertificateContext(cert);
    CertCloseStore(my, 0);
    return 0;
}

// Issues a new certificate for the same key with a fresh validity period.
inline int ds_renew_cert(const std::wstring &thumb, int days, const DsReporter &rep,
                         DsNewCert *result)
{
    if (days < 1) days = 3650;
    if (days > 36500) days = 36500;

    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                  DS_STORE_SCOPE, L"MY");
    if (!my) {
        rep.err(L"ERROR: could not open the certificate store.");
        return 1;
    }
    PCCERT_CONTEXT old = ds_find_cert(my, thumb);
    if (!old) {
        rep.err(L"ERROR: certificate %s is not in the store.", thumb.c_str());
        CertCloseStore(my, 0);
        return 1;
    }

    wchar_t cn[512] = L"";
    CertGetNameStringW(old, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, cn, 512);

    DWORD sz = 0;
    if (!CertGetCertificateContextProperty(old, CERT_KEY_PROV_INFO_PROP_ID, NULL, &sz)) {
        rep.err(L"ERROR: this certificate has no usable private key.");
        CertFreeCertificateContext(old);
        CertCloseStore(my, 0);
        return 1;
    }
    std::vector<BYTE> buf(sz);
    CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)buf.data();
    if (!CertGetCertificateContextProperty(old, CERT_KEY_PROV_INFO_PROP_ID, kpi, &sz)) {
        rep.err(L"ERROR: could not read the key information (error %lu).",
                (unsigned long)GetLastError());
        CertFreeCertificateContext(old);
        CertCloseStore(my, 0);
        return 1;
    }
    /* make a private copy of the strings: kpi points into buf */
    std::wstring container = kpi->pwszContainerName ? kpi->pwszContainerName : L"";
    std::wstring provname = kpi->pwszProvName ? kpi->pwszProvName : L"";

    rep.say(L"renew   : %s", cn);
    rep.say(L"key     : reused from container %s", container.c_str());

    std::wstring subject = L"CN=";
    subject += cn;
    CERT_NAME_BLOB name_blob;
    ZeroMemory(&name_blob, sizeof(name_blob));
    DWORD cb = 0;
    CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR, NULL, NULL, &cb, NULL);
    std::vector<BYTE> nb(cb);
    name_blob.pbData = nb.data();
    name_blob.cbData = cb;
    CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR, NULL,
                   name_blob.pbData, &name_blob.cbData, NULL);

    static BYTE eku_code_signing[] = { 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01,
                                       0x05, 0x05, 0x07, 0x03, 0x03 };
    static BYTE ku_ds[] = { 0x03, 0x02, 0x07, 0x80 };
    static BYTE bc_ca[] = { 0x30, 0x03, 0x01, 0x01, 0xff };
    CERT_EXTENSION exts[3];
    ZeroMemory(exts, sizeof(exts));
    exts[0].pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
    exts[0].Value.cbData = sizeof(eku_code_signing);
    exts[0].Value.pbData = eku_code_signing;
    exts[1].pszObjId = (LPSTR)szOID_KEY_USAGE;
    exts[1].fCritical = TRUE;
    exts[1].Value.cbData = sizeof(ku_ds);
    exts[1].Value.pbData = ku_ds;
    exts[2].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
    exts[2].fCritical = TRUE;
    exts[2].Value.cbData = sizeof(bc_ca);
    exts[2].Value.pbData = bc_ca;
    CERT_EXTENSIONS ext_list;
    ext_list.cExtension = 3;
    ext_list.rgExtension = exts;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    ZeroMemory(&sig_alg, sizeof(sig_alg));
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    SYSTEMTIME st_start, st_end;
    GetLocalTime(&st_start);
    st_end = st_start;
    {
        FILETIME ft1, ft2;
        ULARGE_INTEGER u;
        SystemTimeToFileTime(&st_start, &ft1);
        u.LowPart = ft1.dwLowDateTime;
        u.HighPart = ft1.dwHighDateTime;
        u.QuadPart += (ULONGLONG)days * 24ULL * 3600ULL * 10000000ULL;
        ft2.dwLowDateTime = u.LowPart;
        ft2.dwHighDateTime = u.HighPart;
        FileTimeToSystemTime(&ft2, &st_end);
    }

    CRYPT_KEY_PROV_INFO reuse;
    ZeroMemory(&reuse, sizeof(reuse));
    reuse.pwszContainerName = (LPWSTR)container.c_str();
    reuse.pwszProvName = (LPWSTR)provname.c_str();
    reuse.dwProvType = kpi->dwProvType;
    reuse.dwKeySpec = kpi->dwKeySpec;
    reuse.dwFlags = kpi->dwFlags;

    PCCERT_CONTEXT fresh = CertCreateSelfSignCertificate(0, &name_blob, 0, &reuse, &sig_alg,
                                                        &st_start, &st_end, &ext_list);
    if (!fresh) {
        rep.err(L"ERROR: could not create the renewed certificate (error %lu).",
                (unsigned long)GetLastError());
        CertFreeCertificateContext(old);
        CertCloseStore(my, 0);
        return 1;
    }

    PCCERT_CONTEXT stored = NULL;
    if (!CertAddCertificateContextToStore(my, fresh, CERT_STORE_ADD_NEW, &stored)) {
        rep.err(L"ERROR: could not add the renewed certificate (error %lu).",
                (unsigned long)GetLastError());
        CertFreeCertificateContext(fresh);
        CertFreeCertificateContext(old);
        CertCloseStore(my, 0);
        return 1;
    }

    BYTE hash[64];
    DWORD hlen = sizeof(hash);
    CertGetCertificateContextProperty(stored, CERT_SHA1_HASH_PROP_ID, hash, &hlen);
    std::wstring new_thumb = ds_hex(hash, hlen);

    std::wstring dir = ds_join(ds_tool_root(), L"MyCertificate");
    CreateDirectoryW(dir.c_str(), NULL);
    std::wstring cer = ds_join(dir, ds_safe_name(cn) + L"-" + new_thumb.substr(0, 8) + L".cer");
    FILE *f = _wfopen(cer.c_str(), L"wb");
    if (f) {
        fwrite(stored->pbCertEncoded, 1, stored->cbCertEncoded, f);
        fclose(f);
        rep.say(L"export  : %s", cer.c_str());
    }

    const wchar_t *trust_stores[2] = { L"TrustedPublisher", L"Root" };
    for (int i = 0; i < 2; i++) {
        HCERTSTORE ts = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                      DS_STORE_SCOPE, trust_stores[i]);
        if (!ts) continue;
        if (CertAddCertificateContextToStore(ts, stored, CERT_STORE_ADD_REPLACE_EXISTING, NULL))
            rep.say(L"trust   : added to %s", trust_stores[i]);
        CertCloseStore(ts, 0);
    }

    rep.say(L"valid   : %d days", days);
    rep.say(L"thumb   : %s", new_thumb.c_str());
    rep.say(L"note    : the old certificate is still there and stays valid");

    if (result) { result->thumb = new_thumb; result->cer_path = cer; }

    CertFreeCertificateContext(stored);
    CertFreeCertificateContext(fresh);
    CertFreeCertificateContext(old);
    CertCloseStore(my, 0);
    return 0;
}

// ------------------------------------------------------- certificate backup
// Writes a .pfx (PKCS#12) that holds the certificate AND its private key,
// protected by the password. Restoring it on another machine is a double
// click away, so this file must be kept offline.
inline int ds_backup_cert_pfx(const std::wstring &thumb, const std::wstring &path,
                              const std::wstring &password, const DsReporter &rep)
{
    if (password.empty()) {
        rep.err(L"ERROR: a password is required for a backup with a private key.");
        return 2;
    }

    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
                                  DS_STORE_SCOPE, L"MY");
    if (!my) {
        rep.err(L"ERROR: could not open the certificate store (error %lu).",
                (unsigned long)GetLastError());
        return 1;
    }
    PCCERT_CONTEXT cert = ds_find_cert(my, thumb);
    if (!cert) {
        rep.err(L"ERROR: certificate %s is not in the store.", thumb.c_str());
        CertCloseStore(my, 0);
        return 1;
    }

    wchar_t name[512] = L"";
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, 512);
    rep.say(L"backup  : %s", name);
    rep.say(L"thumb   : %s", thumb.c_str());

    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, (HCRYPTPROV_LEGACY)0, 0, NULL);
    if (!mem) {
        rep.err(L"ERROR: could not create a temporary store (error %lu).",
                (unsigned long)GetLastError());
        CertFreeCertificateContext(cert);
        CertCloseStore(my, 0);
        return 1;
    }
    if (!CertAddCertificateContextToStore(mem, cert, CERT_STORE_ADD_ALWAYS, NULL)) {
        rep.err(L"ERROR: could not copy the certificate (error %lu).",
                (unsigned long)GetLastError());
        CertCloseStore(mem, 0);
        CertFreeCertificateContext(cert);
        CertCloseStore(my, 0);
        return 1;
    }

    CRYPT_DATA_BLOB out;
    ZeroMemory(&out, sizeof(out));

    /* first call only asks for the size */
    if (!PFXExportCertStoreEx(mem, &out, password.c_str(), NULL, EXPORT_PRIVATE_KEYS)) {
        DWORD e = GetLastError();
        rep.err(L"ERROR: the backup could not be created (error 0x%08lX).", (unsigned long)e);
        if (e == (DWORD)NTE_BAD_KEY_STATE) {
            rep.err(L"");
            rep.err(L"       The private key of this certificate is marked as");
            rep.err(L"       non-exportable, so it cannot be copied into a .pfx file.");
            rep.err(L"       Certificates created by this tool are exportable; a");
            rep.err(L"       certificate made by PowerShell or certutil without");
            rep.err(L"       -KeyExportPolicy Exportable can never be backed up.");
        }
        CertCloseStore(mem, 0);
        CertFreeCertificateContext(cert);
        CertCloseStore(my, 0);
        return 1;
    }

    std::vector<BYTE> buf(out.cbData + 4096);
    out.pbData = buf.data();
    out.cbData = (DWORD)buf.size();
    if (!PFXExportCertStoreEx(mem, &out, password.c_str(), NULL, EXPORT_PRIVATE_KEYS)) {
        rep.err(L"ERROR: the backup could not be written (error 0x%08lX).",
                (unsigned long)GetLastError());
        CertCloseStore(mem, 0);
        CertFreeCertificateContext(cert);
        CertCloseStore(my, 0);
        return 1;
    }

    FILE *f = _wfopen(path.c_str(), L"wb");
    if (!f) {
        rep.err(L"ERROR: could not write %s", path.c_str());
        CertCloseStore(mem, 0);
        CertFreeCertificateContext(cert);
        CertCloseStore(my, 0);
        return 1;
    }
    fwrite(out.pbData, 1, out.cbData, f);
    fclose(f);

    rep.say(L"file    : %s", path.c_str());
    rep.say(L"size    : %lu bytes (certificate + private key, password protected)",
            (unsigned long)out.cbData);
    rep.say(L"keep it : store this file offline, away from the drivers it signs");
    rep.say(L"restore : on another machine, right click the .pfx -> Install PFX ->");
    rep.say(L"          Local Machine -> enter this password -> place it in");
    rep.say(L"          \"Trusted Root Certification Authorities\" and");
    rep.say(L"          \"Trusted Publishers\"");

    CertCloseStore(mem, 0);
    CertFreeCertificateContext(cert);
    CertCloseStore(my, 0);
    return 0;
}

#endif /* DS_COMMON_H */





