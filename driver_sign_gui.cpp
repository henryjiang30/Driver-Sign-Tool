// ---------------------------------------------------------------------
//  File Sign Tool - driver signing helper (Win32 GUI front end)
//
//  Tab 1: create self-signed code-signing certificates (as many as you like)
//  Tab 2: sign / verify drivers, folders and driver packages
//  The manifest requests administrator rights, so the machine stores and the
//  private keys are always available.
// ---------------------------------------------------------------------
#include "ds_common.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>

#define ID_TABS      1000
#define ID_CERT      1001
#define ID_REFRESH   1002
#define ID_PATH      1003
#define ID_BROWSE    1004
#define ID_FOLDER    1005
#define ID_SIGN      1006
#define ID_VERIFY    1007
#define ID_LOG       1008
#define ID_STATUS    1009
#define ID_PROG      1010
#define ID_TITLE     1011
#define ID_SUB       1012
#define ID_CERTINFO  1013
#define ID_HINT      1014
#define ID_GCERT     1015
#define ID_GTARGET   1016
#define ID_GLOG      1017
#define ID_PACKAGE   1018
#define ID_GNEW      1019
#define ID_CN        1020
#define ID_DAYS      1021
#define ID_BITS      1022
#define ID_CREATE    1023
#define ID_GLIST     1024
#define ID_LIST      1025
#define ID_REFRESH2  1026
#define ID_DELETE    1027
#define ID_RENEW     1028
#define ID_EXPORT    1029
#define ID_BACKUP    1030
#define ID_BK_PATH   1031
#define ID_BK_PWD    1032
#define ID_BK_PWD2   1033
#define ID_BK_GO     1034
#define ID_BK_CANCEL 1035
#define ID_BK_BROWSE 1036

#define WM_APP_LOG   (WM_APP + 1)
#define WM_APP_DONE  (WM_APP + 2)

#define DS_W 960
#define DS_H 740

static HWND g_hwnd, g_tabs, g_cert, g_path, g_btn_sign, g_btn_verify, g_btn_browse,
            g_btn_refresh, g_folder, g_pkg, g_log, g_status, g_prog, g_certinfo, g_hint,
            g_cn, g_days, g_bits, g_btn_create, g_list, g_btn_refresh2,
            g_btn_delete, g_btn_renew, g_btn_export, g_btn_backup;
static HFONT g_f_title, g_f_body, g_f_small, g_f_mono, g_f_btn;
static HBRUSH g_bg;
static int g_dpi = 96;
static bool g_running = false;
static std::vector<std::wstring> g_thumbs;
static std::vector<std::wstring> g_list_thumbs;
static std::vector<std::wstring> g_list_subjects;
static std::wstring g_initial_path;
static std::wstring g_new_thumb;

static inline int S(int v) { return MulDiv(v, g_dpi, 96); }

struct Item { HWND hw; int x, y, w, h, anchor, tab; };
static std::vector<Item> g_items;

static void add(HWND hw, int x, int y, int w, int h, int anchor = 0, int tab = 0)
{
    Item it;
    it.hw = hw; it.x = x; it.y = y; it.w = w; it.h = h;
    it.anchor = anchor; it.tab = tab;
    g_items.push_back(it);
}

static void layout_all()
{
    RECT rc;
    GetClientRect(g_hwnd, &rc);
    int dw = rc.right - S(DS_W);
    int dh = rc.bottom - S(DS_H);
    for (size_t i = 0; i < g_items.size(); i++) {
        Item &it = g_items[i];
        int x = S(it.x), y = S(it.y), w = S(it.w), h = S(it.h);
        if (it.anchor & 1) w += dw;
        if (it.anchor & 2) x += dw;
        if (it.anchor & 4) y += dh;
        if (it.anchor & 8) h += dh;
        MoveWindow(it.hw, x, y, w, h, TRUE);
    }
}

static void show_tab(int tab)
{
    for (size_t i = 0; i < g_items.size(); i++) {
        Item &it = g_items[i];
        if (it.tab == 0) continue;
        ShowWindow(it.hw, (it.tab == tab + 1) ? SW_SHOW : SW_HIDE);
    }
}

static void log_append(const std::wstring &text)
{
    int len = GetWindowTextLengthW(g_log);
    SendMessageW(g_log, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    std::wstring t = text + L"\r\n";
    SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)t.c_str());
    SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
}

static void set_status(const wchar_t *text) { SetWindowTextW(g_status, text); }

static std::wstring ctl_text(HWND h)
{
    int n = GetWindowTextLengthW(h);
    std::wstring s((size_t)n + 1, L'\0');
    GetWindowTextW(h, &s[0], n + 1);
    s.resize((size_t)n);
    return s;
}

// ------------------------------------------------------------ certificates
static void fill_cert_combo()
{
    SendMessageW(g_cert, CB_RESETCONTENT, 0, 0);
    g_thumbs.clear();

    std::vector<DsCert> certs = ds_list_certs(ds_machine_store());
    for (size_t i = 0; i < certs.size(); i++) {
        if (!certs[i].code_signing) continue;
        std::wstring item = certs[i].subject + L"    (expires " + certs[i].expires + L")";
        SendMessageW(g_cert, CB_ADDSTRING, 0, (LPARAM)item.c_str());
        g_thumbs.push_back(certs[i].thumb);
    }

    if (g_thumbs.empty()) {
        SetWindowTextW(g_certinfo, L"No code-signing certificate yet - create one on the Certificate tab");
        EnableWindow(g_btn_sign, FALSE);
    } else {
        int idx = 0;
        if (!g_new_thumb.empty()) {
            for (size_t i = 0; i < g_thumbs.size(); i++)
                if (g_thumbs[i] == g_new_thumb) { idx = (int)i; break; }
        }
        SendMessageW(g_cert, CB_SETCURSEL, idx, 0);
        EnableWindow(g_btn_sign, TRUE);
        SendMessageW(g_hwnd, WM_COMMAND, MAKEWPARAM(ID_CERT, CBN_SELCHANGE), (LPARAM)g_cert);
    }
    wchar_t buf[128];
    StringCchPrintfW(buf, 128, L"%d code-signing certificate(s)", (int)g_thumbs.size());
    SetWindowTextW(GetDlgItem(g_hwnd, ID_STATUS), buf);
}

static void fill_cert_list()
{
    SendMessageW(g_list, LB_RESETCONTENT, 0, 0);
    g_list_thumbs.clear();
    g_list_subjects.clear();
    std::vector<DsCert> certs = ds_list_certs(ds_machine_store());
    int n = 0;
    for (size_t i = 0; i < certs.size(); i++) {
        if (!certs[i].code_signing) continue;
        wchar_t buf[512];
        StringCchPrintfW(buf, 512, L"%s   |   %s   |   %s",
                         certs[i].subject.c_str(), certs[i].expires.c_str(),
                         certs[i].thumb.substr(0, 12).c_str());
        SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)buf);
        g_list_thumbs.push_back(certs[i].thumb);
        g_list_subjects.push_back(certs[i].subject);
        n++;
    }
    if (n == 0) {
        SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)L"(no certificate yet)");
        SendMessageW(g_list, LB_SETCURSEL, (WPARAM)-1, 0);
    } else {
        SendMessageW(g_list, LB_SETCURSEL, 0, 0);
    }
    BOOL have = (n > 0) ? TRUE : FALSE;
    EnableWindow(g_btn_delete, have);
    EnableWindow(g_btn_renew, have);
    EnableWindow(g_btn_export, have);
    EnableWindow(g_btn_backup, have);
}

static int sel_cert() { return (int)SendMessageW(g_cert, CB_GETCURSEL, 0, 0); }

static void show_cert_info()
{
    int i = sel_cert();
    if (i < 0 || (size_t)i >= g_thumbs.size()) { SetWindowTextW(g_certinfo, L"-"); return; }
    std::wstring t = L"Thumbprint  " + g_thumbs[(size_t)i];
    SetWindowTextW(g_certinfo, t.c_str());
}

// ------------------------------------------------------------------ worker
struct Job {
    int op;                       /* 1 sign, 2 verify, 3 package, 4 new cert */
    std::wstring target, thumb;
    std::wstring cn;
    std::wstring pwd;
    int days, bits;
};

static void gui_line(void *user, const wchar_t *text, int is_error)
{
    (void)user;
    std::wstring *s = new std::wstring(text);
    PostMessageW(g_hwnd, WM_APP_LOG, (WPARAM)(is_error ? 1 : 0), (LPARAM)s);
}

static DWORD WINAPI worker(LPVOID param)
{
    Job *job = (Job *)param;
    DsReporter rep(gui_line, NULL, true);
    int rc = 1;

    if (job->op == 7) {
        rc = ds_backup_cert_pfx(job->thumb, job->target, job->pwd, rep);
        if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
        PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, (LPARAM)job->op);
        delete job;
        return 0;
    }
    if (job->op == 5) {
        rc = ds_delete_cert(job->thumb, rep);
        if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
        PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, (LPARAM)job->op);
        delete job;
        return 0;
    }
    if (job->op == 6) {
        DsNewCert info;
        rc = ds_renew_cert(job->thumb, job->days, rep, &info);
        if (rc == 0) { g_new_thumb = info.thumb; rep.say(L""); rep.say(L"Done."); }
        PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, (LPARAM)job->op);
        delete job;
        return 0;
    }
    if (job->op == 4) {
        DsNewCert info;
        rc = ds_create_cert(job->cn, job->days, job->bits, rep, &info);
        if (rc == 0) { g_new_thumb = info.thumb; rep.say(L""); rep.say(L"Done."); }
        PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, (LPARAM)job->op);
        delete job;
        return 0;
    }

    std::wstring signtool = ds_find_signtool();
    if (signtool.empty()) {
        rep.err(L"ERROR: signtool.exe was not found.");
        rep.err(L"       Install the Windows SDK and the component");
        rep.err(L"       \"Windows SDK Signing Tools for Desktop Apps\".");
        PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)1, (LPARAM)job->op);
        delete job;
        return 0;
    }
    rep.say(L"SignTool : %s", signtool.c_str());

    if (job->op == 2) {
        rc = ds_verify_file(signtool, job->target, rep);
    } else if (job->op == 3) {
        rc = ds_sign_package(signtool, job->thumb, job->target, rep);
        if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
    } else if (ds_dir_exists(job->target.c_str())) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(ds_join(job->target, L"*.sys").c_str(), &fd);
        int count = 0;
        if (h == INVALID_HANDLE_VALUE) {
            rep.err(L"ERROR: no .sys file found.");
            rc = 2;
        } else {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                rc = ds_sign_one(signtool, job->thumb, ds_join(job->target, fd.cFileName), rep);
                if (rc != 0) break;
                count++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
            if (rc == 0) { rep.say(L""); rep.say(L"Done, %d file(s) processed.", count); }
        }
    } else {
        rc = ds_sign_one(signtool, job->thumb, job->target, rep);
        if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
    }

    PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, (LPARAM)job->op);
    delete job;
    return 0;
}

static void begin_job(Job *job, const wchar_t *what)
{
    log_append(L"");
    log_append(L"--------------------------------------------------------------");
    g_running = true;
    EnableWindow(g_btn_sign, FALSE);
    EnableWindow(g_btn_verify, FALSE);
    EnableWindow(g_btn_browse, FALSE);
    EnableWindow(g_btn_refresh, FALSE);
    EnableWindow(g_btn_create, FALSE);
    EnableWindow(g_btn_delete, FALSE);
    EnableWindow(g_btn_renew, FALSE);
    EnableWindow(g_btn_export, FALSE);
    EnableWindow(g_btn_backup, FALSE);
    EnableWindow(g_cert, FALSE);
    SendMessageW(g_prog, PBM_SETMARQUEE, TRUE, 40);
    set_status(what);
    CloseHandle(CreateThread(NULL, 0, worker, job, 0, NULL));
}

static void start_sign(int op)
{
    if (g_running) return;

    wchar_t raw[2048];
    GetWindowTextW(g_path, raw, 2048);
    std::wstring target = ds_clean_arg(raw);
    if (target.empty()) {
        MessageBoxW(g_hwnd, L"Choose a file or a folder first.", L"Nothing selected", MB_ICONINFORMATION);
        return;
    }

    Job *job = new Job();
    job->op = op;
    job->target = target;

    if (op != 2) {
        int i = sel_cert();
        if (i < 0 || (size_t)i >= g_thumbs.size()) {
            MessageBoxW(g_hwnd, L"Select or create a code-signing certificate first.\n\n"
                                L"Certificate tab: create one.\nSign tab: choose one.",
                        L"No certificate", MB_ICONINFORMATION);
            delete job;
            return;
        }
        job->thumb = g_thumbs[(size_t)i];

        std::wstring msg = L"Sign\n\n  " + target + L"\n\nwith\n\n  " + job->thumb;
        if (op == 3)
            msg += L"\n\nDriver package: every .sys is signed, the catalog is rebuilt\n"
                   L"and signed, then the .inf is checked against it.";
        msg += L"\n\nEvery file that gets modified is copied to a .bak first.";
        if (MessageBoxW(g_hwnd, msg.c_str(), L"Confirm signing",
                        MB_ICONQUESTION | MB_YESNO) != IDYES) {
            delete job;
            return;
        }
    }

    begin_job(job, op == 2 ? L"Verifying..." : (op == 3 ? L"Signing the driver package..."
                                                       : L"Signing..."));
}

static void start_create_cert()
{
    if (g_running) return;

    std::wstring cn = ctl_text(g_cn);
    if (cn.empty()) {
        MessageBoxW(g_hwnd, L"Enter a common name for the new certificate.", L"Name needed",
                    MB_ICONINFORMATION);
        return;
    }
    int days = _wtoi(ctl_text(g_days).c_str());
    if (days <= 0) days = 3650;
    int si = (int)SendMessageW(g_bits, CB_GETCURSEL, 0, 0);
    int bits = 3072;
    if (si == 1) bits = 4096;
    else if (si == 2) bits = 2048;

    std::wstring msg = L"Create a new self-signed code-signing certificate\n\n  " + cn +
                       L"\n\nin LocalMachine\\My, export it to\n\n  " +
                       ds_join(ds_tool_root(), L"MyCertificate") +
                       L"\n\nand trust it on this machine (Root + TrustedPublisher).";
    if (MessageBoxW(g_hwnd, msg.c_str(), L"Create certificate",
                    MB_ICONQUESTION | MB_YESNO) != IDYES) return;

    Job *job = new Job();
    job->op = 4;
    job->cn = cn;
    job->days = days;
    job->bits = bits;
    begin_job(job, L"Creating the certificate...");
}

static int list_sel() { return (int)SendMessageW(g_list, LB_GETCURSEL, 0, 0); }

static std::wstring list_thumb(int i)
{
    if (i < 0 || (size_t)i >= g_list_thumbs.size()) return L"";
    return g_list_thumbs[(size_t)i];
}

static void do_delete_cert()
{
    if (g_running) return;
    std::wstring thumb = list_thumb(list_sel());
    if (thumb.empty()) {
        MessageBoxW(g_hwnd, L"Select a certificate in the list first.", L"Nothing selected",
                    MB_ICONINFORMATION);
        return;
    }
    std::wstring msg = L"Delete this certificate?\n\n  " + thumb +
                       L"\n\nIt is removed from the certificate store and its private\n"
                       L"key container is deleted. Drivers signed with it can no longer\n"
                       L"be verified against it.\n\nThis cannot be undone.";
    if (MessageBoxW(g_hwnd, msg.c_str(), L"Delete certificate",
                    MB_ICONWARNING | MB_YESNO) != IDYES) return;

    Job *job = new Job();
    job->op = 5;
    job->thumb = thumb;
    begin_job(job, L"Deleting the certificate...");
}

static void do_renew_cert()
{
    if (g_running) return;
    std::wstring thumb = list_thumb(list_sel());
    if (thumb.empty()) {
        MessageBoxW(g_hwnd, L"Select a certificate in the list first.", L"Nothing selected",
                    MB_ICONINFORMATION);
        return;
    }
    int days = _wtoi(ctl_text(g_days).c_str());
    if (days <= 0) days = 3650;

    std::wstring msg = L"Issue a new certificate for the same key with\n"
                       L"a fresh validity of ";
    wchar_t buf[64];
    StringCchPrintfW(buf, 64, L"%d days", days);
    msg += buf;
    msg += L"?\n\n  " + thumb +
           L"\n\nThe private key is reused, so the key container stays the\n"
           L"same. The old certificate is not removed.";
    if (MessageBoxW(g_hwnd, msg.c_str(), L"Renew certificate",
                    MB_ICONQUESTION | MB_YESNO) != IDYES) return;

    Job *job = new Job();
    job->op = 6;
    job->thumb = thumb;
    job->days = days;
    begin_job(job, L"Renewing the certificate...");
}

static void do_export_cert()
{
    if (g_running) return;
    std::wstring thumb = list_thumb(list_sel());
    if (thumb.empty()) {
        MessageBoxW(g_hwnd, L"Select a certificate in the list first.", L"Nothing selected",
                    MB_ICONINFORMATION);
        return;
    }

    wchar_t path[MAX_PATH];
    StringCchCopyW(path, MAX_PATH, thumb.substr(0, 8).c_str());
    StringCchCatW(path, MAX_PATH, L".cer");

    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"Certificate (*.cer)\0*.cer\0All files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    ofn.lpstrTitle = L"Save the public certificate";
    ofn.lpstrDefExt = L"cer";
    if (!GetSaveFileNameW(&ofn)) return;

    DsReporter rep(gui_line, NULL, true);
    int rc = ds_export_cert(thumb, path, rep);
    log_append(rc == 0 ? L"Result: certificate exported." : L"Result: export failed.");
}


// ------------------------------------------------------ backup dialog
static HWND g_bk_dlg;
static HFONT g_bk_font;
static std::wstring g_bk_path, g_bk_pwd, g_bk_subject, g_bk_thumb;
static bool g_bk_ok;

static HWND bk_ctl(HWND parent, const wchar_t *cls, const wchar_t *text, DWORD style,
                   int id, int x, int y, int w, int h, bool edge = false)
{
    HWND c = CreateWindowExW(edge ? WS_EX_CLIENTEDGE : 0, cls, text,
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
                             S(x), S(y), S(w), S(h), parent, (HMENU)(INT_PTR)id, NULL, NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_bk_font, TRUE);
    return c;
}

static LRESULT CALLBACK bk_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CREATE: {
        bk_ctl(h, L"STATIC", L"Back up a certificate and its private key",
               SS_LEFT, 0, 18, 14, 580, 24, false);
        bk_ctl(h, L"STATIC",
               L"A .pfx file holds the certificate AND its private key, locked with a password.\r\n"
               L"Whoever has this file and the password can sign drivers as you, so keep it\r\n"
               L"offline: a USB stick or an encrypted disk, never inside the driver folder.\r\n\r\n"
               L"To restore it on another machine: right click the .pfx, choose \"Install PFX\",\r\n"
               L"pick \"Local machine\", enter the password, then place the certificate in\r\n"
               L"\"Trusted Root Certification Authorities\" and in \"Trusted Publishers\".",
               SS_LEFT, 0, 18, 44, 580, 132, false);

        bk_ctl(h, L"STATIC", L"Certificate:", SS_LEFT, 0, 18, 194, 86, 20, false);
        bk_ctl(h, L"STATIC", (L"" + g_bk_subject).c_str(), SS_LEFT, 0, 110, 194, 488, 20, false);

        bk_ctl(h, L"STATIC", L"Password:", SS_LEFT, 0, 18, 228, 86, 20, false);
        bk_ctl(h, L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL, ID_BK_PWD, 110, 224, 260, 26, true);
        bk_ctl(h, L"STATIC", L"(8 characters or more)", SS_LEFT, 0, 380, 228, 220, 20, false);

        bk_ctl(h, L"STATIC", L"Repeat:", SS_LEFT, 0, 18, 262, 86, 20, false);
        bk_ctl(h, L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL, ID_BK_PWD2, 110, 258, 260, 26, true);

        bk_ctl(h, L"STATIC", L"Save as:", SS_LEFT, 0, 18, 296, 86, 20, false);
        bk_ctl(h, L"EDIT", g_bk_path.c_str(), ES_AUTOHSCROLL, ID_BK_PATH, 110, 292, 366, 26, true);
        bk_ctl(h, L"BUTTON", L"Browse...", BS_PUSHBUTTON, ID_BK_BROWSE, 486, 291, 112, 28, false);

        HWND go = bk_ctl(h, L"BUTTON", L"Create backup", BS_DEFPUSHBUTTON, ID_BK_GO,
                         340, 332, 140, 32, false);
        bk_ctl(h, L"BUTTON", L"Cancel", BS_PUSHBUTTON, ID_BK_CANCEL, 494, 332, 104, 32, false);
        SendMessageW(h, WM_NEXTDLGCTL, (WPARAM)GetDlgItem(h, ID_BK_PWD), TRUE);
        (void)go;
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(w), code = HIWORD(w);
        if (id == ID_BK_BROWSE && code == BN_CLICKED) {
            wchar_t path[MAX_PATH];
            StringCchCopyW(path, MAX_PATH, ctl_text(GetDlgItem(h, ID_BK_PATH)).c_str());
            OPENFILENAMEW ofn;
            ZeroMemory(&ofn, sizeof(ofn));
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = h;
            ofn.lpstrFilter = L"Certificate backup (*.pfx)\0*.pfx\0All files\0*.*\0";
            ofn.lpstrFile = path;
            ofn.nMaxFile = MAX_PATH;
            ofn.lpstrDefExt = L"pfx";
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
            ofn.lpstrTitle = L"Where should the backup go?";
            if (GetSaveFileNameW(&ofn))
                SetWindowTextW(GetDlgItem(h, ID_BK_PATH), path);
            return 0;
        }
        if (id == ID_BK_CANCEL) { DestroyWindow(h); return 0; }
        if (id == ID_BK_GO) {
            std::wstring p1 = ctl_text(GetDlgItem(h, ID_BK_PWD));
            std::wstring p2 = ctl_text(GetDlgItem(h, ID_BK_PWD2));
            std::wstring path = ctl_text(GetDlgItem(h, ID_BK_PATH));

            if (path.empty()) {
                MessageBoxW(h, L"Choose where the backup file should be saved.",
                            L"File name needed", MB_ICONINFORMATION);
                return 0;
            }
            if (p1.empty()) {
                MessageBoxW(h, L"Enter a password. Without it the backup cannot be restored.",
                            L"Password needed", MB_ICONINFORMATION);
                SetFocus(GetDlgItem(h, ID_BK_PWD));
                return 0;
            }
            if (p1 != p2) {
                MessageBoxW(h, L"The two passwords do not match.", L"Check the password",
                            MB_ICONWARNING);
                SetWindowTextW(GetDlgItem(h, ID_BK_PWD2), L"");
                SetFocus(GetDlgItem(h, ID_BK_PWD2));
                return 0;
            }
            if (p1.size() < 8) {
                if (MessageBoxW(h, L"A password shorter than 8 characters is easy to guess.\n\n"
                                   L"Create the backup with this short password anyway?",
                                L"Short password", MB_ICONWARNING | MB_YESNO) != IDYES)
                    return 0;
            }
            if (ds_file_exists(path.c_str())) {
                if (MessageBoxW(h, L"That file already exists. Replace it?", L"Replace file",
                                MB_ICONWARNING | MB_YESNO) != IDYES)
                    return 0;
            }
            g_bk_path = path;
            g_bk_pwd = p1;
            g_bk_ok = true;
            DestroyWindow(h);
            return 0;
        }
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)g_bg;
    }

    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        g_bk_dlg = NULL;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static bool run_backup_dialog(HWND owner, const std::wstring &subject,
                              const std::wstring &thumb, const std::wstring &def_path)
{
    g_bk_ok = false;
    g_bk_path = def_path;
    g_bk_pwd.clear();
    g_bk_subject = subject;
    g_bk_thumb = thumb;

    if (!g_bk_font) g_bk_font = (HFONT)SendMessageW(g_cn, WM_GETFONT, 0, 0);

    RECT orc;
    GetWindowRect(owner, &orc);
    int w = S(620), h = S(392);
    int x = orc.left + ((orc.right - orc.left) - w) / 2;
    int y = orc.top + ((orc.bottom - orc.top) - h) / 2;

    g_bk_dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"FstBackupDlg", L"Back up a certificate",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h,
                               owner, NULL, GetModuleHandleW(NULL), NULL);
    if (!g_bk_dlg) return false;

    EnableWindow(owner, FALSE);
    ShowWindow(g_bk_dlg, SW_SHOW);
    UpdateWindow(g_bk_dlg);

    MSG msg;
    while (IsWindow(g_bk_dlg) && GetMessageW(&msg, NULL, 0, 0) > 0) {
        HWND d = g_bk_dlg;
        if (!d) break;
        if (!IsDialogMessageW(d, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);
    return g_bk_ok;
}

static void do_backup_cert()
{
    if (g_running) return;
    int i = list_sel();
    std::wstring thumb = list_thumb(i);
    if (thumb.empty()) {
        MessageBoxW(g_hwnd, L"Select a certificate in the list first.", L"Nothing selected",
                    MB_ICONINFORMATION);
        return;
    }
    std::wstring subject = ((size_t)i < g_list_subjects.size()) ? g_list_subjects[(size_t)i] : L"";
    std::wstring def = ds_join(ds_join(ds_tool_root(), L"MyCertificate"),
                               ds_safe_name(subject) + L"-" + thumb.substr(0, 8) + L".pfx");

    if (!run_backup_dialog(g_hwnd, subject, thumb, def)) return;

    Job *job = new Job();
    job->op = 7;
    job->thumb = thumb;
    job->target = g_bk_path;
    job->pwd = g_bk_pwd;
    begin_job(job, L"Creating the backup...");
}

static void browse()
{
    bool folder_mode = IsDlgButtonChecked(g_hwnd, ID_FOLDER) == BST_CHECKED;

    if (folder_mode) {
        BROWSEINFOW bi;
        ZeroMemory(&bi, sizeof(bi));
        bi.hwndOwner = g_hwnd;
        bi.lpszTitle = L"Select the folder that holds the driver files";
        bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
        if (!pidl) return;
        wchar_t path[MAX_PATH];
        if (SHGetPathFromIDListW(pidl, path)) SetWindowTextW(g_path, path);
        CoTaskMemFree(pidl);
        return;
    }

    wchar_t path[MAX_PATH] = L"";
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"Drivers and binaries\0*.sys;*.dll;*.exe;*.cat\0Driver (*.sys)\0*.sys\0All files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    ofn.lpstrTitle = L"Select the driver or file to sign";
    if (GetOpenFileNameW(&ofn)) SetWindowTextW(g_path, path);
}

// -------------------------------------------------------------------- window
static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        g_items.clear();

        add(CreateWindowW(L"STATIC", L"Driver Signing Helper",
                          WS_CHILD | WS_VISIBLE | SS_LEFT, 0,0,0,0, hwnd, (HMENU)ID_TITLE, NULL, NULL),
            18, 14, 420, 28);
        add(CreateWindowW(L"STATIC", L"Self-signed certificates, driver files and driver packages.",
                          WS_CHILD | WS_VISIBLE | SS_LEFT, 0,0,0,0, hwnd, (HMENU)ID_SUB, NULL, NULL),
            20, 46, 720, 18);

        g_tabs = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                 0,0,0,0, hwnd, (HMENU)ID_TABS, NULL, NULL);
        add(g_tabs, 18, 72, DS_W-36, 350, 1);

        TCITEMW ti;
        ZeroMemory(&ti, sizeof(ti));
        ti.mask = TCIF_TEXT;
        ti.pszText = (LPWSTR)L"Certificate";
        TabCtrl_InsertItem(g_tabs, 0, &ti);
        ti.pszText = (LPWSTR)L"Sign && Verify";
        TabCtrl_InsertItem(g_tabs, 1, &ti);

        // ---------------- tab 1: certificate ----------------
        add(CreateWindowW(L"BUTTON", L"Create a self-signed code-signing certificate",
                          WS_CHILD | WS_VISIBLE | BS_GROUPBOX, 0,0,0,0, hwnd, (HMENU)ID_GNEW, NULL, NULL),
            34, 96, DS_W-68, 178, 1, 1);

        add(CreateWindowW(L"STATIC", L"Common name (CN):", WS_CHILD | WS_VISIBLE | SS_LEFT,
                          0,0,0,0, hwnd, NULL, NULL, NULL), 48, 124, 140, 20, 0, 1);
        g_cn = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"My Windows Driver Test Certificate",
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                               0,0,0,0, hwnd, (HMENU)ID_CN, NULL, NULL);
        add(g_cn, 196, 120, DS_W-68-196-16, 26, 1, 1);

        add(CreateWindowW(L"STATIC", L"Validity (days):", WS_CHILD | WS_VISIBLE | SS_LEFT,
                          0,0,0,0, hwnd, NULL, NULL, NULL), 48, 162, 140, 20, 0, 1);
        g_days = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"3650",
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER,
                                 0,0,0,0, hwnd, (HMENU)ID_DAYS, NULL, NULL);
        add(g_days, 196, 158, 90, 26, 0, 1);

        add(CreateWindowW(L"STATIC", L"Key size:", WS_CHILD | WS_VISIBLE | SS_LEFT,
                          0,0,0,0, hwnd, NULL, NULL, NULL), 302, 162, 84, 20, 0, 1);
        g_bits = CreateWindowW(WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                               CBS_DROPDOWNLIST | WS_VSCROLL, 0,0,0,0, hwnd, (HMENU)ID_BITS, NULL, NULL);
        add(g_bits, 390, 158, 110, 130, 0, 1);
        SendMessageW(g_bits, CB_ADDSTRING, 0, (LPARAM)L"3072 bit");
        SendMessageW(g_bits, CB_ADDSTRING, 0, (LPARAM)L"4096 bit");
        SendMessageW(g_bits, CB_ADDSTRING, 0, (LPARAM)L"2048 bit");
        SendMessageW(g_bits, CB_SETCURSEL, 0, 0);

        g_btn_create = CreateWindowW(L"BUTTON", L"Create certificate",
                                     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                     0,0,0,0, hwnd, (HMENU)ID_CREATE, NULL, NULL);
        add(g_btn_create, 48, 202, 190, 34, 0, 1);

        add(CreateWindowW(L"STATIC",
                          L"The certificate is kept in the local machine store, exported to the\n"
                          L"MyCertificate folder next to this program and trusted on this\n"
                          L"machine. Create as many as you like: every one gets its own key.",
                          WS_CHILD | WS_VISIBLE | SS_LEFT, 0,0,0,0, hwnd, NULL, NULL, NULL),
            252, 200, DS_W-68-252-16, 60, 0, 1);

        add(CreateWindowW(L"BUTTON", L"Existing certificates", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                          0,0,0,0, hwnd, (HMENU)ID_GLIST, NULL, NULL),
            34, 284, DS_W-68, 136, 1, 1);
        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                 WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
                                 0,0,0,0, hwnd, (HMENU)ID_LIST, NULL, NULL);
        add(g_list, 48, 306, DS_W-68-48-16, 78, 1, 1);

        g_btn_refresh2 = CreateWindowW(L"BUTTON", L"Refresh",
                                       WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                       0,0,0,0, hwnd, (HMENU)ID_REFRESH2, NULL, NULL);
        add(g_btn_refresh2, DS_W-34-96, 388, 96, 26, 2, 1);
        g_btn_export = CreateWindowW(L"BUTTON", L"Export...",
                                     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                     0,0,0,0, hwnd, (HMENU)ID_EXPORT, NULL, NULL);
        add(g_btn_export, DS_W-34-96-104, 388, 96, 26, 2, 1);
        g_btn_backup = CreateWindowW(L"BUTTON", L"Back up...",
                                     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                     0,0,0,0, hwnd, (HMENU)ID_BACKUP, NULL, NULL);
        add(g_btn_backup, DS_W-34-96-208, 388, 96, 26, 2, 1);
        g_btn_renew = CreateWindowW(L"BUTTON", L"Renew...",
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                    0,0,0,0, hwnd, (HMENU)ID_RENEW, NULL, NULL);
        add(g_btn_renew, DS_W-34-96-312, 388, 96, 26, 2, 1);
        g_btn_delete = CreateWindowW(L"BUTTON", L"Delete",
                                     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                     0,0,0,0, hwnd, (HMENU)ID_DELETE, NULL, NULL);
        add(g_btn_delete, DS_W-34-96-416, 388, 96, 26, 2, 1);

        // ---------------- tab 2: sign and verify ----------------
        add(CreateWindowW(L"BUTTON", L"Certificate", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                          0,0,0,0, hwnd, (HMENU)ID_GCERT, NULL, NULL), 34, 96, DS_W-68, 100, 1, 2);
        g_cert = CreateWindowW(WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                               CBS_DROPDOWNLIST | WS_VSCROLL, 0,0,0,0, hwnd, (HMENU)ID_CERT, NULL, NULL);
        add(g_cert, 48, 118, DS_W-68-48-136, 220, 1, 2);
        g_btn_refresh = CreateWindowW(L"BUTTON", L"Refresh", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                      0,0,0,0, hwnd, (HMENU)ID_REFRESH, NULL, NULL);
        add(g_btn_refresh, DS_W-34-110, 117, 110, 26, 2, 2);
        g_certinfo = CreateWindowW(L"STATIC", L"-", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                   0,0,0,0, hwnd, (HMENU)ID_CERTINFO, NULL, NULL);
        add(g_certinfo, 50, 158, DS_W-68-20, 18, 1, 2);

        add(CreateWindowW(L"BUTTON", L"Target", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                          0,0,0,0, hwnd, (HMENU)ID_GTARGET, NULL, NULL), 34, 208, DS_W-68, 150, 1, 2);
        g_path = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                 0,0,0,0, hwnd, (HMENU)ID_PATH, NULL, NULL);
        add(g_path, 48, 230, DS_W-68-48-136, 26, 1, 2);
        g_btn_browse = CreateWindowW(L"BUTTON", L"Browse...", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                     0,0,0,0, hwnd, (HMENU)ID_BROWSE, NULL, NULL);
        add(g_btn_browse, DS_W-34-110, 229, 110, 26, 2, 2);
        g_folder = CreateWindowW(L"BUTTON", L"Sign every .sys file inside this folder",
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                 0,0,0,0, hwnd, (HMENU)ID_FOLDER, NULL, NULL);
        add(g_folder, 48, 264, 520, 22, 0, 2);
        g_pkg = CreateWindowW(L"BUTTON", L"Driver package: rebuild the catalog (.cat) and sign it",
                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                              0,0,0,0, hwnd, (HMENU)ID_PACKAGE, NULL, NULL);
        add(g_pkg, 48, 290, 700, 22, 0, 2);
        g_hint = CreateWindowW(L"STATIC", L"Modified files are copied to .bak / .bak1 / .bak2 first.",
                               WS_CHILD | WS_VISIBLE | SS_LEFT, 0,0,0,0, hwnd, (HMENU)ID_HINT, NULL, NULL);
        add(g_hint, 50, 318, DS_W-68-20, 18, 1, 2);

        g_btn_sign = CreateWindowW(L"BUTTON", L"Sign", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                   0,0,0,0, hwnd, (HMENU)ID_SIGN, NULL, NULL);
        add(g_btn_sign, 48, 372, 160, 34, 0, 2);
        g_btn_verify = CreateWindowW(L"BUTTON", L"Verify only", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                     0,0,0,0, hwnd, (HMENU)ID_VERIFY, NULL, NULL);
        add(g_btn_verify, 216, 372, 160, 34, 0, 2);

        // ---------------- shared log ----------------
        add(CreateWindowW(L"BUTTON", L"Log", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                          0,0,0,0, hwnd, (HMENU)ID_GLOG, NULL, NULL), 18, 430, DS_W-36, 214, 13);
        g_log = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                0,0,0,0, hwnd, (HMENU)ID_LOG, NULL, NULL);
        add(g_log, 32, 454, DS_W-36-32-20, 178, 13);

        g_status = CreateWindowW(L"STATIC", L"Starting...", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                 0,0,0,0, hwnd, (HMENU)ID_STATUS, NULL, NULL);
        add(g_status, 20, DS_H-26, DS_W-220, 18, 4);
        g_prog = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE | PBS_MARQUEE,
                                 0,0,0,0, hwnd, (HMENU)ID_PROG, NULL, NULL);
        add(g_prog, DS_W-18-180, DS_H-27, 180, 16, 6);
        SendMessageW(g_prog, PBM_SETMARQUEE, FALSE, 40);

        // ---------------- fonts ----------------
        HDC dc = GetDC(hwnd);
        g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
        ReleaseDC(hwnd, dc);
        if (g_dpi <= 0) g_dpi = 96;

        LOGFONTW lf;
        ZeroMemory(&lf, sizeof(lf));
        lf.lfCharSet = DEFAULT_CHARSET;
        lf.lfQuality = CLEARTYPE_QUALITY;
        StringCchCopyW(lf.lfFaceName, LF_FACESIZE, L"Segoe UI");
        lf.lfHeight = -MulDiv(15, g_dpi, 72); lf.lfWeight = FW_SEMIBOLD;
        g_f_title = CreateFontIndirectW(&lf);
        lf.lfHeight = -MulDiv(10, g_dpi, 72); lf.lfWeight = FW_NORMAL;
        g_f_body = CreateFontIndirectW(&lf);
        lf.lfHeight = -MulDiv(9, g_dpi, 72);
        g_f_btn = CreateFontIndirectW(&lf);
        lf.lfHeight = -MulDiv(8, g_dpi, 72);
        g_f_small = CreateFontIndirectW(&lf);
        StringCchCopyW(lf.lfFaceName, LF_FACESIZE, L"Consolas");
        lf.lfHeight = -MulDiv(9, g_dpi, 72);
        g_f_mono = CreateFontIndirectW(&lf);

        for (size_t i = 0; i < g_items.size(); i++) {
            HWND h = g_items[i].hw;
            wchar_t cls[64];
            GetClassNameW(h, cls, 64);
            if (_wcsicmp(cls, L"COMBOBOX") == 0) SendMessageW(h, WM_SETFONT, (WPARAM)g_f_body, TRUE);
            else if (_wcsicmp(cls, L"Edit") == 0) SendMessageW(h, WM_SETFONT, (WPARAM)g_f_body, TRUE);
            else if (_wcsicmp(cls, L"ListBox") == 0) SendMessageW(h, WM_SETFONT, (WPARAM)g_f_body, TRUE);
            else if (_wcsicmp(cls, L"Button") == 0) {
                LONG st = GetWindowLongW(h, GWL_STYLE);
                SendMessageW(h, WM_SETFONT, (WPARAM)((st & BS_GROUPBOX) ? g_f_body : g_f_btn), TRUE);
            } else SendMessageW(h, WM_SETFONT, (WPARAM)g_f_body, TRUE);
        }
        SendMessageW(g_log, WM_SETFONT, (WPARAM)g_f_mono, TRUE);
        SendMessageW(g_status, WM_SETFONT, (WPARAM)g_f_small, TRUE);
        SendMessageW(g_certinfo, WM_SETFONT, (WPARAM)g_f_small, TRUE);
        SendMessageW(g_hint, WM_SETFONT, (WPARAM)g_f_small, TRUE);
        SendMessageW(GetDlgItem(hwnd, ID_TITLE), WM_SETFONT, (WPARAM)g_f_title, TRUE);
        SendMessageW(GetDlgItem(hwnd, ID_SUB), WM_SETFONT, (WPARAM)g_f_small, TRUE);
        SendMessageW(g_tabs, WM_SETFONT, (WPARAM)g_f_body, TRUE);

        layout_all();
        show_tab(0);
        fill_cert_combo();
        fill_cert_list();

        if (!g_initial_path.empty()) {
            SetWindowTextW(g_path, g_initial_path.c_str());
            if (ds_dir_exists(g_initial_path.c_str()))
                CheckDlgButton(hwnd, ID_FOLDER, BST_CHECKED);
            log_append(L"[open] " + g_initial_path);
        }
        log_append(L"Ready. Tab 1 creates certificates, tab 2 signs.");
        if (!ds_is_admin()) {
            log_append(L"[warn] not running as administrator - machine stores are read only.");
        }
        return 0;
    }

    case WM_SIZE:
        if (g_items.size()) layout_all();
        return 0;

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        RECT r = { 0, 0, S(DS_W), S(DS_H) };
        AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0);
        mm->ptMinTrackSize.x = r.right - r.left;
        mm->ptMinTrackSize.y = r.bottom - r.top;
        return 0;
    }

    case WM_NOTIFY: {
        LPNMHDR nh = (LPNMHDR)lp;
        if (nh->idFrom == ID_TABS && nh->code == TCN_SELCHANGE)
            show_tab(TabCtrl_GetCurSel(g_tabs));
        return 0;
    }

    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        HWND who = (HWND)lp;
        if (who == g_log || msg == WM_CTLCOLORLISTBOX) {
            /* opaque background: a transparent one makes a scrolled edit
               leave the previous lines behind */
            SetBkMode(dc, OPAQUE);
            SetBkColor(dc, RGB(255, 255, 255));
            SetTextColor(dc, RGB(0, 0, 0));
            return (LRESULT)g_bg;
        }
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)g_bg;
    }

    case WM_CTLCOLORBTN:
        return (LRESULT)g_bg;

    case WM_ERASEBKGND: {
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect((HDC)wp, &rc, g_bg);
        return 1;
    }

    case WM_APP_LOG: {
        std::wstring *s = (std::wstring *)lp;
        if (s) { log_append(*s); delete s; }
        return 0;
    }

    case WM_APP_DONE: {
        int rc = (int)wp;
        int op = (int)lp;
        g_running = false;
        SendMessageW(g_prog, PBM_SETMARQUEE, FALSE, 0);
        EnableWindow(g_btn_sign, TRUE);
        EnableWindow(g_btn_verify, TRUE);
        EnableWindow(g_btn_browse, TRUE);
        EnableWindow(g_btn_refresh, TRUE);
        EnableWindow(g_btn_create, TRUE);
        EnableWindow(g_btn_delete, TRUE);
        EnableWindow(g_btn_renew, TRUE);
        EnableWindow(g_btn_export, TRUE);
        EnableWindow(g_btn_backup, TRUE);
        EnableWindow(g_cert, TRUE);

        if (op == 4 || op == 5 || op == 6 || op == 7) {
            fill_cert_list();
            fill_cert_combo();
        }
        if (op == 7 && rc == 0) {
            std::wstring msg = L"Backup created:\n\n  " + g_bk_path +
                               L"\n\nKeep this file offline. It contains the private key\n"
                               L"and the password you chose is needed to restore it.\n\n"
                               L"On another machine: right click the .pfx -> Install PFX ->\n"
                               L"Local machine -> enter the password -> put it in\n"
                               L"\"Trusted Root Certification Authorities\" and\n"
                               L"\"Trusted Publishers\".";
            MessageBoxW(g_hwnd, msg.c_str(), L"Backup created", MB_ICONINFORMATION);
        }
        if (rc == 0) {
            const wchar_t *ok = L"Done - signature verified";
            if (op == 4) ok = L"Certificate created";
            else if (op == 5) ok = L"Certificate deleted";
            else if (op == 6) ok = L"Certificate renewed";
            else if (op == 7) ok = L"Certificate backed up";
            set_status(ok);
            log_append(L"Result: success.");
        } else {
            set_status(L"Finished with errors - see the log");
            log_append(L"Result: failed, see the messages above.");
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wp), code = HIWORD(wp);
        if (id == ID_SIGN && code == BN_CLICKED) {
            bool pkg = IsDlgButtonChecked(hwnd, ID_PACKAGE) == BST_CHECKED;
            start_sign(pkg ? 3 : 1);
        } else if (id == ID_VERIFY && code == BN_CLICKED) start_sign(2);
        else if (id == ID_BROWSE && code == BN_CLICKED) browse();
        else if (id == ID_CREATE && code == BN_CLICKED) start_create_cert();
        else if (id == ID_DELETE && code == BN_CLICKED) do_delete_cert();
        else if (id == ID_RENEW && code == BN_CLICKED) do_renew_cert();
        else if (id == ID_EXPORT && code == BN_CLICKED) do_export_cert();
        else if (id == ID_BACKUP && code == BN_CLICKED) do_backup_cert();
        else if ((id == ID_REFRESH || id == ID_REFRESH2) && code == BN_CLICKED) {
            fill_cert_combo();
            fill_cert_list();
            log_append(L"[cert] certificate list refreshed");
        }
        else if (id == ID_CERT && code == CBN_SELCHANGE) show_cert_info();
        return 0;
    }

    case WM_CLOSE:
        if (g_running) {
            if (MessageBoxW(hwnd, L"A job is still running. Close anyway?", L"Busy",
                            MB_ICONQUESTION | MB_YESNO) != IDYES) return 0;
        }
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int wWinMain(HINSTANCE inst, HINSTANCE prev, wchar_t *cmd, int show)
{
    (void)prev;

    if (cmd && cmd[0]) {
        int argc = 0;
        LPWSTR *argv = CommandLineToArgvW(cmd, &argc);
        if (argv && argc >= 1) g_initial_path = ds_clean_arg(argv[0]);
        if (argv) LocalFree(argv);
    }

    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS | ICC_TAB_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    g_bg = CreateSolidBrush(RGB(255, 255, 255));
    {
        HDC screen = GetDC(NULL);
        g_dpi = GetDeviceCaps(screen, LOGPIXELSY);
        ReleaseDC(NULL, screen);
        if (g_dpi <= 0) g_dpi = 96;
    }

    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.hbrBackground = g_bg;
    wc.lpszClassName = L"DriverSignGuiWnd";
    RegisterClassExW(&wc);

    WNDCLASSEXW bc;
    ZeroMemory(&bc, sizeof(bc));
    bc.cbSize = sizeof(bc);
    bc.lpfnWndProc = bk_proc;
    bc.hInstance = inst;
    bc.hCursor = LoadCursor(NULL, IDC_ARROW);
    bc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    bc.hbrBackground = g_bg;
    bc.lpszClassName = L"FstBackupDlg";
    RegisterClassExW(&bc);

    RECT rc = { 0, 0, S(DS_W), S(DS_H) };
    AdjustWindowRectEx(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0);
    wchar_t title[160];
    StringCchPrintfW(title, 160, L"%s  %s", DS_TITLE, DS_VERSION);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                CW_USEDEFAULT, CW_USEDEFAULT,
                                rc.right - rc.left, rc.bottom - rc.top,
                                NULL, NULL, inst, NULL);
    if (!hwnd) return 1;

    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}
