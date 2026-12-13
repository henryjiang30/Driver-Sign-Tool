// ---------------------------------------------------------------------
//  File Sign Tool - driver signing helper (console front end)
// ---------------------------------------------------------------------
#include "ds_common.h"

static void write_stream(HANDLE h, const wchar_t *text, size_t len)
{
    DWORD mode = 0;
    if (h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) {
        DWORD written = 0;
        WriteConsoleW(h, text, (DWORD)len, &written, NULL);
    } else if (h && h != INVALID_HANDLE_VALUE) {
        int n = WideCharToMultiByte(CP_UTF8, 0, text, (int)len, NULL, 0, NULL, NULL);
        if (n > 0) {
            std::string buf((size_t)n, 0);
            WideCharToMultiByte(CP_UTF8, 0, text, (int)len, &buf[0], n, NULL, NULL);
            DWORD written = 0;
            WriteFile(h, buf.data(), (DWORD)n, &written, NULL);
        }
    }
}

static void console_line(void *user, const wchar_t *text, int is_error)
{
    (void)user;
    HANDLE h = GetStdHandle(is_error ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    write_stream(h, text, wcslen(text));
    write_stream(h, L"\r\n", 2);
}

static int usage()
{
    console_line(NULL, L"", 0);
    console_line(NULL, DS_TITLE, 0);
    console_line(NULL, L"  DriverSign.exe \"C:\\path\\driver.sys\"               sign one file", 0);
    console_line(NULL, L"  DriverSign.exe \"C:\\path\\driver.sys\" THUMBPRINT    choose certificate", 0);
    console_line(NULL, L"  DriverSign.exe \"C:\\path\\to\\folder\"                every .sys inside", 0);
    console_line(NULL, L"  DriverSign.exe /package \"C:\\path\\folder\"          driver package: sign .sys,", 0);
    console_line(NULL, L"                                                       rebuild and sign the .cat", 0);
    console_line(NULL, L"  DriverSign.exe /verify \"C:\\path\\driver.sys\"        verify only", 0);
    console_line(NULL, L"  DriverSign.exe /listcert                             list certificates", 0);
    console_line(NULL, L"  DriverSign.exe /newcert \"<name>\" [days] [bits]      create a self-signed", 0);
    console_line(NULL, L"                                                       code-signing certificate", 0);
    console_line(NULL, L"  DriverSign.exe /renew <thumbprint> [days]            new validity, same key", 0);
    console_line(NULL, L"  DriverSign.exe /delcert <thumbprint>                 delete cert + private key", 0);
    console_line(NULL, L"  DriverSign.exe /exportcert <thumbprint> \"<file.cer\"", 0);
    console_line(NULL, L"  DriverSign.exe /backup <thumbprint> \"<file.pfx\" <password>", 0);
    console_line(NULL, L"                                                       cert + private key", 0);
    console_line(NULL, L"", 0);
    console_line(NULL, L"  The original file is backed up as name.bak before signing.", 0);
    console_line(NULL, L"  Kernel drivers still need Test Signing mode to load:", 0);
    console_line(NULL, L"      bcdedit /set testsigning on        (then reboot)", 0);
    console_line(NULL, L"", 0);
    return 2;
}

static int list_cert_cmd(const DsReporter &rep)
{
    std::vector<DsCert> machine = ds_list_certs(true);
    rep.say(L"");
    rep.say(L"Certificates with a private key (LocalMachine\\My):");
    rep.say(L"--------------------------------------------------------------");
    if (machine.empty()) rep.say(L"  (none)");
    for (size_t i = 0; i < machine.size(); i++) {
        rep.say(L"  %s  %s%s", machine[i].thumb.c_str(), machine[i].subject.c_str(),
                machine[i].code_signing ? L"  [code signing]" : L"  [not for code signing]");
        rep.say(L"     expires %s", machine[i].expires.c_str());
    }
    std::vector<DsCert> user = ds_list_certs(false);
    rep.say(L"");
    rep.say(L"CurrentUser\\My (not usable for kernel drivers):");
    rep.say(L"--------------------------------------------------------------");
    if (user.empty()) rep.say(L"  (none)");
    for (size_t i = 0; i < user.size(); i++)
        rep.say(L"  %s  %s", user[i].thumb.c_str(), user[i].subject.c_str());
    rep.say(L"");
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    DWORD console_procs = GetConsoleProcessList(NULL, 0);   /* 1 = started by a double click */
    DsReporter rep(console_line, NULL, false);
    int rc = 0;

    {
        if (argc < 2) {
            rc = usage();
            goto finish;
        }

        std::wstring a1 = ds_clean_arg(argv[1]);
        std::wstring target, thumb;
        bool verify_only = false;
        bool package_mode = false;
        bool newcert_mode = false;
        bool delcert_mode = false;
        bool renew_mode = false;
        bool export_mode = false;
        bool backup_mode = false;
        std::wstring backup_pwd;
        std::wstring out_path;
        int renew_days = 3650;
        std::wstring newcert_cn;
        int newcert_days = 3650, newcert_bits = 3072;

        if (_wcsicmp(a1.c_str(), L"/listcert") == 0 || _wcsicmp(a1.c_str(), L"-listcert") == 0) {
            rc = list_cert_cmd(rep);
            goto finish;
        }
        if (_wcsicmp(a1.c_str(), L"/?") == 0 || _wcsicmp(a1.c_str(), L"-h") == 0 ||
            _wcsicmp(a1.c_str(), L"--help") == 0) {
            rc = usage();
            goto finish;
        }
        if (_wcsicmp(a1.c_str(), L"/delcert") == 0) {
            if (argc < 3) { rc = usage(); goto finish; }
            delcert_mode = true;
            thumb = ds_clean_arg(argv[2]);
        } else if (_wcsicmp(a1.c_str(), L"/renew") == 0) {
            if (argc < 3) { rc = usage(); goto finish; }
            renew_mode = true;
            thumb = ds_clean_arg(argv[2]);
            if (argc > 3) renew_days = _wtoi(argv[3]);
        } else if (_wcsicmp(a1.c_str(), L"/backup") == 0) {
            if (argc < 5) { rc = usage(); goto finish; }
            backup_mode = true;
            thumb = ds_clean_arg(argv[2]);
            out_path = ds_clean_arg(argv[3]);
            backup_pwd = argv[4];
        } else if (_wcsicmp(a1.c_str(), L"/exportcert") == 0) {
            if (argc < 4) { rc = usage(); goto finish; }
            export_mode = true;
            thumb = ds_clean_arg(argv[2]);
            out_path = ds_clean_arg(argv[3]);
        } else if (_wcsicmp(a1.c_str(), L"/newcert") == 0) {
            if (argc < 3) { rc = usage(); goto finish; }
            newcert_mode = true;
            newcert_cn = ds_clean_arg(argv[2]);
            if (argc > 3) newcert_days = _wtoi(argv[3]);
            if (argc > 4) newcert_bits = _wtoi(argv[4]);
            target = L"-";
        } else if (_wcsicmp(a1.c_str(), L"/package") == 0) {
            package_mode = true;
            if (argc < 3) { rc = usage(); goto finish; }
            target = ds_clean_arg(argv[2]);
            if (argc > 3) thumb = ds_clean_arg(argv[3]);
        } else if (_wcsicmp(a1.c_str(), L"/verify") == 0) {
            verify_only = true;
            if (argc < 3) { rc = usage(); goto finish; }
            target = ds_clean_arg(argv[2]);
            if (argc > 3) thumb = ds_clean_arg(argv[3]);
        } else {
            target = a1;
            if (argc > 2) thumb = ds_clean_arg(argv[2]);
        }

        rep.say(L"");
        rep.say(L"%s  %s", DS_TITLE, DS_VERSION);
        rep.say(L"---------------------------------------------------------------");

        if (!ds_is_admin()) {
            rep.err(L"ERROR: administrator rights are required.");
            rep.err(L"       Start the program again and accept the UAC prompt.");
            rc = 1;
            goto finish;
        }

        if (delcert_mode || renew_mode || export_mode || backup_mode) {
            rep.say(L"store   : %s", ds_machine_store() ? L"LocalMachine" : L"CurrentUser (test build)");
            rep.say(L"");
            if (delcert_mode) rc = ds_delete_cert(thumb, rep);
            else if (renew_mode) {
                DsNewCert info;
                rc = ds_renew_cert(thumb, renew_days, rep, &info);
            } else if (backup_mode) {
                rc = ds_backup_cert_pfx(thumb, out_path, backup_pwd, rep);
            } else {
                rc = ds_export_cert(thumb, out_path, rep);
            }
            if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
            goto finish;
        }

        if (newcert_mode) {
            rep.say(L"store   : %s", ds_machine_store() ? L"LocalMachine (this machine)"
                                                        : L"CurrentUser (test build)");
            rep.say(L"output  : %s", ds_join(ds_tool_root(), L"MyCertificate").c_str());
            rep.say(L"");
            DsNewCert info;
            rc = ds_create_cert(newcert_cn, newcert_days, newcert_bits, rep, &info);
            if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
            goto finish;
        }

        std::wstring signtool = ds_find_signtool();
        if (signtool.empty()) {
            rep.err(L"ERROR: signtool.exe was not found.");
            rep.err(L"       Install the Windows SDK signing tools:");
            rep.err(L"       https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/");
            rep.err(L"       Component: \"Windows SDK Signing Tools for Desktop Apps\"");
            rc = 1;
            goto finish;
        }
        rep.say(L"SignTool : %s", signtool.c_str());

        if (verify_only) {
            if (!ds_file_exists(target.c_str())) {
                rep.err(L"ERROR: file not found: %s", target.c_str());
                rc = 2;
                goto finish;
            }
            rc = ds_verify_file(signtool, target, rep);
            goto finish;
        }

        if (!ds_dir_exists(target.c_str()) && !ds_file_exists(target.c_str())) {
            rep.err(L"ERROR: file or folder not found: %s", target.c_str());
            rc = 2;
            goto finish;
        }
        if (!package_mode && ds_dir_exists(target.c_str())) {
            WIN32_FIND_DATAW probe;
            HANDLE ph = FindFirstFileW(ds_join(target, L"*.sys").c_str(), &probe);
            if (ph == INVALID_HANDLE_VALUE) {
                rep.err(L"ERROR: no .sys file found in %s", target.c_str());
                rc = 2;
                goto finish;
            }
            FindClose(ph);
        }

        if (thumb.empty()) {
            std::vector<DsCert> certs = ds_list_certs(true);
            std::vector<DsCert> usable;
            for (size_t i = 0; i < certs.size(); i++)
                if (certs[i].code_signing) usable.push_back(certs[i]);

            if (usable.empty()) {
                rep.err(L"ERROR: no code-signing certificate with a private key was found");
                rep.err(L"       in LocalMachine\\My. Create one once, in an elevated PowerShell:");
                rep.err(L"");
                rep.err(L"  $cert = New-SelfSignedCertificate -Type CodeSigningCert `");
                rep.err(L"      -Subject \"CN=My Windows Driver Test Certificate\" `");
                rep.err(L"      -CertStoreLocation \"Cert:\\LocalMachine\\My\" -HashAlgorithm SHA256");
                rep.err(L"  Export-Certificate -Cert $cert -FilePath \"$env:TEMP\\MyDriverTest.cer\"");
                rep.err(L"  Import-Certificate -FilePath \"$env:TEMP\\MyDriverTest.cer\" -CertStoreLocation \"Cert:\\LocalMachine\\Root\"");
                rep.err(L"  Import-Certificate -FilePath \"$env:TEMP\\MyDriverTest.cer\" -CertStoreLocation \"Cert:\\LocalMachine\\TrustedPublisher\"");
                rep.err(L"");
                rep.err(L"  Driver loading also needs:  bcdedit /set testsigning on   (then reboot)");
                rc = 1;
                goto finish;
            }
            if (usable.size() > 1) {
                rep.say(L"");
                rep.say(L"More than one code-signing certificate was found:");
                for (size_t i = 0; i < usable.size(); i++)
                    rep.say(L"  %s  %s", usable[i].thumb.c_str(), usable[i].subject.c_str());
                rep.say(L"");
                rep.say(L"Run again with the thumbprint you want as the second argument.");
                rc = 2;
                goto finish;
            }
            thumb = usable[0].thumb;
            rep.say(L"cert     : %s   (%s)", thumb.c_str(), usable[0].subject.c_str());
        } else {
            rep.say(L"cert     : %s", thumb.c_str());
        }

        if (package_mode) {
            rc = ds_sign_package(signtool, thumb, target, rep);
            if (rc == 0) { rep.say(L""); rep.say(L"Done."); }
            goto finish;
        }

        if (ds_dir_exists(target.c_str())) {
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileW(ds_join(target, L"*.sys").c_str(), &fd);
            int count = 0;
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                std::wstring file = ds_join(target, fd.cFileName);
                rc = ds_sign_one(signtool, thumb, file, rep);
                if (rc != 0) { FindClose(h); goto finish; }
                count++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
            rep.say(L"");
            rep.say(L"Done, %d file(s) processed.", count);
            rc = 0;
            goto finish;
        }

        rc = ds_sign_one(signtool, thumb, target, rep);
        if (rc == 0) rep.say(L"Done.");
    }

finish:
    if (console_procs <= 1) {
        rep.say(L"");
        rep.say(L"Press Enter to close this window...");
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        char c;
        DWORD got = 0;
        ReadFile(in, &c, 1, &got, NULL);
    }
    return rc;
}
