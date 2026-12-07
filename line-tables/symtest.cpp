// Does DbgHelp still resolve function names and file:line from a PDB built
// with clang-cl -gline-tables-only (what PR 83450 turns on)? Compare to /Zi.
#include <windows.h>
#include <dbghelp.h>
#include <cstdio>
#include <cstring>

struct Point { int x; int y; };

static int g_ok_func = 0, g_ok_line = 0, g_has_type = 0;

__declspec(noinline) static void report()
{
    HANDLE process = GetCurrentProcess();
    SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
    if (!SymInitialize(process, nullptr, TRUE)) { printf("SymInitialize failed %lu\n", GetLastError()); return; }
    void* frames[16];
    USHORT n = CaptureStackBackTrace(0, 16, frames, nullptr);
    char buf[sizeof(SYMBOL_INFO) + 256];
    for (USHORT i = 0; i < n && i < 6; ++i) {
        auto* sym = reinterpret_cast<SYMBOL_INFO*>(buf);
        memset(buf, 0, sizeof(buf));
        sym->SizeOfStruct = sizeof(SYMBOL_INFO);
        sym->MaxNameLen = 255;
        DWORD64 addr = (DWORD64)frames[i], disp = 0;
        const char* name = SymFromAddr(process, addr, &disp, sym) ? sym->Name : "?";
        IMAGEHLP_LINE64 line = { sizeof(IMAGEHLP_LINE64) };
        DWORD ldisp = 0;
        BOOL hasLine = SymGetLineFromAddr64(process, addr, &ldisp, &line);
        printf("  #%u %s %s:%lu\n", i, name, hasLine ? line.FileName : "?", hasLine ? line.LineNumber : 0);
        if (!strcmp(name, "innerFunction")) { g_ok_func = 1; g_ok_line = hasLine && strstr(line.FileName, "symtest.cpp"); }
    }
    auto* t = reinterpret_cast<SYMBOL_INFO*>(buf);
    memset(buf, 0, sizeof(buf));
    t->SizeOfStruct = sizeof(SYMBOL_INFO);
    t->MaxNameLen = 255;
    g_has_type = SymGetTypeFromName(process, (ULONG64)GetModuleHandle(nullptr), "Point", t);
    SymCleanup(process);
}

__declspec(noinline) static int innerFunction(Point p)
{
    volatile int local = p.x * 3 + p.y;
    report();
    return local;
}

int main(int argc, char**)
{
    Point p { argc, 2 };
    int r = innerFunction(p);
    printf("RESULT func=%d line=%d type_info=%d (r=%d)\n", g_ok_func, g_ok_line, g_has_type, r);
    return (g_ok_func && g_ok_line) ? 0 : 1;
}
