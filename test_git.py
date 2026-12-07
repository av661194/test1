import os, sys, glob, re, time, ctypes
from ctypes import wintypes
import hashlib
import ecdsa
import struct

# 1. Бинарный DER (214 байт)
# 2. LuaJIT массив double (первые 8 чисел: 48, 129, 211, 48, 129, 164, 6, 7)
#JIT_DBL = struct.pack("<8d", 48, 129, 211, 48, 129, 164, 6, 7)
# 3. LuaJIT массив int32 (первые 8 чисел)
#JIT_INT = struct.pack("<8I", 48, 129, 211, 48, 129, 164, 6, 7)
# 4. Фрагмент текста без привязки к закрывающей скобке
#TEXT_FRAG = b"129, 211,  48, 129, 164"

LOG_FILE = "patch_log.txt"

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")

ORIG_PK = bytes([
    48, 129, 211,  48, 129, 164,   6,   7,  42, 134,
    72, 206,  61,   2,   1,  48, 129, 152,   2,   1,
     1,  48,  32,   6,   7,  42, 134,  72, 206,  61,
     1,   1,   2,  21,   0, 255, 255, 255, 255, 255,
   255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
   255, 127, 255, 255, 255,  48,  44,   4,  20, 255,
   255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
   255, 255, 255, 255, 255, 127, 255, 255, 252,   4,
    20,  28, 151, 190, 252,  84, 189, 122, 139, 101,
   172, 248, 159, 129, 212, 212, 173, 197, 101, 250,
    69,   4,  41,   4,  74, 150, 181, 104, 142, 245,
   115,  40,  70, 100, 105, 137, 104, 195, 139, 185,
    19, 203, 252, 130,  35, 166,  40,  85,  49, 104,
   148, 125,  89, 220, 201,  18,   4,  35,  81,  55,
   122, 197, 251,  50,   2,  21,   1,   0,   0,   0,
     0,   0,   0,   0,   0,   0,   1, 244, 200, 249,
    39, 174, 211, 202, 117,  34,  87,   2,   1,   1,
     3,  42,   0,   4, 113, 120, 193,  38,   6, 241,
   192, 196,  22, 123,  48, 246, 163,   8,  56, 183,
    19,  15, 136, 132,  75,  48,  98, 214, 144,  58,
   183, 240, 133,  95,  86,  36, 109, 245, 128, 197,
   126,  14,   3,  52
])

def get_or_create_keys():
    if os.path.exists("nlc_priv.pem"):
        log("Загрузка существующего ключа nlc_priv.pem...")
        with open("nlc_priv.pem", "rb") as f:
            sk = ecdsa.SigningKey.from_pem(f.read())
    else:
        log("Генерация новой пары ключей ECDSA SECP160r1...")
        sk = ecdsa.SigningKey.generate(curve=ecdsa.SECP160r1)
        with open("nlc_priv.pem", "wb") as f:
            f.write(sk.to_pem())

    vk = sk.get_verifying_key()
    raw_xy = vk.to_string() # Ровно 40 байт (20 байт X + 20 байт Y)
    assert len(raw_xy) == 40, f"Неожиданная длина точки: {len(raw_xy)}"

    # Первые 174 байта ORIG_PK — это точный ASN.1 DER-заголовок кривой secp160r1 до координат X, Y
    pub_der = ORIG_PK[:174] + raw_xy
    log(f"Длина собранного публичного ключа DER: {len(pub_der)} байт")
    assert len(pub_der) == len(ORIG_PK) == 214
    return sk, pub_der


def sign_all_profiles(sk):
    found = glob.glob(os.path.join("profiles", "*", "player.dat"))
    if not found:
        log("[-] Файлы profiles\\*\\player.dat не найдены! Положите EXE в корень игры.")
        return

    for path in found:
        with open(path, "rb") as f:
            data = bytearray(f.read())

        header_sz = data.find(b"****")
        if header_sz == -1:
            header_sz = 0x236

        header = bytes(data[:header_sz])
        # Подпись ECDSA + SHA1 в формате DER
        signature = sk.sign_deterministic(
            header,
            hashfunc=hashlib.sha1,
            sigencode=ecdsa.util.sigencode_der
        )
        sig_len = len(signature)
        assert 32 < sig_len <= 64, f"Неожиданная длина подписи: {sig_len}"

        data[header_sz] = sig_len
        data[header_sz + 1 : header_sz + 1 + sig_len] = signature

        with open(path, "wb") as f:
            f.write(data)
        log(f"[+] Подписан: {path} (header_sz={hex(header_sz)}, sig_len={sig_len} байт)")

def find_game_pid(target_name="XR_3DA.exe"):
    TH32CS_SNAPPROCESS = 0x00000002
    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_char * 260),
        ]

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return None

    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
    pid = None
    if kernel32.Process32First(snap, ctypes.byref(pe)):
        while True:
            exe = pe.szExeFile.decode("utf-8", errors="ignore")
            if exe.lower() == target_name.lower():
                pid = pe.th32ProcessID
                break
            if not kernel32.Process32Next(snap, ctypes.byref(pe)):
                break
    kernel32.CloseHandle(snap)
    return pid


def patch_mem_region(proc, addr, data):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    old_prot = wintypes.DWORD(0)
    written = ctypes.c_size_t(0)
    k32.VirtualProtectEx(proc, ctypes.c_void_p(addr), len(data), 0x40, ctypes.byref(old_prot))
    k32.WriteProcessMemory(proc, ctypes.c_void_p(addr), data, len(data), ctypes.byref(written))
    k32.VirtualProtectEx(proc, ctypes.c_void_p(addr), len(data), old_prot.value, ctypes.byref(old_prot))




def get_remote_proc_addr(h_proc, pid, mod_name, func_name):
    TH32CS_SNAPMODULE = 0x00000008
    TH32CS_SNAPMODULE32 = 0x00000010

    class MODULEENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("th32ModuleID", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("GlblcntUsage", wintypes.DWORD),
            ("ProccntUsage", wintypes.DWORD),
            ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
            ("modBaseSize", wintypes.DWORD),
            ("hModule", wintypes.HMODULE),
            ("szModule", ctypes.c_char * 256),
            ("szExePath", ctypes.c_char * 260),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == -1:
        return None, None

    me = MODULEENTRY32()
    me.dwSize = ctypes.sizeof(MODULEENTRY32)
    base_addr = None

    if k32.Module32First(snap, ctypes.byref(me)):
        while True:
            if me.szModule.decode("utf-8", errors="ignore").lower() == mod_name.lower():
                base_addr = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value
                break
            if not k32.Module32Next(snap, ctypes.byref(me)):
                break
    k32.CloseHandle(snap)

    if not base_addr:
        return None, None

    def read_bytes(addr, size):
        buf = ctypes.create_string_buffer(size)
        rd = ctypes.c_size_t(0)
        k32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, size, ctypes.byref(rd))
        return buf.raw[:rd.value]

    dos = read_bytes(base_addr, 0x40)
    e_lfanew = struct.unpack("<I", dos[0x3C:0x40])[0]
    nt = read_bytes(base_addr + e_lfanew, 0x88)
    exp_rva = struct.unpack("<I", nt[0x78:0x7C])[0]
    if not exp_rva:
        return base_addr, None

    exp_dir = read_bytes(base_addr + exp_rva, 0x28)
    num_names = struct.unpack("<I", exp_dir[0x18:0x1C])[0]
    addr_funcs = struct.unpack("<I", exp_dir[0x1C:0x20])[0]
    addr_names = struct.unpack("<I", exp_dir[0x20:0x24])[0]
    addr_ords = struct.unpack("<I", exp_dir[0x24:0x28])[0]

    names_raw = read_bytes(base_addr + addr_names, num_names * 4)
    ords_raw = read_bytes(base_addr + addr_ords, num_names * 2)
    funcs_raw = read_bytes(base_addr + addr_funcs, (num_names + 16) * 4)

    found_addr = None
    exports_list = []
    for i in range(num_names):
        name_rva = struct.unpack("<I", names_raw[i*4:(i+1)*4])[0]
        raw_str = read_bytes(base_addr + name_rva, 64).split(b"\x00", 1)[0]
        exp_name = raw_str.decode("ascii", errors="ignore")
        ord_idx = struct.unpack("<H", ords_raw[i*2:(i+1)*2])[0]
        func_rva = struct.unpack("<I", funcs_raw[ord_idx*4:(ord_idx+1)*4])[0]
        exports_list.append(f"{exp_name} ({hex(base_addr + func_rva)})")
        if "verif" in exp_name.lower():
            found_addr = base_addr + func_rva

    log(f"[i] Экспорты {mod_name}: {', '.join(exports_list)}")
    return base_addr, found_addr



def patch_easy_ecdsa(pid):
    PROCESS_ALL_ACCESS = 0x1F0FFF
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h_proc = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h_proc:
        log(f"[-] Не удалось открыть процесс PID={pid} (ошибка: {ctypes.get_last_error()})")
        return

    base, func_addr = get_remote_proc_addr(h_proc, pid, "EasyECDSA.dll", "verify_ecs")
    if not base:
        log("[-] Модуль EasyECDSA.dll не найден в памяти XR_3DA.exe!")
        k32.CloseHandle(h_proc)
        return

    log(f"[+] EasyECDSA.dll найдена в ОЗУ по адресу {hex(base)}")
    if not func_addr:
        log("[-] Экспорт verify_ecs не найден в таблице экспортов EasyECDSA.dll!")
        k32.CloseHandle(h_proc)
        return

    dump_buf = ctypes.create_string_buffer(64)
    rd = ctypes.c_size_t(0)
    k32.ReadProcessMemory(h_proc, ctypes.c_void_p(func_addr), dump_buf, 64, ctypes.byref(rd))
    hex_dump = " ".join(f"{b:02X}" for b in dump_buf.raw[:rd.value])
    log(f"[i] verify_ecs @ {hex(func_addr)} (первые 64 байта): {hex_dump}")

    # Стандартный возврат true (1) для cdecl (LuaJIT FFI по умолчанию использует cdecl)
    shell_patch = b"\xB8\x01\x00\x00\x00\xC3"  # mov eax, 1; ret
    patch_mem_region(h_proc, func_addr, shell_patch)
    log(f"[+] УСПЕХ! Функция verify_ecs пропатчена в памяти по адресу {hex(func_addr)}")
    k32.CloseHandle(h_proc)



def dump_test_player_proto(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h_proc = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h_proc:
        return

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    mbi = MEMORY_BASIC_INFORMATION()
    addr = 0x00010000
    needle = b"test_player context ="
    str_obj = None

    while addr < 0x7FFFFFFF:
        if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and (mbi.Protect & 0x04 or mbi.Protect & 0x02 or mbi.Protect & 0x40):
            buf = ctypes.create_string_buffer(mbi.RegionSize)
            rd = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(rd)):
                raw = buf.raw[:rd.value]
                pos = raw.find(needle)
                if pos != -1:
                    str_obj = addr + pos - 17
                    log(f"[+] GCstr @ {hex(str_obj)}")
                    break
        addr += mbi.RegionSize

    if str_obj:
        ptr_needle = struct.pack("<I", str_obj)
        a2 = 0x00010000
        while a2 < 0x7FFFFFFF:
            if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(a2), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                break
            if mbi.State == 0x1000 and (mbi.Protect & 0x04 or mbi.Protect & 0x02 or mbi.Protect & 0x40):
                b2 = ctypes.create_string_buffer(mbi.RegionSize)
                rd2 = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(a2), b2, mbi.RegionSize, ctypes.byref(rd2)):
                    r2 = b2.raw[:rd2.value]
                    p2 = r2.find(ptr_needle)
                    if p2 != -1:
                        # Дампим от p2-1400 до p2-900 и от p2-900 до p2-400
                        for off1, off2, tag in [(1400, 900, "D1"), (900, 400, "D2")]:
                            s = max(0, p2 - off1)
                            e = max(0, p2 - off2)
                            if e > s and (a2 + p2) > 0x30000000:
                                log(f"[{tag}] @ {hex(a2+s)}: " + " ".join(f"{b:02X}" for b in r2[s:e]))
            a2 += mbi.RegionSize
    k32.CloseHandle(h_proc)



   def patch_test_player_bc(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h_proc = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h_proc:
        return False

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    mbi = MEMORY_BASIC_INFORMATION()
    addr = 0x00010000
    # Сигнатура заголовка массива строк функции test_player в LuaJIT 2.0
    sig = bytes.fromhex("A0020000620000009E0200009E0200009E0200009E0200009F020000A0020000")
    patched = False

    while addr < 0x7FFFFFFF:
        if k32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and (mbi.Protect & 0x04 or mbi.Protect & 0x02 or mbi.Protect & 0x40):
            buf = ctypes.create_string_buffer(mbi.RegionSize)
            rd = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(rd)):
                raw = buf.raw[:rd.value]
                pos = raw.find(sig)
                if pos != -1:
                    lineinfo_off = pos + 8  # начало 9E 02 00 00
                    # Ищем начало GCproto выше (gct == 0x07, numparams == 0x02)
                    for back in range(0x60, 0x2000, 4):
                        hdr_off = lineinfo_off - back
                        if hdr_off >= 0 and raw[hdr_off + 6] == 0x07 and raw[hdr_off + 7] == 0x02:
                            sizebc = struct.unpack("<H", raw[hdr_off + 10:hdr_off + 12])[0]
                            if sizebc * 4 == back - 0x48:
                                bc_start = addr + hdr_off + 0x48
                                orig_bc = " ".join(f"{b:02X}" for b in raw[hdr_off+0x48:hdr_off+0x48+24])
                                log(f"[+] Найден байткод test_player @ {hex(bc_start)} (sizebc={sizebc}): {orig_bc}")
                                # Ставим мгновенный выход из test_player: RET0 (48 00 01 00)
                                patch_mem_region(h_proc, bc_start, b"\x48\x00\x01\x00")
                                log(f"[+] УСПЕХ! Байткод test_player пропатчен!")
                                patched = True
                                break
        addr += mbi.RegionSize

    k32.CloseHandle(h_proc)
    return patched

  

if __name__ == "__main__":
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("=== Запуск NLC7 Save Patcher ===\n")

    log("[*] Ожидание загрузки сохранения в XR_3DA.exe...")
    try:
        while True:
            pid = find_game_pid("XR_3DA.exe")
            if pid:
                if patch_test_player_bc(pid):
                    log("[+] Готово! Окно можно закрывать.")
                    break
            time.sleep(0.05)
    except KeyboardInterrupt:
        log("[*] Остановлено пользователем.")
    except Exception as e:
        log(f"[FATAL ERROR] {e}")
        input("\nНажмите Enter для выхода...")

