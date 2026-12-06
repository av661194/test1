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
    old_prot = wintypes.DWORD(0)
    written = ctypes.c_size_t(0)
    kernel32.VirtualProtectEx(proc, ctypes.c_void_p(addr), len(data), 0x40, ctypes.byref(old_prot))
    kernel32.WriteProcessMemory(proc, ctypes.c_void_p(addr), data, len(data), ctypes.byref(written))
    kernel32.VirtualProtectEx(proc, ctypes.c_void_p(addr), len(data), old_prot.value, ctypes.byref(old_prot))



def patch_process_memory(pid, new_pk):
    import struct
    PROCESS_ALL_ACCESS = 0x1F0FFF
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    h_proc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h_proc:
        log(f"[-] Не удалось открыть процесс PID={pid} (ошибка: {ctypes.get_last_error()})")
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
    addr = 0
    MEM_COMMIT = 0x1000
    READABLE = (0x02, 0x04, 0x20, 0x40)
    patched = 0

    jit_dbl_orig = struct.pack("<214d", *ORIG_PK)
    jit_dbl_new  = struct.pack("<214d", *new_pk)
    jit_int_orig = struct.pack("<214I", *ORIG_PK)
    jit_int_new  = struct.pack("<214I", *new_pk)

    while kernel32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE:
            buf = ctypes.create_string_buffer(mbi.RegionSize)
            bytes_read = ctypes.c_size_t(0)
            if kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(bytes_read)):
                raw = buf.raw[:bytes_read.value]
                for orig_arr, new_arr, label in [
                    (jit_dbl_orig, jit_dbl_new, "LuaJIT double[214]"),
                    (jit_int_orig, jit_int_new, "LuaJIT int32[214]"),
                    (ORIG_PK, new_pk, "RAW bytes[214]"),
                ]:
                    pos = raw.find(orig_arr)
                    if pos != -1:
                        target = addr + pos
                        patch_mem_region(h_proc, target, new_arr)
                        log(f"[+] УСПЕХ! Пропатчен {label} по адресу {hex(target)}")
                        patched += 1

                # Ищем в памяти строку bad_signature и дампим область выше неё (где лежит local pk)
                p_bad = raw.find(b"bad_signature")
                if p_bad != -1:
                    dump_start = max(0, p_bad - 2500)
                    snippet = raw[dump_start:p_bad]
                    log(f"[i] Найдено bad_signature в {hex(addr + p_bad)}. Фрагмент выше:\n{snippet[:600].decode('cp1251', errors='replace')}")

                # Гибкий поиск таблицы pk с любыми пробелами/переносами строк
                pk_re = re.compile(rb"local\s+pk\s*=\s*\{[\s\d,]+\}")
                for m in pk_re.finditer(raw):
                    orig_block = m.group(0)
                    if b"211" in orig_block and b"164" in orig_block:
                        new_items = ", ".join(str(b) for b in new_pk).encode("ascii")
                        new_block = b"local pk ={" + new_items + b"}"
                        if len(new_block) <= len(orig_block):
                            padded = new_block.ljust(len(orig_block), b" ")
                            target = addr + m.start()
                            patch_mem_region(h_proc, target, padded)
                            log(f"[+] УСПЕХ! Таблица pk пропатчена в ОЗУ по адресу {hex(target)} (размер {len(orig_block)} байт)")

                        patched += 1

                # Диагностический поиск упоминаний profiles.lua в памяти
                for marker in [b"129, 211", b"bad_signature", b"verify_ecs"]:
                    p = raw.find(marker)
                    if p != -1:
                        log(f"[i] Найдена строка '{marker.decode()}' в ОЗУ по адресу {hex(addr + p)}")

        addr += mbi.RegionSize
        if addr >= 0x7FFFFFFF:
            break

    kernel32.CloseHandle(h_proc)
    log(f"[*] Завершено. Всего патчей в памяти: {patched}")


if __name__ == "__main__":
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("=== Запуск NLC7 Patcher ===\n")
    try:
        sk, pub = get_or_create_keys()
        sign_all_profiles(sk)

        pid = find_game_pid("XR_3DA.exe")
        if pid:
            log(f"[+] Найден запущенный процесс XR_3DA.exe (PID: {pid})")
            patch_process_memory(pid, pub)
        else:
            log("[!] Процесс XR_3DA.exe не запущен. Запустите игру до главного меню, затем запустите патчер!")
    except Exception as e:
        log(f"[FATAL ERROR] {e}")

    input("\nНажмите Enter для выхода...")
