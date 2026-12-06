import os, sys, glob, re, time, ctypes
from ctypes import wintypes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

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
            priv_key = serialization.load_pem_private_key(f.read(), password=None)
    else:
        log("Генерация новой пары ключей ECDSA secp160r1...")
        priv_key = ec.generate_private_key(ec.SECP160R1())
        with open("nlc_priv.pem", "wb") as f:
            f.write(priv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()
            ))
    pub_der = priv_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert len(pub_der) == len(ORIG_PK) == 214
    return priv_key, pub_der

def sign_all_profiles(priv_key):
    found = glob.glob(os.path.join("profiles", "*", "player.dat"))
    if not found:
        log("[-] Файлы profiles\\*\\player.dat не найдены! Убедитесь, что EXE лежит в корне игры.")
        return

    for path in found:
        with open(path, "rb") as f:
            data = bytearray(f.read())

        header_sz = data.find(b"****")
        if header_sz == -1:
            header_sz = 0x236

        header = bytes(data[:header_sz])
        signature = priv_key.sign(header, ec.ECDSA(hashes.SHA1()))
        sig_len = len(signature)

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

def patch_process_memory(pid, new_pk):
    PROCESS_ALL_ACCESS = 0x1F0FFF
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    h_proc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h_proc:
        err = ctypes.get_last_error()
        log(f"[-] Не удалось открыть процесс PID={pid} (код ошибки WinAPI: {err}). Запустите от Администратора!")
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

    text_re = re.compile(rb"local\s+pk\s*=\s*\{[^\}]{500,1500}\}")

    while kernel32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE:
            buf = ctypes.create_string_buffer(mbi.RegionSize)
            bytes_read = ctypes.c_size_t(0)
            if kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(bytes_read)):
                raw = buf.raw[:bytes_read.value]

                idx = raw.find(ORIG_PK)
                while idx != -1:
                    target = addr + idx
                    written = ctypes.c_size_t(0)
                    kernel32.WriteProcessMemory(h_proc, ctypes.c_void_p(target), new_pk, len(new_pk), ctypes.byref(written))
                    log(f"[+] Бинарный pk пропатчен в ОЗУ по адресу {hex(target)}")
                    patched += 1
                    idx = raw.find(ORIG_PK, idx + 1)

                for m in text_re.finditer(raw):
                    orig_block = m.group(0)
                    new_items = ", ".join(str(b) for b in new_pk).encode("ascii")
                    new_block = b"local pk ={" + new_items + b"}"
                    if len(new_block) <= len(orig_block):
                        padded = new_block.ljust(len(orig_block), b" ")
                        target = addr + m.start()
                        written = ctypes.c_size_t(0)
                        kernel32.WriteProcessMemory(h_proc, ctypes.c_void_p(target), padded, len(padded), ctypes.byref(written))
                        log(f"[+] Текстовый pk пропатчен в ОЗУ по адресу {hex(target)}")
                        patched += 1

        addr += mbi.RegionSize
        if addr >= 0x7FFFFFFF:
            break

    kernel32.CloseHandle(h_proc)
    log(f"[*] Завершено. Всего патчей в памяти: {patched}")

if __name__ == "__main__":
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("=== Запуск NLC7 Patcher ===\n")
    try:
        priv, pub = get_or_create_keys()
        sign_all_profiles(priv)

        pid = find_game_pid("XR_3DA.exe")
        if pid:
            log(f"[+] Найден запущенный процесс XR_3DA.exe (PID: {pid})")
            patch_process_memory(pid, pub)
        else:
            log("[!] Процесс XR_3DA.exe не запущен. Сначала запустите игру до главного меню, затем запустите патчер!")
    except Exception as e:
        log(f"[FATAL ERROR] {e}")

    input("\nНажмите Enter для выхода...")
