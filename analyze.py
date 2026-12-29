#!/usr/bin/env python3
"""
OBSIDIAN — Container İçi Statik Analiz Scripti
Çalışma ortamı: Alpine Linux (izole Docker container)
Görev: YARA tarama + PE analizi + Entropy hesaplama
"""

import sys
import os
import math
import json
import struct
import traceback
import warnings
warnings.filterwarnings("ignore")

# ─── YARDIMCI FONKSİYONLAR ───────────────────────────────────────────────────

def calculate_entropy(data: bytes) -> float:
    """Shannon entropy hesapla (0.0 - 8.0 arası)"""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    entropy = 0.0
    length = len(data)
    for f in freq:
        if f > 0:
            p = f / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def calculate_section_entropies(filepath: str) -> list:
    """PE dosyasının her section'ının entropisini hesapla"""
    results = []
    try:
        import pefile
        pe = pefile.PE(filepath, fast_load=False)
        for section in pe.sections:
            data = section.get_data()
            name = section.Name.decode('utf-8', errors='replace').strip('\x00')
            entropy = calculate_entropy(data)
            results.append({
                "name": name,
                "virtual_address": hex(section.VirtualAddress),
                "raw_size": section.SizeOfRawData,
                "entropy": entropy,
                "suspicious": entropy > 7.0
            })
    except Exception:
        pass
    return results


def analyze_pe(filepath: str) -> dict:
    """PE başlık analizi ve şüpheli API tespiti"""
    result = {
        "is_pe": False,
        "architecture": "unknown",
        "subsystem": "unknown",
        "compilation_timestamp": None,
        "imports": [],
        "suspicious_apis": [],
        "sections": [],
        "has_overlay": False,
        "overlay_entropy": 0.0
    }

    # Şüpheli Windows API'leri
    SUSPICIOUS_APIS = {
        # Süreç enjeksiyonu
        "VirtualAlloc": "Bellek tahsisi (enjeksiyon)",
        "VirtualAllocEx": "Uzak süreçte bellek tahsisi (enjeksiyon)",
        "WriteProcessMemory": "Süreç belleğine yazma (enjeksiyon)",
        "CreateRemoteThread": "Uzak süreçte thread oluşturma (enjeksiyon)",
        "NtCreateThreadEx": "Düşük seviyeli thread oluşturma (rootkit/enjeksiyon)",
        "RtlCreateUserThread": "NT API thread oluşturma",
        # Shellcode / packing
        "VirtualProtect": "Bellek izni değiştirme (shellcode)",
        "NtProtectVirtualMemory": "NT bellek izni değiştirme",
        # Gizlilik
        "IsDebuggerPresent": "Debugger tespiti (anti-debug)",
        "CheckRemoteDebuggerPresent": "Uzak debugger tespiti",
        "NtQueryInformationProcess": "Süreç bilgisi sorgulama (anti-debug)",
        "GetTickCount": "Zamanlama tabanlı anti-debug",
        "OutputDebugStringA": "Debug string çıktısı",
        # Ağ / C2
        "WinExec": "Komut çalıştırma",
        "ShellExecuteA": "Kabuk komutu çalıştırma",
        "ShellExecuteW": "Kabuk komutu çalıştırma (W)",
        "CreateProcessA": "Yeni süreç oluşturma",
        "CreateProcessW": "Yeni süreç oluşturma (W)",
        # Kripto / fidye yazılımı
        "CryptEncrypt": "Şifreleme (fidye yazılımı)",
        "CryptDecrypt": "Şifre çözme",
        "CryptGenKey": "Şifreleme anahtarı üretme",
        # Registry
        "RegSetValueExA": "Registry değeri yazma (persistence)",
        "RegSetValueExW": "Registry değeri yazma (persistence, W)",
        "RegCreateKeyExA": "Registry anahtarı oluşturma",
        # Dosya sistemi
        "DeleteFileA": "Dosya silme (iz gizleme)",
        "MoveFileExA": "Dosya taşıma/silme (reboot sonrası)",
        # Keylogger
        "SetWindowsHookExA": "Global hook kurma (keylogger)",
        "SetWindowsHookExW": "Global hook kurma (keylogger, W)",
        "GetAsyncKeyState": "Tuş durumu okuma (keylogger)",
        # Ağ
        "socket": "Raw socket oluşturma",
        "connect": "Ağ bağlantısı",
        "WSAStartup": "Windows Socket başlatma",
        "InternetOpenA": "İnternet bağlantısı açma",
        "HttpSendRequestA": "HTTP isteği gönderme",
        "URLDownloadToFileA": "URL'den dosya indirme",
    }

    try:
        import pefile

        pe = pefile.PE(filepath, fast_load=False)
        result["is_pe"] = True

        # Mimari
        machine = pe.FILE_HEADER.Machine
        if machine == 0x014c:
            result["architecture"] = "x86 (32-bit)"
        elif machine == 0x8664:
            result["architecture"] = "x64 (64-bit)"
        elif machine == 0xAA64:
            result["architecture"] = "ARM64"
        else:
            result["architecture"] = f"Unknown (0x{machine:04X})"

        # Subsystem
        subsystem_map = {
            1: "Native", 2: "Windows GUI", 3: "Windows Console",
            5: "OS/2 Console", 7: "POSIX Console", 9: "Windows CE GUI",
            10: "EFI Application", 14: "Xbox"
        }
        ss = pe.OPTIONAL_HEADER.Subsystem
        result["subsystem"] = subsystem_map.get(ss, f"Unknown ({ss})")

        # Derleme zamanı
        ts = pe.FILE_HEADER.TimeDateStamp
        import datetime
        try:
            dt = datetime.datetime.utcfromtimestamp(ts)
            result["compilation_timestamp"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            result["compilation_timestamp"] = f"0x{ts:08X}"

        # Import tablosu
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8', errors='replace')
                imported_funcs = []
                for imp in entry.imports:
                    if imp.name:
                        fname = imp.name.decode('utf-8', errors='replace')
                        imported_funcs.append(fname)
                        if fname in SUSPICIOUS_APIS:
                            result["suspicious_apis"].append({
                                "dll": dll_name,
                                "function": fname,
                                "reason": SUSPICIOUS_APIS[fname]
                            })
                result["imports"].append({
                    "dll": dll_name,
                    "functions": imported_funcs[:50]  # Max 50 göster
                })

        # Section analizi
        result["sections"] = calculate_section_entropies(filepath)

        # Overlay tespiti (packer imzası)
        overlay_offset = pe.get_overlay_data_start_offset()
        if overlay_offset is not None:
            with open(filepath, 'rb') as f:
                f.seek(overlay_offset)
                overlay_data = f.read()
            result["has_overlay"] = True
            result["overlay_entropy"] = calculate_entropy(overlay_data)

    except ImportError:
        result["error"] = "pefile kütüphanesi bulunamadı"
    except Exception as e:
        result["error"] = str(e)

    return result


def run_yara_scan(filepath: str) -> list:
    """Tüm YARA kural setlerini çalıştır"""
    matches = []
    rule_dirs = [
        "/rules/yara-rules",
        "/rules/signature-base/yara",
        "/rules/opensource-rules"
    ]

    try:
        import yara
    except ImportError:
        return [{"error": "yara-python kütüphanesi bulunamadı"}]

    for rule_dir in rule_dirs:
        if not os.path.isdir(rule_dir):
            continue

        # .yar ve .yara dosyalarını bul
        for root, dirs, files in os.walk(rule_dir):
            # Test ve gereksiz klasörleri atla
            dirs[:] = [d for d in dirs if d.lower() not in ('test', 'tests', 'deprecated', '.git', 'docs', 'doc', 'examples', 'sample', 'samples')]

            for fname in files:
                if not (fname.endswith('.yar') or fname.endswith('.yara') or fname.endswith('.rules')):
                    continue
                rule_path = os.path.join(root, fname)
                try:
                    rules = yara.compile(filepath=rule_path)
                    file_matches = rules.match(filepath, fast=True, timeout=10)
                    for m in file_matches:
                        matches.append({
                            "rule": m.rule,
                            "namespace": m.namespace,
                            "tags": list(m.tags),
                            "meta": {k: str(v) for k, v in m.meta.items()},
                            "rule_file": os.path.relpath(rule_path, "/rules"),
                            "strings": [
                                {
                                    "identifier": str(s.identifier),
                                    "offset": s.instances[0].offset if s.instances else 0
                                }
                                for s in m.strings[:5]  # Max 5 string göster
                            ]
                        })
                except Exception:
                    # Derlenemez kural dosyasını sessizce atla
                    pass

    return matches


# ─── ANA AKIŞ ────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Dosya yolu belirtilmedi"}))
        sys.exit(1)

    filepath = sys.argv[1]

    if not os.path.isfile(filepath):
        print(json.dumps({"error": f"Dosya bulunamadı: {filepath}"}))
        sys.exit(1)

    # Dosya genel bilgileri
    file_size = os.path.getsize(filepath)

    # Genel entropy (tüm dosya)
    with open(filepath, 'rb') as f:
        raw = f.read()
    overall_entropy = calculate_entropy(raw)

    # PE analizi
    pe_info = analyze_pe(filepath)

    # YARA tarama
    yara_matches = run_yara_scan(filepath)

    # Sonuç paketi
    result = {
        "file_path": filepath,
        "file_size": file_size,
        "overall_entropy": overall_entropy,
        "pe_analysis": pe_info,
        "yara_matches": yara_matches,
        "yara_match_count": len(yara_matches),
        "status": "completed"
    }

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(json.dumps({
            "error": str(e),
            "traceback": traceback.format_exc(),
            "status": "error"
        }))
        sys.exit(1)
