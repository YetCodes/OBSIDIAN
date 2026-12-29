"""
OBSIDIAN — agent.py
Otonom Siber Güvenlik Analiz Ajanı

Strateji (sırayla dener):
  1. google-genai (yeni Gemini SDK) — eğer API key varsa
  2. google-generativeai (eski SDK) — fallback
  3. Yerleşik Heuristic Engine — API gerekmez, her zaman çalışır
"""

import json
import os
import re
from typing import Optional

# ─── SİSTEM PROMPT ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """Sen otonom ve acımasız bir Siber Güvenlik Zararlı Yazılım Analistisin. 
YARA eşleşmelerini, PE API çağrılarını ve Entropy verilerini incele. 
Zararlı imzaları veya yüksek entropi varsa risk skorunu acımasızca yükselt. 
Teknik gerekçelerini profesyonel siber güvenlik diliyle Türkçe açıkla. 
Sonucun kesinlikle şu JSON formatında olmalıdır: 
{"risk_yuzdesi": 85, "rapor": "Detaylı analiz bulguları, şüpheli API'ler ve çözüm önerileri..."}

SADECE JSON döndür. Başka hiçbir metin ekleme."""

# ─── GEMINI AJAN ───────────────────────────────────────────────────────────────

def _load_api_key() -> Optional[str]:
    """API key'i çeşitli yerlerden yükle"""
    # 1. Ortam değişkeni
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if key:
        return key

    # 2. Proje kök dizinindeki config.json
    config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
    if os.path.isfile(config_path):
        try:
            with open(config_path, "r") as f:
                cfg = json.load(f)
            return cfg.get("gemini_api_key") or cfg.get("google_api_key")
        except Exception:
            pass

    # 3. .env dosyası
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.isfile(env_path):
        try:
            with open(env_path, "r") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("GEMINI_API_KEY=") or line.startswith("GOOGLE_API_KEY="):
                        return line.split("=", 1)[1].strip().strip('"').strip("'")
        except Exception:
            pass

    return None


def analyze_with_gemini(scan_data: dict) -> Optional[dict]:
    """Gemini API ile analiz — başarısız olursa None döner. Yeni ve eski SDK'yı dener."""
    api_key = _load_api_key()
    if not api_key:
        return None

    prompt = _build_analysis_prompt(scan_data)

    # ── 1. Yeni SDK: google-genai ──
    try:
        import google.genai as genai_new
        client = genai_new.Client(api_key=api_key)
        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=SYSTEM_PROMPT + "\n\n" + prompt,
        )
        raw = response.text.strip()
        return _extract_json(raw)
    except ImportError:
        pass
    except Exception as e:
        print(f"[Agent] Yeni SDK hatası: {e}")

    # ── 2. Eski SDK: google-generativeai ──
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import google.generativeai as genai_old
        genai_old.configure(api_key=api_key)
        model = genai_old.GenerativeModel(
            model_name="gemini-2.0-flash",
            system_instruction=SYSTEM_PROMPT,
            generation_config=genai_old.GenerationConfig(
                temperature=0.3,
                max_output_tokens=2048,
            )
        )
        response = model.generate_content(prompt)
        raw = response.text.strip()
        return _extract_json(raw)
    except ImportError:
        pass
    except Exception as e:
        print(f"[Agent] Eski SDK hatası: {e}")

    return None



# ─── HEURİSTİK MOTOR ───────────────────────────────────────────────────────────

# Şüpheli API ağırlıkları
API_WEIGHTS = {
    "CreateRemoteThread": 20,
    "WriteProcessMemory": 18,
    "VirtualAllocEx": 15,
    "NtCreateThreadEx": 20,
    "RtlCreateUserThread": 18,
    "VirtualAlloc": 8,
    "VirtualProtect": 6,
    "IsDebuggerPresent": 8,
    "CheckRemoteDebuggerPresent": 10,
    "NtQueryInformationProcess": 10,
    "ShellExecuteA": 7,
    "ShellExecuteW": 7,
    "WinExec": 9,
    "CryptEncrypt": 12,
    "CryptGenKey": 10,
    "SetWindowsHookExA": 12,
    "SetWindowsHookExW": 12,
    "GetAsyncKeyState": 10,
    "URLDownloadToFileA": 11,
    "InternetOpenA": 8,
    "HttpSendRequestA": 7,
    "RegSetValueExA": 6,
    "RegSetValueExW": 6,
    "RegCreateKeyExA": 5,
    "DeleteFileA": 4,
    "MoveFileExA": 5,
}

# Tehlikeli YARA rule anahtar kelimeleri
MALWARE_KEYWORDS = [
    "ransomware", "trojan", "backdoor", "rootkit", "rat", "keylogger",
    "spyware", "adware", "worm", "virus", "exploit", "shellcode",
    "dropper", "loader", "downloader", "stealer", "miner", "botnet",
    "apt", "malware", "crypter", "packer", "inject", "bypass"
]


def analyze_with_heuristics(scan_data: dict) -> dict:
    """
    Yerleşik kural tabanlı risk motoru — API gerektirmez.
    Deterministik ve açıklanabilir sonuç üretir.
    """
    score = 0
    findings = []
    warnings = []
    recommendations = []

    pe = scan_data.get("pe_analysis", {})
    entropy = scan_data.get("overall_entropy", 0.0)
    yara_matches = scan_data.get("yara_matches", [])
    yara_count = scan_data.get("yara_match_count", 0)
    sections = pe.get("sections", [])
    suspicious_apis = pe.get("suspicious_apis", [])
    file_size = scan_data.get("file_size", 0)
    is_pe = pe.get("is_pe", False)

    # ── 1. YARA Eşleşmeleri ──
    if yara_count > 0:
        yara_score = min(yara_count * 8, 50)  # Her eşleşme 8 puan, max 50
        score += yara_score
        findings.append(f"⚠️  {yara_count} adet YARA kuralı eşleşti (+{yara_score} puan)")

        # Tehlikeli kategori tespiti
        dangerous_rules = []
        for match in yara_matches[:20]:
            rule_name = match.get("rule", "").lower()
            rule_file = match.get("rule_file", "").lower()
            for kw in MALWARE_KEYWORDS:
                if kw in rule_name or kw in rule_file:
                    dangerous_rules.append(match.get("rule", "?"))
                    score += 5  # Tehlikeli kategori bonus
                    break

        if dangerous_rules:
            findings.append(f"🚨 Kritik YARA kuralları: {', '.join(set(dangerous_rules[:5]))}")
            recommendations.append("Bu dosyayı kesinlikle çalıştırmayın ve izole edin.")

    # ── 2. Entropy Analizi ──
    if entropy >= 7.5:
        score += 25
        findings.append(f"🔒 Çok yüksek entropi: {entropy}/8.0 — Güçlü packing/şifreleme işareti")
        warnings.append("Dosya muhtemelen packed/şifrelidir (UPX, Themida, custom packer)")
        recommendations.append("Unpacking araçları (UPX, de4dot) ile paket açmayı deneyin.")
    elif entropy >= 6.8:
        score += 15
        findings.append(f"⚡ Yüksek entropi: {entropy}/8.0 — Packing şüphesi")
    elif entropy >= 5.5:
        score += 5
        findings.append(f"📊 Orta entropi: {entropy}/8.0 — Normal-üstü sıkıştırma")
    else:
        findings.append(f"✅ Normal entropi: {entropy}/8.0")

    # Section entropi analizi
    if sections:
        high_entropy_sections = [s for s in sections if s.get("suspicious", False)]
        if high_entropy_sections:
            score += len(high_entropy_sections) * 5
            for s in high_entropy_sections:
                findings.append(f"⚡ Şüpheli section: {s['name']} (entropi: {s['entropy']})")

    # ── 3. Şüpheli API Analizi ──
    if suspicious_apis:
        api_score = 0
        found_apis = []
        for api in suspicious_apis:
            fname = api.get("function", "")
            weight = API_WEIGHTS.get(fname, 3)
            api_score += weight
            found_apis.append(f"{fname} ({api.get('reason', '')})")

        api_score = min(api_score, 40)
        score += api_score

        # Enjeksiyon kombinasyonu tespiti
        api_names = [a.get("function", "") for a in suspicious_apis]
        injection_combo = all(x in api_names for x in ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])
        if injection_combo:
            score += 20
            findings.append("🚨 KLASİK SÜREÇ ENJEKSİYONU TESPİT EDİLDİ: VirtualAllocEx + WriteProcessMemory + CreateRemoteThread üçlüsü")
            recommendations.append("Bu dosya büyük ihtimalle trojan/RAT içermektedir. İzole edin.")

        # Anti-debug tespiti
        antidbg = [x for x in api_names if x in ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"]]
        if len(antidbg) >= 2:
            score += 10
            findings.append(f"🕵️  Anti-debug tekniği tespit edildi: {', '.join(antidbg)}")

        # Keylogger tespiti
        keylogger = [x for x in api_names if x in ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"]]
        if keylogger:
            score += 8
            findings.append(f"⌨️  Keylogger imzası: {', '.join(keylogger)}")

        # Fidye yazılımı tespiti
        crypto = [x for x in api_names if "Crypt" in x]
        if len(crypto) >= 2:
            score += 12
            findings.append(f"💰 Fidye yazılımı şifreleme API'leri: {', '.join(crypto)}")
            recommendations.append("Değerli dosyalarınızı yedekleyin ve ağ bağlantısını kesin.")

        if found_apis:
            findings.append(f"⚠️  Şüpheli API'ler ({len(suspicious_apis)} adet): {'; '.join(found_apis[:8])}")

    elif is_pe:
        findings.append("✅ Bilinen şüpheli API'ler tespit edilmedi")

    # ── 4. PE Yapısı ──
    if is_pe:
        arch = pe.get("architecture", "")
        subsystem = pe.get("subsystem", "")
        ts = pe.get("compilation_timestamp", "")
        findings.append(f"📋 PE Bilgisi: {arch} | {subsystem} | Derleme: {ts}")

        # Overlay tespiti (packer imzası)
        if pe.get("has_overlay"):
            overlay_ent = pe.get("overlay_entropy", 0)
            score += 10
            findings.append(f"📎 PE Overlay tespit edildi (entropi: {overlay_ent}) — packer/dropper işareti")
    else:
        findings.append("ℹ️  PE formatı değil (script, belge, vb. olabilir)")

    # ── 5. Dosya Boyutu Anomali ──
    if file_size > 0:
        if file_size < 1024:
            score += 5
            findings.append(f"🔬 Çok küçük dosya ({file_size} byte) — dropper/shellcode şüphesi")
        elif file_size > 50 * 1024 * 1024:
            findings.append(f"📦 Büyük dosya ({file_size // (1024*1024)} MB)")

    # ── Skor Normalizasyonu ──
    score = max(0, min(score, 100))

    # ── Risk Seviyesi ──
    if score >= 80:
        risk_level = "KRİTİK"
        emoji = "🔴"
        recommendations.insert(0, "DOSYAYI DERHAL İZOLE EDİN ve güvenlik ekibine bildirin.")
    elif score >= 60:
        risk_level = "YÜKSEK"
        emoji = "🟠"
        recommendations.insert(0, "Bu dosyayı çalıştırmaktan kaçının, detaylı dinamik analiz yapın.")
    elif score >= 35:
        risk_level = "ORTA"
        emoji = "🟡"
        recommendations.insert(0, "İhtiyatlı olun, kaynağını doğrulayın ve sanal ortamda test edin.")
    elif score >= 15:
        risk_level = "DÜŞÜK"
        emoji = "🟢"
        recommendations.append("Düşük risk ancak güvenilir kaynaktan geldiğini doğrulayın.")
    else:
        risk_level = "TEMİZ"
        emoji = "✅"
        recommendations.append("Belirgin tehdit işareti bulunamadı, ancak dikkatli olun.")

    # ── Rapor Oluştur ──
    rapor_lines = [
        f"{emoji} RİSK SEVİYESİ: {risk_level} (%{score})",
        "",
        "▶ ANALİZ BULGULARI:",
        *[f"  {f}" for f in findings],
    ]

    if warnings:
        rapor_lines.append("")
        rapor_lines.append("▶ UYARILAR:")
        rapor_lines.extend([f"  ⚠ {w}" for w in warnings])

    if recommendations:
        rapor_lines.append("")
        rapor_lines.append("▶ ÖNERİLER:")
        rapor_lines.extend([f"  → {r}" for r in recommendations])

    # YARA match detayları
    if yara_matches:
        rapor_lines.append("")
        rapor_lines.append("▶ YARA EŞLEŞMELERİ (İlk 10):")
        for m in yara_matches[:10]:
            rule = m.get("rule", "?")
            rule_file = m.get("rule_file", "?")
            meta = m.get("meta", {})
            desc = meta.get("description", meta.get("desc", ""))
            author = meta.get("author", "")
            line = f"  • {rule}"
            if desc:
                line += f" — {desc[:80]}"
            if author:
                line += f" [by {author}]"
            rapor_lines.append(line)
            rapor_lines.append(f"    Kaynak: {rule_file}")

    rapor = "\n".join(rapor_lines)

    return {
        "risk_yuzdesi": score,
        "rapor": rapor
    }


# ─── YARDIMCI FONKSİYONLAR ─────────────────────────────────────────────────────

def _build_analysis_prompt(scan_data: dict) -> str:
    """Gemini için özenle hazırlanmış analiz prompt'u"""
    pe = scan_data.get("pe_analysis", {})
    yara_count = scan_data.get("yara_match_count", 0)
    entropy = scan_data.get("overall_entropy", 0.0)
    file_size = scan_data.get("file_size", 0)
    suspicious_apis = pe.get("suspicious_apis", [])
    yara_matches = scan_data.get("yara_matches", [])[:15]

    lines = [
        f"DOSYA ANALİZ VERİLERİ:",
        f"Boyut: {file_size} byte",
        f"Genel Entropi: {entropy}/8.0",
        f"PE Dosyası: {'Evet' if pe.get('is_pe') else 'Hayır'}",
        f"Mimari: {pe.get('architecture', 'Bilinmiyor')}",
        f"Subsystem: {pe.get('subsystem', 'Bilinmiyor')}",
        f"Derleme Tarihi: {pe.get('compilation_timestamp', 'Bilinmiyor')}",
        f"YARA Eşleşme Sayısı: {yara_count}",
        f"",
        f"ŞÜPHELİ API'LER ({len(suspicious_apis)} adet):",
    ]

    for api in suspicious_apis[:15]:
        lines.append(f"  - {api.get('function')} [{api.get('dll')}]: {api.get('reason')}")

    lines.append("")
    lines.append(f"YARA EŞLEŞMELERİ ({len(yara_matches)} gösteriliyor):")
    for m in yara_matches:
        meta = m.get("meta", {})
        desc = meta.get("description", meta.get("desc", ""))
        lines.append(f"  - {m.get('rule')} ({m.get('rule_file')}) — {desc[:100]}")

    sections = pe.get("sections", [])
    if sections:
        lines.append("")
        lines.append("SECTION ENTROPI:")
        for s in sections:
            lines.append(f"  - {s['name']}: {s['entropy']} {'⚠️ YÜKSEK' if s.get('suspicious') else ''}")

    return "\n".join(lines)


def _extract_json(text: str) -> Optional[dict]:
    """Ham metinden JSON çıkar"""
    # Önce direkt parse dene
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # JSON bloğu ara
    match = re.search(r'\{[^{}]*"risk_yuzdesi"[^{}]*\}', text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    # Genel JSON bloğu
    match = re.search(r'\{.*\}', text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    return None


# ─── ANA AJAN FONKSİYONU ───────────────────────────────────────────────────────

def analyze(scan_data: dict) -> dict:
    """
    Ana analiz fonksiyonu.
    Önce Gemini dener, başarısız olursa heuristic engine kullanır.
    
    Returns:
        {"risk_yuzdesi": int, "rapor": str, "engine": str}
    """
    # Hata durumunu kontrol et
    if scan_data.get("status") == "error":
        return {
            "risk_yuzdesi": 0,
            "rapor": f"❌ Tarama hatası: {scan_data.get('error', 'Bilinmeyen hata')}",
            "engine": "error"
        }

    # 1. Gemini dene
    result = analyze_with_gemini(scan_data)
    if result:
        result["engine"] = "gemini"
        return result

    # 2. Heuristic fallback
    result = analyze_with_heuristics(scan_data)
    result["engine"] = "heuristic"
    return result


# ─── TEST ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Test verisi
    test_data = {
        "file_size": 204800,
        "overall_entropy": 7.8,
        "yara_match_count": 3,
        "yara_matches": [
            {"rule": "Ransomware_Generic", "rule_file": "yara-rules/ransomware.yar",
             "meta": {"description": "Generic ransomware detection"}, "tags": ["ransomware"]},
        ],
        "pe_analysis": {
            "is_pe": True,
            "architecture": "x64 (64-bit)",
            "subsystem": "Windows Console",
            "compilation_timestamp": "2024-01-15 10:30:00 UTC",
            "suspicious_apis": [
                {"function": "VirtualAllocEx", "dll": "kernel32.dll", "reason": "Uzak süreçte bellek tahsisi"},
                {"function": "WriteProcessMemory", "dll": "kernel32.dll", "reason": "Süreç belleğine yazma"},
                {"function": "CreateRemoteThread", "dll": "kernel32.dll", "reason": "Uzak süreçte thread oluşturma"},
                {"function": "CryptEncrypt", "dll": "advapi32.dll", "reason": "Şifreleme"},
            ],
            "sections": [
                {"name": ".text", "entropy": 6.1, "suspicious": False},
                {"name": ".rsrc", "entropy": 7.9, "suspicious": True},
            ],
            "has_overlay": True,
            "overlay_entropy": 7.6
        },
        "status": "completed"
    }

    result = analyze(test_data)
    print(f"\nEngine: {result['engine']}")
    print(f"Risk: %{result['risk_yuzdesi']}")
    print(f"\n{result['rapor']}")
