# OBSIDIAN

Docker tabanlı, izole ortamda çalışan statik zararlı yazılım analiz platformu (Windows masaüstü uygulaması).

## Özellikler

- **İzole Docker Analiz Motoru (`scanner.py`, `Dockerfile`, `analyze.py`):** Hedef dosyayı ağ erişimi kapalı (`network_disabled=True`), `no-new-privileges` güvenlik bayraklı ve 2 GB RAM limitli `python:3.11-slim` container içinde salt-okunur (`ro`) bağlayarak analiz eder.
- **YARA İmza Taraması:** Container imajı derlenirken 3 açık kaynaklı YARA koleksiyonu çekilir (`Yara-Rules/rules`, `Neo23x0/signature-base`, `mikesxrs/Open-Source-YARA-rules`).
- **PE Başlık & Entropi Analizi (`analyze.py`):** `pefile` ile mimari, subsystem, derleme zamanı, import tablosu, 30+ şüpheli Windows API (süreç enjeksiyonu, anti-debug, keylogger, kripto/registry API'leri), section bazlı Shannon entropi ve PE overlay tespiti yapar.
- **Hibrit Risk Değerlendirme Ajanı (`agent.py`):**
  - `GEMINI_API_KEY` (veya `GOOGLE_API_KEY`) tanımlıysa `gemini-2.0-flash` (`google-genai` / `google-generativeai`) ile yapılandırılmış JSON risk raporu üretir.
  - API anahtarı yoksa veya erişilemezse yerleşik deterministik **Heuristic Engine** ile 0–100 arası risk skoru ve teknik bulgu raporu oluşturur.
- **Masaüstü Arayüzü (`app.py`):** CustomTkinter tabanlı koyu tema arayüz, animasyonlu risk göstergesi (`RiskGauge`), asenkron tarama, analiz raporu / ham JSON / sistem logu sekmeleri ve Docker imaj derleme kontrolü.

## Kullanılan Teknolojiler

- **Python 3.11+**
- **Arayüz:** `customtkinter`, `pillow`, `tkinter`
- **Container & Analiz:** `docker` (Docker SDK for Python), `yara-python`, `pefile`
- **AI (Opsiyonel):** `google-genai` / `google-generativeai` (`gemini-2.0-flash`)
- **Paketleme (Opsiyonel):** PyInstaller (`OBSIDIAN.spec`)

## Proje Yapısı

```text
OBSIDIAN/
├── app.py             # CustomTkinter masaüstü arayüzü
├── scanner.py         # Docker imaj derleme ve izole container tarama motoru
├── analyze.py         # Container içinde çalışan YARA + PE + entropi analiz scripti
├── agent.py           # Gemini AI ve yerleşik Heuristic risk değerlendirme motoru
├── Dockerfile         # python:3.11-slim + YARA kuralları analiz ortamı
├── requirements.txt   # Python bağımlılıkları
├── OBSIDIAN.spec      # PyInstaller derleme yapılandırması
└── .env.example       # Opsiyonel API anahtarı şablonu
```

## Kurulum ve Çalıştırma

### Gereksinimler
- Python 3.11+
- Çalışır durumda **Docker Desktop** (veya Docker Engine)

### Adımlar

1. Repoyu klonlayın ve sanal ortam oluşturun:
   ```bash
   git clone https://github.com/YetCodes/OBSIDIAN.git
   cd OBSIDIAN
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. *(Opsiyonel)* AI destekli raporlama için `.env.example` dosyasını `.env` olarak kopyalayıp `GEMINI_API_KEY` değerini girin (boş bırakılırsa yerleşik Heuristic Engine çalışır):
   ```bash
   copy .env.example .env
   ```

3. Uygulamayı başlatın:
   ```bash
   python app.py
   ```

4. İlk kullanımda arayüzdeki **Build Image** butonuna tıklayın veya terminalden analiz imajını derleyin:
   ```bash
   docker build -t obsidian-scanner:latest .
   ```

5. Analiz edilecek dosyayı seçip **TARA** butonuna tıklayın.

### CLI Kullanımı
Tarama motoru doğrudan komut satırından da test edilebilir:
```bash
python scanner.py <dosya_yolu>
```
