"""
OBSIDIAN — Enterprise Statik Zararlı Yazılım Analiz Platformu
app.py — Ana CustomTkinter arayüzü

Özellikler:
  • Modern dark theme Enterprise UI
  • Drag & Drop + Browse dosya seçimi
  • Asenkron analiz (UI kilitlenmez)
  • Animasyonlu progress bar
  • Risk gauge (renk kodlu, 0-100%)
  • Detaylı tehdit raporu paneli
  • Docker imaj yönetimi
"""

import os
import sys
import json
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path

import customtkinter as ctk
from PIL import Image, ImageDraw
import math

# Proje modülleri
try:
    from scanner import scan_file, is_docker_running, build_image, ScannerError, IMAGE_NAME
    import docker as docker_sdk
    SCANNER_AVAILABLE = True
except ImportError as e:
    SCANNER_AVAILABLE = False
    _scanner_import_error = str(e)

try:
    from agent import analyze
    AGENT_AVAILABLE = True
except ImportError:
    AGENT_AVAILABLE = False

# ─── TEMA VE RENKler ──────────────────────────────────────────────────────────

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

COLORS = {
    "bg_primary":    "#0a0e1a",   # Çok koyu lacivert — arka plan
    "bg_secondary":  "#0f1629",   # Panel arka planı
    "bg_card":       "#141d35",   # Kart arka planı
    "bg_input":      "#1a2440",   # Input arka planı
    "accent":        "#00d4ff",   # Cyan — vurgu rengi
    "accent_dim":    "#0099bb",   # Dim cyan
    "text_primary":  "#e8f4f8",   # Açık mavi-beyaz
    "text_secondary":"#7a9bb8",   # Orta mavi-gri
    "text_dim":      "#3d5a7a",   # Karanlık mavi-gri
    "border":        "#1e3055",   # Çerçeve rengi
    "success":       "#00e676",   # Yeşil
    "warning":       "#ffab40",   # Turuncu
    "danger":        "#f44336",   # Kırmızı
    "critical":      "#b71c1c",   # Koyu kırmızı
    "risk_low":      "#00e676",   # 0-25
    "risk_medium":   "#ffeb3b",   # 25-50
    "risk_high":     "#ff9800",   # 50-75
    "risk_critical": "#f44336",   # 75-100
}

FONT_MONO = ("Consolas", 12)
FONT_TITLE = ("Segoe UI", 22, "bold")
FONT_SUBTITLE = ("Segoe UI", 13)
FONT_LABEL = ("Segoe UI", 11)
FONT_LABEL_BOLD = ("Segoe UI", 11, "bold")
FONT_SMALL = ("Segoe UI", 9)
FONT_MONO_LARGE = ("Consolas", 14, "bold")


# ─── RİSK GÖSTERGE CANVAS ────────────────────────────────────────────────────

class RiskGauge(ctk.CTkCanvas):
    """Yarım daire risk gauge widget'ı"""

    def __init__(self, master, size=200, **kwargs):
        super().__init__(
            master,
            width=size,
            height=size // 2 + 40,
            bg=COLORS["bg_card"],
            highlightthickness=0,
            **kwargs
        )
        self.size = size
        self.cx = size // 2
        self.cy = size // 2
        self.r_outer = size // 2 - 10
        self.r_inner = size // 2 - 35
        self._value = 0
        self._draw(0)

    def _risk_color(self, val: int) -> str:
        if val < 25:    return COLORS["risk_low"]
        elif val < 50:  return COLORS["risk_medium"]
        elif val < 75:  return COLORS["risk_high"]
        else:           return COLORS["risk_critical"]

    def _draw(self, value: int):
        self.delete("all")
        cx, cy = self.cx, self.cy
        r_out = self.r_outer
        r_in = self.r_inner
        size = self.size

        # Arka plan yayı (tam yarım daire)
        self._draw_arc(cx, cy, r_out, r_in, 180, 360, COLORS["border"])

        # Değer yayı
        if value > 0:
            end_angle = 180 + (value / 100) * 180
            color = self._risk_color(value)
            self._draw_arc(cx, cy, r_out, r_in, 180, end_angle, color)

        # İbre
        needle_angle = math.radians(180 + (value / 100) * 180)
        needle_len = r_in - 8
        nx = cx + needle_len * math.cos(needle_angle)
        ny = cy + needle_len * math.sin(needle_angle)
        self.create_line(cx, cy, nx, ny, fill="#ffffff", width=3, capstyle="round")
        self.create_oval(cx-6, cy-6, cx+6, cy+6, fill=COLORS["accent"], outline="")

        # Değer metni
        color = self._risk_color(value)
        self.create_text(
            cx, cy + 18,
            text=f"%{value}",
            font=("Consolas", 20, "bold"),
            fill=color
        )

        # Risk seviyesi
        if value >= 80:    label = "KRİTİK"
        elif value >= 60:  label = "YÜKSEK"
        elif value >= 35:  label = "ORTA"
        elif value >= 15:  label = "DÜŞÜK"
        else:              label = "TEMİZ"

        self.create_text(
            cx, cy + 38,
            text=label,
            font=("Segoe UI", 10, "bold"),
            fill=color
        )

        # Skala etiketleri
        for pct, lbl in [(0, "0"), (25, "25"), (50, "50"), (75, "75"), (100, "100")]:
            angle = math.radians(180 + (pct / 100) * 180)
            tx = cx + (r_out + 12) * math.cos(angle)
            ty = cy + (r_out + 12) * math.sin(angle)
            self.create_text(tx, ty, text=lbl, font=("Segoe UI", 7), fill=COLORS["text_dim"])

    def _draw_arc(self, cx, cy, r_out, r_in, start, end, color, steps=60):
        """Dolgu yay çiz (polygon olarak)"""
        points = []
        angle_range = end - start
        for i in range(steps + 1):
            angle = math.radians(start + (i / steps) * angle_range)
            points.append((cx + r_out * math.cos(angle), cy + r_out * math.sin(angle)))
        for i in range(steps, -1, -1):
            angle = math.radians(start + (i / steps) * angle_range)
            points.append((cx + r_in * math.cos(angle), cy + r_in * math.sin(angle)))
        if len(points) >= 3:
            flat = [coord for p in points for coord in p]
            self.create_polygon(flat, fill=color, outline="")

    def set_value(self, value: int):
        """Gauge değerini animasyonlu güncelle (Tkinter event loop ile thread-safe)"""
        target = max(0, min(100, int(value)))
        
        def _step():
            if self._value < target:
                self._value = min(target, self._value + 2)
                self._draw(self._value)
                if self._value < target:
                    self.after(15, _step)
            elif self._value > target:
                self._value = max(target, self._value - 2)
                self._draw(self._value)
                if self._value > target:
                    self.after(15, _step)
            else:
                self._draw(target)

        self.after(0, _step)


# ─── ANA UYGULAMA ─────────────────────────────────────────────────────────────

class OBSIDIANApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        # Pencere ayarları
        self.title("OBSIDIAN — Enterprise Malware Analysis Platform")
        self.geometry("1100x820")
        self.minsize(900, 700)
        self.configure(fg_color=COLORS["bg_primary"])

        # İkon (varsa)
        self._set_icon()

        # State
        self.selected_file = tk.StringVar(value="")
        self.scan_running = False
        self.last_scan_result = None
        self.last_agent_result = None

        # Drag & Drop state
        self._drag_active = False

        # Arayüzü kur
        self._build_ui()

        # Docker durumunu kontrol et
        self.after(500, self._check_docker_status)

    def _set_icon(self):
        """Pencere ikonunu ayarla (opsiyonel)"""
        try:
            icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.ico")
            if os.path.isfile(icon_path):
                self.iconbitmap(icon_path)
        except Exception:
            pass

    # ─── UI KURULUMU ──────────────────────────────────────────────────────────

    def _build_ui(self):
        """Ana UI yapısını kur"""
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Üst başlık çubuğu
        self._build_header()

        # Ana içerik (sol + sağ panel)
        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 16))
        content.grid_columnconfigure(0, weight=0)
        content.grid_columnconfigure(1, weight=1)
        content.grid_rowconfigure(0, weight=1)

        # Sol panel
        self._build_left_panel(content)

        # Sağ panel
        self._build_right_panel(content)

        # Alt durum çubuğu
        self._build_statusbar()

    def _build_header(self):
        """Üst başlık"""
        header = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_secondary"],
            corner_radius=0,
            border_width=0,
            height=70
        )
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(1, weight=1)
        header.grid_propagate(False)

        # Logo / Başlık
        logo_frame = ctk.CTkFrame(header, fg_color="transparent")
        logo_frame.grid(row=0, column=0, padx=20, pady=10, sticky="w")

        # ■ ikonu
        ctk.CTkLabel(
            logo_frame,
            text="◈",
            font=("Segoe UI", 28, "bold"),
            text_color=COLORS["accent"]
        ).pack(side="left", padx=(0, 8))

        title_frame = ctk.CTkFrame(logo_frame, fg_color="transparent")
        title_frame.pack(side="left")

        ctk.CTkLabel(
            title_frame,
            text="OBSIDIAN",
            font=("Segoe UI", 20, "bold"),
            text_color=COLORS["text_primary"]
        ).pack(anchor="w")

        ctk.CTkLabel(
            title_frame,
            text="Enterprise Malware Analysis Platform",
            font=("Segoe UI", 9),
            text_color=COLORS["text_secondary"]
        ).pack(anchor="w")

        # Sağ taraf: Docker durumu + sürüm
        right_frame = ctk.CTkFrame(header, fg_color="transparent")
        right_frame.grid(row=0, column=2, padx=20, pady=10, sticky="e")

        self.docker_status_label = ctk.CTkLabel(
            right_frame,
            text="● Docker kontrol ediliyor...",
            font=FONT_SMALL,
            text_color=COLORS["text_secondary"]
        )
        self.docker_status_label.pack(anchor="e")

        ctk.CTkLabel(
            right_frame,
            text="v1.0.0 | Windows 11 x64",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"]
        ).pack(anchor="e")

    def _build_left_panel(self, parent):
        """Sol panel: Dosya seçimi + Kontroller + Risk gauge"""
        left = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_secondary"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
            width=340
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left.grid_propagate(False)
        left.grid_columnconfigure(0, weight=1)

        # Başlık
        self._section_label(left, "TARGET FILE", row=0)

        # Drag & Drop alanı
        self._build_drop_zone(left, row=1)

        # Dosya bilgisi
        self._build_file_info(left, row=2)

        # Kontrol butonları
        self._section_label(left, "CONTROLS", row=3)
        self._build_controls(left, row=4)

        # Risk gauge
        self._section_label(left, "RISK ASSESSMENT", row=5)
        self._build_gauge(left, row=6)

        # Docker yönetimi
        self._section_label(left, "DOCKER ENGINE", row=7)
        self._build_docker_controls(left, row=8)

    def _build_right_panel(self, parent):
        """Sağ panel: Progress + Log + Rapor"""
        right = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_secondary"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"]
        )
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_rowconfigure(2, weight=1)
        right.grid_columnconfigure(0, weight=1)

        # Üst sekmeler
        self.tab_view = ctk.CTkTabview(
            right,
            fg_color=COLORS["bg_card"],
            segmented_button_fg_color=COLORS["bg_secondary"],
            segmented_button_selected_color=COLORS["accent_dim"],
            segmented_button_selected_hover_color=COLORS["accent"],
            segmented_button_unselected_color=COLORS["bg_secondary"],
            segmented_button_unselected_hover_color=COLORS["bg_card"],
            text_color=COLORS["text_primary"],
            corner_radius=8
        )
        self.tab_view.grid(row=0, column=0, sticky="nsew", padx=12, pady=12)
        self.tab_view.grid_rowconfigure(0, weight=1)
        self.tab_view.grid_columnconfigure(0, weight=1)

        # Sekmeler
        self.tab_view.add("📊 Analiz Raporu")
        self.tab_view.add("🔍 Ham Veriler")
        self.tab_view.add("⚙️  Sistem Logu")

        # Rapor sekmesi
        self._build_report_tab(self.tab_view.tab("📊 Analiz Raporu"))

        # Ham veri sekmesi
        self._build_raw_tab(self.tab_view.tab("🔍 Ham Veriler"))

        # Log sekmesi
        self._build_log_tab(self.tab_view.tab("⚙️  Sistem Logu"))

        # Progress bar (tab altında)
        self._build_progress(right)

    def _build_drop_zone(self, parent, row):
        """Drag & Drop dosya seçim alanı"""
        self.drop_frame = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_input"],
            corner_radius=8,
            border_width=2,
            border_color=COLORS["border"],
            height=110
        )
        self.drop_frame.grid(row=row, column=0, sticky="ew", padx=12, pady=(4, 0))
        self.drop_frame.grid_propagate(False)
        self.drop_frame.grid_columnconfigure(0, weight=1)

        inner = ctk.CTkFrame(self.drop_frame, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(
            inner,
            text="⬆",
            font=("Segoe UI", 28),
            text_color=COLORS["accent"]
        ).pack()

        ctk.CTkLabel(
            inner,
            text="Dosya seçmek için tıklayın",
            font=FONT_LABEL,
            text_color=COLORS["text_secondary"]
        ).pack()

        ctk.CTkLabel(
            inner,
            text="EXE, DLL, SYS, BAT, PS1...",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"]
        ).pack()

        # Tıklama ile dosya seçimi
        self.drop_frame.bind("<Button-1>", lambda e: self._browse_file())
        for child in self.drop_frame.winfo_children():
            child.bind("<Button-1>", lambda e: self._browse_file())
            for cc in child.winfo_children():
                cc.bind("<Button-1>", lambda e: self._browse_file())

        # Hover efekti
        self.drop_frame.bind("<Enter>", self._drop_hover_on)
        self.drop_frame.bind("<Leave>", self._drop_hover_off)

    def _drop_hover_on(self, e):
        self.drop_frame.configure(border_color=COLORS["accent"])

    def _drop_hover_off(self, e):
        self.drop_frame.configure(border_color=COLORS["border"])

    def _build_file_info(self, parent, row):
        """Seçili dosya bilgisi"""
        self.file_info_frame = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card"],
            corner_radius=6,
            height=60
        )
        self.file_info_frame.grid(row=row, column=0, sticky="ew", padx=12, pady=(6, 0))
        self.file_info_frame.grid_propagate(False)
        self.file_info_frame.grid_columnconfigure(0, weight=1)

        self.file_name_label = ctk.CTkLabel(
            self.file_info_frame,
            text="Dosya seçilmedi",
            font=FONT_LABEL_BOLD,
            text_color=COLORS["text_dim"],
            wraplength=280
        )
        self.file_name_label.grid(row=0, column=0, padx=10, pady=(8, 2), sticky="w")

        self.file_meta_label = ctk.CTkLabel(
            self.file_info_frame,
            text="",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"]
        )
        self.file_meta_label.grid(row=1, column=0, padx=10, pady=(0, 8), sticky="w")

    def _build_controls(self, parent, row):
        """Analiz kontrol butonları"""
        ctrl = ctk.CTkFrame(parent, fg_color="transparent")
        ctrl.grid(row=row, column=0, sticky="ew", padx=12, pady=4)
        ctrl.grid_columnconfigure(0, weight=1)
        ctrl.grid_columnconfigure(1, weight=1)

        self.scan_btn = ctk.CTkButton(
            ctrl,
            text="▶  TARA",
            font=("Segoe UI", 13, "bold"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_dim"],
            text_color="#000000",
            height=40,
            corner_radius=6,
            command=self._start_scan
        )
        self.scan_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4))

        self.clear_btn = ctk.CTkButton(
            ctrl,
            text="✕  Temizle",
            font=FONT_LABEL,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["border"],
            text_color=COLORS["text_secondary"],
            height=40,
            corner_radius=6,
            command=self._clear_results
        )
        self.clear_btn.grid(row=0, column=1, sticky="ew", padx=(4, 0))

    def _build_gauge(self, parent, row):
        """Risk gauge"""
        gauge_frame = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card"],
            corner_radius=8
        )
        gauge_frame.grid(row=row, column=0, sticky="ew", padx=12, pady=4)
        gauge_frame.grid_columnconfigure(0, weight=1)

        self.gauge = RiskGauge(gauge_frame, size=280)
        self.gauge.pack(pady=10)

    def _build_docker_controls(self, parent, row):
        """Docker engine yönetimi"""
        docker_frame = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card"],
            corner_radius=8
        )
        docker_frame.grid(row=row, column=0, sticky="ew", padx=12, pady=(4, 12))
        docker_frame.grid_columnconfigure(0, weight=1)
        docker_frame.grid_columnconfigure(1, weight=1)

        self.build_btn = ctk.CTkButton(
            docker_frame,
            text="🔨 Build Image",
            font=FONT_LABEL,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["border"],
            text_color=COLORS["text_secondary"],
            height=34,
            corner_radius=6,
            command=self._build_docker_image
        )
        self.build_btn.grid(row=0, column=0, sticky="ew", padx=(8, 4), pady=8)

        self.image_status_label = ctk.CTkLabel(
            docker_frame,
            text="● Kontrol ediliyor",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"]
        )
        self.image_status_label.grid(row=0, column=1, padx=(4, 8), pady=8, sticky="w")

    def _build_report_tab(self, parent):
        """Analiz raporu sekmesi"""
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        self.report_text = ctk.CTkTextbox(
            parent,
            fg_color=COLORS["bg_primary"],
            text_color=COLORS["text_primary"],
            font=FONT_MONO,
            wrap="word",
            corner_radius=6,
            border_width=0
        )
        self.report_text.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        self.report_text.configure(state="disabled")
        self._write_welcome()

    def _build_raw_tab(self, parent):
        """Ham JSON veri sekmesi"""
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        self.raw_text = ctk.CTkTextbox(
            parent,
            fg_color=COLORS["bg_primary"],
            text_color=COLORS["text_secondary"],
            font=("Consolas", 10),
            wrap="none",
            corner_radius=6
        )
        self.raw_text.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        self.raw_text.configure(state="disabled")

    def _build_log_tab(self, parent):
        """Sistem log sekmesi"""
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        self.log_text = ctk.CTkTextbox(
            parent,
            fg_color=COLORS["bg_primary"],
            text_color=COLORS["text_dim"],
            font=("Consolas", 10),
            wrap="word",
            corner_radius=6
        )
        self.log_text.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        self.log_text.configure(state="disabled")

    def _build_progress(self, parent):
        """Progress bar alanı"""
        prog_frame = ctk.CTkFrame(parent, fg_color="transparent")
        prog_frame.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 8))
        prog_frame.grid_columnconfigure(0, weight=1)

        self.progress_label = ctk.CTkLabel(
            prog_frame,
            text="Hazır",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"],
            anchor="w"
        )
        self.progress_label.grid(row=0, column=0, sticky="w", pady=(0, 2))

        self.progress_bar = ctk.CTkProgressBar(
            prog_frame,
            mode="indeterminate",
            fg_color=COLORS["bg_input"],
            progress_color=COLORS["accent"],
            height=6,
            corner_radius=3
        )
        self.progress_bar.grid(row=1, column=0, sticky="ew")
        self.progress_bar.set(0)

    def _build_statusbar(self):
        """Alt durum çubuğu"""
        self.statusbar = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_secondary"],
            corner_radius=0,
            height=28,
            border_width=0
        )
        self.statusbar.grid(row=2, column=0, sticky="ew")
        self.statusbar.grid_propagate(False)
        self.statusbar.grid_columnconfigure(1, weight=1)

        self.status_label = ctk.CTkLabel(
            self.statusbar,
            text="  ● Sistem Hazır  |  Docker bekleniyor",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"],
            anchor="w"
        )
        self.status_label.grid(row=0, column=0, sticky="w", padx=10)

        ctk.CTkLabel(
            self.statusbar,
            text="OBSIDIAN v1.0 | © 2025 | Static Analysis Platform  ",
            font=FONT_SMALL,
            text_color=COLORS["text_dim"],
            anchor="e"
        ).grid(row=0, column=2, sticky="e", padx=10)

    def _section_label(self, parent, text: str, row: int):
        """Bölüm başlığı"""
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid(row=row, column=0, sticky="ew", padx=12, pady=(10, 2))
        frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            frame,
            text=text,
            font=("Segoe UI", 9, "bold"),
            text_color=COLORS["accent"]
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkFrame(
            frame,
            fg_color=COLORS["border"],
            height=1
        ).grid(row=0, column=1, sticky="ew", padx=(8, 0))

    # ─── WELCOME EKRANI ───────────────────────────────────────────────────────

    def _write_welcome(self):
        banner = """
╔══════════════════════════════════════════════════════════════╗
║          ◈  OBSIDIAN — Enterprise Malware Analysis           ║
║              Static Analysis Platform v1.0                   ║
╚══════════════════════════════════════════════════════════════╝

  Nasıl Kullanılır:
  
  1.  "Dosya seçmek için tıklayın" alanına tıklayın
      veya sol taraftaki drop zone'u kullanın
  
  2.  İlk kullanımda "🔨 Build Image" butonuna tıklayın
      (YARA kuralları indirilir, ~5-15 dk sürebilir)
  
  3.  "▶ TARA" butonuna tıklayın
  
  4.  Analiz tamamlandığında:
      • Risk skoru gauge'da gösterilir
      • Detaylı rapor bu alanda açılır
      • Ham JSON veriler "Ham Veriler" sekmesinde
  
  ─────────────────────────────────────────────────────────────
  
  ⚡ Analiz Kapsamı:
  
  • 3 Büyük YARA kural seti (Yara-Rules, signature-base,
    Open-Source-YARA-rules) — binlerce kural
  • PE başlık analizi (mimari, subsystem, derleme tarihi)
  • 30+ şüpheli Windows API tespiti
  • Shannon entropy hesaplama (packing/şifreleme tespiti)
  • Section-bazında entropy analizi  
  • PE overlay tespiti
  • Otonom Siber Güvenlik Ajanı değerlendirmesi

  ─────────────────────────────────────────────────────────────
  
  ⚠  Güvenlik Notu:
  
  Tüm analizler ağ erişimi kapalı izole Docker container
  içinde çalışır. Şüpheli dosya ana sisteme risk oluşturmaz.
  
"""
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", banner)
        self.report_text.configure(state="disabled")

    # ─── DOSYA SEÇİMİ ─────────────────────────────────────────────────────────

    def _browse_file(self):
        """Dosya seç"""
        if self.scan_running:
            return

        filetypes = [
            ("Çalıştırılabilir Dosyalar", "*.exe *.dll *.sys *.drv *.ocx"),
            ("Betik Dosyaları", "*.bat *.cmd *.ps1 *.vbs *.js *.hta"),
            ("Belge Dosyaları", "*.doc *.docx *.pdf *.xls *.xlsx"),
            ("Tüm Dosyalar", "*.*")
        ]
        path = filedialog.askopenfilename(
            title="Analiz Edilecek Dosyayı Seçin",
            filetypes=filetypes
        )
        if path:
            self._set_selected_file(path)

    def _set_selected_file(self, path: str):
        """Seçili dosyayı ayarla"""
        self.selected_file.set(path)

        fname = os.path.basename(path)
        fsize = os.path.getsize(path)

        # Boyut formatla
        if fsize > 1024 * 1024:
            size_str = f"{fsize / (1024*1024):.2f} MB"
        elif fsize > 1024:
            size_str = f"{fsize / 1024:.1f} KB"
        else:
            size_str = f"{fsize} byte"

        ext = os.path.splitext(fname)[1].upper() or "Bilinmiyor"

        self.file_name_label.configure(
            text=fname,
            text_color=COLORS["text_primary"]
        )
        self.file_meta_label.configure(
            text=f"{size_str}  |  {ext}  |  {path[:45]}...",
            text_color=COLORS["text_secondary"]
        )

        # Drop zone görünümü güncelle
        self.drop_frame.configure(border_color=COLORS["accent"])
        self._log(f"Dosya seçildi: {path}")
        self._set_status(f"Dosya hazır: {fname}")

    # ─── ANALİZ ───────────────────────────────────────────────────────────────

    def _start_scan(self):
        """Taramayı başlat"""
        if self.scan_running:
            return

        filepath = self.selected_file.get()
        if not filepath:
            messagebox.showwarning(
                "Dosya Seçilmedi",
                "Lütfen analiz edilecek bir dosya seçin."
            )
            return

        if not SCANNER_AVAILABLE:
            messagebox.showerror(
                "Scanner Modülü Hatası",
                f"Scanner modülü yüklenemedi:\n{_scanner_import_error if not SCANNER_AVAILABLE else ''}\n\n"
                "Python docker kütüphanesinin kurulu olduğundan emin olun:\npip install docker"
            )
            return

        if not is_docker_running():
            messagebox.showerror(
                "Docker Çalışmıyor",
                "Docker Desktop çalışmıyor!\n\n"
                "Docker Desktop'u başlatın ve tekrar deneyin."
            )
            return

        # UI'yi kilitle
        self.scan_running = True
        self.scan_btn.configure(state="disabled", text="⏳ Taranıyor...")
        self.build_btn.configure(state="disabled")
        self.progress_bar.configure(mode="indeterminate")
        self.progress_bar.start()

        # Raporu temizle
        self._set_report("🔄 Analiz başlatılıyor...\n")
        self.gauge.set_value(0)

        # Arka plan thread
        def run():
            try:
                # Tarama
                self._progress("📁 Dosya hazırlanıyor...")
                scan_result = scan_file(
                    filepath,
                    progress_callback=self._progress
                )
                self.last_scan_result = scan_result

                # Ajan analizi
                self._progress("🤖 Ajan değerlendirme yapıyor...")
                if AGENT_AVAILABLE:
                    agent_result = analyze(scan_result)
                else:
                    agent_result = {
                        "risk_yuzdesi": 0,
                        "rapor": "Agent modülü yüklenemedi.",
                        "engine": "unavailable"
                    }
                self.last_agent_result = agent_result

                # UI güncelle
                self.after(0, lambda: self._show_results(scan_result, agent_result))

            except ScannerError as e:
                # Python 3: 'e' is deleted after except block — capture value now
                err_msg = str(e) if e is not None else "Bilinmeyen tarayıcı hatası"
                self.after(0, lambda m=err_msg: self._scan_error(m))
            except Exception as e:
                import traceback as tb
                # Python 3: 'e' is deleted after except block — capture value now
                err_msg = f"{type(e).__name__}: {e}\n\n{tb.format_exc()}"
                self.after(0, lambda m=err_msg: self._scan_error(m))

        threading.Thread(target=run, daemon=True).start()

    def _show_results(self, scan_result: dict, agent_result: dict):
        """Sonuçları göster"""
        # Progress durdur
        self.progress_bar.stop()
        self.progress_bar.set(1.0)
        self.progress_bar.configure(mode="determinate")

        # UI kilidini aç
        self.scan_running = False
        self.scan_btn.configure(state="normal", text="▶  TARA")
        self.build_btn.configure(state="normal")

        risk = agent_result.get("risk_yuzdesi", 0)
        rapor = agent_result.get("rapor", "Rapor oluşturulamadı.")
        engine = agent_result.get("engine", "unknown")

        # Gauge güncelle
        self.gauge.set_value(risk)

        # Risk rengi
        if risk >= 75:   color = COLORS["danger"]
        elif risk >= 50: color = COLORS["warning"]
        elif risk >= 25: color = COLORS["risk_medium"]
        else:            color = COLORS["success"]

        # Rapor oluştur
        fname = os.path.basename(self.selected_file.get())
        yara_count = scan_result.get("yara_match_count", 0)
        entropy = scan_result.get("overall_entropy", 0.0)
        engine_label = {"gemini": "🤖 Gemini AI", "heuristic": "⚙️  Heuristic Engine", "error": "❌ Hata"}.get(engine, engine)

        header = f"""
╔══════════════════════════════════════════════════════════════╗
║                    ANALİZ TAMAMLANDI                         ║
╚══════════════════════════════════════════════════════════════╝

  📁 Dosya     : {fname}
  ⚡ Entropi   : {entropy}/8.0
  🔍 YARA      : {yara_count} eşleşme
  🤖 Ajan      : {engine_label}
  ⏰ Tarih     : {time.strftime('%Y-%m-%d %H:%M:%S')}

──────────────────────────────────────────────────────────────
                        AJAN RAPORU
──────────────────────────────────────────────────────────────

{rapor}

──────────────────────────────────────────────────────────────
"""
        self._set_report(header)

        # Ham JSON
        self.raw_text.configure(state="normal")
        self.raw_text.delete("1.0", "end")
        combined = {
            "agent_result": agent_result,
            "scan_result": scan_result
        }
        self.raw_text.insert("1.0", json.dumps(combined, ensure_ascii=False, indent=2))
        self.raw_text.configure(state="disabled")

        # Tab'ı rapor'a çevir
        self.tab_view.set("📊 Analiz Raporu")

        self._set_status(f"✅ Analiz tamamlandı | Risk: %{risk} | YARA: {yara_count} eşleşme")
        self._log(f"Analiz tamamlandı — Risk: %{risk}, Engine: {engine}")

    def _scan_error(self, error_msg: str):
        """Hata durumunu göster"""
        self.progress_bar.stop()
        self.progress_bar.set(0)
        self.scan_running = False
        self.scan_btn.configure(state="normal", text="▶  TARA")
        self.build_btn.configure(state="normal")

        self._set_report(f"❌ TARAMA HATASI\n\n{error_msg}\n\nLütfen log sekmesini kontrol edin.")
        self._log(f"HATA: {error_msg}")
        self._set_status(f"❌ Hata: {error_msg[:80]}")

    # ─── DOCKER YÖNETİMİ ──────────────────────────────────────────────────────

    def _build_docker_image(self):
        """Docker imajını derle"""
        if self.scan_running:
            return

        if not is_docker_running():
            messagebox.showerror("Docker Hatası", "Docker Desktop çalışmıyor!")
            return

        if not messagebox.askyesno(
            "Docker İmajı Derleme",
            "YARA kural setleri GitHub'dan indirilecek.\n"
            "Bu işlem internet bağlantısı gerektirir ve\n"
            "5-15 dakika sürebilir.\n\nDevam etmek istiyor musunuz?"
        ):
            return

        self.scan_running = True
        self.build_btn.configure(state="disabled", text="🔨 Derleniyor...")
        self.scan_btn.configure(state="disabled")
        self.progress_bar.configure(mode="indeterminate")
        self.progress_bar.start()

        def run():
            try:
                build_image(progress_callback=self._progress)
                self.after(0, self._build_success)
            except ScannerError as e:
                err_msg = str(e) if e is not None else "Build hatası"
                self.after(0, lambda m=err_msg: self._build_error(m))
            except Exception as e:
                err_msg = f"{type(e).__name__}: {e}"
                self.after(0, lambda m=err_msg: self._build_error(m))

        threading.Thread(target=run, daemon=True).start()

    def _build_success(self):
        self.progress_bar.stop()
        self.progress_bar.set(1.0)
        self.progress_bar.configure(mode="determinate")
        self.scan_running = False
        self.build_btn.configure(state="normal", text="🔨 Build Image")
        self.scan_btn.configure(state="normal")
        self.image_status_label.configure(text="● Hazır", text_color=COLORS["success"])
        self._set_status("✅ Docker imajı başarıyla derlendi")
        messagebox.showinfo("Başarılı", "Docker imajı hazır!\nArtık dosya tarayabilirsiniz.")

    def _build_error(self, msg: str):
        self.progress_bar.stop()
        self.progress_bar.set(0)
        self.scan_running = False
        self.build_btn.configure(state="normal", text="🔨 Build Image")
        self.scan_btn.configure(state="normal")
        self._set_status(f"❌ Build hatası")
        messagebox.showerror("Build Hatası", f"Docker imajı derlenemedi:\n\n{msg}")

    # ─── DOCKER DURUM KONTROLÜ ────────────────────────────────────────────────

    def _check_docker_status(self):
        """Docker ve imaj durumunu kontrol et"""
        def check():
            running = is_docker_running()
            if running:
                try:
                    import docker as _docker
                    client = _docker.from_env()
                    try:
                        client.images.get(IMAGE_NAME)
                        img_status = ("● Hazır", COLORS["success"])
                    except Exception:
                        img_status = ("● İmaj gerekli", COLORS["warning"])
                    docker_text = ("● Docker Çalışıyor", COLORS["success"])
                except Exception:
                    img_status = ("● Kontrol edilemedi", COLORS["text_dim"])
                    docker_text = ("● Docker Çalışıyor", COLORS["success"])
            else:
                docker_text = ("● Docker Çalışmıyor", COLORS["danger"])
                img_status = ("● Bekleniyor", COLORS["text_dim"])

            self.after(0, lambda: self.docker_status_label.configure(
                text=docker_text[0], text_color=docker_text[1]
            ))
            self.after(0, lambda: self.image_status_label.configure(
                text=img_status[0], text_color=img_status[1]
            ))
            self.after(0, lambda: self._set_status(
                f"{'✅ Docker aktif' if running else '❌ Docker kapalı'} | OBSIDIAN hazır"
            ))

        threading.Thread(target=check, daemon=True).start()

    # ─── YARDIMCI ─────────────────────────────────────────────────────────────

    def _progress(self, message: str):
        """Progress bar mesajı güncelle (thread-safe)"""
        msg_copy = str(message)
        self.after(0, lambda m=msg_copy: self.progress_label.configure(text=m))
        self._log(msg_copy)

    def _set_report(self, text: str):
        """Rapor alanını güncelle (thread-safe)"""
        content = str(text)
        def _update():
            try:
                self.report_text.configure(state="normal")
                self.report_text.delete("1.0", "end")
                self.report_text.insert("1.0", content)
                self.report_text.configure(state="disabled")
            except Exception:
                pass
        self.after(0, _update)

    def _set_status(self, text: str):
        """Durum çubuğunu güncelle (thread-safe)"""
        msg = str(text)
        def _update():
            try:
                self.status_label.configure(text=f"  {msg}")
            except Exception:
                pass
        self.after(0, _update)

    def _log(self, message: str):
        """Sistem loguna yaz (thread-safe)"""
        timestamp = time.strftime("%H:%M:%S")
        entry = f"[{timestamp}] {message}\n"
        def _append():
            try:
                self.log_text.configure(state="normal")
                self.log_text.insert("end", entry)
                self.log_text.see("end")
                self.log_text.configure(state="disabled")
            except Exception:
                pass
        self.after(0, _append)

    def _clear_results(self):
        """Sonuçları temizle"""
        self.gauge.set_value(0)
        self.selected_file.set("")
        self.file_name_label.configure(text="Dosya seçilmedi", text_color=COLORS["text_dim"])
        self.file_meta_label.configure(text="")
        self.drop_frame.configure(border_color=COLORS["border"])
        self.progress_bar.set(0)
        self.progress_label.configure(text="Hazır")
        self.raw_text.configure(state="normal")
        self.raw_text.delete("1.0", "end")
        self.raw_text.configure(state="disabled")
        self._write_welcome()
        self._set_status("● Temizlendi | Hazır")
        self._log("Sonuçlar temizlendi")


# ─── GİRİŞ NOKTASI ────────────────────────────────────────────────────────────

def main():
    app = OBSIDIANApp()
    app.mainloop()


if __name__ == "__main__":
    main()
