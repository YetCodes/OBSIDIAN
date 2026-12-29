"""
OBSIDIAN — scanner.py
Docker tarama motoru: izole container başlatır,
şüpheli dosyayı volume mount ile içeri alır,
analiz scriptini çalıştırır, JSON sonuç döndürür.
"""

import sys
import os
import json
import time
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Callable, Optional

# Docker SDK — pip install docker
try:
    import docker
    DOCKER_AVAILABLE = True
except ImportError:
    DOCKER_AVAILABLE = False


# ─── SABITLER ─────────────────────────────────────────────────────────────────

IMAGE_NAME = "obsidian-scanner:latest"
DOCKERFILE_DIR = os.path.dirname(os.path.abspath(__file__))
CONTAINER_SCAN_DIR = "/scan"
SCAN_TIMEOUT = 300  # 5 dakika

# ─── HATA SINIFI ──────────────────────────────────────────────────────────────

class ScannerError(Exception):
    pass


# ─── DOCKER DURUMU ────────────────────────────────────────────────────────────

def is_docker_running() -> bool:
    """Docker daemon çalışıyor mu kontrol et"""
    if not DOCKER_AVAILABLE:
        return False
    try:
        client = docker.from_env()
        client.ping()
        return True
    except Exception:
        return False


def image_exists(client) -> bool:
    """obsidian-scanner imajı var mı?"""
    try:
        client.images.get(IMAGE_NAME)
        return True
    except docker.errors.ImageNotFound:
        return False
    except Exception:
        return False


# ─── İMAJ DERLEME ─────────────────────────────────────────────────────────────

def build_image(
    progress_callback: Optional[Callable[[str], None]] = None
) -> bool:
    """
    Docker imajını derle.
    progress_callback(message) — UI'a ilerleme mesajı gönder
    Raises ScannerError on failure.
    """
    if not DOCKER_AVAILABLE:
        raise ScannerError("docker kütüphanesi kurulu değil. 'pip install docker' çalıştırın.")

    if progress_callback:
        progress_callback("🔨 Docker imajı derleniyor (YARA kuralları indiriliyor, 5-15 dk sürebilir)...")

    try:
        client = docker.from_env()
    except Exception as e:
        raise ScannerError(f"Docker'a bağlanılamadı: {e!r}")

    # Önce eski test imajını temizle
    try:
        client.images.remove("obsidian-scanner:test", force=True)
    except Exception:
        pass

    build_log_lines = []
    last_error_line = ""

    try:
        _, log_generator = client.images.build(
            path=DOCKERFILE_DIR,
            tag=IMAGE_NAME,
            rm=True,
            forcerm=True,
            timeout=1200,
            buildargs={},
        )

        for chunk in log_generator:
            # Akış mesajları
            if "stream" in chunk:
                line = chunk["stream"].strip()
                if line:
                    build_log_lines.append(line)
                    if progress_callback:
                        progress_callback(f"  {line}")

            # Hata mesajları
            if "error" in chunk:
                last_error_line = chunk["error"].strip()
                if progress_callback:
                    progress_callback(f"❌ Build hatası: {last_error_line}")

            # Durum mesajları
            if "status" in chunk and progress_callback:
                status = chunk.get("status", "")
                progress = chunk.get("progress", "")
                if status:
                    progress_callback(f"  ⬇ {status} {progress}")

        return True

    except docker.errors.BuildError as e:
        # BuildError'dan gerçek nedeni çıkar
        reason = getattr(e, 'msg', None) or str(e) or last_error_line or "Bilinmeyen build hatası"
        # Build log'undan son hata satırını bul
        if reason in (None, "None", ""):
            for line in reversed(build_log_lines[-20:]):
                if "error" in line.lower() or "failed" in line.lower():
                    reason = line
                    break
        raise ScannerError(f"Docker build başarısız: {reason}\n\nSon log:\n" + "\n".join(build_log_lines[-10:]))

    except docker.errors.APIError as e:
        raise ScannerError(f"Docker API hatası: {e.explanation or str(e)}")

    except Exception as e:
        raise ScannerError(f"Build sırasında beklenmeyen hata: {type(e).__name__}: {e}")


# ─── TARAMA ───────────────────────────────────────────────────────────────────

def scan_file(
    filepath: str,
    progress_callback: Optional[Callable[[str], None]] = None,
    build_if_needed: bool = True
) -> dict:
    """
    Ana tarama fonksiyonu.

    Args:
        filepath: Taranacak dosyanın tam yolu
        progress_callback: UI ilerleme mesajları için callback
        build_if_needed: İmaj yoksa otomatik derle

    Returns:
        Analiz sonuçları dict
    """
    if not DOCKER_AVAILABLE:
        raise ScannerError("docker Python kütüphanesi kurulu değil. 'pip install docker' çalıştırın.")

    if not os.path.isfile(filepath):
        raise ScannerError(f"Dosya bulunamadı: {filepath}")

    try:
        client = docker.from_env()
    except Exception as e:
        raise ScannerError(
            f"Docker'a bağlanılamadı: {e!r}\n\n"
            "Docker Desktop'un çalıştığından emin olun."
        )

    # İmaj kontrolü
    if not image_exists(client):
        if build_if_needed:
            build_image(progress_callback)
        else:
            raise ScannerError(
                f"Docker imajı '{IMAGE_NAME}' bulunamadı.\n"
                "'🔨 Build Image' butonuna tıklayarak önce imajı derleyin."
            )

    # Geçici çalışma dizini
    work_dir = tempfile.mkdtemp(prefix="obsidian_scan_")
    try:
        fname = os.path.basename(filepath)

        # Boşluk içeren dosya adlarında sorun yaşamamak için sabit isim kullan
        safe_ext = os.path.splitext(fname)[1] or ""
        safe_name = f"target_file{safe_ext}"
        target_path = os.path.join(work_dir, safe_name)
        shutil.copy2(filepath, target_path)

        if progress_callback:
            progress_callback(f"📦 Container başlatılıyor... Hedef: {fname}")

        # Host üzerindeki analyze.py dosyasını container'a mount et
        analyze_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "analyze.py")
        if not os.path.isfile(analyze_path):
            analyze_path = os.path.join(os.getcwd(), "analyze.py")
        if hasattr(sys, "_MEIPASS"):
            meipass_p = os.path.join(sys._MEIPASS, "analyze.py")
            if os.path.isfile(meipass_p):
                analyze_path = meipass_p

        volumes = {
            work_dir: {
                "bind": CONTAINER_SCAN_DIR,
                "mode": "ro"
            }
        }
        if os.path.isfile(analyze_path):
            volumes[analyze_path] = {
                "bind": "/analyze.py",
                "mode": "ro"
            }

        container_target = f"{CONTAINER_SCAN_DIR}/{safe_name}"

        # Container çalıştır — tam CPU performansı ve 2GB RAM ile
        try:
            container = client.containers.run(
                IMAGE_NAME,
                command=[container_target],
                volumes=volumes,
                network_disabled=True,
                remove=False,
                detach=True,
                mem_limit="2g",
                security_opt=["no-new-privileges"],
            )
        except docker.errors.ImageNotFound:
            raise ScannerError(
                f"Docker imajı '{IMAGE_NAME}' bulunamadı. "
                "'🔨 Build Image' butonuna tıklayın."
            )
        except docker.errors.APIError as e:
            raise ScannerError(f"Container başlatılamadı: {e.explanation or str(e)}")

        if progress_callback:
            progress_callback("🔍 YARA + PE + Entropy analizi çalışıyor...")

        # Tamamlanmasını bekle
        try:
            exit_code_info = container.wait(timeout=SCAN_TIMEOUT)
        except Exception as e:
            try:
                container.kill()
            except Exception:
                pass
            raise ScannerError(f"Container zaman aşımına uğradı veya hata: {e}")

        stdout = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
        stderr = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")

        try:
            container.remove()
        except Exception:
            pass

        exit_code = exit_code_info.get("StatusCode", -1)

        if progress_callback:
            progress_callback("✅ Analiz tamamlandı, sonuçlar işleniyor...")

        # JSON çıktısını parse et
        stdout_stripped = stdout.strip()
        if not stdout_stripped:
            raise ScannerError(
                f"Container çıktı üretmedi (exit code: {exit_code}).\n"
                f"Stderr: {stderr[:500] if stderr else '(boş)'}"
            )

        try:
            result = json.loads(stdout_stripped)
            return result
        except json.JSONDecodeError:
            import re
            json_match = re.search(r'(\{[\s\S]*\})', stdout_stripped)
            if json_match:
                try:
                    return json.loads(json_match.group(1))
                except json.JSONDecodeError:
                    pass
            raise ScannerError(
                f"JSON parse hatası (exit: {exit_code}).\n"
                f"Çıktı: {stdout_stripped[:300]}\n"
                f"Hata: {stderr[:300]}"
            )

    finally:
        try:
            shutil.rmtree(work_dir, ignore_errors=True)
        except Exception:
            pass


# ─── ASENKRON TARAMA ──────────────────────────────────────────────────────────

def scan_file_async(
    filepath: str,
    on_complete: Callable[[dict], None],
    on_progress: Optional[Callable[[str], None]] = None,
    on_error: Optional[Callable[[str], None]] = None
) -> threading.Thread:
    """Asenkron tarama — UI kilitlenmez."""
    def _run():
        try:
            result = scan_file(filepath, progress_callback=on_progress)
            on_complete(result)
        except ScannerError as e:
            if on_error:
                on_error(str(e))
        except Exception as e:
            if on_error:
                on_error(f"Beklenmeyen hata ({type(e).__name__}): {e}")

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t


# ─── TEST ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Kullanım: python scanner.py <dosya_yolu>")
        sys.exit(1)
    print(f"Docker çalışıyor: {is_docker_running()}")
    result = scan_file(sys.argv[1], progress_callback=print)
    print(json.dumps(result, indent=2, ensure_ascii=False))
