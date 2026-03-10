import sys
import os
import secrets
import base64
import json
import re
import psutil
import pyperclip
import shutil
from pathlib import Path

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QTextEdit, QTabWidget, QFileDialog, QProgressBar,
    QListWidget, QGridLayout
)
from PySide6.QtCore import Qt

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type

# =========================================================
# CONSTANTS / FORMAT
# =========================================================
TFX_MAGIC = b"TFX1"           # 4 bytes
SALT_LEN = 16
NONCE_LEN = 12
HDR_FIXED = 4 + 1 + SALT_LEN + NONCE_LEN + 4  # magic + ver + salt + nonce + name_len(u32)
VER = 1

# Argon2id params (tweakable)
ARGON_TIME = 3
ARGON_MEM_KIB = 65536
ARGON_PAR = 4
KEY_LEN = 32

# =========================================================
# SECURE WIPE (best-effort in Python)
# =========================================================
def secure_wipe(data):
    if isinstance(data, bytearray):
        for i in range(len(data)):
            data[i] = 0
        for i in range(len(data)):
            data[i] = secrets.randbelow(256)
        for i in range(len(data)):
            data[i] = 0

# =========================================================
# KDF
# =========================================================
def derive_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        password.encode("utf-8"),
        salt,
        time_cost=ARGON_TIME,
        memory_cost=ARGON_MEM_KIB,
        parallelism=ARGON_PAR,
        hash_len=KEY_LEN,
        type=Type.ID
    )

# =========================================================
# PASSWORD TOOLS
# =========================================================
def generate_password(length: int) -> str:
    raw = secrets.token_bytes(max(16, int(length)))
    pw = base64.urlsafe_b64encode(raw).decode("ascii")
    secure_wipe(bytearray(raw))
    return pw[:max(16, int(length))]

def password_strength(pw: str) -> str:
    score = 0
    if len(pw) >= 12: score += 1
    if re.search(r"[A-Z]", pw): score += 1
    if re.search(r"[a-z]", pw): score += 1
    if re.search(r"[0-9]", pw): score += 1
    if re.search(r"[^A-Za-z0-9]", pw): score += 1
    levels = ["Very Weak", "Weak", "Moderate", "Strong", "Very Strong"]
    return levels[min(score, 4)]

def load_wordlist(path: str):
    words = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w:
                # supports EFF diceware style "11111 word" OR plain word-per-line
                parts = w.split()
                words.append(parts[-1])
    if len(words) < 1000:
        raise RuntimeError("Wordlist looks too small or malformed.")
    return words

def diceware(words, count: int) -> str:
    return "-".join(secrets.choice(words) for _ in range(int(count)))

# =========================================================
# FILE ENCRYPT / DECRYPT (AES-GCM + Argon2id)
# Stores original filename in header so decrypt restores it.
# Format:
#   magic(4) ver(1) salt(16) nonce(12) name_len(u32 LE) name(bytes) ciphertext
# =========================================================
def _u32le(n: int) -> bytes:
    return bytes((n & 0xFF, (n >> 8) & 0xFF, (n >> 16) & 0xFF, (n >> 24) & 0xFF))

def _read_u32le(b: bytes) -> int:
    return b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)

def encrypt_file(in_path: str, password: str, out_path: str | None = None) -> str:
    p = Path(in_path)
    if not p.is_file():
        raise RuntimeError("Input is not a file.")

    if out_path is None:
        out_path = str(p) + ".tfx"

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)

    try:
        aes = AESGCM(key)
        plaintext = p.read_bytes()
        name_bytes = p.name.encode("utf-8", errors="ignore")
        header = TFX_MAGIC + bytes([VER]) + salt + nonce + _u32le(len(name_bytes)) + name_bytes
        ciphertext = aes.encrypt(nonce, plaintext, header)  # bind header as AAD
        Path(out_path).write_bytes(header + ciphertext)
        return out_path
    finally:
        secure_wipe(bytearray(key))

def decrypt_file(enc_path: str, password: str, out_dir: str | None = None) -> str:
    data = Path(enc_path).read_bytes()
    if len(data) < HDR_FIXED:
        raise RuntimeError("File too small.")

    if data[:4] != TFX_MAGIC:
        raise RuntimeError("Not a TFX file (bad magic).")

    ver = data[4]
    if ver != VER:
        raise RuntimeError(f"Unsupported version: {ver}")

    salt = data[5:5+SALT_LEN]
    nonce = data[5+SALT_LEN:5+SALT_LEN+NONCE_LEN]
    name_len_off = 5 + SALT_LEN + NONCE_LEN
    name_len = _read_u32le(data[name_len_off:name_len_off+4])
    name_off = name_len_off + 4
    name_end = name_off + name_len
    if name_end > len(data):
        raise RuntimeError("Corrupt header (name length).")

    name_bytes = data[name_off:name_end]
    try:
        orig_name = name_bytes.decode("utf-8", errors="ignore") or "decrypted.bin"
    except Exception:
        orig_name = "decrypted.bin"

    header = data[:name_end]
    ciphertext = data[name_end:]

    key = derive_key(password, salt)
    try:
        aes = AESGCM(key)
        plaintext = aes.decrypt(nonce, ciphertext, header)  # verifies integrity
        out_dir_path = Path(out_dir) if out_dir else Path(enc_path).parent
        out_dir_path.mkdir(parents=True, exist_ok=True)
        out_path = out_dir_path / orig_name

        # avoid overwriting existing file
        if out_path.exists():
            stem = out_path.stem
            suf = out_path.suffix
            i = 1
            while True:
                cand = out_dir_path / f"{stem}_dec{i}{suf}"
                if not cand.exists():
                    out_path = cand
                    break
                i += 1

        out_path.write_bytes(plaintext)
        return str(out_path)
    finally:
        secure_wipe(bytearray(key))

def auto_encrypt_or_decrypt(path: str, password: str) -> str:
    if path.lower().endswith(".tfx"):
        return decrypt_file(path, password)
    return encrypt_file(path, password)

# =========================================================
# CONTAINER (FOLDER ARCHIVE) CREATE / EXTRACT
# Stores JSON of file entries:
#   {"v":1,"base":"<foldername>","files":[{"rel":"a/b.txt","b64":"..."}]}
# Encrypted with same TFX header scheme, filename stored as "<container_name>.tfxc"
# =========================================================
def create_container(folder: str, password: str, out_file: str) -> str:
    root = Path(folder)
    if not root.is_dir():
        raise RuntimeError("Folder does not exist.")

    payload = {"v": 1, "base": root.name, "files": []}

    for fp in root.rglob("*"):
        if fp.is_file():
            rel = fp.relative_to(root).as_posix()
            b64 = base64.b64encode(fp.read_bytes()).decode("ascii")
            payload["files"].append({"rel": rel, "b64": b64})

    tmp = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    # Encrypt "container blob" as a normal file, but output name is fixed (out_file)
    # We want decrypt to restore a "filename" — so we store orig name as out_file name.
    # We do this by encrypting to a temp name then rewriting header name bytes.
    # Simpler: directly write with out_file name in header.
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    try:
        aes = AESGCM(key)
        name_bytes = Path(out_file).name.encode("utf-8", errors="ignore")
        header = TFX_MAGIC + bytes([VER]) + salt + nonce + _u32le(len(name_bytes)) + name_bytes
        ct = aes.encrypt(nonce, tmp, header)
        Path(out_file).write_bytes(header + ct)
        return out_file
    finally:
        secure_wipe(bytearray(key))

def extract_container(container_file: str, password: str, out_dir: str) -> str:
    # decrypt into memory, parse JSON, write files
    data = Path(container_file).read_bytes()
    if data[:4] != TFX_MAGIC:
        raise RuntimeError("Not a TFX container (bad magic).")

    ver = data[4]
    if ver != VER:
        raise RuntimeError(f"Unsupported version: {ver}")

    salt = data[5:5+SALT_LEN]
    nonce = data[5+SALT_LEN:5+SALT_LEN+NONCE_LEN]
    name_len_off = 5 + SALT_LEN + NONCE_LEN
    name_len = _read_u32le(data[name_len_off:name_len_off+4])
    name_off = name_len_off + 4
    name_end = name_off + name_len
    header = data[:name_end]
    ciphertext = data[name_end:]

    key = derive_key(password, salt)
    try:
        aes = AESGCM(key)
        pt = aes.decrypt(nonce, ciphertext, header)
        payload = json.loads(pt.decode("utf-8", errors="strict"))

        base = payload.get("base", "container")
        files = payload.get("files", [])
        out_root = Path(out_dir) / base
        out_root.mkdir(parents=True, exist_ok=True)

        for entry in files:
            rel = entry.get("rel", "")
            b64 = entry.get("b64", "")
            if not rel:
                continue
            dest = out_root / Path(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(base64.b64decode(b64.encode("ascii")))
        return str(out_root)
    finally:
        secure_wipe(bytearray(key))

# =========================================================
# HARDWARE + GPU (NVML optional)
# =========================================================
def gpu_info_text() -> str:
    try:
        import pynvml
        pynvml.nvmlInit()
        drv = pynvml.nvmlSystemGetDriverVersion().decode(errors="ignore")
        n = pynvml.nvmlDeviceGetCount()
        lines = [f"NVIDIA Driver: {drv}", f"GPU Count: {n}", ""]
        for i in range(n):
            h = pynvml.nvmlDeviceGetHandleByIndex(i)
            name = pynvml.nvmlDeviceGetName(h).decode(errors="ignore")
            mem = pynvml.nvmlDeviceGetMemoryInfo(h)
            try:
                util = pynvml.nvmlDeviceGetUtilizationRates(h)
                util_gpu = util.gpu
                util_mem = util.memory
            except Exception:
                util_gpu = util_mem = "n/a"
            try:
                temp = pynvml.nvmlDeviceGetTemperature(h, pynvml.NVML_TEMPERATURE_GPU)
            except Exception:
                temp = "n/a"
            lines.append(f"[GPU {i}] {name}")
            lines.append(f"  Temp: {temp} C")
            lines.append(f"  Util: GPU {util_gpu}% | MEM {util_mem}%")
            lines.append(f"  VRAM: {mem.used/1024**2:.0f} MiB / {mem.total/1024**2:.0f} MiB")
            lines.append("")
        pynvml.nvmlShutdown()
        return "\n".join(lines).strip()
    except Exception as e:
        return (
            "GPU Monitor\n"
            "NVML not available (or no NVIDIA GPU detected).\n\n"
            f"Details: {e}\n"
        )

def hardware_info_text() -> str:
    cpu = psutil.cpu_percent(interval=0.2)
    mem = psutil.virtual_memory().percent
    try:
        disk = psutil.disk_usage(str(Path.home().anchor)).percent
    except Exception:
        disk = psutil.disk_usage("/").percent if os.name != "nt" else psutil.disk_usage("C:\\").percent
    procs = len(psutil.pids())
    base = (
        f"CPU Usage: {cpu:.1f}%\n"
        f"Memory Usage: {mem:.1f}%\n"
        f"Disk Usage: {disk:.1f}%\n"
        f"Processes: {procs}\n"
    )
    return base + "\n" + gpu_info_text()

# =========================================================
# GUI
# =========================================================
class TFX(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("TFX Security Suite")
        self.resize(980, 640)
        self.setAcceptDrops(True)

        self.setStyleSheet("""
        QWidget { background:#121212; color:#f2f2f2; font-size:14px; }
        QTabWidget::pane { border: 1px solid #2b2b2b; }
        QTabBar::tab { background:#1e1e2f; padding:8px; margin:2px; border-radius:6px; }
        QTabBar::tab:selected { background:#2a1e3f; border: 1px solid #8a2be2; }
        QPushButton { background:#8a2be2; padding:8px; border-radius:8px; }
        QPushButton:hover { background:#9b3cff; }
        QLineEdit { background:#1e1e2f; padding:6px; border-radius:6px; border:1px solid #2b2b2b; }
        QTextEdit { background:#1e1e2f; border-radius:6px; border:1px solid #2b2b2b; }
        QProgressBar { background:#1e1e2f; border:1px solid #2b2b2b; border-radius:6px; }
        QProgressBar::chunk { background:#8a2be2; border-radius:6px; }
        QListWidget { background:#1e1e2f; border-radius:6px; border:1px solid #2b2b2b; }
        """)

        tabs = QTabWidget()
        tabs.addTab(self.password_tab(), "Passwords")
        tabs.addTab(self.diceware_tab(), "Diceware")
        tabs.addTab(self.encrypt_tab(), "Encrypt / Decrypt")
        tabs.addTab(self.container_tab(), "Containers")
        tabs.addTab(self.hardware_tab(), "Hardware")

        self.setCentralWidget(tabs)

    # ---------- Drag & Drop ----------
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        # Drop files -> auto encrypt/decrypt using the password field from Encrypt tab
        urls = event.mimeData().urls()
        files = [u.toLocalFile() for u in urls if u.isLocalFile()]
        pw = self.pass_box.text() if hasattr(self, "pass_box") else ""
        if not pw:
            self.enc_log.append("[!] Drop detected but no password set in Encrypt tab.")
            return
        for f in files:
            if os.path.isdir(f):
                self.enc_log.append(f"[skip dir] {f} (use Containers tab)")
                continue
            try:
                out = auto_encrypt_or_decrypt(f, pw)
                self.enc_log.append(f"[OK] {f} -> {out}")
            except Exception as e:
                self.enc_log.append(f"[FAIL] {f}: {e}")

    # =====================================================
    # Passwords tab
    # =====================================================
    def password_tab(self):
        w = QWidget()
        layout = QVBoxLayout()

        row = QHBoxLayout()
        self.len_box = QLineEdit("32")
        btn_gen = QPushButton("Generate")
        btn_copy = QPushButton("Copy")
        row.addWidget(QLabel("Length:"))
        row.addWidget(self.len_box, 1)
        row.addWidget(btn_gen)
        row.addWidget(btn_copy)

        self.pass_result = QLineEdit()
        self.pass_strength = QLabel("Strength: ")

        btn_gen.clicked.connect(self.make_password)
        btn_copy.clicked.connect(lambda: pyperclip.copy(self.pass_result.text()))

        layout.addLayout(row)
        layout.addWidget(QLabel("Password:"))
        layout.addWidget(self.pass_result)
        layout.addWidget(self.pass_strength)
        layout.addStretch(1)

        w.setLayout(layout)
        return w

    def make_password(self):
        try:
            length = int(self.len_box.text())
        except Exception:
            length = 32
        pw = generate_password(length)
        self.pass_result.setText(pw)
        self.pass_strength.setText("Strength: " + password_strength(pw))

    # =====================================================
    # Diceware tab
    # =====================================================
    def diceware_tab(self):
        w = QWidget()
        layout = QVBoxLayout()

        row1 = QHBoxLayout()
        self.wordlist = QLineEdit("diceware.txt")
        btn_browse = QPushButton("Browse")
        btn_browse.clicked.connect(self.pick_wordlist)
        row1.addWidget(QLabel("Wordlist:"))
        row1.addWidget(self.wordlist, 1)
        row1.addWidget(btn_browse)

        row2 = QHBoxLayout()
        self.dw_count = QLineEdit("6")
        btn_dw = QPushButton("Generate")
        btn_copy = QPushButton("Copy")
        row2.addWidget(QLabel("Words:"))
        row2.addWidget(self.dw_count, 1)
        row2.addWidget(btn_dw)
        row2.addWidget(btn_copy)

        self.dw_result = QLineEdit()

        btn_dw.clicked.connect(self.make_diceware)
        btn_copy.clicked.connect(lambda: pyperclip.copy(self.dw_result.text()))

        layout.addLayout(row1)
        layout.addLayout(row2)
        layout.addWidget(QLabel("Diceware:"))
        layout.addWidget(self.dw_result)
        layout.addStretch(1)

        w.setLayout(layout)
        return w

    def pick_wordlist(self):
        file, _ = QFileDialog.getOpenFileName(self, "Select Wordlist", "", "Text Files (*.txt);;All Files (*)")
        if file:
            self.wordlist.setText(file)

    def make_diceware(self):
        try:
            words = load_wordlist(self.wordlist.text())
            count = int(self.dw_count.text())
            self.dw_result.setText(diceware(words, count))
        except Exception as e:
            self.dw_result.setText("")
            QMessageBox.warning(self, "Diceware Error", str(e))

    # =====================================================
    # Encrypt / Decrypt tab
    # =====================================================
    def encrypt_tab(self):
        w = QWidget()
        layout = QVBoxLayout()

        row1 = QHBoxLayout()
        self.file_box = QLineEdit()
        btn_browse = QPushButton("Browse")
        btn_browse.clicked.connect(self.pick_file)
        row1.addWidget(QLabel("File:"))
        row1.addWidget(self.file_box, 1)
        row1.addWidget(btn_browse)

        row2 = QHBoxLayout()
        self.pass_box = QLineEdit()
        self.pass_box.setEchoMode(QLineEdit.Password)
        row2.addWidget(QLabel("Password:"))
        row2.addWidget(self.pass_box, 1)

        row3 = QHBoxLayout()
        btn_enc = QPushButton("Encrypt")
        btn_dec = QPushButton("Decrypt")
        btn_auto = QPushButton("Auto (based on .tfx)")
        row3.addWidget(btn_enc)
        row3.addWidget(btn_dec)
        row3.addWidget(btn_auto)

        self.enc_log = QTextEdit()
        self.enc_log.setReadOnly(True)

        btn_enc.clicked.connect(self.gui_encrypt)
        btn_dec.clicked.connect(self.gui_decrypt)
        btn_auto.clicked.connect(self.gui_auto)

        hint = QLabel("Tip: drag & drop files anywhere on the window to auto encrypt/decrypt (uses this password).")

        layout.addLayout(row1)
        layout.addLayout(row2)
        layout.addLayout(row3)
        layout.addWidget(hint)
        layout.addWidget(self.enc_log, 1)

        w.setLayout(layout)
        return w

    def pick_file(self):
        file, _ = QFileDialog.getOpenFileName(self, "Select File", "", "All Files (*)")
        if file:
            self.file_box.setText(file)

    def gui_encrypt(self):
        f = self.file_box.text().strip()
        pw = self.pass_box.text()
        if not f or not pw:
            self.enc_log.append("[!] Choose a file and set a password.")
            return
        try:
            out = encrypt_file(f, pw)
            self.enc_log.append(f"[OK] Encrypted -> {out}")
        except Exception as e:
            self.enc_log.append(f"[FAIL] {e}")

    def gui_decrypt(self):
        f = self.file_box.text().strip()
        pw = self.pass_box.text()
        if not f or not pw:
            self.enc_log.append("[!] Choose a .tfx file and set a password.")
            return
        try:
            out = decrypt_file(f, pw)
            self.enc_log.append(f"[OK] Decrypted -> {out}")
        except Exception as e:
            self.enc_log.append(f"[FAIL] Decryption failed: {e}")

    def gui_auto(self):
        f = self.file_box.text().strip()
        pw = self.pass_box.text()
        if not f or not pw:
            self.enc_log.append("[!] Choose a file and set a password.")
            return
        try:
            out = auto_encrypt_or_decrypt(f, pw)
            self.enc_log.append(f"[OK] Output -> {out}")
        except Exception as e:
            self.enc_log.append(f"[FAIL] {e}")

    # =====================================================
    # Containers tab
    # =====================================================
    def container_tab(self):
        w = QWidget()
        layout = QVBoxLayout()

        # Create container
        box_create = QVBoxLayout()
        row1 = QHBoxLayout()
        self.folder_box = QLineEdit()
        btn_folder = QPushButton("Browse Folder")
        btn_folder.clicked.connect(self.pick_folder)
        row1.addWidget(QLabel("Folder:"))
        row1.addWidget(self.folder_box, 1)
        row1.addWidget(btn_folder)

        row2 = QHBoxLayout()
        self.container_out = QLineEdit("container.tfxc")
        row2.addWidget(QLabel("Output:"))
        row2.addWidget(self.container_out, 1)

        row3 = QHBoxLayout()
        self.container_pass = QLineEdit()
        self.container_pass.setEchoMode(QLineEdit.Password)
        row3.addWidget(QLabel("Password:"))
        row3.addWidget(self.container_pass, 1)

        self.progress = QProgressBar()
        self.progress.setValue(0)

        row4 = QHBoxLayout()
        btn_create = QPushButton("Create Container")
        btn_extract = QPushButton("Extract Container")
        btn_create.clicked.connect(self.gui_container_create)
        btn_extract.clicked.connect(self.gui_container_extract)
        row4.addWidget(btn_create)
        row4.addWidget(btn_extract)

        self.container_log = QTextEdit()
        self.container_log.setReadOnly(True)

        box_create.addLayout(row1)
        box_create.addLayout(row2)
        box_create.addLayout(row3)
        box_create.addWidget(self.progress)
        box_create.addLayout(row4)

        layout.addLayout(box_create)
        layout.addWidget(self.container_log, 1)
        w.setLayout(layout)
        return w

    def pick_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder")
        if folder:
            self.folder_box.setText(folder)

    def gui_container_create(self):
        folder = self.folder_box.text().strip()
        out = self.container_out.text().strip()
        pw = self.container_pass.text()
        if not folder or not out or not pw:
            self.container_log.append("[!] Choose folder, output file, and password.")
            return
        try:
            # progress (rough): count files first
            files = [p for p in Path(folder).rglob("*") if p.is_file()]
            total = max(1, len(files))
            self.progress.setValue(0)
            QApplication.processEvents()

            # build payload with incremental progress
            root = Path(folder)
            payload = {"v": 1, "base": root.name, "files": []}
            for i, fp in enumerate(files, start=1):
                rel = fp.relative_to(root).as_posix()
                b64 = base64.b64encode(fp.read_bytes()).decode("ascii")
                payload["files"].append({"rel": rel, "b64": b64})
                self.progress.setValue(int(i * 100 / total))
                QApplication.processEvents()

            tmp = json.dumps(payload, separators=(",", ":")).encode("utf-8")

            salt = os.urandom(SALT_LEN)
            nonce = os.urandom(NONCE_LEN)
            key = derive_key(pw, salt)
            try:
                aes = AESGCM(key)
                name_bytes = Path(out).name.encode("utf-8", errors="ignore")
                header = TFX_MAGIC + bytes([VER]) + salt + nonce + _u32le(len(name_bytes)) + name_bytes
                ct = aes.encrypt(nonce, tmp, header)
                Path(out).write_bytes(header + ct)
            finally:
                secure_wipe(bytearray(key))

            self.progress.setValue(100)
            self.container_log.append(f"[OK] Container created -> {out}")
        except Exception as e:
            self.container_log.append(f"[FAIL] {e}")

    def gui_container_extract(self):
        # Choose container file and output directory
        cont, _ = QFileDialog.getOpenFileName(self, "Select Container (.tfxc)", "", "TFX Container (*.tfxc *.tfx);;All Files (*)")
        if not cont:
            return
        out_dir = QFileDialog.getExistingDirectory(self, "Select Output Directory")
        if not out_dir:
            return
        pw = self.container_pass.text()
        if not pw:
            self.container_log.append("[!] Set container password first.")
            return
        try:
            self.progress.setValue(0)
            QApplication.processEvents()
            out_root = extract_container(cont, pw, out_dir)
            self.progress.setValue(100)
            self.container_log.append(f"[OK] Extracted -> {out_root}")
        except Exception as e:
            self.container_log.append(f"[FAIL] Extract failed: {e}")

    # =====================================================
    # Hardware tab
    # =====================================================
    def hardware_tab(self):
        w = QWidget()
        layout = QVBoxLayout()
        btn = QPushButton("Refresh")
        btn.clicked.connect(self.refresh_hw)
        self.hw_text = QTextEdit()
        self.hw_text.setReadOnly(True)
        layout.addWidget(btn)
        layout.addWidget(self.hw_text, 1)
        w.setLayout(layout)
        return w

    def refresh_hw(self):
        self.hw_text.setPlainText(hardware_info_text())

# =========================================================
# RUN
# =========================================================
if __name__ == "__main__":
    app = QApplication(sys.argv)
    win = TFX()
    win.show()
    sys.exit(app.exec())