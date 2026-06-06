"""
Boveda - Gestor de contraseñas local
Cifrado AES-256-GCM con derivacion PBKDF2
"""
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import json, secrets, string, hashlib, base64, re, csv
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# ── Paleta ────────────────────────────────────────────────────────────────
BG        = "#111113"
BG2       = "#1a1a1e"
BG3       = "#25252b"
BG4       = "#2e2e36"
BORDER    = "#33333d"
BORDER2   = "#44444f"
TEXT      = "#eeeae3"
TEXT2     = "#a09c96"
TEXT3     = "#5a5755"
ACCENT    = "#c9a96e"
ACCENT2   = "#e8c990"
ACCENT_BG = "#2a2318"
DANGER    = "#d95f5f"
DANGER_BG = "#2a1818"
SUCCESS   = "#5eb87a"
WARNING   = "#d4a84a"
BLUE      = "#6a9fd8"
PURPLE    = "#a87fd4"

CAT_COLORS = {
    "Trabajo":     ("#16243a", "#6a9fd8"),
    "Personal":    ("#162e22", "#5eb87a"),
    "Banca":       ("#2e2310", "#d4a84a"),
    "Redes":       ("#261628", "#c472b8"),
    "Videojuegos": ("#171630", "#7b8fe8"),
    "Otro":        ("#222222", "#808080"),
}

CAT_ICONS = {
    "Todas": "◈", "Trabajo": "⬡", "Personal": "⌂",
    "Banca": "◎", "Redes": "⊕", "Videojuegos": "⊞", "Otro": "◇"
}

CATS = ["Trabajo", "Personal", "Banca", "Redes", "Videojuegos", "Otro"]

DATA_DIR  = Path.home() / ".boveda"
DATA_FILE = DATA_DIR / "vault.enc"
HASH_FILE = DATA_DIR / "master.hash"
SALT      = b"boveda_salt_v1_2024"

# ── Crypto ────────────────────────────────────────────────────────────────
def derive_key(password):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=SALT, iterations=150_000)
    return kdf.derive(password.encode())

def encrypt(data, key):
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(data, ensure_ascii=False).encode(), None)
    return base64.b64encode(nonce + ct)

def decrypt(blob, key):
    raw = base64.b64decode(blob)
    pt  = AESGCM(key).decrypt(raw[:12], raw[12:], None)
    return json.loads(pt)

def hash_master(pwd):
    return hashlib.sha256((pwd + "__boveda__v1").encode()).hexdigest()

def pass_strength(p):
    if not p: return 0
    s = 0
    if len(p) >= 8:  s += 1
    if len(p) >= 14: s += 1
    if re.search(r'[A-Z]', p) and re.search(r'[a-z]', p): s += 1
    if re.search(r'[0-9]', p): s += 1
    if re.search(r'[^a-zA-Z0-9]', p): s += 1
    return s

def gen_password(length=22):
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}?"
    return ''.join(secrets.choice(chars) for _ in range(length))

# ── Vault ─────────────────────────────────────────────────────────────────
class Vault:
    def __init__(self):
        DATA_DIR.mkdir(exist_ok=True)
        self.key = None
        self.entries = []

    def unlock(self, password):
        h = hash_master(password)
        if HASH_FILE.exists():
            if HASH_FILE.read_text().strip() != h:
                return False
        else:
            HASH_FILE.write_text(h)
        self.key = derive_key(password)
        self.load()
        return True

    def lock(self):
        self.key = None
        self.entries = []

    def load(self):
        if DATA_FILE.exists():
            try: self.entries = decrypt(DATA_FILE.read_bytes(), self.key)
            except: self.entries = []
        else:
            self.entries = []

    def save(self):
        DATA_FILE.write_bytes(encrypt(self.entries, self.key))

    def add(self, entry):
        entry["id"] = secrets.token_hex(8)
        self.entries.append(entry)
        self.save()

    def update(self, eid, data):
        for i, e in enumerate(self.entries):
            if e["id"] == eid:
                data["id"] = eid
                self.entries[i] = data
        self.save()

    def delete(self, eid):
        self.entries = [e for e in self.entries if e["id"] != eid]
        self.save()

    def search(self, q, cat="Todas"):
        q = q.lower()
        return [e for e in self.entries
                if (cat == "Todas" or e.get("cat") == cat)
                and (not q or q in e.get("name","").lower()
                         or q in e.get("user","").lower()
                         or q in e.get("url","").lower())]

    def export_csv(self, path):
        fields = ["name","user","pass","url","notes","cat"]
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for e in self.entries:
                w.writerow({k: e.get(k,"") for k in fields})

    def export_json(self, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.entries, f, ensure_ascii=False, indent=2)

    def import_csv(self, path):
        imported = 0
        with open(path, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if not row.get("name") or not row.get("pass"): continue
                self.add({"name": row.get("name","").strip(), "user": row.get("user","").strip(),
                          "pass": row.get("pass","").strip(), "url": row.get("url","").strip(),
                          "notes": row.get("notes","").strip(),
                          "cat": row.get("cat","Otro").strip() if row.get("cat","").strip() in CATS else "Otro"})
                imported += 1
        return imported

    def import_json(self, path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        imported = 0
        for row in data:
            if not row.get("name") or not row.get("pass"): continue
            self.add({"name": row.get("name","").strip(), "user": row.get("user","").strip(),
                      "pass": row.get("pass","").strip(), "url": row.get("url","").strip(),
                      "notes": row.get("notes","").strip(),
                      "cat": row.get("cat","Otro").strip() if row.get("cat","").strip() in CATS else "Otro"})
            imported += 1
        return imported

# ── Widget helpers ────────────────────────────────────────────────────────
def entry_w(parent, show="", **kw):
    return tk.Entry(parent, bg=BG3, fg=TEXT, insertbackground=ACCENT,
                    relief="flat", bd=0, font=("Segoe UI", 10),
                    highlightthickness=1, highlightbackground=BORDER,
                    highlightcolor=ACCENT, show=show, **kw)

def btn_primary(parent, text, cmd, **kw):
    b = tk.Button(parent, text=text, command=cmd,
                  bg=ACCENT, fg="#111113", relief="flat", bd=0,
                  font=("Segoe UI", 10, "bold"), cursor="hand2",
                  activebackground=ACCENT2, activeforeground="#111113",
                  padx=18, pady=8, **kw)
    b.bind("<Enter>", lambda e: b.config(bg=ACCENT2))
    b.bind("<Leave>", lambda e: b.config(bg=ACCENT))
    return b

def btn_ghost(parent, text, cmd, **kw):
    b = tk.Button(parent, text=text, command=cmd,
                  bg=BG3, fg=TEXT2, relief="flat", bd=0,
                  font=("Segoe UI", 9), cursor="hand2",
                  activebackground=BG4, activeforeground=TEXT,
                  padx=10, pady=6, **kw)
    b.bind("<Enter>", lambda e: b.config(bg=BG4, fg=TEXT))
    b.bind("<Leave>", lambda e: b.config(bg=BG3, fg=TEXT2))
    return b

def btn_sidebar(parent, text, cmd, icon=""):
    full = f" {icon}  {text}" if icon else f"  {text}"
    b = tk.Button(parent, text=full, command=cmd,
                  bg=BG2, fg=TEXT2, relief="flat", bd=0,
                  font=("Segoe UI", 10), cursor="hand2",
                  activebackground=BG3, activeforeground=TEXT,
                  anchor="w", padx=10, pady=9)
    b.bind("<Enter>", lambda e: b.config(bg=BG3, fg=TEXT) if b.cget("bg") != ACCENT_BG else None)
    b.bind("<Leave>", lambda e: b.config(bg=BG2, fg=TEXT2) if b.cget("bg") != ACCENT_BG else None)
    return b

def separator(parent, color=BORDER, h=1, pady=0):
    tk.Frame(parent, bg=color, height=h).pack(fill="x", pady=pady)

# ── Pantalla de bloqueo ───────────────────────────────────────────────────
class LockScreen(tk.Frame):
    def __init__(self, master, vault, on_unlock):
        super().__init__(master, bg=BG)
        self.vault = vault
        self.on_unlock = on_unlock
        self._show = False
        self._build()

    def _build(self):
        self.place(relx=0, rely=0, relwidth=1, relheight=1)

        # Fondo con degradado simulado
        for i in range(40):
            shade = hex(int(0x11 + i * 0.4))[2:].zfill(2)
            tk.Frame(self, bg=f"#{shade}{shade}{int(0x13 + i*0.3):02x}",
                     height=16).pack(fill="x")

        center = tk.Frame(self, bg=BG)
        center.place(relx=0.5, rely=0.5, anchor="center")

        # Icono
        icon_frame = tk.Frame(center, bg=ACCENT_BG,
                              highlightthickness=1, highlightbackground=ACCENT)
        icon_frame.pack(pady=(0, 20))
        tk.Label(icon_frame, text="  BOVEDA  ", font=("Courier New", 11, "bold"),
                 bg=ACCENT_BG, fg=ACCENT, pady=6).pack()

        tk.Label(center, text="Gestor de contraseñas", font=("Segoe UI", 11),
                 bg=BG, fg=TEXT2).pack(pady=(0, 2))
        tk.Label(center, text="Cifrado AES-256  \u00b7  Solo local  \u00b7  Sin servidores",
                 font=("Segoe UI", 8), bg=BG, fg=TEXT3).pack(pady=(0, 30))

        # Card
        card = tk.Frame(center, bg=BG2,
                        highlightthickness=1, highlightbackground=BORDER2)
        card.pack(ipadx=40, ipady=32, padx=20)

        tk.Label(card, text="Contraseña maestra", font=("Segoe UI", 9),
                 bg=BG2, fg=TEXT3).pack(pady=(0, 8))

        wrap = tk.Frame(card, bg=BG3,
                        highlightthickness=1, highlightbackground=BORDER)
        wrap.pack(pady=(0, 4))

        self.pass_var = tk.StringVar()
        self.pass_entry = tk.Entry(wrap, textvariable=self.pass_var,
                                   show="*", bg=BG3, fg=TEXT,
                                   insertbackground=ACCENT, relief="flat",
                                   bd=0, font=("Segoe UI", 12), width=24,
                                   highlightthickness=0)
        self.pass_entry.pack(side="left", ipady=10, padx=(14, 0))
        self.pass_entry.bind("<Return>", lambda e: self._unlock())

        self.eye = tk.Button(wrap, text="  ver  ", command=self._toggle,
                             bg=BG3, fg=TEXT3, relief="flat", bd=0,
                             font=("Segoe UI", 8), cursor="hand2",
                             activebackground=BG4, activeforeground=TEXT,
                             padx=4, pady=0)
        self.eye.pack(side="left", padx=(4, 6))

        self.err = tk.Label(card, text="", font=("Segoe UI", 9),
                            bg=BG2, fg=DANGER)
        self.err.pack(pady=(0, 10))

        btn_primary(card, "  Desbloquear  ", self._unlock).pack(pady=(0, 4))

        tk.Label(center,
                 text=f"¿Primera vez? Escribe tu contraseña maestra para crearla.\nDatos en: {DATA_DIR}",
                 font=("Segoe UI", 8), bg=BG, fg=TEXT3, justify="center").pack(pady=(16, 0))
        self.pass_entry.focus()

    def _toggle(self):
        self._show = not self._show
        self.pass_entry.config(show="" if self._show else "*")
        self.eye.config(text="  ocultar  " if self._show else "  ver  ")

    def _unlock(self):
        pwd = self.pass_var.get()
        if not pwd:
            self.err.config(text="Introduce la contraseña maestra.")
            return
        if self.vault.unlock(pwd):
            self.destroy()
            self.on_unlock()
        else:
            self.err.config(text="Contraseña incorrecta.")
            self.pass_entry.delete(0, "end")

# ── Dialog nueva/editar entrada ───────────────────────────────────────────
class EntryDialog(tk.Toplevel):
    def __init__(self, master, vault, on_save, entry=None):
        super().__init__(master)
        self.vault = vault
        self.on_save = on_save
        self.entry = entry
        self._show_p = False
        self.title("Editar entrada" if entry else "Nueva entrada")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.grab_set()
        self._build()
        self.geometry("460x570")
        self._center()

    def _center(self):
        self.update_idletasks()
        x = self.master.winfo_x() + (self.master.winfo_width()  - 460) // 2
        y = self.master.winfo_y() + (self.master.winfo_height() - 570) // 2
        self.geometry(f"+{x}+{y}")

    def _lbl(self, parent, text):
        tk.Label(parent, text=text, font=("Segoe UI", 8, "bold"),
                 bg=BG, fg=TEXT3, anchor="w").pack(fill="x", pady=(12, 3))

    def _build(self):
        # Header
        hdr = tk.Frame(self, bg=BG2,
                       highlightthickness=0)
        hdr.pack(fill="x")
        tk.Label(hdr, text="Nueva entrada" if not self.entry else "Editar entrada",
                 font=("Segoe UI", 13, "bold"), bg=BG2, fg=TEXT,
                 padx=24, pady=16, anchor="w").pack(fill="x")
        separator(self)

        pad = tk.Frame(self, bg=BG, padx=24, pady=4)
        pad.pack(fill="both", expand=True)

        self._lbl(pad, "NOMBRE DEL SERVICIO")
        self.f_name = entry_w(pad)
        self.f_name.pack(fill="x", ipady=8)

        self._lbl(pad, "USUARIO / EMAIL")
        self.f_user = entry_w(pad)
        self.f_user.pack(fill="x", ipady=8)

        self._lbl(pad, "CONTRASEÑA")
        prow = tk.Frame(pad, bg=BG)
        prow.pack(fill="x")
        self.f_pass = entry_w(prow, show="*")
        self.f_pass.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 6))
        self.f_pass.bind("<KeyRelease>", lambda e: self._strength())

        btn_ghost(prow, "Generar", self._gen).pack(side="left", padx=(0, 4))
        self.eye_btn = btn_ghost(prow, "Ver", self._toggle_p)
        self.eye_btn.pack(side="left")

        # Barra de fortaleza
        self.str_bg = tk.Frame(pad, bg=BG3, height=4)
        self.str_bg.pack(fill="x", pady=(5, 0))
        self.str_bar = tk.Frame(self.str_bg, bg=BG3, height=4)
        self.str_bar.place(x=0, y=0, relheight=1, width=0)
        self.str_lbl = tk.Label(pad, text="", font=("Segoe UI", 8),
                                bg=BG, fg=TEXT3, anchor="w")
        self.str_lbl.pack(fill="x")

        self._lbl(pad, "URL (OPCIONAL)")
        self.f_url = entry_w(pad)
        self.f_url.pack(fill="x", ipady=8)

        self._lbl(pad, "NOTAS (OPCIONAL)")
        self.f_notes = entry_w(pad)
        self.f_notes.pack(fill="x", ipady=8)

        self._lbl(pad, "CATEGORIA")
        self.cat_var = tk.StringVar(value="Personal")
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Dark.TCombobox",
                        fieldbackground=BG3, background=BG3,
                        foreground=TEXT, selectbackground=BG3,
                        selectforeground=TEXT, bordercolor=BORDER,
                        arrowcolor=ACCENT, insertcolor=ACCENT)
        style.map("Dark.TCombobox", fieldbackground=[("readonly", BG3)],
                  foreground=[("readonly", TEXT)])
        cb = ttk.Combobox(pad, textvariable=self.cat_var, values=CATS,
                          state="readonly", font=("Segoe UI", 10),
                          style="Dark.TCombobox")
        cb.pack(fill="x", ipady=5)

        if self.entry:
            self.f_name.insert(0, self.entry.get("name",""))
            self.f_user.insert(0, self.entry.get("user",""))
            self.f_pass.insert(0, self.entry.get("pass",""))
            self.f_url.insert(0,  self.entry.get("url",""))
            self.f_notes.insert(0,self.entry.get("notes",""))
            self.cat_var.set(self.entry.get("cat","Personal"))
            self._strength()

        separator(self, pady=(12, 0))
        footer = tk.Frame(self, bg=BG2, padx=24, pady=12)
        footer.pack(fill="x")
        btn_primary(footer, "  Guardar  ", self._save).pack(side="right")
        btn_ghost(footer, "Cancelar", self.destroy).pack(side="right", padx=(0, 8))
        self.f_name.focus()

    def _toggle_p(self):
        self._show_p = not self._show_p
        self.f_pass.config(show="" if self._show_p else "*")
        self.eye_btn.config(text="Ocultar" if self._show_p else "Ver")

    def _gen(self):
        p = gen_password()
        self.f_pass.delete(0, "end")
        self.f_pass.insert(0, p)
        self.f_pass.config(show="")
        self._show_p = True
        self.eye_btn.config(text="Ocultar")
        self._strength()
        self.clipboard_clear()
        self.clipboard_append(p)

    def _strength(self):
        p = self.f_pass.get()
        s = pass_strength(p)
        colors = ["", DANGER, DANGER, WARNING, SUCCESS, SUCCESS]
        labels = ["", "Muy debil", "Debil", "Moderada", "Fuerte", "Muy fuerte"]
        self.str_bg.update_idletasks()
        w = self.str_bg.winfo_width()
        if p:
            self.str_bar.place(x=0, y=0, relheight=1, width=int(w * s / 5))
            self.str_bar.config(bg=colors[s])
            self.str_lbl.config(text=labels[s], fg=colors[s])
        else:
            self.str_bar.place(width=0)
            self.str_lbl.config(text="")

    def _save(self):
        name  = self.f_name.get().strip()
        user  = self.f_user.get().strip()
        passw = self.f_pass.get()
        if not name or not user or not passw:
            messagebox.showwarning("Campos vacios",
                "Rellena nombre, usuario y contraseña.", parent=self)
            return
        data = {"name": name, "user": user, "pass": passw,
                "url": self.f_url.get().strip(),
                "notes": self.f_notes.get().strip(),
                "cat": self.cat_var.get()}
        if self.entry:
            self.vault.update(self.entry["id"], data)
        else:
            self.vault.add(data)
        self.on_save()
        self.destroy()

# ── App principal ─────────────────────────────────────────────────────────
class App(tk.Frame):
    def __init__(self, master, vault):
        super().__init__(master, bg=BG)
        self.vault = vault
        self.active_cat = "Todas"
        self.pack(fill="both", expand=True)
        self._build()
        self._render()

    def _build(self):
        # ── Sidebar ──────────────────────────────────────────────────────
        self.sidebar = tk.Frame(self, bg=BG2, width=220)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        separator(self.sidebar, BORDER)

        # Brand
        brand = tk.Frame(self.sidebar, bg=BG2)
        brand.pack(fill="x", padx=16, pady=(20, 16))
        tk.Label(brand, text="BOVEDA", font=("Courier New", 14, "bold"),
                 bg=BG2, fg=ACCENT, anchor="w").pack(fill="x")
        tk.Label(brand, text="gestor de contraseñas",
                 font=("Segoe UI", 8), bg=BG2, fg=TEXT3, anchor="w").pack(fill="x")

        separator(self.sidebar, BORDER)

        # Categorias
        tk.Label(self.sidebar, text="CATEGORIAS", font=("Segoe UI", 7, "bold"),
                 bg=BG2, fg=TEXT3, anchor="w").pack(fill="x", padx=16, pady=(14, 6))

        self.nav_btns = {}
        for cat in ["Todas"] + CATS:
            icon = CAT_ICONS.get(cat, "·")
            b = tk.Button(self.sidebar,
                          text=f"  {icon}  {cat}",
                          command=lambda c=cat: self._set_cat(c),
                          bg=BG2, fg=TEXT2, relief="flat", bd=0,
                          font=("Segoe UI", 10), cursor="hand2",
                          activebackground=ACCENT_BG, activeforeground=ACCENT,
                          anchor="w", padx=12, pady=9)
            b.pack(fill="x", padx=6, pady=1)
            self.nav_btns[cat] = b

        separator(self.sidebar, BORDER, pady=(10, 0))

        # Datos con menu desplegable
        datos_frame = tk.Frame(self.sidebar, bg=BG2)
        datos_frame.pack(fill="x", padx=6, pady=2)

        self._datos_open = False
        self.datos_btn = tk.Button(datos_frame,
                                   text="  \u25b8  Datos",
                                   command=self._toggle_datos,
                                   bg=BG2, fg=TEXT2, relief="flat", bd=0,
                                   font=("Segoe UI", 10), cursor="hand2",
                                   activebackground=BG3, activeforeground=TEXT,
                                   anchor="w", padx=12, pady=9)
        self.datos_btn.pack(fill="x")

        self.datos_panel = tk.Frame(datos_frame, bg=BG3)

        sub_items = [
            ("  Exportar CSV",  self._export_csv),
            ("  Exportar JSON", self._export_json),
            ("  Importar CSV",  self._import_csv),
            ("  Importar JSON", self._import_json),
        ]
        for label, cmd in sub_items:
            b = tk.Button(self.datos_panel, text=label, command=cmd,
                          bg=BG3, fg=TEXT2, relief="flat", bd=0,
                          font=("Segoe UI", 9), cursor="hand2",
                          activebackground=BG4, activeforeground=TEXT,
                          anchor="w", padx=20, pady=7)
            b.pack(fill="x")
            b.bind("<Enter>", lambda e, w=b: w.config(fg=TEXT))
            b.bind("<Leave>", lambda e, w=b: w.config(fg=TEXT2))

        # Bottom
        bottom = tk.Frame(self.sidebar, bg=BG2)
        bottom.pack(side="bottom", fill="x")
        separator(bottom, BORDER)
        lock_btn = tk.Button(bottom, text="  \u23cf  Bloquear",
                             command=self._lock,
                             bg=BG2, fg=TEXT3, relief="flat", bd=0,
                             font=("Segoe UI", 10), cursor="hand2",
                             activebackground=DANGER_BG, activeforeground=DANGER,
                             anchor="w", padx=12, pady=10)
        lock_btn.pack(fill="x", padx=6, pady=6)
        lock_btn.bind("<Enter>", lambda e: lock_btn.config(bg=DANGER_BG, fg=DANGER))
        lock_btn.bind("<Leave>", lambda e: lock_btn.config(bg=BG2, fg=TEXT3))

        # ── Main ─────────────────────────────────────────────────────────
        self.main = tk.Frame(self, bg=BG)
        self.main.pack(side="left", fill="both", expand=True)

        # Topbar
        topbar = tk.Frame(self.main, bg=BG, pady=16)
        topbar.pack(fill="x", padx=28)

        search_wrap = tk.Frame(topbar, bg=BG3,
                               highlightthickness=1, highlightbackground=BORDER)
        search_wrap.pack(side="left", fill="x", expand=True, padx=(0, 14))
        tk.Label(search_wrap, text=" Buscar...", font=("Segoe UI", 9),
                 bg=BG3, fg=TEXT3).pack(side="left", padx=(8, 0))
        self.search_var = tk.StringVar()
        self.search_var.trace("w", lambda *_: self._render())
        search_e = tk.Entry(search_wrap, textvariable=self.search_var,
                            bg=BG3, fg=TEXT, insertbackground=ACCENT,
                            relief="flat", bd=0, font=("Segoe UI", 10),
                            highlightthickness=0)
        search_e.pack(side="left", fill="x", expand=True, ipady=9, padx=4)

        btn_primary(topbar, "+  Nueva entrada",
                    lambda: EntryDialog(self.master, self.vault, self._render)
                    ).pack(side="right")

        # Stats
        stats_row = tk.Frame(self.main, bg=BG)
        stats_row.pack(fill="x", padx=28, pady=(0, 18))
        self.s_total  = self._stat(stats_row, "0", "Total")
        self.s_strong = self._stat(stats_row, "0", "Seguras", SUCCESS)
        self.s_weak   = self._stat(stats_row, "0", "Debiles", DANGER)

        # Lista
        self.section_lbl = tk.Label(self.main, text="TODAS LAS ENTRADAS",
                                    font=("Segoe UI", 7, "bold"),
                                    bg=BG, fg=TEXT3, anchor="w")
        self.section_lbl.pack(fill="x", padx=28, pady=(0, 8))

        container = tk.Frame(self.main, bg=BG)
        container.pack(fill="both", expand=True, padx=28, pady=(0, 16))

        self.canvas = tk.Canvas(container, bg=BG, bd=0, highlightthickness=0)
        sb = tk.Scrollbar(container, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.list_frame = tk.Frame(self.canvas, bg=BG)
        self.cw = self.canvas.create_window((0, 0), window=self.list_frame, anchor="nw")

        self.list_frame.bind("<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>",
            lambda e: self.canvas.itemconfig(self.cw, width=e.width))
        self.canvas.bind_all("<MouseWheel>",
            lambda e: self.canvas.yview_scroll(-1*(e.delta//120), "units"))

        self._set_cat("Todas")

    def _toggle_datos(self):
        self._datos_open = not self._datos_open
        if self._datos_open:
            self.datos_btn.config(text="  \u25be  Datos")
            self.datos_panel.pack(fill="x")
        else:
            self.datos_btn.config(text="  \u25b8  Datos")
            self.datos_panel.pack_forget()

    def _stat(self, parent, val, label, color=None):
        f = tk.Frame(parent, bg=BG2,
                     highlightthickness=1, highlightbackground=BORDER)
        f.pack(side="left", padx=(0, 10), ipadx=16, ipady=10)
        v = tk.Label(f, text=val, font=("Segoe UI", 22, "bold"),
                     bg=BG2, fg=color or TEXT)
        v.pack()
        tk.Label(f, text=label, font=("Segoe UI", 8),
                 bg=BG2, fg=TEXT3).pack()
        return v

    def _set_cat(self, cat):
        self.active_cat = cat
        label = "TODAS LAS ENTRADAS" if cat == "Todas" else cat.upper()
        self.section_lbl.config(text=label)
        for c, b in self.nav_btns.items():
            if c == cat:
                b.config(bg=ACCENT_BG, fg=ACCENT)
            else:
                b.config(bg=BG2, fg=TEXT2)
        self._render()

    def _render(self):
        lst = self.vault.search(self.search_var.get(), self.active_cat)
        total  = len(self.vault.entries)
        strong = sum(1 for e in self.vault.entries if pass_strength(e["pass"]) >= 4)
        weak   = sum(1 for e in self.vault.entries if pass_strength(e["pass"]) < 3)
        self.s_total.config(text=str(total))
        self.s_strong.config(text=str(strong))
        self.s_weak.config(text=str(weak))

        for w in self.list_frame.winfo_children():
            w.destroy()

        if not lst:
            msg = "Tu boveda esta vacia.\nPulsa  +  Nueva entrada  para empezar." \
                  if not self.vault.entries else "Sin resultados para esa busqueda."
            tk.Label(self.list_frame, text="\n" + msg,
                     font=("Segoe UI", 11), bg=BG, fg=TEXT3,
                     justify="center").pack(pady=60, fill="x")
            return

        for entry in lst:
            self._row(entry)

    def _row(self, e):
        cat = e.get("cat", "Otro")
        cbg, cfg = CAT_COLORS.get(cat, CAT_COLORS["Otro"])
        s = pass_strength(e.get("pass",""))
        str_color = SUCCESS if s >= 4 else WARNING if s >= 2 else DANGER
        str_text  = "Fuerte" if s >= 4 else "Moderada" if s >= 2 else "Debil"

        row = tk.Frame(self.list_frame, bg=BG2,
                       highlightthickness=1, highlightbackground=BORDER)
        row.pack(fill="x", pady=3)

        # Hover
        def on_enter(ev): row.config(highlightbackground=BORDER2)
        def on_leave(ev): row.config(highlightbackground=BORDER)
        row.bind("<Enter>", on_enter)
        row.bind("<Leave>", on_leave)

        # Franja lateral de color por categoria
        tk.Frame(row, bg=cfg, width=4).pack(side="left", fill="y")

        # Avatar
        av = tk.Label(row, text=e["name"][:2].upper(),
                      font=("Segoe UI", 12, "bold"),
                      bg=cbg, fg=cfg, width=4, pady=14)
        av.pack(side="left")

        # Info
        info = tk.Frame(row, bg=BG2)
        info.pack(side="left", fill="x", expand=True, padx=14)

        top_row = tk.Frame(info, bg=BG2)
        top_row.pack(fill="x", pady=(10, 0))
        tk.Label(top_row, text=e["name"],
                 font=("Segoe UI", 11, "bold"),
                 bg=BG2, fg=TEXT, anchor="w").pack(side="left")
        tk.Label(top_row, text=f"  {str_text}",
                 font=("Segoe UI", 8), bg=BG2, fg=str_color).pack(side="left")

        bot_row = tk.Frame(info, bg=BG2)
        bot_row.pack(fill="x", pady=(2, 10))
        tk.Label(bot_row, text=e["user"],
                 font=("Segoe UI", 9), bg=BG2, fg=TEXT2, anchor="w").pack(side="left")
        if e.get("url"):
            tk.Label(bot_row, text="  \u00b7  " + e["url"][:35] + ("..." if len(e.get("url","")) > 35 else ""),
                     font=("Segoe UI", 8), bg=BG2, fg=TEXT3).pack(side="left")

        # Acciones
        acts = tk.Frame(row, bg=BG2)
        acts.pack(side="right", padx=10)

        cp = tk.Label(acts, text="copiar contraseña",
                      font=("Segoe UI", 9), bg=BG2, fg=TEXT3, cursor="hand2")
        cp.pack(side="left", padx=(0, 10))
        cp.bind("<Button-1>", lambda ev, p=e["pass"]: self._copy(p))
        cp.bind("<Enter>", lambda ev, w=cp: w.config(fg=ACCENT))
        cp.bind("<Leave>", lambda ev, w=cp: w.config(fg=TEXT3))

        btn_ghost(acts, "Editar", lambda en=e: EntryDialog(
            self.master, self.vault, self._render, entry=en)).pack(side="left", padx=2)

        del_btn = tk.Button(acts, text="Borrar", command=lambda eid=e["id"]: self._delete(eid),
                            bg=BG3, fg=TEXT3, relief="flat", bd=0,
                            font=("Segoe UI", 9), cursor="hand2",
                            activebackground=DANGER_BG, activeforeground=DANGER,
                            padx=10, pady=6)
        del_btn.pack(side="left", padx=2)
        del_btn.bind("<Enter>", lambda e, w=del_btn: w.config(bg=DANGER_BG, fg=DANGER))
        del_btn.bind("<Leave>", lambda e, w=del_btn: w.config(bg=BG3, fg=TEXT3))

    def _copy(self, password):
        self.master.clipboard_clear()
        self.master.clipboard_append(password)
        self._toast("Contraseña copiada al portapapeles")

    def _delete(self, eid):
        if messagebox.askyesno("Borrar entrada", "Confirmar borrado?", icon="warning"):
            self.vault.delete(eid)
            self._render()

    def _export_csv(self):
        path = filedialog.asksaveasfilename(title="Exportar CSV",
            defaultextension=".csv", filetypes=[("CSV","*.csv"),("Todos","*.*")])
        if not path: return
        try:
            self.vault.export_csv(path)
            messagebox.showinfo("Exportado", f"Guardado en:\n{path}\n\nATENCION: contiene contraseñas en texto plano.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    def _export_json(self):
        path = filedialog.asksaveasfilename(title="Exportar JSON",
            defaultextension=".json", filetypes=[("JSON","*.json"),("Todos","*.*")])
        if not path: return
        try:
            self.vault.export_json(path)
            messagebox.showinfo("Exportado", f"Guardado en:\n{path}\n\nATENCION: contiene contraseñas en texto plano.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    def _import_csv(self):
        path = filedialog.askopenfilename(title="Importar CSV",
            filetypes=[("CSV","*.csv"),("Todos","*.*")])
        if not path: return
        try:
            n = self.vault.import_csv(path)
            self._render()
            messagebox.showinfo("Importado", f"Se importaron {n} entradas.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    def _import_json(self):
        path = filedialog.askopenfilename(title="Importar JSON",
            filetypes=[("JSON","*.json"),("Todos","*.*")])
        if not path: return
        try:
            n = self.vault.import_json(path)
            self._render()
            messagebox.showinfo("Importado", f"Se importaron {n} entradas.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    def _lock(self):
        self.vault.lock()
        self.destroy()
        LockScreen(self.master, self.vault, lambda: App(self.master, self.vault))

    def _toast(self, msg):
        t = tk.Toplevel(self.master)
        t.overrideredirect(True)
        t.attributes("-topmost", True)
        t.configure(bg=BG2, highlightthickness=1, highlightbackground=ACCENT)
        tk.Label(t, text=f"  {msg}  ", font=("Segoe UI", 9),
                 bg=BG2, fg=ACCENT, padx=8, pady=10).pack()
        x = self.master.winfo_x() + self.master.winfo_width()  - 320
        y = self.master.winfo_y() + self.master.winfo_height() - 60
        t.geometry(f"+{x}+{y}")
        t.after(2500, t.destroy)

# ── Main ──────────────────────────────────────────────────────────────────
def main():
    root = tk.Tk()
    root.title("Boveda")
    root.geometry("980x660")
    root.minsize(800, 540)
    root.configure(bg=BG)
    vault = Vault()
    LockScreen(root, vault, lambda: App(root, vault))
    root.mainloop()

if __name__ == "__main__":
    main()
