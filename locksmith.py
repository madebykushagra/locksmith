# Made by Kushagra
"""Locksmith: a password-locked folder on D, stored encrypted."""
import ctypes
import hashlib
import json
import os
import queue
import secrets
import shutil
import sys
import threading
import time
import tkinter as tk
import traceback
from pathlib import Path, PureWindowsPath
from tkinter import filedialog, messagebox

import pystray
from PIL import Image, ImageDraw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from winfspy import NTStatusAccessDenied, memfs

FOLDER = Path(r"D:\stuff\Private")       # the folder you use
DATA = Path(r"D:\stuff\LocksmithData")   # encrypted storage: never delete this
UNLOCK_SECONDS = 300
ASK_SECONDS = 60  # how long Explorer waits for your answer
FRESH_SECONDS = 30  # lets a download finish and be virus-scanned
PARTIAL = (".crdownload", ".part", ".tmp", ".partial")
MAX_BYTES, MAX_ITEMS = 500 * 1024**2, 900  # open folders live in RAM

born = {}
asking = []  # the folder waiting for a password
waiting = set()  # folders with Explorer still on hold
open_dialogs = []  # never stack two cards: the lower one stops responding
answered = threading.Event()
one_waiter = threading.BoundedSemaphore(1)


def is_new(obj):
    return (obj.name.lower().endswith(PARTIAL)
            or time.time() - born.get(obj, 0) < FRESH_SECONDS)


class Locked(memfs.InMemoryFileSystemOperations):
    until = quiet_until = delete_until = 0.0  # each folder on its own
    purpose = "open"

    def unlocked(self):
        return time.time() < self.until

    def request_password(self, purpose="open"):
        if time.time() > self.quiet_until and not asking:
            self.purpose = purpose
            answered.clear()
            asking.append(self)

    def wait_for_password(self):
        if self.unlocked():
            return
        if time.time() > self.quiet_until and one_waiter.acquire(blocking=False):
            try:
                waiting.add(self)
                self.request_password()
                answered.wait(ASK_SECONDS)
            finally:
                waiting.discard(self)
                one_waiter.release()
        if not self.unlocked():
            raise NTStatusAccessDenied()

    def guard(self, obj):
        if not self.unlocked() and not is_new(obj):
            self.request_password()
            raise NTStatusAccessDenied()

    def create(self, *args):
        opened = super().create(*args)
        born[opened.file_obj] = time.time()
        return opened

    def write(self, file_context, *args):
        result = super().write(file_context, *args)
        dirty.add(file_context.file_obj)
        return result

    def set_file_size(self, file_context, *args):
        result = super().set_file_size(file_context, *args)
        dirty.add(file_context.file_obj)
        return result

    def overwrite(self, file_context, *args):
        result = super().overwrite(file_context, *args)
        dirty.add(file_context.file_obj)
        return result

    def read_directory(self, file_context, marker):
        self.wait_for_password()
        return super().read_directory(file_context, marker)

    def read(self, file_context, offset, length):
        self.guard(file_context.file_obj)
        return super().read(file_context, offset, length)

    def rename(self, file_context, *args):
        self.guard(file_context.file_obj)
        return super().rename(file_context, *args)

    def confirm_delete(self):
        """Ask for the password even if the folder is already unlocked."""
        if time.time() >= self.delete_until:
            if time.time() > self.quiet_until and one_waiter.acquire(blocking=False):
                try:
                    waiting.add(self)
                    self.request_password("delete")
                    answered.wait(ASK_SECONDS)
                finally:
                    waiting.discard(self)
                    one_waiter.release()
            if time.time() >= self.delete_until:
                raise NTStatusAccessDenied()
        self.delete_until = time.time() + 10  # one password per batch

    def can_delete(self, file_context, file_name):
        if not is_new(file_context.file_obj):
            self.confirm_delete()
        return super().can_delete(file_context, file_name)


dirty = set()
blobs = {}  # file object -> name of its encrypted copy
TIMES = ("creation_time", "last_access_time", "last_write_time", "change_time")


def seal(key, data):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def unseal(key, blob):
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


def write_safely(path, data):
    tmp = path.with_suffix(".new")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def stretch(secret, salt):
    return hashlib.scrypt(secret.encode(), salt=salt, n=2**15, r=8, p=1,
                          maxmem=2**26, dklen=32)


def clean(code):
    return code.replace("-", "").replace(" ", "").lower()


def wrap(secret, key):
    salt = os.urandom(16)
    return (salt + seal(stretch(secret, salt), key)).hex()


def unwrap(secret, stored):
    raw = bytes.fromhex(stored)
    try:
        return unseal(stretch(secret, raw[:16]), raw[16:])
    except InvalidTag:
        return None


def keys():
    return json.loads((DATA / "keys.json").read_text())


def save_keys(value):
    write_safely(DATA / "keys.json", json.dumps(value).encode())


def load(ops, key, store):
    index = store / "index.bin"
    if not index.exists():
        return
    root = ops._entries[PureWindowsPath("/")]
    for e in json.loads(unseal(key, index.read_bytes())):
        path = PureWindowsPath(e["p"])
        if e["d"]:
            obj = memfs.FolderObj(path, e["a"], root.security_descriptor)
        else:
            data = unseal(key, (store / e["b"]).read_bytes())
            obj = memfs.FileObj(path, e["a"], root.security_descriptor)
            obj.data = bytearray(data)
            obj.file_size = len(data)
            blobs[obj] = e["b"]
        for name, value in zip(TIMES, e["t"]):
            setattr(obj, name, value)
        ops._entries[path] = obj


last_index = {}


TRASH_DAYS = 30


def trash_list(key, store):
    path = store / "trash.bin"
    return json.loads(unseal(key, path.read_bytes())) if path.exists() else []


def trash_removed(key, store, index):
    """Keep the encrypted copy of anything that is about to disappear."""
    path = store / "index.bin"
    old = json.loads(unseal(key, path.read_bytes())) if path.exists() else []
    paths, names = {e["p"] for e in index}, {e["b"] for e in index}
    gone = [e for e in old
            if not e["d"] and e["p"] not in paths and e["b"] not in names]
    before = trash_list(key, store)
    cutoff = time.time() - TRASH_DAYS * 86400
    kept = [t for t in before if t["when"] > cutoff]
    if not gone and len(kept) == len(before):
        return
    bin_dir = store / "trash"
    bin_dir.mkdir(exist_ok=True)
    for e in gone:
        os.replace(store / e["b"], bin_dir / e["b"])
        kept.append({"p": e["p"], "b": e["b"], "when": time.time()})
    write_safely(store / "trash.bin", seal(key, json.dumps(kept).encode()))
    used = {t["b"] for t in kept}
    for f in bin_dir.glob("*.blob"):
        if f.name not in used:
            f.unlink()


def recover(key, store, target):
    """Write every trashed file under target. Never overwrites."""
    count = 0
    for t in trash_list(key, store):
        out = target.joinpath(*PureWindowsPath(t["p"]).parts[1:])
        out.parent.mkdir(parents=True, exist_ok=True)
        stem, n = out.stem, 1
        while out.exists():
            n += 1
            out = out.with_name(f"{stem} ({n}){out.suffix}")
        out.write_bytes(unseal(key, (store / "trash" / t["b"]).read_bytes()))
        count += 1
    return count


def save(ops, key, store, final=False):
    index, changed = [], []
    with ops._thread_lock:  # copy quickly, encrypt afterwards
        for path, obj in ops._entries.items():
            if path == PureWindowsPath("/"):
                continue
            folder = isinstance(obj, memfs.FolderObj)
            if not folder:
                if not final and obj.name.lower().endswith(PARTIAL):
                    continue  # still downloading
                if obj in dirty or obj not in blobs:
                    dirty.discard(obj)
                    changed.append((obj, bytes(obj.data[:obj.file_size])))
                    blobs[obj] = secrets.token_hex(16) + ".blob"
            index.append({"p": str(path), "d": folder, "a": obj.attributes,
                          "t": [getattr(obj, n) for n in TIMES],
                          "b": None if folder else blobs[obj]})
    try:
        for obj, data in changed:
            write_safely(store / blobs[obj], seal(key, data))
        text = json.dumps(index).encode()
        if text != last_index.get(store):
            trash_removed(key, store, index)
            write_safely(store / "index.bin", seal(key, text))
            last_index[store] = text
            used = {e["b"] for e in index}
            for old in store.glob("*.blob"):
                if old.name not in used:
                    old.unlink()
    except OSError:
        for obj, _ in changed:
            blobs.pop(obj, None)  # try again next time
        raise


def folder_list():
    path = DATA / "folders.json"
    if path.exists():
        return json.loads(path.read_text())
    return []  # nothing is protected until you choose a folder


def save_folder_list(vaults):
    value = [{"path": str(v["path"]), "store": v["store"]} for v in vaults]
    write_safely(DATA / "folders.json", json.dumps(value).encode())


def drop_empty_default(key, vaults):
    """Forget the old automatic Private folder, unless it holds anything."""
    kept = []
    for v in vaults:
        if v["store"] == ".":
            index = DATA / "index.bin"
            entries = (json.loads(unseal(key, index.read_bytes()))
                       if index.exists() else [])
            if all(e["d"] for e in entries) and not trash_list(key, DATA):
                continue
        kept.append(v)
    save_folder_list(kept)
    return kept


def filetime(seconds):
    return int(seconds * 10**7) + 116444736000000000


def scan(folder):
    """Everything inside, or ValueError if it is unsafe to take."""
    items, total = [], 0
    for base, dirs, files in os.walk(folder):
        for name in dirs + files:
            p = Path(base) / name
            info = p.lstat()
            if getattr(info, "st_file_attributes", 0) & 0x400 or p.is_symlink():
                raise ValueError(f"It contains a link or cloud file: {name}")
            total += 0 if name in dirs else info.st_size
            items.append((p, name in dirs, info))
        if total > MAX_BYTES or len(items) > MAX_ITEMS:
            raise ValueError("Too big. Limit is 500 MB and 900 items.")
    return items


def encrypt_folder(folder, key, store):
    """Copy a normal folder into encrypted storage and verify every file."""
    store.mkdir(parents=True)
    index = []
    for p, is_dir, info in scan(folder):
        blob = None
        if not is_dir:
            data = p.read_bytes()
            blob = secrets.token_hex(16) + ".blob"
            write_safely(store / blob, seal(key, data))
            if unseal(key, (store / blob).read_bytes()) != data:
                raise ValueError(f"Verification failed: {p.name}")
        stamp = filetime(info.st_mtime)
        inside = PureWindowsPath("/", *p.relative_to(folder).parts)
        index.append({"p": str(inside), "d": is_dir,
                      "a": 16 if is_dir else 32, "t": [stamp] * 4, "b": blob})
    write_safely(store / "index.bin", seal(key, json.dumps(index).encode()))


def restore(ops, folder):
    """Write a protected folder back as a normal one. Never overwrites."""
    folder.mkdir()
    for path, obj in sorted(ops._entries.items(), key=lambda e: len(e[0].parts)):
        if len(path.parts) == 1:
            continue
        target = folder.joinpath(*path.parts[1:])
        if isinstance(obj, memfs.FolderObj):
            target.mkdir(exist_ok=True)
        else:
            target.write_bytes(bytes(obj.data[:obj.file_size]))


BG, FIELD, LINE = "#1b1b1d", "#111113", "#3a3a3e"
TEXT, MUTED, ERROR = "#ededee", "#a1a1a8", "#f28b82"


def rounded(c, x1, y1, x2, y2, r, **style):
    pts = (x1+r, y1, x2-r, y1, x2, y1, x2, y1+r, x2, y2-r, x2, y2, x2-r, y2,
           x1+r, y2, x1, y2, x1, y2-r, x1, y1+r, x1, y1)
    return c.create_polygon(pts, smooth=True, **style)


def dialog(root, title, button, subtitle, check=None):
    """Dark lock card. Returns the text, or None if cancelled."""
    k = root.winfo_fpixels("1i") / 96 * 0.875  # display scaling, compact card
    px = lambda n: round(n * k)
    font = lambda n, face="Segoe UI": (face, -px(n))
    win = tk.Toplevel(root, bg=BG)
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    c = tk.Canvas(win, width=px(400), height=px(272), bg=BG,
                  highlightthickness=1, highlightbackground="#2e2e31")
    c.pack()
    result = {"value": None}

    # outline padlock
    line = {"outline": MUTED, "width": px(2)}
    c.create_arc(px(38), px(32), px(50), px(48), start=0, extent=180,
                 style="arc", **line)
    for x in (38, 50):
        c.create_line(px(x), px(39), px(x), px(43), fill=MUTED, width=px(2))
    rounded(c, px(34), px(42), px(54), px(56), px(4), fill="", **line)
    c.create_line(px(44), px(47), px(44), px(51), fill=MUTED, width=px(2))

    c.create_text(px(31), px(88), text=title, anchor="w", fill=TEXT,
                  font=font(20, "Segoe UI Semibold"))
    note = c.create_text(px(31), px(113), text=subtitle, anchor="w",
                         fill=MUTED, font=font(16))

    rounded(c, px(31), px(143), px(369), px(187), px(12), fill=FIELD,
            outline=LINE)
    entry = tk.Entry(c, show="\u2022", bg=FIELD, fg=TEXT, bd=0,
                     highlightthickness=0, insertbackground=TEXT,
                     font=font(16))
    c.create_window(px(46), px(165), window=entry, anchor="w", width=px(308))
    hint = tk.Label(entry, text="Enter password", bg=FIELD, fg="#6e6e76",
                    font=font(16), bd=0, padx=0, pady=0)
    hint.bind("<Button-1>", lambda _: entry.focus_set())

    def show_hint(_=None):
        if entry.get():
            hint.place_forget()
        else:
            hint.place(x=px(3), rely=0.5, anchor="w")

    def submit(_=None):
        value = entry.get()
        if not value:
            return
        if check and not check(value):
            entry.delete(0, "end")
            show_hint()
            c.itemconfigure(note, text="Wrong password. Try again.",
                            fill=ERROR)
            return
        result["value"] = value
        win.destroy()

    def cancel(_=None):
        win.destroy()

    def clickable(tag, action):
        c.tag_bind(tag, "<Button-1>", action)
        c.tag_bind(tag, "<Enter>", lambda _: c.config(cursor="hand2"))
        c.tag_bind(tag, "<Leave>", lambda _: c.config(cursor=""))

    c.create_text(px(321 - 95), px(224), text="Cancel", fill=MUTED,
                  font=font(16), tags="cancel")
    rounded(c, px(280), px(207), px(369), px(242), px(10), fill=TEXT,
            outline="", tags="ok")
    c.create_text(px(324), px(224), text=button, fill="#111113",
                  font=font(16), tags="ok")
    clickable("cancel", cancel)
    clickable("ok", submit)
    entry.bind("<KeyRelease>", show_hint)
    win.bind("<Return>", submit)
    win.bind("<Escape>", cancel)
    show_hint()

    win.update_idletasks()
    x = (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2
    y = (win.winfo_screenheight() - win.winfo_reqheight()) // 2
    win.geometry(f"+{x}+{y}")
    try:  # soft rounded corners on Windows 11
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 33, ctypes.byref(ctypes.c_int(2)), 4)
    except (AttributeError, OSError):
        pass

    def focus():
        win.lift()
        entry.focus_force()
        win.grab_set()

    win.after(100, focus)
    open_dialogs.append(win)
    try:
        root.wait_window(win)
    finally:
        open_dialogs.remove(win)
    return result["value"]


def new_password(root):
    while True:
        first = dialog(root, "New master password", "Next",
                       "At least 8 characters",
                       check=None)
        if first is None:
            return None
        if len(first) < 8:
            continue
        if dialog(root, "Repeat it", "Save", "Type the same password again",
                  check=lambda v: v == first):
            return first


def sign_in(root):
    """Returns the data key, or None if cancelled."""
    if not (DATA / "keys.json").exists():
        password = new_password(root)
        if not password:
            return None
        key = os.urandom(32)
        code = "-".join(secrets.token_hex(2) for _ in range(6))
        root.clipboard_clear()
        root.clipboard_append(code)
        messagebox.showinfo("Recovery key", code + "\n\nWrite this on paper "
                            "now. It is also copied to your clipboard. Without "
                            "it, a forgotten password means lost files.")
        root.clipboard_clear()
        DATA.mkdir(parents=True, exist_ok=True)
        save_keys({"password": wrap(password, key),
                   "recovery": wrap(clean(code), key)})
        return key
    found = {}

    def check(value):
        stored = keys()
        found["key"] = unwrap(value, stored["password"])
        if found["key"] is None:
            found["key"] = unwrap(clean(value), stored["recovery"])
            found["recovered"] = found["key"] is not None
        return found["key"] is not None

    if not dialog(root, "Locksmith is locked", "Unlock",
                  "Master password or recovery key", check=check):
        return None
    if found.get("recovered"):
        password = new_password(root)
        if password:
            save_keys({**keys(), "password": wrap(password, found["key"])})
    return found["key"]


def correct(value):
    return unwrap(value, keys()["password"]) is not None


RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def starts_with_windows():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, "Locksmith")
        return True
    except OSError:
        return False


def toggle_startup():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                        winreg.KEY_SET_VALUE) as k:
        if starts_with_windows():
            winreg.DeleteValue(k, "Locksmith")
        else:
            winreg.SetValueEx(k, "Locksmith", 0, winreg.REG_SZ,
                              f'"{sys.executable}"')


def lock_image():
    im = Image.new("RGBA", (64, 64))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, 63, 63), 14, fill="black")
    d.arc((19, 10, 45, 40), 180, 360, fill="white", width=5)
    for x in (19, 41):
        d.rectangle((x, 24, x + 3, 31), fill="white")
    d.rounded_rectangle((15, 29, 49, 54), 5, fill="white")
    d.ellipse((29, 36, 35, 42), fill="black")
    d.rectangle((31, 41, 33, 48), fill="black")
    return im


def mount(vault, key):
    path = vault["path"]
    if path.exists():
        raise ValueError(f"{path} already exists as a normal folder.")
    memfs.InMemoryFileSystemOperations = Locked
    fs = memfs.create_memory_file_system(str(path), label="Locksmith",
                                         verbose=False)
    load(fs.operations, key, DATA / vault["store"])
    fs.start()
    vault["fs"], vault["ops"] = fs, fs.operations


def refusal(folder, vaults):
    """Why this folder can't be protected, or None."""
    if folder.drive.upper() != "D:" or folder.parent == folder:
        return "Pick a folder on D, not the whole drive."
    keep = [DATA, Path(r"D:\stuff\Locksmith"), Path(sys.executable).parent,
            Path(__file__).parent] + [v["path"] for v in vaults]
    for other in keep:
        a, b = (Path(os.path.normcase(os.path.abspath(p)))  # text only:
                for p in (folder, other))  # never touch a mounted folder
        if a == b or a in b.parents or b in a.parents:
            return f"It overlaps with {other}."
    if getattr(folder.lstat(), "st_file_attributes", 0) & 0x400:
        return "That folder is a link or cloud folder."
    return None


def run(root):
    key = sign_in(root)
    if key is None:
        return
    vaults, live = drop_empty_default(key, folder_list()), []
    for vault in vaults:
        vault["path"] = Path(vault["path"])
        try:
            mount(vault, key)
            live.append(vault)
        except Exception as error:
            messagebox.showerror("Locksmith", str(error))
    todo = queue.Queue()  # tray clicks arrive on another thread
    busy = [False]

    def lock_now():
        for v in live:
            v["ops"].until = 0

    def change():
        if dialog(root, "Change password", "Next", "Current password",
                  check=correct):
            password = new_password(root)
            if password:
                save_keys({**keys(), "password": wrap(password, key)})

    def protect():
        chosen = filedialog.askdirectory(initialdir="D:\\", mustexist=True,
                                         title="Folder to protect")
        if not chosen:
            return
        folder = Path(chosen)
        why = refusal(folder, vaults)
        if why:
            messagebox.showerror("Locksmith", why)
            return
        if not messagebox.askyesno("Locksmith", f"Protect {folder}?\n\nClose "
                                   "any open files from it first."):
            return
        backup = folder.with_name(folder.name + " (unencrypted backup)")
        vault = {"path": folder, "store": secrets.token_hex(8)}
        try:
            if backup.exists():
                raise ValueError(f"Remove or rename {backup} first.")
            encrypt_folder(folder, key, DATA / vault["store"])
            folder.rename(backup)
            try:
                mount(vault, key)
            except Exception:
                backup.rename(folder)
                raise
        except Exception as error:
            shutil.rmtree(DATA / vault["store"], ignore_errors=True)
            messagebox.showerror("Locksmith", f"Nothing changed.\n{error}")
            return
        vaults.append(vault)
        live.append(vault)
        save_folder_list(vaults)
        messagebox.showwarning("Locksmith", "Protected. The old files are still "
                               f"readable in:\n{backup}\n\nCheck the locked "
                               "folder, then Shift+Delete that backup.")

    def unprotect(vault):
        if not dialog(root, f"Unprotect {vault['path'].name}?", "Unprotect",
                      "Enter your master password", check=correct):
            return
        store = DATA / vault["store"]
        save(vault["ops"], key, store, final=True)
        vault["fs"].stop()
        try:
            restore(vault["ops"], vault["path"])
            recover(key, store, vault["path"] / "Deleted files")
        except OSError as error:
            messagebox.showerror("Locksmith", f"Could not restore. Your files "
                                 f"are still safe in storage.\n{error}")
            live.remove(vault)
            return
        live.remove(vault)
        vaults.remove(vault)
        save_folder_list(vaults)
        if vault["store"] == ".":
            for old in [*store.glob("*.blob"), store / "index.bin",
                        store / "trash.bin"]:
                old.unlink(missing_ok=True)
            shutil.rmtree(store / "trash", ignore_errors=True)
        else:
            shutil.rmtree(store, ignore_errors=True)

    def undelete():
        if not dialog(root, "Restore deleted files", "Restore",
                      "Enter your master password", check=correct):
            return
        out = Path(r"D:\stuff\Recovered")
        count = 0
        for v in live:
            save(v["ops"], key, DATA / v["store"])
            count += recover(key, DATA / v["store"], out / v["path"].name)
        messagebox.showinfo("Locksmith", f"{count} deleted file(s) copied to "
                            f"{out}. These copies are NOT locked.")

    def quit_app():
        try:
            for v in live:
                save(v["ops"], key, DATA / v["store"], final=True)
        except OSError as error:
            messagebox.showerror("Locksmith", f"Could not save: {error}")
            return
        root.quit()

    def later(action):
        return lambda: todo.put(action)

    item = pystray.MenuItem

    def menu():
        yield item("Protect a folder...", later(protect))
        if live:
            yield item("Stop protecting", pystray.Menu(*[
                item(v["path"].name, later(lambda v=v: unprotect(v)))
                for v in live]))
        yield item("Restore deleted files", later(undelete))
        yield item("Lock now", later(lock_now))
        yield item("Change password", later(change))
        if getattr(sys, "frozen", False):
            yield item("Start with Windows", later(toggle_startup),
                       checked=lambda _: starts_with_windows())
        yield item("Quit", later(quit_app))
        yield item("Made by Kushagra", None, enabled=False)

    tray = pystray.Icon("Locksmith", lock_image(), "Locksmith",
                        pystray.Menu(menu))
    tray.run_detached()

    def commands():
        if not busy[0] and not open_dialogs and not todo.empty():
            busy[0] = True
            try:
                todo.get()()
            except Exception:
                messagebox.showerror("Locksmith", traceback.format_exc())
            finally:
                busy[0] = False
                tray.update_menu()
        root.after(100, commands)

    def autosave():
        try:
            for v in live:
                save(v["ops"], key, DATA / v["store"])
            tray.title = "Locksmith"
        except OSError:
            if tray.title == "Locksmith":
                tray.title = "Locksmith: SAVE FAILED"
                tray.notify("Save failed. Check space on D.", "Locksmith")
        root.after(2000, autosave)

    def poll():
        if asking and not open_dialogs:
            ops = asking[0]
            name = next((v["path"].name for v in live if v["ops"] is ops), "Folder")
            if ops.purpose == "delete":
                if dialog(root, f"Delete from {name}?", "Delete",
                          "Enter your password to delete", check=correct):
                    ops.delete_until = time.time() + 10
                else:
                    ops.quiet_until = time.time() + 5
            elif dialog(root, f"{name} is locked", "Unlock",
                        "Enter your password to open it", check=correct):
                ops.until = time.time() + UNLOCK_SECONDS
                if ops not in waiting:  # Explorer gave up, so open it
                    for v in live:
                        if v["ops"] is ops:
                            os.startfile(v["path"])
            else:
                ops.quiet_until = time.time() + 5
            asking.clear()
            answered.set()
        root.after(50, poll)

    autosave()
    poll()
    commands()
    try:
        root.mainloop()
    finally:
        for v in live:
            v["ops"].quiet_until = float("inf")
        answered.set()
        for v in live:
            v["fs"].stop()
        tray.stop()


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.withdraw()
    one = ctypes.windll.kernel32.CreateMutexW(None, False, "LocksmithApp")
    if ctypes.windll.kernel32.GetLastError() == 183:  # already running
        messagebox.showinfo("Locksmith", "Already running. Look for the "
                            "lock icon near the clock.")
        return
    try:
        run(root)
    except Exception:
        messagebox.showerror("Locksmith error", traceback.format_exc())


if __name__ == "__main__":
    main()
