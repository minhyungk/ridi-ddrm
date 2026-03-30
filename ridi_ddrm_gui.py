import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Dict, List

from ridi_decrypt import (
    AUTO_DETECT_DEVICE_ID_HINT,
    auto_detect,
    book_infos,
    decrypt_to_disk,
    expected_output_path,
    infer_user_idx,
    library_path,
    verify,
)


class RidibooksDecryptorGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Ridibooks Decryptor")
        self.root.geometry("760x680")
        self.queue: "queue.Queue[tuple]" = queue.Queue()
        self.stop_flag = False
        self.book_check_vars: Dict[str, tk.BooleanVar] = {}
        self.book_infos_cache: List = []

        self._set_icon()
        self.setup_ui()
        self.root.after(100, self.process_queue)

    def _set_icon(self) -> None:
        try:
            import os
            import sys

            if sys.platform != "win32":
                return
            base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
            icon_path = os.path.join(base, "icon.ico")
            if os.path.exists(icon_path):
                self.root.iconbitmap(icon_path)
        except Exception:
            pass

    def setup_ui(self) -> None:
        main = ttk.Frame(self.root, padding="10")
        main.grid(row=0, column=0, sticky=(tk.N, tk.S, tk.E, tk.W))

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(14, weight=1)

        ttk.Label(
            main,
            text="Ridibooks Decryptor",
            font=("Helvetica", 16, "bold"),
        ).grid(row=0, column=0, columnspan=3, pady=(0, 16))

        ttk.Button(
            main,
            text="Auto Detect Credentials",
            command=self.auto_detect_credentials,
        ).grid(row=1, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(0, 10))

        ttk.Label(main, text="Device ID:").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.device_id_var = tk.StringVar()
        ttk.Entry(main, textvariable=self.device_id_var, width=52).grid(
            row=2, column=1, columnspan=2, sticky=(tk.W, tk.E), padx=(6, 0), pady=5
        )

        self.device_count_label = ttk.Label(main, text="0/36 characters\nOpen an ebook in ridibooks app if auto detection doesn't work", foreground="gray")
        self.device_count_label.grid(row=3, column=1, sticky=tk.W, padx=(6, 0))
        self.device_id_var.trace_add("write", self.update_device_id_count)

        ttk.Label(main, text="User Index:").grid(row=4, column=0, sticky=tk.W, pady=5)
        self.user_idx_var = tk.StringVar()
        ttk.Entry(main, textvariable=self.user_idx_var, width=52).grid(
            row=4, column=1, columnspan=2, sticky=(tk.W, tk.E), padx=(6, 0), pady=5
        )

        ttk.Label(main, text="Book Library Folder:").grid(row=5, column=0, sticky=tk.W, pady=5)
        self.library_dir_var = tk.StringVar()
        ttk.Entry(main, textvariable=self.library_dir_var, width=44).grid(
            row=5, column=1, sticky=(tk.W, tk.E), padx=(6, 0), pady=5
        )
        ttk.Button(main, text="Browse...", command=self.browse_library_dir).grid(
            row=5, column=2, padx=(6, 0), pady=5
        )

        ttk.Label(main, text="Output Folder:").grid(row=6, column=0, sticky=tk.W, pady=5)
        self.output_dir_var = tk.StringVar(value=str(Path.cwd() / "DRM-REMOVED"))
        self.output_dir_var.trace_add("write", self.on_output_dir_change)
        ttk.Entry(main, textvariable=self.output_dir_var, width=44).grid(
            row=6, column=1, sticky=(tk.W, tk.E), padx=(6, 0), pady=5
        )
        ttk.Button(main, text="Browse...", command=self.browse_output_dir).grid(
            row=6, column=2, padx=(6, 0), pady=5
        )

        ttk.Label(main, text="Book ID (optional):").grid(row=7, column=0, sticky=tk.W, pady=5)
        self.book_id_var = tk.StringVar()
        ttk.Entry(main, textvariable=self.book_id_var, width=52).grid(
            row=7, column=1, columnspan=2, sticky=(tk.W, tk.E), padx=(6, 0), pady=5
        )

        list_frame = ttk.LabelFrame(main, text="Select Books (optional)", padding="5")
        list_frame.grid(row=8, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=8)
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(1, weight=1)

        list_buttons = ttk.Frame(list_frame)
        list_buttons.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 6))
        ttk.Button(list_buttons, text="Load Books", command=self.load_books_for_selection).grid(row=0, column=0, padx=(0, 6))
        ttk.Button(list_buttons, text="Select All", command=self.select_all_books).grid(row=0, column=1, padx=6)
        ttk.Button(list_buttons, text="Clear Selection", command=self.clear_book_selection).grid(row=0, column=2, padx=6)

        self.book_list_canvas = tk.Canvas(list_frame, height=140, highlightthickness=0)
        self.book_list_canvas.grid(row=1, column=0, sticky=(tk.W, tk.E))
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.book_list_canvas.yview)
        scrollbar.grid(row=1, column=1, sticky=(tk.N, tk.S))
        self.book_list_canvas.configure(yscrollcommand=scrollbar.set)

        self.book_list_inner = ttk.Frame(self.book_list_canvas)
        self.book_list_window = self.book_list_canvas.create_window((0, 0), window=self.book_list_inner, anchor="nw")
        self.book_list_inner.bind("<Configure>", self._update_book_list_scrollregion)
        self.book_list_canvas.bind("<Configure>", self._resize_book_list_window)

        self.book_list_hint = ttk.Label(
            list_frame,
            text="No books loaded. Use 'Load Books' after setting User Index or Library Folder.",
            foreground="gray",
            wraplength=700,
            justify=tk.LEFT,
        )
        self.book_list_hint.grid(row=2, column=0, sticky=tk.W, pady=(6, 0))

        self.debug_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(main, text="Debug mode", variable=self.debug_var).grid(
            row=9, column=0, columnspan=2, sticky=tk.W, pady=8
        )

        buttons = ttk.Frame(main)
        buttons.grid(row=10, column=0, columnspan=3, pady=8)
        self.decrypt_button = ttk.Button(buttons, text="Decrypt Books", command=self.start_decryption)
        self.decrypt_button.grid(row=0, column=0, padx=5)
        self.stop_button = ttk.Button(buttons, text="Stop", command=self.stop_decryption, state="disabled")
        self.stop_button.grid(row=0, column=1, padx=5)
        ttk.Button(buttons, text="Clear Output", command=self.clear_output).grid(row=0, column=2, padx=5)

        self.progress = ttk.Progressbar(main, mode="indeterminate")
        self.progress.grid(row=11, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=8)

        self.status_label = ttk.Label(main, text="Ready", foreground="blue")
        self.status_label.grid(row=12, column=0, columnspan=3, sticky=tk.W, pady=(0, 6))

        output_frame = ttk.LabelFrame(main, text="Output", padding="5")
        output_frame.grid(row=13, column=0, columnspan=3, sticky=(tk.N, tk.S, tk.E, tk.W), pady=8)
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)

        self.output_text = scrolledtext.ScrolledText(output_frame, height=18, width=84, wrap=tk.WORD)
        self.output_text.grid(row=0, column=0, sticky=(tk.N, tk.S, tk.E, tk.W))
        self.output_text.tag_config("info", foreground="black")
        self.output_text.tag_config("success", foreground="green")
        self.output_text.tag_config("error", foreground="red")

        help_text = (
            "Leave User Index or Book Library Folder empty to use detected defaults. "
            "This GUI uses the Cryptodome-based decryptor and supports EPUB, PDF, and manga ZIP."
        )
        ttk.Label(main, text=help_text, foreground="gray", wraplength=720).grid(
            row=14, column=0, columnspan=3, sticky=tk.W, pady=(6, 0)
        )

        default_user_idx = infer_user_idx()
        if default_user_idx:
            self.user_idx_var.set(default_user_idx)
            try:
                self.library_dir_var.set(str(library_path(default_user_idx)))
            except Exception:
                pass
        self.load_books_for_selection()

    def update_device_id_count(self, *_args) -> None:
        count = len(self.device_id_var.get().strip())
        self.device_count_label.config(text=f"{count}/36 characters")
        if count == 36:
            self.device_count_label.config(foreground="green")
            if self.book_infos_cache:
                self.load_books_for_selection()
        elif count > 36:
            self.device_count_label.config(foreground="red")
        else:
            self.device_count_label.config(foreground="gray")
            if count == 0 and self.book_infos_cache:
                self.load_books_for_selection()

    def auto_detect_credentials(self) -> None:
        self.status_label.config(text="Auto-detecting...", foreground="blue")

        def worker() -> None:
            try:
                device_id, user_idx = auto_detect(debug=self.debug_var.get())
                self.queue.put(("auto_detect", device_id, user_idx))
            except Exception as exc:
                self.queue.put(("auto_detect_error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def browse_library_dir(self) -> None:
        initial = self.library_dir_var.get().strip() or str(Path.cwd())
        directory = filedialog.askdirectory(initialdir=initial)
        if directory:
            self.library_dir_var.set(directory)
            self.load_books_for_selection()

    def browse_output_dir(self) -> None:
        initial = self.output_dir_var.get().strip() or str(Path.cwd())
        directory = filedialog.askdirectory(initialdir=initial)
        if directory:
            self.output_dir_var.set(directory)

    def on_output_dir_change(self, *_args) -> None:
        if self.book_infos_cache:
            self.load_books_for_selection()

    def _update_book_list_scrollregion(self, _event=None) -> None:
        self.book_list_canvas.configure(scrollregion=self.book_list_canvas.bbox("all"))

    def _resize_book_list_window(self, event) -> None:
        self.book_list_canvas.itemconfigure(self.book_list_window, width=event.width)

    def _resolve_library_path_for_books(self) -> Path:
        library_dir = self.library_dir_var.get().strip()
        user_idx = self.user_idx_var.get().strip() or (infer_user_idx() or "")
        if library_dir:
            return Path(library_dir)
        return library_path(user_idx)

    def load_books_for_selection(self) -> None:
        for child in self.book_list_inner.winfo_children():
            child.destroy()

        self.book_check_vars.clear()
        self.book_infos_cache = []

        try:
            lib_path = self._resolve_library_path_for_books()
        except Exception:
            self.book_list_hint.config(text="Set User Index or Library Folder first.", foreground="gray")
            return

        if not lib_path.exists():
            self.book_list_hint.config(text=f"Library path not found: {lib_path}", foreground="red")
            return

        infos = sorted(book_infos(lib_path), key=lambda info: info.id)
        self.book_infos_cache = infos
        if not infos:
            self.book_list_hint.config(text="No supported books found in the current library.", foreground="gray")
            return

        output_dir = Path(self.output_dir_var.get().strip()) if self.output_dir_var.get().strip() else None
        device_id = self.device_id_var.get().strip()
        can_resolve_standard_duplicates = len(device_id) == 36 and output_dir is not None

        for row, info in enumerate(infos):
            var = tk.BooleanVar(value=False)
            self.book_check_vars[info.id] = var
            label = f"{info.id}.{info.format.extension()}"

            duplicate = False
            if output_dir is not None:
                try:
                    if info.format.value == "zip":
                        duplicate = (output_dir / info.id).exists()
                    elif can_resolve_standard_duplicates:
                        duplicate = expected_output_path(info, device_id, output_dir).exists()
                except Exception:
                    duplicate = False

            if duplicate:
                label = f"{label} (duplicate)"
            ttk.Checkbutton(self.book_list_inner, text=label, variable=var).grid(
                row=row, column=0, sticky=tk.W, pady=1
            )

        hint = f"Loaded {len(infos)} book(s). Checked items take priority over the Book ID field."
        if output_dir is not None and len(device_id) != 36:
            hint += "\nDuplicate detection for EPUB/PDF needs a valid Device ID."
        self.book_list_hint.config(text=hint, foreground="gray")

    def select_all_books(self) -> None:
        for var in self.book_check_vars.values():
            var.set(True)

    def clear_book_selection(self) -> None:
        for var in self.book_check_vars.values():
            var.set(False)

    def selected_book_ids(self) -> List[str]:
        return [book_id for book_id, var in self.book_check_vars.items() if var.get()]

    def clear_output(self) -> None:
        self.output_text.delete("1.0", tk.END)

    def process_queue(self) -> None:
        try:
            while True:
                item = self.queue.get_nowait()
                kind = item[0]

                if kind == "log":
                    _, message, tag = item
                    start = self.output_text.index(tk.END)
                    self.output_text.insert(tk.END, message + "\n")
                    end = self.output_text.index(tk.END)
                    self.output_text.tag_add(tag, start, end)
                    self.output_text.see(tk.END)

                elif kind == "status":
                    _, text, color = item
                    self.status_label.config(text=text, foreground=color)

                elif kind == "progress":
                    _, action = item
                    if action == "start":
                        self.progress.start(10)
                    else:
                        self.progress.stop()

                elif kind == "done":
                    self.decrypt_button.config(state="normal")
                    self.stop_button.config(state="disabled")
                    self.progress.stop()

                elif kind == "auto_detect":
                    _, device_id, user_idx = item
                    found = []
                    if device_id:
                        self.device_id_var.set(device_id)
                        found.append("Device ID")
                    if user_idx:
                        self.user_idx_var.set(user_idx)
                        found.append("User Index")
                        if not self.library_dir_var.get().strip():
                            try:
                                self.library_dir_var.set(str(library_path(user_idx)))
                            except Exception:
                                pass
                    if found:
                        self.status_label.config(
                            text=f"Auto-detected: {', '.join(found)}",
                            foreground="green",
                        )
                        self.load_books_for_selection()
                    else:
                        self.log(AUTO_DETECT_DEVICE_ID_HINT, "error")
                        self.status_label.config(
                            text="Could not auto-detect device_id",
                            foreground="red",
                        )

                elif kind == "auto_detect_error":
                    _, message = item
                    self.status_label.config(text=f"Auto-detect error: {message}", foreground="red")

        except queue.Empty:
            pass
        finally:
            self.root.after(100, self.process_queue)

    def log(self, message: str, tag: str = "info") -> None:
        self.queue.put(("log", message, tag))

    def start_decryption(self) -> None:
        device_id = self.device_id_var.get().strip()
        user_idx = self.user_idx_var.get().strip() or (infer_user_idx() or "")
        library_dir = self.library_dir_var.get().strip()
        output_dir = Path(self.output_dir_var.get().strip())
        book_id = self.book_id_var.get().strip()
        selected_book_ids = self.selected_book_ids()

        if not device_id or not user_idx:
            try:
                auto_device, auto_user = auto_detect(debug=self.debug_var.get())
                if not device_id and auto_device:
                    device_id = auto_device
                    self.device_id_var.set(device_id)
                if not user_idx and auto_user:
                    user_idx = auto_user
                    self.user_idx_var.set(user_idx)
            except Exception:
                pass

        try:
            verify(device_id, user_idx)
        except ValueError as exc:
            if not device_id:
                messagebox.showerror("Device ID Missing", AUTO_DETECT_DEVICE_ID_HINT)
                self.log(AUTO_DETECT_DEVICE_ID_HINT, "error")
                return
            messagebox.showerror("Invalid Input", str(exc))
            return

        if library_dir:
            lib_path = Path(library_dir)
        else:
            try:
                lib_path = library_path(user_idx)
                self.library_dir_var.set(str(lib_path))
            except Exception as exc:
                messagebox.showerror("Library Path Error", str(exc))
                return

        if not lib_path.exists():
            messagebox.showerror("Invalid Library Folder", f"Library path does not exist:\n{lib_path}")
            return

        output_dir.mkdir(parents=True, exist_ok=True)

        self.decrypt_button.config(state="disabled")
        self.stop_button.config(state="normal")
        self.stop_flag = False
        self.clear_output()

        thread = threading.Thread(
            target=self.decrypt_worker,
            args=(device_id, lib_path, output_dir, book_id, selected_book_ids, self.debug_var.get()),
            daemon=True,
        )
        thread.start()

    def stop_decryption(self) -> None:
        self.stop_flag = True
        self.queue.put(("status", "Stopping...", "orange"))

    def decrypt_worker(
        self,
        device_id: str,
        lib_path: Path,
        output_dir: Path,
        book_id: str,
        selected_book_ids: List[str],
        debug: bool,
    ) -> None:
        success_count = 0
        skip_count = 0
        fail_count = 0
        try:
            self.queue.put(("progress", "start"))
            self.queue.put(("status", "Scanning library...", "blue"))

            infos = book_infos(lib_path)
            if selected_book_ids:
                selected = set(selected_book_ids)
                infos = [info for info in infos if info.id in selected]
            elif book_id:
                infos = [info for info in infos if info.id == book_id]

            if not infos:
                self.log("No supported books found in the selected library folder.", "error")
                self.queue.put(("status", "No books found", "red"))
                return

            self.log(f"Library folder: {lib_path}")
            self.log(f"Found {len(infos)} supported book(s).", "success")
            self.queue.put(("status", f"Decrypting {len(infos)} book(s)...", "blue"))

            for index, info in enumerate(infos, start=1):
                if self.stop_flag:
                    self.log("Decryption stopped by user.", "error")
                    self.queue.put(("status", "Stopped", "orange"))
                    break

                self.log(f'[{index}/{len(infos)}] Decrypting "{info.id}.{info.format.extension()}"...')
                try:
                    result = decrypt_to_disk(info, device_id, output_dir, debug)
                    if result.skipped:
                        self.log(f"  Skipped existing: {result.path}", "info")
                        skip_count += 1
                    else:
                        self.log(f"  Wrote: {result.path}", "success")
                        success_count += 1
                except Exception as exc:
                    self.log(f"  Failed: {exc}", "error")
                    fail_count += 1
                    if debug:
                        import traceback

                        self.log(traceback.format_exc().rstrip(), "error")

            self.log("-" * 56)
            self.log(f"Successful: {success_count}", "success")
            if skip_count:
                self.log(f"Skipped existing: {skip_count}")
            if fail_count:
                self.log(f"Failed: {fail_count}", "error")
            self.log(f"Output folder: {output_dir}")

            if not self.stop_flag:
                color = "green" if fail_count == 0 else "orange"
                self.queue.put(("status", f"Done: {success_count} succeeded, {skip_count} skipped, {fail_count} failed", color))

        except Exception as exc:
            self.log(f"Fatal error: {exc}", "error")
            if debug:
                import traceback

                self.log(traceback.format_exc().rstrip(), "error")
            self.queue.put(("status", "Error occurred", "red"))
        finally:
            self.queue.put(("progress", "stop"))
            self.queue.put(("done",))


def main() -> None:
    root = tk.Tk()
    RidibooksDecryptorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
