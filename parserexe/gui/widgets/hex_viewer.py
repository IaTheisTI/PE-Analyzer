import tkinter as tk
from tkinter import ttk, messagebox


class HexViewer:
    def __init__(self, parent):
        self.title = "HEX просмотр"
        self.frame = ttk.Frame(parent)
        self.current_pe = None
        self._setup_ui()

    def _setup_ui(self):
        control_frame = ttk.Frame(self.frame)
        control_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(control_frame, text="Секция:").pack(side=tk.LEFT, padx=5)
        self.section_combo = ttk.Combobox(control_frame, state="readonly", width=20)
        self.section_combo.pack(side=tk.LEFT, padx=5)
        self.section_combo.bind('<<ComboboxSelected>>', self.load_hex)

        ttk.Label(control_frame, text="Смещение:").pack(side=tk.LEFT, padx=5)
        self.offset_var = tk.StringVar(value="0")
        self.offset_entry = ttk.Entry(control_frame, textvariable=self.offset_var, width=12)
        self.offset_entry.pack(side=tk.LEFT, padx=5)

        self.go_btn = ttk.Button(control_frame, text="Перейти", command=self.jump_to_offset)
        self.go_btn.pack(side=tk.LEFT, padx=5)

        self.hex_text = tk.Text(self.frame, wrap=tk.NONE, font=('Courier New', 10))
        self.hex_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        vsb = ttk.Scrollbar(self.frame, orient="vertical", command=self.hex_text.yview)
        hsb = ttk.Scrollbar(self.frame, orient="horizontal", command=self.hex_text.xview)
        self.hex_text.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        hsb.pack(side=tk.BOTTOM, fill=tk.X)

        self.current_offset = 0

    def update_content(self, pe):
        self.current_pe = pe

        sections = [f"{i}: {s['name']} (0x{s['pointer_to_raw_data']:X})"
                    for i, s in enumerate(pe.sections)]
        self.section_combo['values'] = sections
        if sections:
            self.section_combo.current(0)
            self.load_hex()

    def load_hex(self, event=None):
        if not self.current_pe:
            return

        section_index = self.section_combo.current()
        if section_index < 0:
            return

        section = self.current_pe.sections[section_index]
        offset = section['pointer_to_raw_data']
        size = min(section['size_of_raw_data'], 65536)

        data = self.current_pe.data[offset:offset + size]

        self.hex_text.delete(1.0, tk.END)

        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]

            line = f"{offset + i:08X}  "

            hex_part = ' '.join(f"{b:02X}" for b in chunk)
            hex_part = hex_part.ljust(48)
            line += hex_part + "  "

            ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            line += ascii_part

            self.hex_text.insert(tk.END, line + "\n")

        self.current_offset = offset
        self.offset_var.set(hex(offset))

    def jump_to_offset(self):
        try:
            offset_str = self.offset_var.get().strip()
            if offset_str.startswith('0x'):
                offset = int(offset_str, 16)
            else:
                offset = int(offset_str)

            if offset < 0 or offset >= len(self.current_pe.data):
                messagebox.showerror("Ошибка", "Смещение вне диапазона")
                return

            for i, section in enumerate(self.current_pe.sections):
                start = section['pointer_to_raw_data']
                end = start + section['size_of_raw_data']
                if start <= offset < end:
                    self.section_combo.current(i)
                    break

            self.load_hex()

            line_number = (offset - self.current_offset) // 16 + 1
            self.hex_text.see(f"{line_number}.0")

        except ValueError:
            messagebox.showerror("Ошибка", "Неверный формат смещения")