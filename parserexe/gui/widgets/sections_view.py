import tkinter as tk
from tkinter import ttk


class SectionsView:
    def __init__(self, parent):
        self.title = "Секции"
        self.frame = ttk.Frame(parent)
        self._setup_ui()

    def _setup_ui(self):
        columns = ("index", "name", "virtual_address", "virtual_size",
                   "raw_offset", "raw_size", "characteristics")

        self.tree = ttk.Treeview(self.frame, columns=columns, show="headings", height=15)

        self.tree.heading("index", text="#")
        self.tree.heading("name", text="Имя")
        self.tree.heading("virtual_address", text="Virtual Address")
        self.tree.heading("virtual_size", text="Virtual Size")
        self.tree.heading("raw_offset", text="Raw Offset")
        self.tree.heading("raw_size", text="Raw Size")
        self.tree.heading("characteristics", text="Characteristics")

        self.tree.column("index", width=40, anchor="center")
        self.tree.column("name", width=100, anchor="w")
        self.tree.column("virtual_address", width=120, anchor="center")
        self.tree.column("virtual_size", width=120, anchor="center")
        self.tree.column("raw_offset", width=120, anchor="center")
        self.tree.column("raw_size", width=120, anchor="center")
        self.tree.column("characteristics", width=400, anchor="w")

        vsb = ttk.Scrollbar(self.frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(self.frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        self.frame.grid_rowconfigure(0, weight=1)
        self.frame.grid_columnconfigure(0, weight=1)

        self.tree.bind('<<TreeviewSelect>>', self.on_select)


        self.details_frame = ttk.LabelFrame(self.frame, text="Детали секции")
        self.details_frame.grid(row=2, column=0, columnspan=2, sticky="ew", pady=10, padx=5)

        self.details_text = tk.Text(self.details_frame, height=8, wrap=tk.WORD)
        self.details_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

    def update_content(self, pe):
        for item in self.tree.get_children():
            self.tree.delete(item)

        for section in pe.sections:
            flags = ", ".join(section.get('characteristics_flags', []))[:50]
            self.tree.insert("", "end", values=(
                section['index'],
                section['name'],
                hex(section['virtual_address']),
                hex(section['virtual_size']),
                hex(section['pointer_to_raw_data']),
                hex(section['size_of_raw_data']),
                flags
            ))

    def on_select(self, event):
        selection = self.tree.selection()
        if not selection:
            return

        item = self.tree.item(selection[0])
        values = item['values']

        if len(values) >= 6:
            details = f"""
Информация о секции: {values[1]}
═══════════════════════════════════════

Индекс:          {values[0]}
Имя:             {values[1]}
Virtual Address: {values[2]}
Virtual Size:    {values[3]}
Raw Offset:      {values[4]}
Raw Size:        {values[5]}
Flags:           {values[6] if len(values) > 6 else 'N/A'}

"""
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(1.0, details)