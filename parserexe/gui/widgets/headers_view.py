import tkinter as tk
from tkinter import ttk


class HeadersView:
    def __init__(self, parent):
        self.title = "Заголовки"
        self.frame = ttk.Frame(parent)
        self._setup_ui()

    def _setup_ui(self):
        canvas = tk.Canvas(self.frame)
        scrollbar = ttk.Scrollbar(self.frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        style = ttk.Style()
        style.configure("Header.TLabel", font=('Arial', 12, 'bold'), foreground='#2E86C1')
        style.configure("Subheader.TLabel", font=('Arial', 10, 'bold'))

        self.content_frame = scrollable_frame

    def update_content(self, pe):
        for widget in self.content_frame.winfo_children():
            widget.destroy()

        row = 0

        # DOS Header
        ttk.Label(self.content_frame, text="DOS HEADER", style="Header.TLabel").grid(row=row, column=0, columnspan=2,
                                                                                     sticky='w', pady=(10, 5))
        row += 1

        dos_info = [
            ("Сигнатура", "MZ"),
            ("PE смещение", hex(pe.pe_offset)),
        ]

        for label, value in dos_info:
            ttk.Label(self.content_frame, text=f"  {label}:", style="Subheader.TLabel").grid(row=row, column=0,
                                                                                             sticky='w', padx=20)
            ttk.Label(self.content_frame, text=str(value)).grid(row=row, column=1, sticky='w')
            row += 1

        ttk.Label(self.content_frame, text="FILE HEADER (COFF)", style="Header.TLabel").grid(row=row, column=0,
                                                                                             columnspan=2, sticky='w',
                                                                                             pady=(15, 5))
        row += 1

        if pe.file_header:
            file_info = [
                ("Machine", pe.file_header.get('machine_name', 'Unknown')),
                ("Number of Sections", pe.file_header.get('number_of_sections', 0)),
                ("Time Date Stamp", pe.file_header.get('time_date_stamp_str', 'Unknown')),
                ("Pointer to Symbol Table", hex(pe.file_header.get('pointer_to_symbol_table', 0))),
                ("Number of Symbols", pe.file_header.get('number_of_symbols', 0)),
                ("Size of Optional Header", f"{pe.file_header.get('size_of_optional_header', 0)} байт"),
                ("Characteristics", ", ".join(pe.file_header.get('characteristics_flags', []))),
            ]

            for label, value in file_info:
                ttk.Label(self.content_frame, text=f"  {label}:", style="Subheader.TLabel").grid(row=row, column=0,
                                                                                                 sticky='w', padx=20)
                ttk.Label(self.content_frame, text=str(value), wraplength=600).grid(row=row, column=1, sticky='w')
                row += 1

        ttk.Label(self.content_frame, text="OPTIONAL HEADER", style="Header.TLabel").grid(row=row, column=0,
                                                                                          columnspan=2, sticky='w',
                                                                                          pady=(15, 5))
        row += 1

        if pe.optional_header:
            opt_info = [
                ("Magic", hex(pe.optional_header.get('magic', 0))),
                ("Type", "64-bit (PE32+)" if pe.optional_header.get('is_64bit') else "32-bit (PE32)"),
                ("Major Linker Version", pe.optional_header.get('major_linker_version', 0)),
                ("Minor Linker Version", pe.optional_header.get('minor_linker_version', 0)),
                ("Size of Code", hex(pe.optional_header.get('size_of_code', 0))),
                ("Size of Initialized Data", hex(pe.optional_header.get('size_of_initialized_data', 0))),
                ("Size of Uninitialized Data", hex(pe.optional_header.get('size_of_uninitialized_data', 0))),
                ("Address of Entry Point", hex(pe.optional_header.get('address_of_entry_point', 0))),
                ("Base of Code", hex(pe.optional_header.get('base_of_code', 0))),
                ("Image Base", hex(pe.optional_header.get('image_base', 0))),
                ("Section Alignment", hex(pe.optional_header.get('section_alignment', 0))),
                ("File Alignment", hex(pe.optional_header.get('file_alignment', 0))),
                ("Major OS Version", pe.optional_header.get('major_os_version', 0)),
                ("Minor OS Version", pe.optional_header.get('minor_os_version', 0)),
                ("Major Image Version", pe.optional_header.get('major_image_version', 0)),
                ("Minor Image Version", pe.optional_header.get('minor_image_version', 0)),
                ("Major Subsystem Version", pe.optional_header.get('major_subsystem_version', 0)),
                ("Minor Subsystem Version", pe.optional_header.get('minor_subsystem_version', 0)),
                ("Size of Image", hex(pe.optional_header.get('size_of_image', 0))),
                ("Size of Headers", hex(pe.optional_header.get('size_of_headers', 0))),
                ("Check Sum", hex(pe.optional_header.get('check_sum', 0))),
                ("Subsystem", pe.optional_header.get('subsystem', 0)),
                ("DLL Characteristics", hex(pe.optional_header.get('dll_characteristics', 0))),
                ("Number of RVA and Sizes", pe.optional_header.get('number_of_rva_and_sizes', 0)),
            ]

            for label, value in opt_info:
                ttk.Label(self.content_frame, text=f"  {label}:", style="Subheader.TLabel").grid(row=row, column=0,
                                                                                                 sticky='w', padx=20)
                ttk.Label(self.content_frame, text=str(value)).grid(row=row, column=1, sticky='w')
                row += 1