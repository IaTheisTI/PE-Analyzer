import struct
from typing import List, Dict, Optional
from parserexe.core.utils.rva_converter import RvaConverter


class ExportTableParser:
    def __init__(self, data: bytes, rva_converter: RvaConverter):
        self.data = data
        self.rva_converter = rva_converter

    def parse(self, export_rva: int) -> Optional[Dict]:
        if export_rva == 0:
            return None

        export_offset = self.rva_converter.rva_to_offset(export_rva)
        if export_offset is None or export_offset + 40 > len(self.data):
            return None

        export_data = struct.unpack_from(
            "<IIHHIIIIIIII",
            self.data,
            export_offset
        )

        characteristics = export_data[0]
        timestamp = export_data[1]
        major_version = export_data[2]
        minor_version = export_data[3]
        name_rva = export_data[4]
        base_ordinal = export_data[5]
        num_functions = export_data[6]
        num_names = export_data[7]
        addr_functions_rva = export_data[8]
        addr_names_rva = export_data[9]
        addr_ordinals_rva = export_data[10]

        name_offset = self.rva_converter.rva_to_offset(name_rva)
        dll_name = self._read_string(name_offset) if name_offset else "Unknown"

        functions = self._parse_functions(
            addr_functions_rva, addr_names_rva, addr_ordinals_rva,
            num_functions, num_names, base_ordinal
        )

        return {
            'dll_name': dll_name,
            'characteristics': characteristics,
            'timestamp': timestamp,
            'major_version': major_version,
            'minor_version': minor_version,
            'base_ordinal': base_ordinal,
            'num_functions': num_functions,
            'num_names': num_names,
            'functions': functions
        }

    def _parse_functions(self, addr_functions_rva: int, addr_names_rva: int,
                         addr_ordinals_rva: int, num_functions: int,
                         num_names: int, base_ordinal: int) -> List[Dict]:
        functions = []

        addr_functions_offset = self.rva_converter.rva_to_offset(addr_functions_rva)
        addr_names_offset = self.rva_converter.rva_to_offset(addr_names_rva)
        addr_ordinals_offset = self.rva_converter.rva_to_offset(addr_ordinals_rva)

        if addr_functions_offset is None:
            return functions

        max_functions = min(num_functions, 5000)
        max_names = min(num_names, max_functions)

        ordinal_to_name = {}
        for i in range(max_names):
            if addr_names_offset and addr_ordinals_offset:
                try:
                    name_rva = struct.unpack_from("<I", self.data, addr_names_offset + i * 4)[0]
                    ordinal = struct.unpack_from("<H", self.data, addr_ordinals_offset + i * 2)[0]
                    name_offset = self.rva_converter.rva_to_offset(name_rva)
                    func_name = self._read_string(name_offset) if name_offset else f"func_{ordinal}"
                    ordinal_to_name[ordinal] = func_name
                except (struct.error, IndexError):
                    continue

        for i in range(max_functions):
            try:
                func_rva = struct.unpack_from("<I", self.data, addr_functions_offset + i * 4)[0]
                if func_rva == 0:
                    continue

                ordinal = base_ordinal + i
                func_name = ordinal_to_name.get(i, f"Ordinal_{ordinal}")

                is_forwarder = False
                forwarder_name = ""
                func_offset = self.rva_converter.rva_to_offset(func_rva)
                if func_offset:
                    test_string = self._read_string(func_offset, max_len=50)
                    if test_string and ('.' in test_string or test_string.startswith('_')):
                        is_forwarder = True
                        forwarder_name = test_string

                functions.append({
                    'name': func_name,
                    'ordinal': ordinal,
                    'rva': func_rva,
                    'is_forwarder': is_forwarder,
                    'forwarder_name': forwarder_name if is_forwarder else ''
                })
            except (struct.error, IndexError):
                continue

        return functions

    def _read_string(self, offset: int, max_len: int = 256) -> str:
        if offset >= len(self.data):
            return ""

        end = offset
        while end < len(self.data) and self.data[end] != 0 and (end - offset) < max_len:
            end += 1

        return self.data[offset:end].decode('utf-8', errors='replace')