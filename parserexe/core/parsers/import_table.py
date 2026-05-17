import struct
from typing import List, Dict, Optional
from parserexe.core.utils.rva_converter import RvaConverter


class ImportTableParser:
    def __init__(self, data: bytes, rva_converter: RvaConverter):
        self.data = data
        self.rva_converter = rva_converter

    def parse(self, import_rva: int) -> List[Dict]:
        if import_rva == 0:
            return []

        import_offset = self.rva_converter.rva_to_offset(import_rva)
        if import_offset is None:
            return []

        imports = []
        offset = import_offset

        while offset + 20 <= len(self.data):
            desc = self.data[offset:offset + 20]
            if desc == b'\x00' * 20:
                break

            original_first_thunk = struct.unpack_from("<I", desc, 0)[0]
            time_date_stamp = struct.unpack_from("<I", desc, 4)[0]
            forwarder_chain = struct.unpack_from("<I", desc, 8)[0]
            name_rva = struct.unpack_from("<I", desc, 12)[0]
            first_thunk_rva = struct.unpack_from("<I", desc, 16)[0]

            name_offset = self.rva_converter.rva_to_offset(name_rva)
            dll_name = self._read_string(name_offset) if name_offset else "Unknown"

            functions = []
            thunk_rva = first_thunk_rva if first_thunk_rva != 0 else original_first_thunk
            thunk_offset = self.rva_converter.rva_to_offset(thunk_rva)

            if thunk_offset:
                while thunk_offset + 4 <= len(self.data):
                    thunk_value = struct.unpack_from("<I", self.data, thunk_offset)[0]
                    if thunk_value == 0:
                        break

                    if thunk_value & 0x80000000:  # Import by ordinal
                        ordinal = thunk_value & 0xFFFF
                        functions.append({
                            'name': f"Ordinal_{ordinal}",
                            'ordinal': ordinal,
                            'by_name': False
                        })
                    else:  # Import by name
                        hint_name_offset = self.rva_converter.rva_to_offset(thunk_value)
                        if hint_name_offset:
                            hint = struct.unpack_from("<H", self.data, hint_name_offset)[0]
                            func_name = self._read_string(hint_name_offset + 2)
                            functions.append({
                                'name': func_name,
                                'hint': hint,
                                'by_name': True
                            })

                    thunk_offset += 4

            imports.append({
                'dll_name': dll_name,
                'functions': functions,
                'timestamp': time_date_stamp,
                'forwarder_chain': forwarder_chain,
                'function_count': len(functions)
            })

            offset += 20

        return imports

    def _read_string(self, offset: int, max_len: int = 256) -> str:
        if offset >= len(self.data):
            return ""

        end = offset
        while end < len(self.data) and self.data[end] != 0 and (end - offset) < max_len:
            end += 1

        return self.data[offset:end].decode('utf-8', errors='replace')