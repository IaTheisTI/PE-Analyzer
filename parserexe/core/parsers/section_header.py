import struct
from typing import List, Dict


class SectionParser:
    SECTION_SIZE = 40

    def __init__(self, data: bytes, pe_offset: int):
        self.data = data
        self.pe_offset = pe_offset

    def parse(self, opt_header_offset: int, section_count: int) -> List[Dict]:
        sections = []

        section_table_offset = opt_header_offset + struct.unpack_from(
            "<H", self.data, self.pe_offset + 20
        )[0]

        for i in range(section_count):
            offset = section_table_offset + i * self.SECTION_SIZE
            if offset + self.SECTION_SIZE > len(self.data):
                break

            section_data = self.data[offset:offset + self.SECTION_SIZE]

            name = section_data[:8].rstrip(b'\x00').decode('ascii', errors='replace')
            virtual_size = struct.unpack_from("<I", section_data, 8)[0]
            virtual_address = struct.unpack_from("<I", section_data, 12)[0]
            size_of_raw_data = struct.unpack_from("<I", section_data, 16)[0]
            pointer_to_raw_data = struct.unpack_from("<I", section_data, 20)[0]
            pointer_to_relocations = struct.unpack_from("<I", section_data, 24)[0]
            pointer_to_linenumbers = struct.unpack_from("<I", section_data, 28)[0]
            number_of_relocations = struct.unpack_from("<H", section_data, 32)[0]
            number_of_linenumbers = struct.unpack_from("<H", section_data, 34)[0]
            characteristics = struct.unpack_from("<I", section_data, 36)[0]

            sections.append({
                'index': i,
                'name': name,
                'virtual_size': virtual_size,
                'virtual_address': virtual_address,
                'size_of_raw_data': size_of_raw_data,
                'pointer_to_raw_data': pointer_to_raw_data,
                'pointer_to_relocations': pointer_to_relocations,
                'pointer_to_linenumbers': pointer_to_linenumbers,
                'number_of_relocations': number_of_relocations,
                'number_of_linenumbers': number_of_linenumbers,
                'characteristics': characteristics,
                'characteristics_flags': self._parse_section_flags(characteristics)
            })

        return sections

    @staticmethod
    def _parse_section_flags(flags: int) -> List[str]:
        section_flags = []
        flags_map = {
            0x00000020: "CODE",
            0x00000040: "INITIALIZED_DATA",
            0x00000080: "UNINITIALIZED_DATA",
            0x02000000: "MEM_SHARED",
            0x04000000: "MEM_EXECUTE",
            0x08000000: "MEM_READ",
            0x10000000: "MEM_WRITE",
            0x20000000: "MEM_DISCARDABLE",
            0x40000000: "MEM_NOT_CACHED",
            0x80000000: "MEM_NOT_PAGED"
        }

        for flag, name in flags_map.items():
            if flags & flag:
                section_flags.append(name)

        return section_flags