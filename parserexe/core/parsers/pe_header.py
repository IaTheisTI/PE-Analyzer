import struct
import datetime
from typing import Tuple, Dict, Optional, List
from parserexe.core.exceptions import InvalidPEFile


class PeHeaderParser:
    PE_SIGNATURE = b'PE\0\0'

    def __init__(self, data: bytes, pe_offset: int):
        self.data = data
        self.pe_offset = pe_offset
        self.file_header = None
        self.optional_header = None

    def parse(self) -> Tuple[int, int]:
        if self.pe_offset + 4 > len(self.data):
            raise InvalidPEFile("PE заголовок выходит за границы файла")

        magic = self.data[self.pe_offset:self.pe_offset + 4]
        if magic != self.PE_SIGNATURE:
            raise InvalidPEFile(f"Не найден PE заголовок. Найдено: {magic}")

        file_header_offset = self.pe_offset + 4

        machine = struct.unpack_from("<H", self.data, file_header_offset)[0]
        number_of_sections = struct.unpack_from("<H", self.data, file_header_offset + 2)[0]
        time_date_stamp = struct.unpack_from("<I", self.data, file_header_offset + 4)[0]
        pointer_to_symbol_table = struct.unpack_from("<I", self.data, file_header_offset + 8)[0]
        number_of_symbols = struct.unpack_from("<I", self.data, file_header_offset + 12)[0]
        size_of_optional_header = struct.unpack_from("<H", self.data, file_header_offset + 16)[0]
        characteristics = struct.unpack_from("<H", self.data, file_header_offset + 18)[0]

        self.file_header = {
            'machine': machine,
            'machine_name': self._get_machine_name(machine),
            'number_of_sections': number_of_sections,
            'time_date_stamp': time_date_stamp,
            'time_date_stamp_str': self._format_timestamp(time_date_stamp),
            'pointer_to_symbol_table': pointer_to_symbol_table,
            'number_of_symbols': number_of_symbols,
            'size_of_optional_header': size_of_optional_header,
            'characteristics': characteristics,
            'characteristics_flags': self._parse_characteristics(characteristics)
        }

        optional_header_offset = file_header_offset + 20

        if self.file_header['size_of_optional_header'] > 0:
            self.optional_header = self._parse_optional_header(optional_header_offset)
        else:
            self.optional_header = {}

        return optional_header_offset, self.file_header['number_of_sections']

    def _parse_optional_header(self, offset: int) -> Dict:
        if offset + 2 > len(self.data):
            return {}

        magic = struct.unpack_from("<H", self.data, offset)[0]

        if magic == 0x10b:
            return self._parse_optional_header_32(offset)
        elif magic == 0x20b:
            return self._parse_optional_header_64(offset)
        else:
            return {'magic': magic}

    def _parse_optional_header_32(self, offset: int) -> Dict:
        result = {}
        pos = offset + 2

        result['magic'] = 0x10b
        result['is_64bit'] = False

        result['major_linker_version'] = struct.unpack_from("<B", self.data, pos)[0];
        pos += 1
        result['minor_linker_version'] = struct.unpack_from("<B", self.data, pos)[0];
        pos += 1
        result['size_of_code'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_initialized_data'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_uninitialized_data'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['address_of_entry_point'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['base_of_code'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['base_of_data'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['image_base'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['section_alignment'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['file_alignment'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['major_os_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['minor_os_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['major_image_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['minor_image_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['major_subsystem_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['minor_subsystem_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['win32_version_value'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_image'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_headers'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['check_sum'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['subsystem'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['dll_characteristics'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['size_of_stack_reserve'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_stack_commit'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_heap_reserve'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_heap_commit'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['loader_flags'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['number_of_rva_and_sizes'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4

        result['data_directories'] = self._parse_data_directories(pos, result['number_of_rva_and_sizes'])

        return result

    def _parse_optional_header_64(self, offset: int) -> Dict:
        result = {}
        pos = offset + 2

        result['magic'] = 0x20b
        result['is_64bit'] = True

        result['major_linker_version'] = struct.unpack_from("<B", self.data, pos)[0];
        pos += 1
        result['minor_linker_version'] = struct.unpack_from("<B", self.data, pos)[0];
        pos += 1
        result['size_of_code'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_initialized_data'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_uninitialized_data'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['address_of_entry_point'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['base_of_code'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['image_base'] = struct.unpack_from("<Q", self.data, pos)[0];
        pos += 8
        result['section_alignment'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['file_alignment'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['major_os_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['minor_os_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['major_image_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['minor_image_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['major_subsystem_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['minor_subsystem_version'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['win32_version_value'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_image'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['size_of_headers'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['check_sum'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['subsystem'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['dll_characteristics'] = struct.unpack_from("<H", self.data, pos)[0];
        pos += 2
        result['size_of_stack_reserve'] = struct.unpack_from("<Q", self.data, pos)[0];
        pos += 8
        result['size_of_stack_commit'] = struct.unpack_from("<Q", self.data, pos)[0];
        pos += 8
        result['size_of_heap_reserve'] = struct.unpack_from("<Q", self.data, pos)[0];
        pos += 8
        result['size_of_heap_commit'] = struct.unpack_from("<Q", self.data, pos)[0];
        pos += 8
        result['loader_flags'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4
        result['number_of_rva_and_sizes'] = struct.unpack_from("<I", self.data, pos)[0];
        pos += 4

        result['data_directories'] = self._parse_data_directories(pos, result['number_of_rva_and_sizes'])

        return result

    def _parse_data_directories(self, offset: int, count: int) -> List[Dict]:
        directories = []
        max_count = min(count, 16)

        names = [
            "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION",
            "SECURITY", "BASERELOC", "DEBUG", "ARCHITECTURE",
            "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
            "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED"
        ]

        for i in range(max_count):
            if offset + 8 > len(self.data):
                break

            rva, size = struct.unpack_from("<II", self.data, offset)
            if rva != 0 or size != 0:
                directories.append({
                    'index': i,
                    'name': names[i] if i < len(names) else f"UNKNOWN_{i}",
                    'rva': rva,
                    'size': size
                })
            offset += 8

        return directories

    @staticmethod
    def _get_machine_name(machine: int) -> str:
        machines = {
            0x14c: 'I386 (32-bit)',
            0x8664: 'AMD64 (64-bit)',
            0x200: 'IA64 (Itanium)',
            0xaa64: 'ARM64',
            0x1c0: 'ARM',
        }
        return machines.get(machine, f'Unknown (0x{machine:X})')

    @staticmethod
    def _format_timestamp(timestamp: int) -> str:
        if timestamp == 0:
            return "No timestamp"
        try:
            dt = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except:
            return f"Invalid ({timestamp})"

    @staticmethod
    def _parse_characteristics(flags: int) -> List[str]:
        characteristics = []
        flags_map = {
            0x0001: "RELOCS_STRIPPED",
            0x0002: "EXECUTABLE_IMAGE",
            0x0004: "LINE_NUMS_STRIPPED",
            0x0008: "LOCAL_SYMS_STRIPPED",
            0x0010: "AGGRESSIVE_WS_TRIM",
            0x0020: "LARGE_ADDRESS_AWARE",
            0x0080: "BYTES_REVERSED_LO",
            0x0100: "32BIT_MACHINE",
            0x0200: "DEBUG_STRIPPED",
            0x0400: "REMOVABLE_RUN_FROM_SWAP",
            0x0800: "NET_RUN_FROM_SWAP",
            0x1000: "SYSTEM",
            0x2000: "DLL",
            0x4000: "UP_SYSTEM_ONLY",
            0x8000: "BYTES_REVERSED_HI"
        }

        for flag, name in flags_map.items():
            if flags & flag:
                characteristics.append(name)

        return characteristics