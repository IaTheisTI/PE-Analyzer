from typing import List, Dict, Optional
from parserexe.core.parsers.dos_header import DosHeaderParser
from parserexe.core.parsers.pe_header import PeHeaderParser
from parserexe.core.parsers.section_header import SectionParser
from parserexe.core.parsers.import_table import ImportTableParser
from parserexe.core.parsers.export_table import ExportTableParser
from parserexe.core.analyzers.disassembler import Disassembler
from parserexe.core.analyzers.string_analyzer import StringAnalyzer
from parserexe.core.analyzers.statistics import StatisticsAnalyzer
from parserexe.core.utils.rva_converter import RvaConverter
from parserexe.core.exceptions import InvalidPEFile


class PeFile:

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.data = None
        self.pe_offset = 0

        self.dos_header = None
        self.pe_header = None
        self.file_header = None
        self.optional_header = None
        self.sections = []

        self.rva_converter = None

        self._imports = None
        self._exports = None

    def load(self) -> 'PeFile':
        with open(self.filepath, 'rb') as f:
            self.data = f.read()

        dos_parser = DosHeaderParser(self.data)
        self.pe_offset = dos_parser.parse()
        self.dos_header = dos_parser

        pe_parser = PeHeaderParser(self.data, self.pe_offset)
        opt_offset, section_count = pe_parser.parse()
        self.pe_header = pe_parser
        self.file_header = pe_parser.file_header
        self.optional_header = pe_parser.optional_header

        section_parser = SectionParser(self.data, self.pe_offset)
        self.sections = section_parser.parse(opt_offset, section_count)

        self.rva_converter = RvaConverter(self.sections)

        return self

    def get_section_by_name(self, name: str) -> Optional[Dict]:
        for section in self.sections:
            if section['name'].lower() == name.lower():
                return section
        return None

    def rva_to_offset(self, rva: int) -> Optional[int]:
        return self.rva_converter.rva_to_offset(rva)

    def get_entry_point_offset(self) -> Optional[int]:
        if not self.optional_header:
            return None
        entry_rva = self.optional_header.get('address_of_entry_point', 0)
        if entry_rva == 0:
            return None
        return self.rva_to_offset(entry_rva)

    def get_import_directory(self) -> Optional[Dict]:
        if not self.optional_header:
            return None
        for dd in self.optional_header.get('data_directories', []):
            if dd['name'] == 'IMPORT':
                return dd
        return None

    def get_export_directory(self) -> Optional[Dict]:
        if not self.optional_header:
            return None
        for dd in self.optional_header.get('data_directories', []):
            if dd['name'] == 'EXPORT':
                return dd
        return None

    @property
    def imports(self) -> List[Dict]:
        if self._imports is None:
            import_dir = self.get_import_directory()
            if import_dir and import_dir.get('rva'):
                parser = ImportTableParser(self.data, self.rva_converter)
                self._imports = parser.parse(import_dir['rva'])
            else:
                self._imports = []
        return self._imports

    @property
    def exports(self) -> Optional[Dict]:
        if self._exports is None:
            export_dir = self.get_export_directory()
            if export_dir and export_dir.get('rva'):
                parser = ExportTableParser(self.data, self.rva_converter)
                self._exports = parser.parse(export_dir['rva'])
            else:
                self._exports = None
        return self._exports

    @property
    def is_64bit(self) -> bool:
        return self.optional_header.get('is_64bit', False) if self.optional_header else False

    @property
    def entry_point_rva(self) -> int:
        return self.optional_header.get('address_of_entry_point', 0) if self.optional_header else 0

    def get_disassembler(self) -> Disassembler:
        return Disassembler(self.data)

    def get_string_analyzer(self) -> StringAnalyzer:
        return StringAnalyzer(self.data, self.sections)

    def get_statistics(self) -> StatisticsAnalyzer:
        return StatisticsAnalyzer(self)

    def info(self) -> Dict:
        return {
            'filepath': self.filepath,
            'size': len(self.data) if self.data else 0,
            'machine': self.file_header.get('machine_name') if self.file_header else 'Unknown',
            'sections_count': len(self.sections),
            'entry_point_rva': hex(self.entry_point_rva),
            'is_64bit': self.is_64bit,
            'timestamp': self.file_header.get('time_date_stamp_str') if self.file_header else 'Unknown'
        }