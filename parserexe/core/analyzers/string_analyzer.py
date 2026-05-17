import re
from typing import List, Tuple, Optional, Dict


class StringAnalyzer:
    def __init__(self, data: bytes, sections: List[dict]):
        self.data = data
        self.sections = sections

    def extract_strings(self, section_index: int, min_length: int = 4,
                        max_results: Optional[int] = None) -> Tuple[List[str], List[str]]:
        if not 0 <= section_index < len(self.sections):
            raise ValueError("Неверный индекс секции")

        section = self.sections[section_index]
        start = section['pointer_to_raw_data']
        end = start + section['size_of_raw_data']
        section_data = self.data[start:end]

        ascii_strings = self._extract_ascii_strings(section_data, min_length)
        unicode_strings = self._extract_unicode_strings(section_data, min_length)

        if max_results and max_results > 0:
            ascii_strings = ascii_strings[:max_results]
            unicode_strings = unicode_strings[:max_results]

        return ascii_strings, unicode_strings

    def _extract_ascii_strings(self, data: bytes, min_length: int) -> List[str]:
        strings = set()
        pattern = b'[\x20-\x7E]{%d,}' % min_length

        for match in re.finditer(pattern, data):
            try:
                string = match.group().decode('ascii')
                strings.add(string)
            except UnicodeDecodeError:
                continue

        return sorted(strings, key=len, reverse=True)

    def _extract_unicode_strings(self, data: bytes, min_length: int) -> List[str]:
        strings = set()
        pattern = b'(?:[^\x00].\x00){%d,}' % min_length

        for match in re.finditer(pattern, data):
            try:
                string = match.group().decode('utf-16le')
                if any(char.isprintable() for char in string):
                    strings.add(string.split('\x00')[0])
            except UnicodeDecodeError:
                continue

        return sorted(strings, key=len, reverse=True)

    def get_sections_list(self) -> List[Dict]:
        return [{'index': i, 'name': s['name'],
                 'offset': hex(s['pointer_to_raw_data']),
                 'size': s['size_of_raw_data']}
                for i, s in enumerate(self.sections)]