class PEError(Exception):
    """Базовое исключение для ошибок PE файлов"""
    pass

class InvalidPEFile(PEError):
    """Файл не является валидным PE файлом"""
    pass

class SectionNotFoundError(PEError):
    """Запрошенная секция не найдена"""
    pass

class RVANotFoundError(PEError):
    """RVA адрес не найден в секциях"""
    pass