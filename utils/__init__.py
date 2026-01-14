"""
Utility modules for process scanner.
"""

from .analyzer import analyze_process, format_timestamp, format_memory
from .network import get_process_connections, get_all_connections
from .colors import (
    colorize, print_header, print_suspicious, print_warning, 
    print_success, print_info, get_suspicious_color, 
    get_warning_color, get_normal_color, reset_color
)
from .export import export_to_json, export_to_csv

__all__ = [
    'analyze_process',
    'format_timestamp',
    'format_memory',
    'get_process_connections',
    'get_all_connections',
    'colorize',
    'print_header',
    'print_suspicious',
    'print_warning',
    'print_success',
    'print_info',
    'get_suspicious_color',
    'get_warning_color',
    'get_normal_color',
    'reset_color',
    'export_to_json',
    'export_to_csv',
]
