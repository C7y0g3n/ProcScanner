"""
Color output utilities using colorama for cross-platform support.
"""

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    # Fallback - no colors
    class Fore:
        RED = YELLOW = GREEN = CYAN = MAGENTA = BLUE = WHITE = RESET = ""
    class Back:
        RED = YELLOW = GREEN = CYAN = MAGENTA = BLUE = WHITE = BLACK = RESET = ""
    class Style:
        BRIGHT = DIM = NORMAL = RESET_ALL = ""

def colorize(text, color='white', bright=False):
    """
    Colorize text for terminal output.
    
    Args:
        text: Text to colorize
        color: Color name (red, yellow, green, cyan, magenta, blue, white)
        bright: Whether to use bright variant
        
    Returns:
        Colored text string
    """
    if not COLORAMA_AVAILABLE:
        return text
    
    color_map = {
        'red': Fore.RED,
        'yellow': Fore.YELLOW,
        'green': Fore.GREEN,
        'cyan': Fore.CYAN,
        'magenta': Fore.MAGENTA,
        'blue': Fore.BLUE,
        'white': Fore.WHITE,
    }
    
    color_code = color_map.get(color.lower(), Fore.WHITE)
    style = Style.BRIGHT if bright else ''
    
    return f"{style}{color_code}{text}{Style.RESET_ALL}"

def print_header(text):
    """Print a colored header."""
    print(colorize(f"\n{'=' * 60}", 'cyan'))
    print(colorize(f"  {text}", 'cyan', bright=True))
    print(colorize(f"{'=' * 60}\n", 'cyan'))

def print_suspicious(text):
    """Print text in red (for suspicious items)."""
    print(colorize(text, 'red', bright=True))

def print_warning(text):
    """Print text in yellow (for warnings)."""
    print(colorize(text, 'yellow'))

def print_success(text):
    """Print text in green (for success messages)."""
    print(colorize(text, 'green'))

def print_info(text):
    """Print text in cyan (for informational messages)."""
    print(colorize(text, 'cyan'))

def get_suspicious_color():
    """Get color code for suspicious items."""
    return Fore.RED + Style.BRIGHT if COLORAMA_AVAILABLE else ""

def get_warning_color():
    """Get color code for warnings."""
    return Fore.YELLOW if COLORAMA_AVAILABLE else ""

def get_normal_color():
    """Get color code for normal items."""
    return Fore.GREEN if COLORAMA_AVAILABLE else ""

def reset_color():
    """Reset color to default."""
    return Style.RESET_ALL if COLORAMA_AVAILABLE else ""
