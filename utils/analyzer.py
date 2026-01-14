"""
Process analysis utilities for detecting suspicious processes.
"""

import os
import re
from datetime import datetime

# Common suspicious process names (malware, miners, etc.)
SUSPICIOUS_NAMES = [
    'mimikatz', 'psexec', 'procdump', 'pwdump', 'lazagne',
    'xmrig', 'cryptonight', 'coinhive', 'minergate',
    'keylogger', 'backdoor', 'trojan', 'ransomware',
    'nc.exe', 'netcat', 'ncat'
]

# Suspicious file paths (use simple strings for matching)
SUSPICIOUS_PATHS = [
    '\\temp\\',
    '\\appdata\\local\\temp\\',
    '\\downloads\\',
    '\\users\\public\\',
    '\\programdata\\',
    '\\$recycle.bin\\',
]

def is_suspicious_location(exe_path):
    """Check if executable is in a suspicious location."""
    if not exe_path:
        return True, "No executable path"
    
    exe_path_lower = exe_path.lower()
    
    for suspicious_path in SUSPICIOUS_PATHS:
        if suspicious_path in exe_path_lower:
            # Clean up path for display
            display_path = suspicious_path.strip('\\').replace('\\', ' > ')
            return True, f"Running from suspicious location: {display_path}"
    
    return False, None

def is_suspicious_name(process_name):
    """Check if process name matches known suspicious patterns."""
    if not process_name:
        return False, None
    
    name_lower = process_name.lower()
    
    for suspicious in SUSPICIOUS_NAMES:
        if suspicious in name_lower:
            return True, f"Suspicious process name: {suspicious}"
    
    return False, None

def is_high_resource_usage(cpu_percent, memory_mb):
    """Check if process is using excessive resources."""
    flags = []
    
    if cpu_percent > 50:
        flags.append(f"High CPU usage: {cpu_percent:.1f}%")
    
    if memory_mb > 500:
        flags.append(f"High memory usage: {memory_mb:.1f}MB")
    
    return len(flags) > 0, flags

def analyze_process(proc_info):
    """
    Analyze a process and return suspicious flags.
    
    Args:
        proc_info: Dictionary containing process information
        
    Returns:
        List of suspicious flags (empty if process appears normal)
    """
    flags = []
    
    # Check location
    is_susp_loc, loc_reason = is_suspicious_location(proc_info.get('exe'))
    if is_susp_loc:
        flags.append(loc_reason)
    
    # Check name
    is_susp_name, name_reason = is_suspicious_name(proc_info.get('name'))
    if is_susp_name:
        flags.append(name_reason)
    
    # Check resource usage
    is_high_res, res_flags = is_high_resource_usage(
        proc_info.get('cpu_percent', 0),
        proc_info.get('memory_mb', 0)
    )
    if is_high_res:
        flags.extend(res_flags)
    
    return flags

def format_timestamp(timestamp):
    """Format a timestamp to human-readable string."""
    try:
        dt = datetime.fromtimestamp(timestamp)
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except:
        return "Unknown"

def format_memory(bytes_value):
    """Format memory value to human-readable string."""
    try:
        mb = bytes_value / (1024 * 1024)
        if mb > 1024:
            return f"{mb/1024:.2f} GB"
        return f"{mb:.2f} MB"
    except:
        return "Unknown"
