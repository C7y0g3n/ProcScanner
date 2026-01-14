"""
Export utilities for saving process data to files.
"""

import json
import csv
from datetime import datetime

def export_to_json(processes, filename=None):
    """
    Export process list to JSON file.
    
    Args:
        processes: List of process dictionaries
        filename: Output filename (auto-generated if None)
        
    Returns:
        Path to created file
    """
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"processes_{timestamp}.json"
    
    data = {
        'timestamp': datetime.now().isoformat(),
        'total_processes': len(processes),
        'processes': processes
    }
    
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, default=str)
    
    return filename

def export_to_csv(processes, filename=None):
    """
    Export process list to CSV file.
    
    Args:
        processes: List of process dictionaries
        filename: Output filename (auto-generated if None)
        
    Returns:
        Path to created file
    """
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"processes_{timestamp}.csv"
    
    if not processes:
        return None
    
    # Get all unique keys from all processes
    fieldnames = set()
    for proc in processes:
        fieldnames.update(proc.keys())
    
    fieldnames = sorted(list(fieldnames))
    
    with open(filename, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        
        for proc in processes:
            # Convert lists to strings for CSV
            row = {}
            for key, value in proc.items():
                if isinstance(value, list):
                    row[key] = '; '.join(str(v) for v in value)
                else:
                    row[key] = value
            writer.writerow(row)
    
    return filename
