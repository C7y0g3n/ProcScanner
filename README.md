# ProcScanner - Advanced Process Detection System

A powerful Python-based process detection and management system designed to identify and terminate suspicious processes on Windows systems.

## Features

### 🔍 **Advanced Process Detection**
- Detailed process information (CPU, memory, threads, paths, command-line arguments)
- Automatic suspicious process detection
- Real-time resource monitoring

### 🚨 **Suspicious Process Identification**
Automatically flags processes based on:
- **Unsigned executables** - Processes without digital signatures
- **Unusual locations** - Running from Temp, AppData, Downloads folders
- **High resource usage** - Excessive CPU (>50%) or memory (>500MB)
- **Suspicious names** - Known malware process names
- **No executable path** - Hidden or inaccessible processes

### 🔎 **Search & Filter**
- Search by process name or path
- Filter by CPU usage threshold
- Filter by memory usage threshold
- Display only suspicious processes

### 🌐 **Network Monitoring**
- View active network connections per process
- Display remote IP addresses and ports
- Connection status tracking

### ⚡ **Process Management**
- Kill individual processes by name or PID
- Kill process tree (parent + all children)
- Confirmation prompts for safety

### 📊 **Export Capabilities**
- Export process list to JSON
- Export process list to CSV
- Timestamped exports with full details

### 🎨 **User Experience**
- Color-coded output (red for suspicious, yellow for warnings, green for normal)
- Interactive menu system
- Clear, organized display

## Installation

1. Clone or download this repository
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage
Run the scanner:
```bash
python ProScanner.py
```

### Interactive Menu Options

1. **Scan processes** - Scan all running processes and collect detailed information
2. **Display all processes** - Show all scanned processes with details
3. **Display suspicious processes only** - Filter and show only flagged processes
4. **Search processes** - Search by name or path
5. **Filter by CPU usage** - Show processes above CPU threshold
6. **Filter by memory usage** - Show processes above memory threshold
7. **Scan network connections** - Collect network connection data (requires admin)
8. **Display processes with network info** - Show processes with their connections
9. **Kill process by name** - Terminate a process by its name
10. **Kill process by PID** - Terminate a process by its PID
11. **Kill process tree** - Kill parent process and all children
12. **Export to JSON** - Save process list to JSON file
13. **Export to CSV** - Save process list to CSV file
14. **Exit** - Exit the program

## Project Structure

```
ProcScanner/
├── ProScanner.py          # Main scanner application
├── utils/                 # Utility modules
│   ├── __init__.py       # Package initializer
│   ├── analyzer.py       # Suspicious process detection logic
│   ├── network.py        # Network monitoring utilities
│   ├── colors.py         # Color output utilities
│   └── export.py         # Export functionality (JSON/CSV)
├── requirements.txt       # Python dependencies
└── README.md             # This file
```

## Requirements

- Python 3.7+
- psutil >= 5.9.0
- colorama >= 0.4.6

## Security Considerations

- **Run as Administrator** - Some features (network monitoring, killing system processes) require elevated privileges
- **Use with caution** - Killing critical system processes can cause system instability
- **Confirmation prompts** - The tool asks for confirmation before killing processes

## Example Workflow

1. Start the scanner: `python ProScanner.py`
2. Scan processes (Option 1)
3. View suspicious processes (Option 3)
4. Review flagged processes
5. Kill suspicious process by PID (Option 10)
6. Export results for analysis (Option 12)

## Suspicious Detection Criteria

The scanner flags processes as suspicious based on:

### Location-based Detection
- `\Temp\` - Temporary folders
- `\AppData\Local\Temp\` - User temp folders
- `\Downloads\` - Downloads folder
- `\Users\Public\` - Public user folder
- `\ProgramData\` - Program data folder

### Name-based Detection
Common malware names including:
- mimikatz, psexec, procdump
- xmrig, cryptonight (crypto miners)
- keylogger, backdoor, trojan
- netcat variants

### Resource-based Detection
- CPU usage > 50%
- Memory usage > 500MB

## License

See LICENSE file for details.

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## Disclaimer

This tool is for educational and legitimate security purposes only. Always ensure you have proper authorization before scanning or terminating processes on any system.