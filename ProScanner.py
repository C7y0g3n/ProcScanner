import psutil
import time
import os
from utils import (
    analyze_process, format_timestamp, format_memory,
    get_process_connections, get_all_connections,
    print_header, print_suspicious, print_warning, print_success, print_info,
    get_suspicious_color, get_warning_color, get_normal_color, reset_color,
    export_to_json, export_to_csv
)

class ProcScanner: 
    def __init__(self):
        self.processes = []
        self.network_map = {}

    def scan(self, verbose=True):
        """Scan all running processes and store detailed information."""
        if verbose:
            print_info("Scanning running processes...")
        
        self.processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'status']):
            try:
                # Get basic info
                proc_info = {
                    'pid': proc.info['pid'],
                    'name': proc.info['name'],
                    'status': proc.info['status']
                }
                
                # Get detailed info with error handling
                try:
                    proc_info['cpu_percent'] = proc.cpu_percent(interval=0.1)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['cpu_percent'] = 0.0
                
                try:
                    mem_info = proc.memory_info()
                    proc_info['memory_mb'] = mem_info.rss / (1024 * 1024)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['memory_mb'] = 0.0
                
                try:
                    proc_info['exe'] = proc.exe()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['exe'] = None
                
                try:
                    proc_info['cmdline'] = ' '.join(proc.cmdline())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['cmdline'] = None
                
                try:
                    proc_info['ppid'] = proc.ppid()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['ppid'] = None
                
                try:
                    proc_info['num_threads'] = proc.num_threads()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['num_threads'] = 0
                
                try:
                    proc_info['create_time'] = proc.create_time()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['create_time'] = None
                
                try:
                    proc_info['username'] = proc.username()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_info['username'] = None
                
                # Analyze for suspicious behavior
                proc_info['suspicious_flags'] = analyze_process(proc_info)
                
                self.processes.append(proc_info)
                
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        
        if verbose:
            print_success(f"Found {len(self.processes)} processes.\n")
    
    def scan_network(self):
        """Scan network connections for all processes."""
        print_info("Scanning network connections (requires admin privileges)...")
        self.network_map = get_all_connections()
        print_success(f"Found {len(self.network_map)} processes with network connections.\n")
    
    def display_processes(self, filter_suspicious=False, search_term=None, 
                         cpu_threshold=None, memory_threshold=None, show_network=False):
        """Display processes with optional filtering."""
        if not self.processes:
            print_warning("No processes scanned yet. Run scan() first.")
            return
        
        # Filter processes
        filtered = self.processes
        
        if filter_suspicious:
            filtered = [p for p in filtered if p.get('suspicious_flags')]
        
        if search_term:
            search_lower = search_term.lower()
            filtered = [p for p in filtered if search_lower in p.get('name', '').lower() or 
                       (p.get('exe') and search_lower in p.get('exe', '').lower())]
        
        if cpu_threshold is not None:
            filtered = [p for p in filtered if p.get('cpu_percent', 0) >= cpu_threshold]
        
        if memory_threshold is not None:
            filtered = [p for p in filtered if p.get('memory_mb', 0) >= memory_threshold]
        
        if not filtered:
            print_warning("No processes match the filter criteria.")
            return
        
        print_header(f"Process List ({len(filtered)} processes)")
        
        for i, proc in enumerate(filtered, 1):
            is_suspicious = len(proc.get('suspicious_flags', [])) > 0
            
            # Choose color based on status
            if is_suspicious:
                color = get_suspicious_color()
            elif proc.get('cpu_percent', 0) > 30 or proc.get('memory_mb', 0) > 300:
                color = get_warning_color()
            else:
                color = get_normal_color()
            
            # Basic info
            print(f"{color}[{i}] PID: {proc['pid']:<8} Name: {proc['name']}{reset_color()}")
            print(f"    CPU: {proc.get('cpu_percent', 0):.1f}%  |  Memory: {proc.get('memory_mb', 0):.1f}MB  |  Threads: {proc.get('num_threads', 0)}")
            
            if proc.get('exe'):
                print(f"    Path: {proc['exe']}")
            
            if proc.get('username'):
                print(f"    User: {proc['username']}")
            
            # Show suspicious flags
            if is_suspicious:
                print_suspicious(f"    ⚠ SUSPICIOUS: {', '.join(proc['suspicious_flags'])}")
            
            # Show network connections if requested
            if show_network and proc['pid'] in self.network_map:
                conns = self.network_map[proc['pid']]
                print(f"    Network Connections ({len(conns)}):")
                for conn in conns[:3]:  # Show first 3
                    print(f"      → {conn['remote_ip']}:{conn['remote_port']} ({conn['status']})")
                if len(conns) > 3:
                    print(f"      ... and {len(conns) - 3} more")
            
            print()  # Blank line between processes
    
    def display_suspicious_only(self):
        """Display only suspicious processes."""
        print_header("Suspicious Processes")
        self.display_processes(filter_suspicious=True)
    
    def search_processes(self, search_term):
        """Search for processes by name or path."""
        print_header(f"Search Results for '{search_term}'")
        self.display_processes(search_term=search_term)
    
    def kill_process(self, process_name):
        """Kill a process by name."""
        killed = False
        for proc in self.processes:
            if proc['name'].lower() == process_name.lower():
                try:
                    p = psutil.Process(proc['pid'])
                    p.kill()
                    print_success(f"Successfully killed {proc['name']} (PID: {proc['pid']})")
                    killed = True
                except psutil.NoSuchProcess:
                    print_warning(f"Process {proc['name']} (PID: {proc['pid']}) no longer exists.")
                except psutil.AccessDenied:
                    print_warning(f"Access denied. Cannot kill {proc['name']} (PID: {proc['pid']}). Try running as administrator.")
                except Exception as e:
                    print_warning(f"Error killing {proc['name']}: {e}")
        
        if not killed:
            print_warning(f"Process '{process_name}' not found in scanned processes.")
    
    def kill_process_by_pid(self, pid):
        """Kill a process by PID."""
        try:
            p = psutil.Process(pid)
            name = p.name()
            p.kill()
            print_success(f"Successfully killed {name} (PID: {pid})")
        except psutil.NoSuchProcess:
            print_warning(f"Process with PID {pid} no longer exists.")
        except psutil.AccessDenied:
            print_warning(f"Access denied. Cannot kill PID {pid}. Try running as administrator.")
        except Exception as e:
            print_warning(f"Error killing PID {pid}: {e}")
    
    def kill_process_tree(self, pid):
        """Kill a process and all its children."""
        try:
            parent = psutil.Process(pid)
            children = parent.children(recursive=True)
            
            print_info(f"Found {len(children)} child processes")
            
            # Kill children first
            for child in children:
                try:
                    print_info(f"Killing child process: {child.name()} (PID: {child.pid})")
                    child.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            
            # Kill parent
            print_info(f"Killing parent process: {parent.name()} (PID: {pid})")
            parent.kill()
            
            print_success(f"Successfully killed process tree (1 parent + {len(children)} children)")
            
        except psutil.NoSuchProcess:
            print_warning(f"Process with PID {pid} no longer exists.")
        except psutil.AccessDenied:
            print_warning(f"Access denied. Cannot kill PID {pid}. Try running as administrator.")
        except Exception as e:
            print_warning(f"Error killing process tree: {e}")
    
    def export_processes(self, format='json', filename=None):
        """Export process list to file."""
        if not self.processes:
            print_warning("No processes to export. Run scan() first.")
            return
        
        try:
            if format.lower() == 'json':
                filepath = export_to_json(self.processes, filename)
            elif format.lower() == 'csv':
                filepath = export_to_csv(self.processes, filename)
            else:
                print_warning(f"Unknown format: {format}. Use 'json' or 'csv'.")
                return
            
            print_success(f"Exported {len(self.processes)} processes to {filepath}")
        except Exception as e:
            print_warning(f"Error exporting processes: {e}")
    
    def interactive_mode(self):
        """Run interactive mode to scan and kill processes."""
        while True:
            print_header("Process Scanner Menu")
            print("1.  Scan processes")
            print("2.  Display all processes")
            print("3.  Display suspicious processes only")
            print("4.  Search processes")
            print("5.  Filter by CPU usage")
            print("6.  Filter by memory usage")
            print("7.  Scan network connections")
            print("8.  Display processes with network info")
            print("9.  Kill process by name")
            print("10. Kill process by PID")
            print("11. Kill process tree (parent + children)")
            print("12. Export to JSON")
            print("13. Export to CSV")
            print("14. Exit")
            
            choice = input(f"\n{get_normal_color()}Enter your choice (1-14): {reset_color()}").strip()
            
            if choice == '1':
                self.scan()
            
            elif choice == '2':
                self.display_processes()
            
            elif choice == '3':
                self.display_suspicious_only()
            
            elif choice == '4':
                search_term = input("Enter search term: ").strip()
                if search_term:
                    self.search_processes(search_term)
            
            elif choice == '5':
                try:
                    threshold = float(input("Enter minimum CPU % (e.g., 50): ").strip())
                    self.display_processes(cpu_threshold=threshold)
                except ValueError:
                    print_warning("Invalid number.")
            
            elif choice == '6':
                try:
                    threshold = float(input("Enter minimum memory MB (e.g., 500): ").strip())
                    self.display_processes(memory_threshold=threshold)
                except ValueError:
                    print_warning("Invalid number.")
            
            elif choice == '7':
                self.scan_network()
            
            elif choice == '8':
                if not self.network_map:
                    print_warning("No network data. Run 'Scan network connections' first.")
                else:
                    self.display_processes(show_network=True)
            
            elif choice == '9':
                process_name = input("Enter the process name to kill: ").strip()
                if process_name:
                    confirm = input(f"Are you sure you want to kill '{process_name}'? (yes/no): ").strip().lower()
                    if confirm == 'yes':
                        self.kill_process(process_name)
            
            elif choice == '10':
                try:
                    pid = int(input("Enter the PID to kill: ").strip())
                    confirm = input(f"Are you sure you want to kill PID {pid}? (yes/no): ").strip().lower()
                    if confirm == 'yes':
                        self.kill_process_by_pid(pid)
                except ValueError:
                    print_warning("Invalid PID.")
            
            elif choice == '11':
                try:
                    pid = int(input("Enter the parent PID to kill (with all children): ").strip())
                    confirm = input(f"Are you sure you want to kill PID {pid} and ALL its children? (yes/no): ").strip().lower()
                    if confirm == 'yes':
                        self.kill_process_tree(pid)
                except ValueError:
                    print_warning("Invalid PID.")
            
            elif choice == '12':
                self.export_processes('json')
            
            elif choice == '13':
                self.export_processes('csv')
            
            elif choice == '14':
                print_info("Exiting...")
                break
            
            else:
                print_warning("Invalid choice. Please try again.")

if __name__ == "__main__":
    print_header("Welcome to Process Scanner!")
    print_info("This tool helps you detect and kill suspicious processes.\n")
    
    scanner = ProcScanner()
    scanner.interactive_mode()
