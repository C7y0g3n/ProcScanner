"""
Network monitoring utilities for process scanner.
"""

import psutil

def get_process_connections(pid):
    """
    Get all network connections for a specific process.
    
    Args:
        pid: Process ID
        
    Returns:
        List of connection dictionaries with remote_ip, remote_port, status
    """
    connections = []
    
    try:
        proc = psutil.Process(pid)
        conns = proc.connections(kind='inet')
        
        for conn in conns:
            if conn.raddr:  # Only include connections with remote address
                connections.append({
                    'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}",
                    'remote_ip': conn.raddr.ip,
                    'remote_port': conn.raddr.port,
                    'status': conn.status
                })
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    
    return connections

def get_all_connections():
    """
    Get all network connections grouped by process.
    
    Returns:
        Dictionary mapping PID to list of connections
    """
    connection_map = {}
    
    try:
        connections = psutil.net_connections(kind='inet')
        
        for conn in connections:
            if conn.pid and conn.raddr:
                if conn.pid not in connection_map:
                    connection_map[conn.pid] = []
                
                connection_map[conn.pid].append({
                    'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}",
                    'remote_ip': conn.raddr.ip,
                    'remote_port': conn.raddr.port,
                    'status': conn.status
                })
    except (psutil.AccessDenied, PermissionError):
        # Need admin privileges for all connections
        pass
    
    return connection_map
