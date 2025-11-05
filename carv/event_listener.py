"""
Event Listener Component
Consumes QMP/trace-event stream and converts raw events into structured JSON objects
"""

import json
import socket
import select
import time
import re
from typing import Dict, Any, Optional, List
from datetime import datetime


class EventListener:
    """
    Listens to QEMU events via QMP socket and trace events
    Converts raw event data into structured context-aware JSON objects
    """
    
    def __init__(self, qmp_socket_path: str, trace_file: Optional[str] = None):
        """
        Initialize the Event Listener
        
        Args:
            qmp_socket_path: Path to QEMU Monitor Protocol socket
            trace_file: Optional path to trace event file for replay mode
        """
        self.qmp_socket_path = qmp_socket_path
        self.trace_file = trace_file
        self.socket = None
        self.connected = False
        self.event_buffer = []
        
    def connect(self) -> bool:
        """
        Connect to QEMU via QMP socket
        
        Returns:
            True if connection successful, False otherwise
        """
        try:
            self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.socket.connect(self.qmp_socket_path)
            self.socket.settimeout(5.0)
            
            # Read QMP greeting
            greeting_data = self.socket.recv(4096)
            if greeting_data:
                try:
                    greeting = json.loads(greeting_data.decode().strip())
                    if 'QMP' in greeting:
                        version = greeting.get('QMP', {}).get('version', {})
                        qemu_version = version.get('qemu', {}).get('string', 'unknown')
                        print(f"[EventListener] QMP Connected: {qemu_version}")
                    else:
                        print(f"[EventListener] QMP Connected: {greeting_data.decode()[:100]}")
                except json.JSONDecodeError:
                    print(f"[EventListener] QMP Connected (raw): {greeting_data.decode()[:100]}")
                
                # Send qmp_capabilities command to enter command mode
                self._send_qmp_command({"execute": "qmp_capabilities"})
                
                # Read capabilities response
                time.sleep(0.2)
                response = self.socket.recv(4096)
                if response:
                    try:
                        resp_data = json.loads(response.decode().strip())
                        if resp_data.get('return') == {}:
                            print(f"[EventListener] QMP capabilities negotiated successfully")
                        else:
                            print(f"[EventListener] QMP response: {resp_data}")
                    except json.JSONDecodeError:
                        pass
                
                # Set non-blocking for event listening
                self.socket.setblocking(0)
                self.connected = True
                return True
            else:
                print("[EventListener] No QMP greeting received")
                return False
                
        except Exception as e:
            print(f"[EventListener] Connection failed: {e}")
            return False
    
    def _send_qmp_command(self, command: Dict[str, Any]) -> Optional[Dict]:
        """
        Send a QMP command and get response
        
        Args:
            command: QMP command dictionary
            
        Returns:
            Response dictionary or None
        """
        try:
            cmd_json = json.dumps(command) + '\n'
            self.socket.sendall(cmd_json.encode())
            return None  # Don't wait for response in async mode
        except Exception as e:
            print(f"[EventListener] QMP command error: {e}")
            return None
    
    def listen_events(self, timeout: float = 1.0) -> List[Dict[str, Any]]:
        """
        Listen for QEMU events and return structured event objects
        
        Args:
            timeout: Timeout in seconds for event listening
            
        Returns:
            List of structured event dictionaries
        """
        events = []
        
        if self.trace_file:
            # Replay mode: read from trace file
            events = self._read_trace_file()
        else:
            # Live mode: read from QMP socket
            events = self._read_qmp_events(timeout)
        
        return events
    
    def _read_qmp_events(self, timeout: float) -> List[Dict[str, Any]]:
        """
        Read events from QMP socket
        
        Args:
            timeout: Timeout for socket operations
            
        Returns:
            List of structured events
        """
        events = []
        
        if not self.connected:
            return events
        
        try:
            ready = select.select([self.socket], [], [], timeout)
            if ready[0]:
                data = self.socket.recv(8192)
                if data:
                    # Parse QMP events - handle multiple JSON objects on separate lines
                    raw_data = data.decode().strip()
                    for line in raw_data.split('\n'):
                        if line.strip():
                            try:
                                event_data = json.loads(line)
                                # Check if it's an event (not a command response)
                                if 'event' in event_data:
                                    structured_event = self._structure_event(event_data)
                                    events.append(structured_event)
                                elif 'return' in event_data:
                                    # Command response, ignore
                                    pass
                                elif 'error' in event_data:
                                    print(f"[EventListener] QMP error response: {event_data['error']}")
                            except json.JSONDecodeError as e:
                                # Ignore parse errors for incomplete or non-JSON data
                                pass
        except socket.error:
            # No data available, normal in non-blocking mode
            pass
        except Exception as e:
            print(f"[EventListener] Error reading QMP events: {e}")
        
        return events
    
    def _read_trace_file(self) -> List[Dict[str, Any]]:
        """
        Read events from trace file for replay analysis
        
        Returns:
            List of structured events
        """
        events = []
        
        try:
            with open(self.trace_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Parse trace event line
                        event = self._parse_trace_line(line)
                        if event:
                            events.append(event)
        except Exception as e:
            print(f"[EventListener] Error reading trace file: {e}")
        
        return events
    
    def _parse_trace_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a trace event line into structured format
        
        Args:
            line: Raw trace event line
            
        Returns:
            Structured event dictionary or None
        """
        # Example trace line format:
        # timestamp event_name arg1=value1 arg2=value2
        
        parts = line.split(maxsplit=2)
        if len(parts) < 2:
            return None
        
        timestamp_str = parts[0]
        event_name = parts[1]
        metadata = {}
        
        if len(parts) > 2:
            # Parse key=value pairs
            args_str = parts[2]
            for match in re.finditer(r'(\w+)=([^\s]+)', args_str):
                key, value = match.groups()
                metadata[key] = value
        
        return {
            "timestamp": float(timestamp_str) if timestamp_str.replace('.', '').isdigit() else time.time(),
            "event": event_name,
            "metadata": metadata,
            "vm_state": "unknown",
            "actor": "unknown"
        }
    
    def _structure_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Convert raw QMP event to structured context-aware format
        
        Args:
            event_data: Raw QMP event data
            
        Returns:
            Structured event with context information
        """
        event_name = event_data.get('event', 'UNKNOWN')
        timestamp = event_data.get('timestamp', {}).get('seconds', time.time())
        
        # Extract metadata based on event type
        metadata = self._extract_metadata(event_data)
        
        # Infer VM state and actor from event type
        vm_state = self._infer_vm_state(event_name, metadata)
        actor = self._infer_actor(event_name, metadata)
        
        structured_event = {
            "timestamp": timestamp,
            "vm_state": vm_state,
            "actor": actor,
            "event": event_name,
            "sub_event": metadata.get('sub_event', None),
            "metadata": metadata,
            "context_chain": []  # Will be populated by ContextBuilder
        }
        
        return structured_event
    
    def _extract_metadata(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract relevant metadata from raw event data
        
        Args:
            event_data: Raw event data
            
        Returns:
            Metadata dictionary
        """
        metadata = {}
        data = event_data.get('data', {})
        
        # Extract common fields
        if 'device' in data:
            metadata['device'] = data['device']
        if 'port' in data:
            metadata['port'] = data['port']
        if 'address' in data:
            metadata['address'] = data['address']
        if 'size' in data:
            metadata['size'] = data['size']
        if 'value' in data:
            metadata['value'] = data['value']
        if 'guest_ring' in data:
            metadata['guest_ring'] = data['guest_ring']
        
        # Add raw data for further processing
        metadata['raw'] = data
        
        return metadata
    
    def _infer_vm_state(self, event_name: str, metadata: Dict[str, Any]) -> str:
        """
        Infer VM execution state from event type
        
        Args:
            event_name: Name of the event
            metadata: Event metadata
            
        Returns:
            VM state string
        """
        event_lower = event_name.lower()
        
        if 'reset' in event_lower or 'boot' in event_lower:
            return 'booting'
        elif 'shutdown' in event_lower or 'stop' in event_lower:
            return 'stopping'
        elif 'suspend' in event_lower or 'pause' in event_lower:
            return 'suspended'
        elif 'io' in event_lower or 'mmio' in event_lower:
            return 'io_operation'
        elif 'exit' in event_lower:
            return 'vm_exit'
        else:
            return 'running'
    
    def _infer_actor(self, event_name: str, metadata: Dict[str, Any]) -> str:
        """
        Infer the actor (entity initiating the event)
        
        Args:
            event_name: Name of the event
            metadata: Event metadata
            
        Returns:
            Actor string
        """
        event_lower = event_name.lower()
        
        # Check guest ring level
        guest_ring = metadata.get('guest_ring')
        if guest_ring is not None:
            if guest_ring == 0:
                return 'guest_kernel'
            elif guest_ring == 3:
                return 'guest_user_proc'
        
        # Check event type
        if 'device' in event_lower or 'mmio' in event_lower:
            return 'device_emulation'
        elif 'kvm' in event_lower or 'hypervisor' in event_lower:
            return 'hypervisor'
        elif 'guest' in event_lower:
            return 'guest_process'
        else:
            return 'unknown'
    
    def disconnect(self):
        """
        Disconnect from QMP socket
        """
        if self.socket:
            try:
                self.socket.close()
            except:
                pass
        self.connected = False
        print("[EventListener] Disconnected")
