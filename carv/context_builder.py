"""
Context Builder Component
Maintains a time-windowed graph of event chains and associated states
"""

import time
from typing import Dict, Any, List, Optional
from collections import deque
from datetime import datetime


class ContextNode:
    """
    Represents a single event with its contextual information
    """
    
    def __init__(self, event: Dict[str, Any]):
        self.event = event
        self.timestamp = event.get('timestamp', time.time())
        self.vm_state = event.get('vm_state', 'unknown')
        self.actor = event.get('actor', 'unknown')
        self.event_type = event.get('event', 'unknown')
        self.sub_event = event.get('sub_event')
        self.metadata = event.get('metadata', {})
        self.children = []  # Subsequent events in chain
        self.parent = None  # Previous event in chain
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert node to dictionary representation"""
        return {
            'timestamp': self.timestamp,
            'vm_state': self.vm_state,
            'actor': self.actor,
            'event': self.event_type,
            'sub_event': self.sub_event,
            'metadata': self.metadata
        }


class ContextBuilder:
    """
    Builds and maintains contextual models of VM runtime behavior
    Tracks state context, actor context, and event chain context
    """
    
    def __init__(self, window_size: int = 100, time_window: float = 60.0):
        """
        Initialize the Context Builder
        
        Args:
            window_size: Maximum number of events to keep in sliding window
            time_window: Time window in seconds for context correlation
        """
        self.window_size = window_size
        self.time_window = time_window
        
        # Event chain tracking
        self.event_chain = deque(maxlen=window_size)
        self.event_graph = []  # List of ContextNode objects
        
        # State tracking
        self.current_state = {
            'vm_state': 'unknown',
            'boot_stage': 'unknown',
            'privilege_level': 'user',
            'active_devices': set(),
            'firmware_verified': False
        }
        
        # Actor tracking
        self.active_actors = {}  # actor_name -> last_activity_time
        
        # Statistical tracking
        self.event_frequency = {}  # event_type -> count
        self.state_transitions = []  # List of (from_state, to_state, timestamp)
        
        # VMExit tracking for frequency detection
        self.vmexit_times = deque(maxlen=100)
    
    def add_event(self, event: Dict[str, Any]) -> ContextNode:
        """
        Add a new event and update all context layers
        
        Args:
            event: Structured event dictionary
            
        Returns:
            ContextNode object representing the event
        """
        # Create context node
        node = ContextNode(event)
        
        # Update event chain
        self.event_chain.append(node)
        
        # Build event chain context
        chain = self._build_event_chain(node)
        event['context_chain'] = chain
        node.event['context_chain'] = chain
        
        # Link to previous event if applicable
        if len(self.event_graph) > 0:
            prev_node = self.event_graph[-1]
            if self._should_link(prev_node, node):
                node.parent = prev_node
                prev_node.children.append(node)
        
        # Add to graph
        self.event_graph.append(node)
        
        # Update state context
        self._update_state_context(node)
        
        # Update actor context
        self._update_actor_context(node)
        
        # Update statistics
        self._update_statistics(node)
        
        # Prune old events outside time window
        self._prune_old_events()
        
        return node
    
    def _build_event_chain(self, current_node: ContextNode) -> List[str]:
        """
        Build the event chain leading to this event
        
        Args:
            current_node: Current event node
            
        Returns:
            List of event names in chronological order
        """
        chain = []
        
        # Get recent events within time window
        current_time = current_node.timestamp
        recent_events = [
            node for node in self.event_chain
            if current_time - node.timestamp <= self.time_window
        ]
        
        # Build chain from recent events
        for node in recent_events[-5:]:  # Last 5 events
            chain.append(node.event_type)
        
        # Add current event
        chain.append(current_node.event_type)
        
        return chain
    
    def _should_link(self, prev_node: ContextNode, curr_node: ContextNode) -> bool:
        """
        Determine if two events should be linked in the context graph
        
        Args:
            prev_node: Previous event node
            curr_node: Current event node
            
        Returns:
            True if events should be linked
        """
        # Link if events are within time window
        time_diff = curr_node.timestamp - prev_node.timestamp
        if time_diff > self.time_window:
            return False
        
        # Link if events are causally related
        causal_patterns = [
            ('vm_exit', 'io_access'),
            ('io_access', 'host_callback'),
            ('privilege_change', 'syscall'),
            ('mmio_write', 'device_response')
        ]
        
        event_pair = (prev_node.event_type, curr_node.event_type)
        for pattern in causal_patterns:
            if pattern[0] in prev_node.event_type.lower() and pattern[1] in curr_node.event_type.lower():
                return True
        
        # Link if same actor
        if prev_node.actor == curr_node.actor and curr_node.actor != 'unknown':
            return True
        
        return False
    
    def _update_state_context(self, node: ContextNode):
        """
        Update VM state context based on event
        
        Args:
            node: Event node
        """
        prev_state = self.current_state['vm_state']
        
        # Update VM state
        self.current_state['vm_state'] = node.vm_state
        
        # Track state transition
        if prev_state != node.vm_state:
            self.state_transitions.append({
                'from': prev_state,
                'to': node.vm_state,
                'timestamp': node.timestamp
            })
        
        # Update boot stage
        if node.vm_state == 'booting':
            self.current_state['boot_stage'] = 'in_progress'
        elif node.vm_state == 'running' and self.current_state['boot_stage'] == 'in_progress':
            self.current_state['boot_stage'] = 'completed'
        
        # Update privilege level based on actor
        if 'kernel' in node.actor:
            self.current_state['privilege_level'] = 'kernel'
        elif 'user' in node.actor:
            self.current_state['privilege_level'] = 'user'
        
        # Track device activity
        if node.metadata.get('device'):
            self.current_state['active_devices'].add(node.metadata['device'])
        
        # Track VMExit frequency
        if 'exit' in node.event_type.lower():
            self.vmexit_times.append(node.timestamp)
    
    def _update_actor_context(self, node: ContextNode):
        """
        Update actor context tracking
        
        Args:
            node: Event node
        """
        self.active_actors[node.actor] = node.timestamp
    
    def _update_statistics(self, node: ContextNode):
        """
        Update event statistics
        
        Args:
            node: Event node
        """
        event_type = node.event_type
        self.event_frequency[event_type] = self.event_frequency.get(event_type, 0) + 1
    
    def _prune_old_events(self):
        """
        Remove events outside the time window
        """
        if not self.event_graph:
            return
        
        current_time = self.event_graph[-1].timestamp
        cutoff_time = current_time - self.time_window
        
        # Keep only recent events in graph
        self.event_graph = [
            node for node in self.event_graph
            if node.timestamp > cutoff_time
        ]
    
    def get_context_summary(self) -> Dict[str, Any]:
        """
        Get a summary of the current runtime context
        
        Returns:
            Dictionary with context summary
        """
        return {
            'current_state': dict(self.current_state),
            'active_actors': list(self.active_actors.keys()),
            'recent_events': [node.event_type for node in list(self.event_chain)[-10:]],
            'event_count': len(self.event_chain),
            'state_transitions': self.state_transitions[-5:],
            'event_frequency': dict(self.event_frequency),
            'vmexit_count_recent': len(self.vmexit_times)
        }
    
    def get_event_chain_pattern(self, length: int = 5) -> List[str]:
        """
        Get the most recent event chain pattern
        
        Args:
            length: Number of events to include
            
        Returns:
            List of event type names
        """
        recent = list(self.event_chain)[-length:]
        return [node.event_type for node in recent]
    
    def get_vmexit_frequency(self, time_window: float = 5.0) -> int:
        """
        Calculate VMExit frequency within a time window
        
        Args:
            time_window: Time window in seconds
            
        Returns:
            Number of VMExits in the time window
        """
        if not self.vmexit_times:
            return 0
        
        current_time = time.time()
        recent_exits = [
            t for t in self.vmexit_times
            if current_time - t <= time_window
        ]
        
        return len(recent_exits)
    
    def get_state_context(self) -> Dict[str, Any]:
        """
        Get current state context
        
        Returns:
            State context dictionary
        """
        return dict(self.current_state)
    
    def get_actor_context(self, actor: str) -> Optional[Dict[str, Any]]:
        """
        Get context for a specific actor
        
        Args:
            actor: Actor name
            
        Returns:
            Actor context dictionary or None
        """
        if actor not in self.active_actors:
            return None
        
        # Get events by this actor
        actor_events = [
            node for node in self.event_graph
            if node.actor == actor
        ]
        
        return {
            'actor': actor,
            'last_activity': self.active_actors[actor],
            'event_count': len(actor_events),
            'recent_events': [node.event_type for node in actor_events[-5:]]
        }
    
    def find_pattern(self, pattern: List[str]) -> List[List[ContextNode]]:
        """
        Find occurrences of a specific event pattern in the context graph
        
        Args:
            pattern: List of event type names to match
            
        Returns:
            List of matching event sequences
        """
        matches = []
        pattern_len = len(pattern)
        
        for i in range(len(self.event_graph) - pattern_len + 1):
            sequence = self.event_graph[i:i + pattern_len]
            event_types = [node.event_type for node in sequence]
            
            # Check if pattern matches
            if all(pattern[j] in event_types[j] for j in range(pattern_len)):
                matches.append(sequence)
        
        return matches
