"""
Context Evaluator Component
Applies policy rules to contextual data to detect runtime anomalies
"""

import json
from typing import Dict, Any, List, Optional
from datetime import datetime


class PolicyRule:
    """
    Represents a single context-aware detection rule
    """
    
    def __init__(self, rule_config: Dict[str, Any]):
        self.rule_id = rule_config.get('id', 'unknown')
        self.name = rule_config.get('name', 'Unknown Rule')
        self.description = rule_config.get('description', '')
        self.severity = rule_config.get('severity', 'medium')
        self.event_type = rule_config.get('event')
        self.context_requirements = rule_config.get('context', {})
        self.condition = rule_config.get('condition', '')
        self.action = rule_config.get('action', 'alert')
        self.enabled = rule_config.get('enabled', True)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert rule to dictionary"""
        return {
            'id': self.rule_id,
            'name': self.name,
            'description': self.description,
            'severity': self.severity,
            'event': self.event_type,
            'context': self.context_requirements,
            'condition': self.condition,
            'action': self.action,
            'enabled': self.enabled
        }


class ContextEvaluator:
    """
    Evaluates runtime context against defined policy rules
    Detects context-driven anomalies that indicate security violations
    """
    
    def __init__(self, policy_path: Optional[str] = None):
        """
        Initialize the Context Evaluator
        
        Args:
            policy_path: Path to policy JSON file
        """
        self.policy_path = policy_path
        self.rules = []
        self.detections = []
        
        # Load default rules
        self._load_default_rules()
        
        # Load custom policy if provided
        if policy_path:
            self.load_policy(policy_path)
    
    def _load_default_rules(self):
        """
        Load the five required context-driven detection rules
        """
        default_rules = [
            {
                'id': 'RULE_001',
                'name': 'Privilege Escalation Chain',
                'description': 'Detects when guest code executes ring-0 operations without entering kernel context',
                'severity': 'critical',
                'event': 'privilege_change',
                'context': {
                    'vm_state': 'running',
                    'actor': 'guest_user_proc',
                    'privilege_level': 'kernel'
                },
                'condition': 'unexpected_privilege_chain',
                'action': 'alert: possible privilege escalation',
                'enabled': True
            },
            {
                'id': 'RULE_002',
                'name': 'Unauthorized Nested Virtualization',
                'description': 'Flags unexpected VMCALL/VMLAUNCH instructions from non-hypervisor process',
                'severity': 'critical',
                'event': 'vmcall',
                'context': {
                    'actor': '!hypervisor'
                },
                'condition': 'vmcall_from_non_hypervisor',
                'action': 'alert: unauthorized nested virtualization attempt',
                'enabled': True
            },
            {
                'id': 'RULE_003',
                'name': 'Abnormal VMExit Frequency',
                'description': 'Detects repetitive VMExits within short intervals (possible escape or crash attempt)',
                'severity': 'high',
                'event': 'vm_exit',
                'context': {
                    'frequency_threshold': 50,
                    'time_window': 5.0
                },
                'condition': 'excessive_vmexit_frequency',
                'action': 'alert: abnormal VMExit pattern detected',
                'enabled': True
            },
            {
                'id': 'RULE_004',
                'name': 'Firmware Tampering',
                'description': 'Detects execution from non-verified firmware or boot regions after initialization',
                'severity': 'critical',
                'event': 'execution',
                'context': {
                    'boot_stage': 'completed',
                    'firmware_verified': False
                },
                'condition': 'unverified_firmware_execution',
                'action': 'alert: firmware tampering detected',
                'enabled': True
            },
            {
                'id': 'RULE_005',
                'name': 'Unauthorized MMIO Access',
                'description': 'Identifies writes to device or port addresses outside declared device mapping',
                'severity': 'high',
                'event': 'mmio_write',
                'context': {
                    'authorized_ranges': ['0x0-0xFFF', '0x3F8-0x3FF']
                },
                'condition': 'mmio_out_of_range',
                'action': 'alert: unauthorized MMIO access',
                'enabled': True
            }
        ]
        
        for rule_config in default_rules:
            self.rules.append(PolicyRule(rule_config))
    
    def load_policy(self, policy_path: str) -> bool:
        """
        Load custom policy rules from JSON file
        
        Args:
            policy_path: Path to policy file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            with open(policy_path, 'r') as f:
                policy_data = json.load(f)
            
            # Load rules from policy
            if 'rules' in policy_data:
                for rule_config in policy_data['rules']:
                    self.rules.append(PolicyRule(rule_config))
            
            print(f"[ContextEvaluator] Loaded policy from {policy_path}")
            print(f"[ContextEvaluator] Total rules: {len(self.rules)}")
            return True
            
        except Exception as e:
            print(f"[ContextEvaluator] Error loading policy: {e}")
            return False
    
    def evaluate(self, event: Dict[str, Any], context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Evaluate an event and its context against all rules
        
        Args:
            event: Structured event dictionary
            context: Current runtime context
            
        Returns:
            List of detection dictionaries for triggered rules
        """
        detections = []
        
        for rule in self.rules:
            if not rule.enabled:
                continue
            
            # Check if rule applies to this event
            if self._rule_matches_event(rule, event, context):
                detection = self._create_detection(rule, event, context)
                detections.append(detection)
                self.detections.append(detection)
        
        return detections
    
    def _rule_matches_event(self, rule: PolicyRule, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Check if a rule matches the current event and context
        
        Args:
            rule: Policy rule
            event: Event dictionary
            context: Context dictionary
            
        Returns:
            True if rule is triggered
        """
        # Rule 1: Privilege Escalation Chain
        if rule.rule_id == 'RULE_001':
            return self._check_privilege_escalation(event, context)
        
        # Rule 2: Unauthorized Nested Virtualization
        elif rule.rule_id == 'RULE_002':
            return self._check_nested_virtualization(event, context)
        
        # Rule 3: Abnormal VMExit Frequency
        elif rule.rule_id == 'RULE_003':
            return self._check_vmexit_frequency(event, context)
        
        # Rule 4: Firmware Tampering
        elif rule.rule_id == 'RULE_004':
            return self._check_firmware_tampering(event, context)
        
        # Rule 5: Unauthorized MMIO Access
        elif rule.rule_id == 'RULE_005':
            return self._check_mmio_access(event, context)
        
        # Generic rule matching
        else:
            return self._generic_rule_match(rule, event, context)
    
    def _check_privilege_escalation(self, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Check for privilege escalation chain
        
        Detects: guest_user_proc executing ring-0 operations without proper kernel transition
        """
        actor = event.get('actor', '')
        metadata = event.get('metadata', {})
        state = context.get('current_state', {})
        
        # Check if user process is attempting kernel operations
        if 'user' in actor.lower():
            # Check for ring-0 access
            guest_ring = metadata.get('guest_ring', 3)
            if guest_ring == 0:
                # Check if proper kernel transition occurred
                event_chain = event.get('context_chain', [])
                if 'syscall' not in ' '.join(event_chain).lower() and \
                   'interrupt' not in ' '.join(event_chain).lower():
                    return True
        
        # Check context chain for suspicious privilege changes
        event_chain = event.get('context_chain', [])
        if len(event_chain) >= 2:
            # Look for direct privilege escalation without syscall
            if 'vm_exit' in event_chain and state.get('privilege_level') == 'kernel':
                if actor == 'guest_user_proc':
                    return True
        
        return False
    
    def _check_nested_virtualization(self, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Check for unauthorized nested virtualization
        
        Detects: VMCALL/VMLAUNCH from non-hypervisor process
        """
        event_type = event.get('event', '').lower()
        actor = event.get('actor', '')
        
        # Check for VM instructions
        vm_instructions = ['vmcall', 'vmlaunch', 'vmresume', 'vmptrld']
        
        for instruction in vm_instructions:
            if instruction in event_type:
                # Check if actor is not hypervisor
                if actor != 'hypervisor' and 'hypervisor' not in actor.lower():
                    return True
        
        return False
    
    def _check_vmexit_frequency(self, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Check for abnormal VMExit frequency
        
        Detects: Excessive VMExits within short time window
        """
        event_type = event.get('event', '').lower()
        
        if 'exit' in event_type or 'vmexit' in event_type:
            # Check recent VMExit count
            vmexit_count = context.get('vmexit_count_recent', 0)
            threshold = 50
            
            if vmexit_count > threshold:
                return True
        
        return False
    
    def _check_firmware_tampering(self, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Check for firmware tampering
        
        Detects: Execution from unverified firmware after boot completion
        """
        state = context.get('current_state', {})
        boot_stage = state.get('boot_stage', 'unknown')
        firmware_verified = state.get('firmware_verified', False)
        
        # If boot is completed but firmware not verified
        if boot_stage == 'completed' and not firmware_verified:
            # Check for execution events from firmware regions
            event_type = event.get('event', '').lower()
            metadata = event.get('metadata', {})
            
            if 'execution' in event_type or 'exec' in event_type:
                address = metadata.get('address', '')
                # Check if address is in firmware range (example: 0xF0000-0xFFFFF)
                if address:
                    try:
                        addr_int = int(address, 16) if isinstance(address, str) else address
                        if 0xF0000 <= addr_int <= 0xFFFFF:
                            return True
                    except:
                        pass
        
        return False
    
    def _check_mmio_access(self, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Check for unauthorized MMIO access
        
        Detects: MMIO writes outside authorized ranges
        """
        event_type = event.get('event', '').lower()
        metadata = event.get('metadata', {})
        
        if 'mmio' in event_type or 'io_write' in event_type:
            port = metadata.get('port', '')
            address = metadata.get('address', '')
            
            # Define authorized ranges
            authorized_ranges = [
                (0x0, 0xFFF),
                (0x3F8, 0x3FF),  # Serial port
                (0xCF8, 0xCFF),  # PCI config
            ]
            
            # Check if access is within authorized range
            try:
                if port:
                    port_int = int(port, 16) if isinstance(port, str) else int(port)
                elif address:
                    port_int = int(address, 16) if isinstance(address, str) else int(address)
                else:
                    return False
                
                # Check if in any authorized range
                in_range = False
                for start, end in authorized_ranges:
                    if start <= port_int <= end:
                        in_range = True
                        break
                
                # Alert if outside all authorized ranges
                if not in_range:
                    return True
                    
            except:
                pass
        
        return False
    
    def _generic_rule_match(self, rule: PolicyRule, event: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Generic rule matching for custom rules
        
        Args:
            rule: Policy rule
            event: Event dictionary
            context: Context dictionary
            
        Returns:
            True if rule matches
        """
        # Check event type
        if rule.event_type and rule.event_type not in event.get('event', ''):
            return False
        
        # Check context requirements
        for key, value in rule.context_requirements.items():
            if key in context.get('current_state', {}):
                if context['current_state'][key] != value:
                    return False
        
        return True
    
    def _create_detection(self, rule: PolicyRule, event: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create a detection record when a rule is triggered
        
        Args:
            rule: Triggered rule
            event: Event that triggered the rule
            context: Current context
            
        Returns:
            Detection dictionary
        """
        detection = {
            'timestamp': event.get('timestamp', datetime.now().timestamp()),
            'rule_id': rule.rule_id,
            'rule_name': rule.name,
            'severity': rule.severity,
            'description': rule.description,
            'event': {
                'type': event.get('event'),
                'actor': event.get('actor'),
                'vm_state': event.get('vm_state'),
                'metadata': event.get('metadata', {}),
                'context_chain': event.get('context_chain', [])
            },
            'context_snapshot': {
                'state': context.get('current_state', {}),
                'active_actors': context.get('active_actors', []),
                'recent_events': context.get('recent_events', [])
            },
            'action': rule.action
        }
        
        return detection
    
    def get_detections(self, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Get all detections, optionally filtered by severity
        
        Args:
            severity: Filter by severity level (critical, high, medium, low)
            
        Returns:
            List of detection dictionaries
        """
        if severity:
            return [d for d in self.detections if d.get('severity') == severity]
        return self.detections
    
    def export_rules(self, output_path: str):
        """
        Export current rules to JSON file
        
        Args:
            output_path: Path to output file
        """
        try:
            rules_data = {
                'rules': [rule.to_dict() for rule in self.rules]
            }
            
            with open(output_path, 'w') as f:
                json.dump(rules_data, f, indent=2)
            
            print(f"[ContextEvaluator] Exported {len(self.rules)} rules to {output_path}")
            
        except Exception as e:
            print(f"[ContextEvaluator] Error exporting rules: {e}")
