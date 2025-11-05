"""
Alert Engine Component
Emits detailed alerts with causal reasoning and contextual explanations
"""

import json
import os
from typing import Dict, Any, List, Optional
from datetime import datetime
import sys


class AlertEngine:
    """
    Generates and manages security alerts with contextual explanations
    Provides real-time alerting and persistent logging
    """
    
    def __init__(self, output_path: Optional[str] = None, verbose: bool = True):
        """
        Initialize the Alert Engine
        
        Args:
            output_path: Path to alert log file
            verbose: Enable verbose console output
        """
        self.output_path = output_path
        self.verbose = verbose
        self.alerts = []
        self.alert_count = 0
        
        # Initialize log file
        if output_path:
            self._initialize_log_file()
    
    def _initialize_log_file(self):
        """
        Initialize or clear the alert log file
        """
        try:
            with open(self.output_path, 'w') as f:
                f.write("# CARV Alert Log\n")
                f.write(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("#" + "="*78 + "\n\n")
            print(f"[AlertEngine] Initialized log file: {self.output_path}")
        except Exception as e:
            print(f"[AlertEngine] Error initializing log file: {e}")
    
    def emit_alert(self, detection: Dict[str, Any]):
        """
        Emit an alert based on a detection
        
        Args:
            detection: Detection dictionary from ContextEvaluator
        """
        self.alert_count += 1
        
        # Create alert with causal reasoning
        alert = self._create_alert(detection)
        self.alerts.append(alert)
        
        # Output to console
        if self.verbose:
            self._print_alert(alert)
        
        # Write to log file
        if self.output_path:
            self._write_alert_to_log(alert)
    
    def _create_alert(self, detection: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create a structured alert with causal reasoning
        
        Args:
            detection: Detection dictionary
            
        Returns:
            Alert dictionary
        """
        # Build causal explanation
        causal_explanation = self._build_causal_explanation(detection)
        
        # Create alert structure
        alert = {
            'alert_id': self.alert_count,
            'timestamp': detection.get('timestamp'),
            'timestamp_human': datetime.fromtimestamp(
                detection.get('timestamp', datetime.now().timestamp())
            ).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            'severity': detection.get('severity', 'medium'),
            'rule_id': detection.get('rule_id'),
            'rule_name': detection.get('rule_name'),
            'description': detection.get('description'),
            'triggering_event': {
                'type': detection['event'].get('type'),
                'actor': detection['event'].get('actor'),
                'vm_state': detection['event'].get('vm_state'),
                'metadata': detection['event'].get('metadata', {}),
                'event_chain': detection['event'].get('context_chain', [])
            },
            'context_snapshot': detection.get('context_snapshot', {}),
            'causal_explanation': causal_explanation,
            'recommended_action': detection.get('action', 'investigate'),
            'impact': self._assess_impact(detection)
        }
        
        return alert
    
    def _build_causal_explanation(self, detection: Dict[str, Any]) -> str:
        """
        Build a human-readable causal explanation
        
        Args:
            detection: Detection dictionary
            
        Returns:
            Explanation string
        """
        rule_id = detection.get('rule_id')
        event = detection.get('event', {})
        context = detection.get('context_snapshot', {})
        
        # Build explanation based on rule type
        if rule_id == 'RULE_001':
            # Privilege Escalation
            actor = event.get('actor', 'unknown')
            chain = ' → '.join(event.get('context_chain', []))
            return (
                f"Privilege escalation detected: {actor} attempted to execute "
                f"ring-0 operations without proper kernel context transition. "
                f"Event chain: {chain}. This indicates a potential exploit attempting "
                f"to bypass privilege separation mechanisms."
            )
        
        elif rule_id == 'RULE_002':
            # Nested Virtualization
            actor = event.get('actor', 'unknown')
            event_type = event.get('type', 'unknown')
            return (
                f"Unauthorized nested virtualization attempt: {actor} executed "
                f"{event_type} instruction, which is only permitted for hypervisor "
                f"components. This may indicate a hypervisor escape attempt or "
                f"malicious nested VM injection."
            )
        
        elif rule_id == 'RULE_003':
            # VMExit Frequency
            vmexit_count = context.get('state', {}).get('vmexit_count_recent', 0)
            chain = ' → '.join(event.get('context_chain', [])[-5:])
            return (
                f"Abnormal VMExit frequency detected: {vmexit_count} VMExits "
                f"within a 5-second window. Recent event pattern: {chain}. "
                f"This may indicate a hypervisor escape attempt, denial-of-service "
                f"attack, or system instability."
            )
        
        elif rule_id == 'RULE_004':
            # Firmware Tampering
            metadata = event.get('metadata', {})
            address = metadata.get('address', 'unknown')
            return (
                f"Firmware tampering detected: Execution from unverified firmware "
                f"region at address {address} after boot completion. This indicates "
                f"potential firmware modification, bootkit installation, or BIOS-level "
                f"compromise."
            )
        
        elif rule_id == 'RULE_005':
            # MMIO Access
            metadata = event.get('metadata', {})
            port = metadata.get('port', metadata.get('address', 'unknown'))
            actor = event.get('actor', 'unknown')
            return (
                f"Unauthorized MMIO access: {actor} attempted write to port/address "
                f"{port}, which is outside authorized device mappings. This may "
                f"indicate device misuse, DMA attack, or unauthorized hardware access."
            )
        
        else:
            # Generic explanation
            return (
                f"Context anomaly detected by rule {rule_id}. "
                f"Event {event.get('type')} from {event.get('actor')} "
                f"violated expected runtime semantics."
            )
    
    def _assess_impact(self, detection: Dict[str, Any]) -> str:
        """
        Assess the potential impact of the detection
        
        Args:
            detection: Detection dictionary
            
        Returns:
            Impact assessment string
        """
        rule_id = detection.get('rule_id')
        severity = detection.get('severity', 'medium')
        
        impact_map = {
            'RULE_001': 'Complete system compromise, unauthorized kernel access, data breach',
            'RULE_002': 'Hypervisor escape, host system compromise, VM isolation breach',
            'RULE_003': 'System instability, potential denial of service, resource exhaustion',
            'RULE_004': 'Persistent system compromise, bootkit infection, firmware backdoor',
            'RULE_005': 'Unauthorized device access, DMA attacks, hardware manipulation'
        }
        
        return impact_map.get(rule_id, f'Security violation with {severity} severity')
    
    def _print_alert(self, alert: Dict[str, Any]):
        """
        Print alert to console with formatting
        
        Args:
            alert: Alert dictionary
        """
        # Color codes for terminal
        RED = '\033[91m'
        YELLOW = '\033[93m'
        BLUE = '\033[94m'
        RESET = '\033[0m'
        BOLD = '\033[1m'
        
        severity = alert['severity']
        color = RED if severity == 'critical' else YELLOW if severity == 'high' else BLUE
        
        print("\n" + "="*80)
        print(f"{color}{BOLD}[ALERT #{alert['alert_id']}] {alert['rule_name']}{RESET}")
        print("="*80)
        print(f"Timestamp:    {alert['timestamp_human']}")
        print(f"Severity:     {color}{severity.upper()}{RESET}")
        print(f"Rule ID:      {alert['rule_id']}")
        print(f"\nDescription:  {alert['description']}")
        print(f"\n{BOLD}Causal Explanation:{RESET}")
        print(f"  {alert['causal_explanation']}")
        print(f"\n{BOLD}Triggering Event:{RESET}")
        print(f"  Type:       {alert['triggering_event']['type']}")
        print(f"  Actor:      {alert['triggering_event']['actor']}")
        print(f"  VM State:   {alert['triggering_event']['vm_state']}")
        print(f"  Event Chain: {' → '.join(alert['triggering_event']['event_chain'])}")
        print(f"\n{BOLD}Context Snapshot:{RESET}")
        print(f"  State:      {alert['context_snapshot'].get('state', {})}")
        print(f"  Active Actors: {', '.join(alert['context_snapshot'].get('active_actors', []))}")
        print(f"\n{BOLD}Impact:{RESET}        {alert['impact']}")
        print(f"{BOLD}Action:{RESET}        {alert['recommended_action']}")
        print("="*80 + "\n")
    
    def _write_alert_to_log(self, alert: Dict[str, Any]):
        """
        Write alert to log file
        
        Args:
            alert: Alert dictionary
        """
        try:
            with open(self.output_path, 'a') as f:
                # Convert sets to lists for JSON serialization
                alert_copy = self._serialize_for_json(alert)
                
                # Write structured JSON for parsing
                f.write(json.dumps(alert_copy, indent=2))
                f.write("\n\n")
                
                # Write human-readable format
                f.write(f"{'='*80}\n")
                f.write(f"ALERT #{alert['alert_id']}: {alert['rule_name']}\n")
                f.write(f"{'='*80}\n")
                f.write(f"Timestamp: {alert['timestamp_human']}\n")
                f.write(f"Severity:  {alert['severity'].upper()}\n")
                f.write(f"Rule ID:   {alert['rule_id']}\n\n")
                f.write(f"Description:\n  {alert['description']}\n\n")
                f.write(f"Causal Explanation:\n  {alert['causal_explanation']}\n\n")
                f.write(f"Triggering Event:\n")
                f.write(f"  Type:       {alert['triggering_event']['type']}\n")
                f.write(f"  Actor:      {alert['triggering_event']['actor']}\n")
                f.write(f"  VM State:   {alert['triggering_event']['vm_state']}\n")
                f.write(f"  Event Chain: {' → '.join(alert['triggering_event']['event_chain'])}\n\n")
                f.write(f"Impact: {alert['impact']}\n")
                f.write(f"Action: {alert['recommended_action']}\n")
                f.write(f"{'='*80}\n\n\n")
                
        except Exception as e:
            print(f"[AlertEngine] Error writing to log: {e}")
    
    def _serialize_for_json(self, obj):
        """
        Convert objects to JSON-serializable format
        
        Args:
            obj: Object to serialize
            
        Returns:
            JSON-serializable object
        """
        if isinstance(obj, set):
            return list(obj)
        elif isinstance(obj, dict):
            return {k: self._serialize_for_json(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._serialize_for_json(item) for item in obj]
        else:
            return obj
    
    def get_summary(self) -> Dict[str, Any]:
        """
        Get a summary of all alerts
        
        Returns:
            Summary dictionary
        """
        severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }
        
        rule_counts = {}
        
        for alert in self.alerts:
            severity = alert.get('severity', 'medium')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            rule_id = alert.get('rule_id', 'unknown')
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
        
        return {
            'total_alerts': self.alert_count,
            'severity_breakdown': severity_counts,
            'rule_breakdown': rule_counts,
            'most_triggered_rule': max(rule_counts.items(), key=lambda x: x[1])[0] if rule_counts else None
        }
    
    def print_summary(self):
        """
        Print alert summary to console
        """
        summary = self.get_summary()
        
        print("\n" + "="*80)
        print("CARV ALERT SUMMARY")
        print("="*80)
        print(f"Total Alerts: {summary['total_alerts']}")
        print(f"\nSeverity Breakdown:")
        for severity, count in summary['severity_breakdown'].items():
            if count > 0:
                print(f"  {severity.capitalize():10} : {count}")
        print(f"\nRule Breakdown:")
        for rule_id, count in summary['rule_breakdown'].items():
            print(f"  {rule_id}: {count}")
        if summary['most_triggered_rule']:
            print(f"\nMost Triggered Rule: {summary['most_triggered_rule']}")
        print("="*80 + "\n")
    
    def export_alerts(self, output_path: str, format: str = 'json'):
        """
        Export all alerts to file
        
        Args:
            output_path: Path to output file
            format: Output format ('json' or 'csv')
        """
        try:
            if format == 'json':
                with open(output_path, 'w') as f:
                    json.dump(self.alerts, f, indent=2)
            elif format == 'csv':
                import csv
                with open(output_path, 'w', newline='') as f:
                    if self.alerts:
                        fieldnames = ['alert_id', 'timestamp_human', 'severity', 'rule_id', 
                                    'rule_name', 'description', 'impact']
                        writer = csv.DictWriter(f, fieldnames=fieldnames)
                        writer.writeheader()
                        for alert in self.alerts:
                            row = {k: alert.get(k) for k in fieldnames}
                            writer.writerow(row)
            
            print(f"[AlertEngine] Exported {len(self.alerts)} alerts to {output_path}")
            
        except Exception as e:
            print(f"[AlertEngine] Error exporting alerts: {e}")
