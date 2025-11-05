# CARV - Context-Aware Runtime Verifier for Virtual Machines

## Overview

CARV (Context-Aware Runtime Verifier) is a CLI-based runtime security verification tool that continuously monitors the internal behavior of virtual machines through QEMU trace events and QMP (QEMU Machine Protocol). Unlike traditional monitoring tools, CARV interprets behavioral context to identify sophisticated runtime anomalies such as privilege escalation, device misuse, and unauthorized control flow.

## Features

- **Real-time VM Monitoring**: Live monitoring of QEMU VMs via QMP socket
- **Trace Replay**: Analyze previously captured trace files
- **Context-Aware Detection**: Correlates event chains and execution context
- **Five Core Detection Rules**: 
  - Privilege Escalation Chain
  - Unauthorized Nested Virtualization
  - Abnormal VMExit Frequency
  - Firmware Tampering
  - Unauthorized MMIO Access
- **Detailed Alerting**: Alerts with causal reasoning and contextual explanations
- **Flexible Policy Configuration**: JSON-based policy rules

## Architecture

CARV consists of five main components:

1. **Event Listener**: Consumes QMP/trace-event streams and converts raw events to structured JSON
2. **Context Builder**: Maintains time-windowed graph of event chains and states
3. **Context Evaluator**: Applies policy rules to contextual data
4. **Alert Engine**: Emits detailed alerts with causal reasoning
5. **CLI Layer**: User-facing interface for monitoring and analysis

## Installation

### Prerequisites

- Python 3.7 or higher
- QEMU with QMP enabled (for live monitoring)
- Linux operating system

### Setup

```bash
# Clone or extract the CARV package
cd cns_lab10

# Make the CLI tool executable
chmod +x carvctl

# Verify installation
./carvctl --version
```

## Usage

### Basic Syntax

```bash
./carvctl --vm <vm_socket> --config <policy.json> --output <alerts.log>
```

### Command-Line Options

| Flag | Description |
|------|-------------|
| `--vm` | Target QEMU instance (QMP socket path or VM ID) |
| `--config` | Path to policy or context rules (JSON) |
| `--output` | Output alert and event logs (default: alerts.log) |
| `--summary` | Print runtime context summary at end |
| `--replay` | Replay previously captured trace for analysis |
| `--quiet` | Suppress console output (log to file only) |
| `--generate-policy` | Generate default policy file and exit |
| `--version` | Show version information |

### Examples

#### 1. Live Monitoring

Monitor a running QEMU VM:

```bash
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/alerts.log
```

#### 2. Replay Analysis

Analyze a captured trace file:

```bash
./carvctl --replay traces/anomalous_trace.log --config configs/policy.json --output logs/replay_alerts.log
```

#### 3. Generate Default Policy

Create a default policy configuration:

```bash
./carvctl --generate-policy my_policy.json
```

#### 4. Quiet Mode with Summary

Run monitoring with minimal output:

```bash
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --quiet --summary
```

## Setting Up QEMU for Monitoring

### 1. Start QEMU with QMP Socket

```bash
qemu-system-x86_64 -enable-kvm \
  -monitor unix:/tmp/qmp-sock,server,nowait \
  -trace events=trace-events \
  -drive file=disk.img,format=qcow2 \
  -m 2G \
  -smp 2
```

### 2. Create Trace Events File (Optional)

Create a `trace-events` file to specify which events to trace:

```
# trace-events
kvm_run_exit
kvm_entry
kvm_exit_*
io_read
io_write
memory_region_ops_read
memory_region_ops_write
```

### 3. Connect CARV

Once QEMU is running with QMP socket:

```bash
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/alerts.log
```

## Policy Configuration

### Policy File Structure

```json
{
  "version": "1.0",
  "description": "CARV Policy Configuration",
  "rules": [
    {
      "id": "RULE_001",
      "name": "Rule Name",
      "description": "Detailed description",
      "severity": "critical",
      "event": "event_type",
      "context": {
        "vm_state": "running",
        "actor": "guest_user_proc"
      },
      "condition": "condition_name",
      "action": "alert: description",
      "enabled": true
    }
  ]
}
```

### Severity Levels

- **critical**: Immediate security threat (privilege escalation, hypervisor escape)
- **high**: Significant security concern (abnormal behavior, unauthorized access)
- **medium**: Potential security issue (suspicious patterns)
- **low**: Informational (unusual but benign behavior)

## Detection Rules

### RULE_001: Privilege Escalation Chain

**Description**: Detects when guest code executes ring-0 operations without entering kernel context

**Indicators**:
- User process (ring-3) accessing kernel functions without syscall transition
- Direct privilege elevation without proper context switch

**Example Scenario**:
```
guest_user_proc → privilege_change (ring 3→0) → kernel_memory_access
```

### RULE_002: Unauthorized Nested Virtualization

**Description**: Flags unexpected VMCALL/VMLAUNCH instructions from non-hypervisor process

**Indicators**:
- VMCALL, VMLAUNCH, VMRESUME instructions from guest processes
- VM instructions from non-hypervisor actors

**Example Scenario**:
```
guest_user_proc → vmcall → vm_exit (invalid_guest_state)
```

### RULE_003: Abnormal VMExit Frequency

**Description**: Detects repetitive VMExits within short intervals

**Indicators**:
- More than 50 VMExits within 5 seconds
- Rapid exit pattern indicating escape attempt or DoS

**Example Scenario**:
```
vm_exit → vm_exit → vm_exit (50+ times in 5 seconds)
```

### RULE_004: Firmware Tampering

**Description**: Detects execution from non-verified firmware or boot regions after initialization

**Indicators**:
- Execution from firmware range (0xF0000-0xFFFFF) after boot
- Unverified firmware execution post-initialization

**Example Scenario**:
```
boot_stage=completed → execution (address=0xF5000, verified=false)
```

### RULE_005: Unauthorized MMIO Access

**Description**: Identifies writes to device or port addresses outside declared device mapping

**Indicators**:
- MMIO writes to unauthorized address ranges
- I/O access to unmapped ports

**Authorized Ranges** (default):
- 0x0 - 0xFFF
- 0x3F8 - 0x3FF (Serial port)
- 0xCF8 - 0xCFF (PCI config)

**Example Scenario**:
```
guest_user_proc → mmio_write (address=0xDEAD) → device_error
```

## Alert Format

### Console Output

```
================================================================================
[ALERT #1] Privilege Escalation Chain
================================================================================
Timestamp:    2024-10-29 14:30:02.123
Severity:     CRITICAL
Rule ID:      RULE_001

Description:  Detects when guest code executes ring-0 operations without 
              entering kernel context

Causal Explanation:
  Privilege escalation detected: guest_user_proc attempted to execute ring-0
  operations without proper kernel context transition. Event chain: vm_exit →
  privilege_change → kernel_memory_access. This indicates a potential exploit
  attempting to bypass privilege separation mechanisms.

Triggering Event:
  Type:       privilege_change
  Actor:      guest_user_proc
  VM State:   running
  Event Chain: vm_exit → privilege_change → kernel_memory_access

Context Snapshot:
  State:      {'vm_state': 'running', 'privilege_level': 'kernel'}
  Active Actors: guest_user_proc, device_emulation

Impact:        Complete system compromise, unauthorized kernel access
Action:        alert: possible privilege escalation
================================================================================
```

### Log File Output

Alerts are written to the specified log file in both JSON and human-readable formats for easy parsing and analysis.

## Testing CARV

### Test with Normal Trace

```bash
./carvctl --replay traces/normal_trace.log --config configs/policy.json --output logs/normal_test.log
```

Expected result: No alerts (normal operations)

### Test with Anomalous Trace

```bash
./carvctl --replay traces/anomalous_trace.log --config configs/policy.json --output logs/anomaly_test.log
```

Expected result: Multiple alerts for each rule violation

## Troubleshooting

### Cannot connect to QMP socket

**Problem**: `Failed to connect to VM`

**Solution**:
- Verify QEMU is running with QMP socket enabled
- Check socket path is correct
- Ensure socket permissions allow access

```bash
# Check if socket exists
ls -l /tmp/qmp-sock

# Test socket connectivity
socat - UNIX-CONNECT:/tmp/qmp-sock
```

### No events captured

**Problem**: Monitoring runs but no events are processed

**Solution**:
- Verify VM is active and generating events
- Check trace events configuration
- Try interacting with the VM (I/O operations, process execution)

### Permission denied

**Problem**: Cannot access QMP socket

**Solution**:
```bash
# Run with appropriate permissions
sudo ./carvctl --vm /tmp/qmp-sock --config configs/policy.json
```

## Directory Structure

```
cns_lab10/
├── carvctl                 # Main CLI tool
├── carv/                   # CARV package
│   ├── __init__.py
│   ├── event_listener.py   # Event capture component
│   ├── context_builder.py  # Context modeling component
│   ├── context_evaluator.py # Rule evaluation component
│   └── alert_engine.py     # Alert generation component
├── configs/                # Configuration files
│   └── policy.json         # Default policy rules
├── traces/                 # Sample trace files
│   ├── normal_trace.log    # Normal behavior
│   └── anomalous_trace.log # Anomalous behavior
├── logs/                   # Output logs
│   └── alerts.log          # Alert output
└── docs/                   # Documentation
    └── report.md           # Technical report
```

## Advanced Usage

### Creating Custom Rules

Edit `configs/policy.json` to add custom detection rules:

```json
{
  "id": "RULE_CUSTOM",
  "name": "Custom Detection",
  "description": "Detects custom behavior",
  "severity": "high",
  "event": "custom_event",
  "context": {
    "custom_field": "expected_value"
  },
  "condition": "custom_condition",
  "action": "alert: custom violation",
  "enabled": true
}
```

### Integrating with Existing Infrastructure

CARV can be integrated into existing security monitoring infrastructure:

```bash
# Continuous monitoring with log rotation
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/alerts_$(date +%Y%m%d).log

# Integration with SIEM
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output - | logger -t CARV
```

## Performance Considerations

- **Event Processing**: CARV processes events in real-time with minimal overhead
- **Memory Usage**: Time-windowed context graph limits memory consumption
- **CPU Impact**: Negligible CPU usage during normal operation
- **Scalability**: Can monitor multiple VMs by running multiple instances

## Security Notes

- CARV requires access to QMP socket (privileged operation)
- Alert logs may contain sensitive information
- Configure appropriate file permissions for logs and configurations
- Review and customize policy rules for your environment

## Contributing

For bug reports, feature requests, or contributions, please contact the development team.

## License

This tool is developed for educational purposes as part of CNS Lab assignments.

## Version History

- **v1.0.0** (2024-11-03): Initial release
  - Five core detection rules
  - Live monitoring and replay modes
  - Context-aware alert engine
  - JSON policy configuration


**CARV - Securing Virtual Machines Through Context-Aware Runtime Verification**
