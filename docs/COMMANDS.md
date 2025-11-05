# CARV - Command Reference Card

## Essential Commands

### Installation & Verification
```bash
# Verify installation (run first!)
./verify_installation.sh

# Quick demo
./quickstart.sh

# Setup QEMU for live monitoring
./setup_qemu.sh
```

### Basic Usage
```bash
# Show help
./carvctl --help

# Show version
./carvctl --version

# Generate default policy
./carvctl --generate-policy my_policy.json
```

### Trace Analysis (Replay Mode)
```bash
# Analyze normal trace
./carvctl --replay traces/normal_trace.log \
  --config configs/policy.json \
  --output logs/normal.log

# Analyze anomalous trace
./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json \
  --output logs/anomaly.log

# With summary
./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json \
  --summary

# Quiet mode (log only, no console)
./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json \
  --output logs/alerts.log \
  --quiet
```

### Live Monitoring
```bash
# Monitor running QEMU VM
./carvctl --vm /tmp/qmp-sock \
  --config configs/policy.json \
  --output logs/live.log

# With summary at exit
./carvctl --vm /tmp/qmp-sock \
  --config configs/policy.json \
  --output logs/live.log \
  --summary
```

## Command-Line Options

| Option | Description | Example |
|--------|-------------|---------|
| `--vm PATH` | QMP socket path | `--vm /tmp/qmp-sock` |
| `--config FILE` | Policy JSON file | `--config policy.json` |
| `--output FILE` | Alert log file | `--output alerts.log` |
| `--replay FILE` | Trace file to analyze | `--replay trace.log` |
| `--summary` | Show summary at end | `--summary` |
| `--quiet` | Suppress console output | `--quiet` |
| `--generate-policy FILE` | Create policy file | `--generate-policy p.json` |
| `--version` | Show version | `--version` |
| `--help` | Show help | `--help` |

## QEMU Setup Commands

```bash
# Create VM disk image
qemu-img create -f qcow2 vm.img 10G

# Start QEMU with QMP enabled
qemu-system-x86_64 -enable-kvm \
  -m 2G \
  -smp 2 \
  -drive file=vm.img,format=qcow2 \
  -monitor unix:/tmp/qmp-sock,server,nowait \
  -nographic

# Or use the provided script
./setup_qemu.sh
./start_qemu.sh vm.img
```

## Testing Commands

```bash
# Full verification (27 tests)
./verify_installation.sh

# Test normal trace (expect 0 alerts)
./carvctl --replay traces/normal_trace.log \
  --config configs/policy.json \
  --summary | grep "Total Alerts"

# Test anomalous trace (expect 16 alerts)
./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json \
  --summary | grep "Total Alerts"

# Check Python syntax
python3 -m py_compile carv/*.py
```

## Log Analysis Commands

```bash
# View recent alerts
tail -50 logs/alerts.log

# Count total alerts
grep -c "ALERT #" logs/alerts.log

# List alert severities
grep "Severity:" logs/alerts.log | sort | uniq -c

# Extract rule IDs
grep "Rule ID:" logs/alerts.log | awk '{print $3}' | sort | uniq -c

# View specific alert
grep -A 20 "ALERT #1" logs/alerts.log
```

## File Management

```bash
# List all project files
find . -type f | sort

# Count lines of code
wc -l carv/*.py carvctl

# Check file sizes
du -sh * | sort -h

# Create backup
tar -czf carv_backup.tar.gz .

# Clean logs
rm -f logs/*.log
```

## Development Commands

```bash
# Test specific component
python3 -c "from carv import EventListener; print('OK')"

# Check imports
python3 -c "import carv; print(carv.__version__)"

# Syntax check
python3 -m compileall carv/

# Format code (if black installed)
black carv/*.py
```

## Submission Commands

```bash
# Verify all tests pass
./verify_installation.sh

# Generate PDF report (requires pandoc)
pandoc docs/report.md -o docs/CARV_Technical_Report.pdf \
  --toc --number-sections

# Create submission package
cd /home/kali/Desktop
tar -czf CARV_Submission.tar.gz cns_lab10/

# Verify package
tar -tzf CARV_Submission.tar.gz | head -20

# Check package size
ls -lh CARV_Submission.tar.gz
```

## Troubleshooting Commands

```bash
# Check Python version
python3 --version

# Check if QEMU is installed
which qemu-system-x86_64
qemu-system-x86_64 --version

# Test QMP socket
socat - UNIX-CONNECT:/tmp/qmp-sock

# Check running QEMU instances
ps aux | grep qemu

# Kill QEMU
pkill qemu

# Check file permissions
ls -la carvctl carv/*.py

# Make executable
chmod +x carvctl *.sh
```

## Quick Workflow

### First Time Setup
```bash
cd /home/kali/Desktop/cns_lab10
./verify_installation.sh    # Verify everything works
./quickstart.sh              # Run demo
cat README.md                # Read documentation
```

### Daily Usage
```bash
# Option 1: Analyze trace file
./carvctl --replay traces/custom.log \
  --config configs/policy.json \
  --output logs/results.log \
  --summary

# Option 2: Monitor live VM
./carvctl --vm /tmp/qmp-sock \
  --config configs/policy.json \
  --output logs/live.log
```

### Before Submission
```bash
./verify_installation.sh                    # All tests pass?
./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json --summary    # Detects anomalies?
pandoc docs/report.md -o docs/report.pdf    # Generate PDF
tar -czf CARV_Submission.tar.gz cns_lab10/  # Create package
```

## Expected Outputs

### Normal Trace (Success)
```
Total Alerts: 0
Events Processed: 22
```

### Anomalous Trace (Success)
```
Total Alerts: 16
Detections:
  RULE_002: 2
  RULE_003: 8
  RULE_005: 6
```

### Verification (Success)
```
Passed: 27
Failed: 0
✓✓✓ ALL TESTS PASSED ✓✓✓
```

## Common Patterns

### Run and Save Output
```bash
./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json \
  --output logs/test.log \
  --summary 2>&1 | tee output.txt
```

### Run Multiple Tests
```bash
for trace in traces/*.log; do
  echo "Testing $trace"
  ./carvctl --replay "$trace" \
    --config configs/policy.json \
    --summary
done
```

### Generate Multiple Policies
```bash
./carvctl --generate-policy configs/policy_strict.json
./carvctl --generate-policy configs/policy_loose.json
# Edit as needed
```

## Performance Monitoring

```bash
# Time execution
time ./carvctl --replay traces/anomalous_trace.log \
  --config configs/policy.json

# Monitor CPU usage
top -p $(pgrep -f carvctl)

# Check memory usage
ps aux | grep carvctl
```

## Environment Variables

```bash
# Set Python path (if needed)
export PYTHONPATH=/home/kali/Desktop/cns_lab10:$PYTHONPATH

# Add to PATH (optional)
export PATH=/home/kali/Desktop/cns_lab10:$PATH

# Then run from anywhere
carvctl --version
```

## Keyboard Shortcuts

```
Ctrl+C    Stop CARV (live monitoring)
Ctrl+Z    Pause (not recommended)
Ctrl+D    End input (if interactive)
```

## Exit Codes

```bash
# Check if command succeeded
./carvctl --help
echo $?    # Should be 0

# Test in script
if ./verify_installation.sh; then
  echo "All tests passed"
else
  echo "Tests failed"
fi
```

---

## Most Used Commands (Top 10)

1. `./verify_installation.sh` - Verify setup
2. `./quickstart.sh` - Quick demo
3. `./carvctl --replay traces/anomalous_trace.log --config configs/policy.json --summary` - Test detection
4. `./carvctl --vm /tmp/qmp-sock --config configs/policy.json` - Live monitoring
5. `./carvctl --help` - Get help
6. `./carvctl --generate-policy policy.json` - Create policy
7. `./setup_qemu.sh` - Setup QEMU
8. `tail -50 logs/alerts.log` - View alerts
9. `grep "ALERT" logs/*.log` - Search alerts
10. `./verify_installation.sh && ./quickstart.sh` - Full test

---

**Quick Start**: `./verify_installation.sh && ./quickstart.sh`  
**Documentation**: `cat README.md`  
**Help**: `./carvctl --help`

---

Last Updated: November 3, 2024  
Version: 1.0
