# QEMU Setup Guide for CARV Testing

## Prerequisites

First, ensure QEMU is installed on your system:

```bash
# Check if QEMU is installed
qemu-system-x86_64 --version

# If not installed (Debian/Ubuntu/Kali):
sudo apt-get update
sudo apt-get install qemu-kvm qemu-system-x86 qemu-utils

# Alternative (Fedora/RHEL):
sudo dnf install qemu-kvm qemu-img

# Alternative (Arch):
sudo pacman -S qemu-full
```

## Quick Setup (Automated)

Run the provided setup script:

```bash
cd /home/kali/Desktop/cns_lab10
chmod +x setup_qemu.sh
./setup_qemu.sh
```

This will create:
- `test_vm.img` - A 1GB disk image
- `trace-events` - QEMU trace configuration
- `start_qemu.sh` - Script to launch QEMU with QMP enabled

## Option 1: Test with Empty Disk (Firmware Events Only)

If you just want to test CARV's monitoring capabilities without a full OS:

```bash
# Terminal 1: Start QEMU
./start_qemu.sh

# Terminal 2: Start CARV monitoring
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/live.log
```

CARV will monitor firmware initialization, BIOS events, and boot sequence.

## Option 2: Use a Live CD/ISO

Download a lightweight Linux ISO (e.g., Alpine, Tiny Core):

```bash
# Download Alpine Linux (example - ~50MB)
wget https://dl-cdn.alpinelinux.org/alpine/v3.18/releases/x86_64/alpine-standard-3.18.4-x86_64.iso

# Start QEMU with the ISO
qemu-system-x86_64 \
    -enable-kvm \
    -m 512M \
    -cdrom alpine-standard-3.18.4-x86_64.iso \
    -monitor unix:/tmp/qmp-sock,server,nowait \
    -nographic

# In another terminal, start CARV
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/live.log
```

## Option 3: Install a Full OS to Disk Image

### Step 1: Download an OS ISO

```bash
# Option A: Ubuntu Server (minimal - ~1.5GB)
wget https://releases.ubuntu.com/22.04/ubuntu-22.04.3-live-server-amd64.iso

# Option B: Debian netinst (~600MB)
wget https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-12.2.0-amd64-netinst.iso

# Option C: Alpine Linux (~50MB - recommended for testing)
wget https://dl-cdn.alpinelinux.org/alpine/v3.18/releases/x86_64/alpine-standard-3.18.4-x86_64.iso
```

### Step 2: Create a larger disk image

```bash
# Create a 10GB disk image
qemu-img create -f qcow2 test_vm.img 10G
```

### Step 3: Install the OS

```bash
# Start QEMU with ISO for installation
qemu-system-x86_64 \
    -enable-kvm \
    -m 2G \
    -drive file=test_vm.img,format=qcow2 \
    -cdrom alpine-standard-3.18.4-x86_64.iso \
    -boot d \
    -nographic

# Follow the OS installation prompts
# For Alpine: run 'setup-alpine' and follow the wizard
```

### Step 4: Boot the installed OS with CARV monitoring

```bash
# Terminal 1: Start QEMU with the installed disk
./start_qemu.sh test_vm.img

# Terminal 2: Start CARV
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/live.log
```

## Option 4: Use Existing VM Image

If you already have a QEMU/KVM disk image:

```bash
# Start QEMU with your existing image
qemu-system-x86_64 \
    -enable-kvm \
    -m 2G \
    -drive file=/path/to/your/existing.qcow2,format=qcow2 \
    -monitor unix:/tmp/qmp-sock,server,nowait \
    -nographic

# Start CARV in another terminal
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/live.log
```

## Testing CARV Detection Rules

Once QEMU and CARV are running, trigger detectable events:

### 1. Test VMExit Frequency (RULE_003)
Inside the VM, run I/O intensive operations:
```bash
# Inside VM
dd if=/dev/zero of=/tmp/test bs=1M count=100
```

### 2. Test MMIO Access (RULE_005)
CARV will monitor device interactions automatically.

### 3. Test Privilege Escalation (RULE_001)
```bash
# Inside VM (if you have sudo/su access)
sudo -i
# or
su root
```

### 4. Generate anomalous trace (for testing)
```bash
# Instead of live monitoring, replay test traces
./carvctl --replay traces/anomalous_trace.log --config configs/policy.json --output logs/test_alerts.log
```

## Troubleshooting

### QMP Socket Issues
```bash
# Check if socket exists
ls -la /tmp/qmp-sock

# Remove stale socket
rm -f /tmp/qmp-sock

# Verify QEMU is running
ps aux | grep qemu
```

### CARV Connection Issues
```bash
# Check QEMU is listening on QMP socket
echo '{ "execute": "qmp_capabilities" }' | socat - UNIX-CONNECT:/tmp/qmp-sock
```

### QEMU Won't Start with KVM
```bash
# Check KVM support
lsmod | grep kvm

# If not loaded, try without KVM (slower but works)
qemu-system-x86_64 -m 512M -drive file=test_vm.img,format=qcow2 -monitor unix:/tmp/qmp-sock,server,nowait
```

## Recommended Testing Workflow

1. **Start with trace replay** (no QEMU needed):
   ```bash
   ./carvctl --replay traces/normal_trace.log --config configs/policy.json
   ./carvctl --replay traces/anomalous_trace.log --config configs/policy.json
   ```

2. **Test with empty disk** (firmware events):
   ```bash
   ./setup_qemu.sh
   ./start_qemu.sh
   # In another terminal:
   ./carvctl --vm /tmp/qmp-sock --config configs/policy.json
   ```

3. **Test with live OS** (full monitoring):
   - Download Alpine Linux ISO (~50MB)
   - Boot from ISO or install to disk
   - Run CARV while performing operations in the VM

## Resources

- QEMU Documentation: https://www.qemu.org/docs/master/
- QMP Protocol: https://wiki.qemu.org/Documentation/QMP
- Alpine Linux: https://alpinelinux.org/downloads/
- Ubuntu Server: https://ubuntu.com/download/server
- Debian: https://www.debian.org/distrib/netinst

## Quick Commands Cheat Sheet

```bash
# Setup
./setup_qemu.sh

# Start QEMU (background)
./start_qemu.sh [disk_image]

# Start CARV monitoring
./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/live.log

# Stop QEMU
kill $(pgrep qemu-system)

# Or find PID and kill
ps aux | grep qemu
kill <PID>

# Clean up socket
rm -f /tmp/qmp-sock
```
