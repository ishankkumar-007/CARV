#!/bin/bash
# QEMU VM Setup Script for CARV Testing

echo "================================="
echo "QEMU Setup for CARV"
echo "================================="
echo ""

# Check if QEMU is installed
if ! command -v qemu-system-x86_64 &> /dev/null; then
    echo "QEMU is not installed."
    echo "Install it with: sudo apt-get install qemu-kvm qemu-system-x86"
    exit 1
fi

echo "QEMU is installed: $(qemu-system-x86_64 --version | head -n1)"
echo ""

# Create a minimal test VM image if it doesn't exist
if [ ! -f "test_vm.img" ]; then
    echo "Creating test VM disk image (1GB)..."
    qemu-img create -f qcow2 test_vm.img 1G
    echo "VM image created: test_vm.img"
    echo ""
    echo "NOTE: This is an empty disk. For testing CARV, you can:"
    echo "  1. Install a minimal Linux distribution"
    echo "  2. Use an existing VM image"
    echo "  3. Boot from a live CD/ISO"
    echo ""
fi

# Create trace events file
echo "Creating trace-events configuration..."
cat > trace-events << 'EOF'
# QEMU Trace Events for CARV
# KVM Events
kvm_run_exit
kvm_entry
kvm_exit_*

# I/O Events  
io_read
io_write

# Memory Events
memory_region_ops_read
memory_region_ops_write

# Device Events
virtio_*
pci_cfg_*
EOF

echo "trace-events file created"
echo ""

# Create sample QEMU launch script
echo "Creating QEMU launch script..."
cat > start_qemu.sh << 'EOF'
#!/bin/bash
# Start QEMU VM with QMP and tracing enabled

DISK_IMAGE="${1:-test_vm.img}"
QMP_SOCKET="/tmp/qmp-sock"

# Remove old socket if exists
rm -f "$QMP_SOCKET"

echo "Starting QEMU VM..."
echo "  Disk: $DISK_IMAGE"
echo "  QMP Socket: $QMP_SOCKET"
echo ""
echo "VM will start in the background."
echo "Connect CARV with: ./carvctl --vm $QMP_SOCKET --config configs/policy.json"
echo ""

qemu-system-x86_64 \
    -enable-kvm \
    -m 512M \
    -smp 1 \
    -drive file="$DISK_IMAGE",format=qcow2 \
    -monitor unix:"$QMP_SOCKET",server,nowait \
    -trace events=trace-events \
    -nographic \
    -serial stdio \
    &

QEMU_PID=$!
echo "QEMU started with PID: $QEMU_PID"
echo ""
echo "To stop: kill $QEMU_PID"
echo "To see if running: ps -p $QEMU_PID"
echo ""

# Wait a moment for socket to be created
sleep 2

if [ -S "$QMP_SOCKET" ]; then
    echo "✓ QMP socket is ready: $QMP_SOCKET"
else
    echo "✗ QMP socket not created. Check QEMU startup."
fi
EOF

chmod +x start_qemu.sh
echo "QEMU launch script created: start_qemu.sh"
echo ""

echo "================================="
echo "Setup Complete!"
echo "================================="
echo ""
echo "Files created:"
echo "  - trace-events       (QEMU trace configuration)"
echo "  - start_qemu.sh      (QEMU startup script)"
echo "  - test_vm.img        (VM disk image)"
echo ""
echo "Quick Start:"
echo "  1. Start QEMU:  ./start_qemu.sh [disk_image]"
echo "  2. In another terminal, start CARV:"
echo "     ./carvctl --vm /tmp/qmp-sock --config configs/policy.json --output logs/live.log"
echo ""
echo "Notes:"
echo "  - Use an existing VM image or install an OS to test_vm.img"
echo "  - For testing without OS, CARV can still monitor boot/firmware events"
echo "  - Press Ctrl+C in CARV terminal to stop monitoring"
echo ""
