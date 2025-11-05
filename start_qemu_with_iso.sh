#!/bin/bash
# Start QEMU VM with Live CD/ISO for testing CARV

ISO_FILE="${1:-alpine.iso}"
QMP_SOCKET="/tmp/qmp-sock"

if [ ! -f "$ISO_FILE" ]; then
    echo "ERROR: ISO file '$ISO_FILE' not found!"
    echo ""
    echo "Download a lightweight ISO first:"
    echo "  wget https://dl-cdn.alpinelinux.org/alpine/v3.18/releases/x86_64/alpine-standard-3.18.4-x86_64.iso -O alpine.iso"
    echo ""
    echo "Or use Debian netinst:"
    echo "  wget https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-12.2.0-amd64-netinst.iso -O debian.iso"
    echo ""
    echo "Then run: ./start_qemu_with_iso.sh alpine.iso"
    exit 1
fi

# Remove old socket if exists
rm -f "$QMP_SOCKET"

echo "Starting QEMU VM with ISO..."
echo "  ISO: $ISO_FILE"
echo "  QMP Socket: $QMP_SOCKET"
echo ""
echo "The VM will boot from the ISO."
echo "Connect CARV with: ./carvctl --vm $QMP_SOCKET --config configs/policy.json"
echo ""

qemu-system-x86_64 \
    -m 512M \
    -smp 1 \
    -cdrom "$ISO_FILE" \
    -boot d \
    -qmp unix:"$QMP_SOCKET",server,nowait \
    -serial stdio &

QEMU_PID=$!
echo "QEMU started with PID: $QEMU_PID"
echo ""
echo "To stop: kill $QEMU_PID"
echo ""

# Wait for socket
sleep 2

if [ -S "$QMP_SOCKET" ]; then
    echo "✓ QMP socket is ready: $QMP_SOCKET"
    echo "✓ You can now start CARV monitoring"
else
    echo "✗ QMP socket not created. Check QEMU startup."
fi
