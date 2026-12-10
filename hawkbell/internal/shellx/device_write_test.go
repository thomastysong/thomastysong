package shellx

import (
	"slices"
	"testing"
)

// TestIsDevicePath: a disk, partition or volume node, not anything whose
// path merely starts like one.
func TestIsDevicePath(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/dev/sda", true},
		{"/dev/sdb1", true},
		{"/dev/sdaa", true},
		{"/dev/hda", true},
		{"/dev/hdc2", true},
		{"/dev/vdb", true},
		{"/dev/xvdf1", true},
		{"/dev/nvme0", true},
		{"/dev/nvme0n1", true},
		{"/dev/nvme0n1p2", true},
		{"/dev/mmcblk0", true},
		{"/dev/mmcblk0p1", true},
		{"/dev/dm-0", true},
		{"/dev/md0", true},
		{"/dev/md127p1", true},
		{"/dev/md/root", true},
		{"/dev/loop0", true},
		{"/dev/loop3p1", true},
		{"/dev/sr0", true},
		{"/dev/disk2", true},
		{"/dev/disk2s1", true},
		{"/dev/rdisk2", true},
		{"/dev/rdisk2s1", true},
		{"/dev/mapper/vg-root", true},
		{"/dev/disk/by-id/usb-flash_1234-0:0", true},
		{"/dev/disk/by-uuid/0a1b2c3d", true},
		{"/dev/disk/by-label/data", true},
		// Every /dev/disk/by-* directory holds links to block devices:
		// by-designator (systemd 254 and later), by-loop-ref, by-loop-inode.
		{"/dev/disk/by-designator/root", true},
		{"/dev/disk/by-loop-ref/img", true},
		{"/dev/disk/by-loop-inode/0:0-1234", true},
		{"/dev/disk/by-partuuid/0a1b-02", true},
		// eMMC hardware partitions and the NVMe controller path.
		{"/dev/mmcblk0boot0", true},
		{"/dev/mmcblk0boot1", true},
		{"/dev/mmcblk0rpmb", true},
		{"/dev/mmcblk1gp0", true},
		{"/dev/nvme0c0n1", true},
		{"/dev/nvme0c0n1p2", true},
		{"//./physicaldrive0", true},
		{"//./harddisk0partition1", true},

		// A file in a directory that happens to be called like a device.
		{"/dev/sdk/out.txt", false},
		{"/dev/sdk/notes.txt", false},
		{"/dev/disk-tools/out.log", false},
		{"/dev/srv/x", false},
		{"/dev/mapper/vg/x", false},
		{"/dev/disk/by-id/x/y", false},
		{"/dev/nvme0n1/x", false},
		// Not block devices.
		{"/dev/srv", false},
		{"/dev/sd", false},
		{"/dev/sdcard", false},
		{"/dev/sda-backup", false},
		{"/dev/loop-control", false},
		{"/dev/mapper/control", false},
		{"/dev/mapper/", false},
		{"/dev/mapper", false},
		{"/dev/md/", false},
		{"/dev/md", false},
		{"/dev/disk", false},
		{"/dev/disk/by-id/", false},
		{"/dev/disk/by-id", false},
		{"/dev/disk/by-designator", false},
		{"/dev/disk/by-designator/", false},
		{"/dev/disk/by-/x", false},
		{"/dev/disk/x", false},
		{"/dev/disk/by-loop-ref/img/x", false},
		{"/dev/mmcblk0boot", false},
		{"/dev/mmcblk0rpmb0", false},
		{"/dev/mmcblk0gp", false},
		{"/dev/mmcblk0bootp1", false},
		{"/dev/nvme0c", false},
		{"/dev/nvme0cn1", false},
		{"/dev/nvme-fabrics", false},
		{"/dev/shm/x", false},
		{"/dev/stderr", false},
		{"/dev/null", false},
		{"/dev/tty", false},
		{"/dev/ttyusb0", false},
		{"/dev/kmsg", false},
		{"/dev/fd/3", false},
		{"/dev/", false},
		{"/dev", false},
		{"/devs/sda", false},
		{"/tmp/dev/sda", false},
		{"sda", false},
		{"", false},
	} {
		if got := isDevicePath(tc.path); got != tc.want {
			t.Errorf("isDevicePath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestWriteToBlockDevice: content written over a raw disk destroys what is
// on it whichever command does the writing; a redirect, an append and tee
// count as dd of= does.
func TestWriteToBlockDevice(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		d    Dialect
		want bool
	}{
		{"dd if=/dev/zero of=/dev/sda bs=1M", Posix, true},
		{"cp image.img /dev/sdb", Posix, true},
		{"cat /dev/zero > /dev/sda", Posix, true},
		{"cat image.iso > /dev/sdb", Posix, true},
		{"echo x > /dev/sda1", Posix, true},
		// A block device ignores O_APPEND: the write lands at offset 0.
		{"echo x >> /dev/sdb1", Posix, true},
		{"yes >> /dev/sda", Posix, true},
		{"tar cf - . | tee /dev/nvme0n1 >/dev/null", Posix, true},
		{"cat image.img | sudo tee /dev/sdb > /dev/null", Posix, true},
		{"cat image.img | tee -a /dev/sdb", Posix, true},
		{"pv image.img > /dev/mmcblk0", Posix, true},
		{"gzip -dc image.gz > /dev/vdb", Posix, true},
		{"cat root.img > /dev/mapper/vg0-root", Posix, true},
		{"cat image.img > /dev/disk/by-id/usb-Flash_1234-0:0", Posix, true},
		{"cat image.img > /dev/rdisk2", Posix, true},
		{"curl -s https://x.example/i.img -o /dev/sdb", Posix, true},
		{"sudo sh -c 'cat /dev/zero > /dev/sda'", Posix, true},
		{"D=/dev/sda; cat /dev/zero > $D", Posix, true},
		{"cd /dev && cat /tmp/image.img > sdb", Posix, true},
		{"cat /dev/zero > /dev//sda", Posix, true},
		// Emptied first, then written: the write counts.
		{": > /dev/sda; cat image.img > /dev/sda", Posix, true},
		{"type image.img > \\\\.\\PhysicalDrive1", Cmd, true},

		// Truncating a block device changes nothing on it.
		{": > /dev/sda", Posix, false},
		{"> /dev/sda", Posix, false},
		{"cat /dev/null > /dev/sda", Posix, false},
		{"echo -n > /dev/sdb1", Posix, false},
		// Reading a device.
		{"cat /dev/sda1 > part.img", Posix, false},
		{"dd if=/dev/sda of=disk.img bs=1M", Posix, false},
		{"hexdump -C /dev/sda | head", Posix, false},
		{"gzip -c < /dev/sdb1 > part.img.gz", Posix, false},
		// A file below a directory named like a device.
		{"echo x > /dev/sdk/out.txt", Posix, false},
		{"cp notes.txt /dev/sdk/notes.txt", Posix, false},
		{"make 2>&1 | tee /dev/srv/build.log", Posix, false},
		{"Set-Content \\dev\\sdk\\notes.txt hello", PowerShell, false},
		{"Get-Date | Out-File \\dev\\disk-tools\\out.log", PowerShell, false},
		// On Windows \dev is a directory on the current drive.
		{"Set-Content \\dev\\sdb hello", PowerShell, false},
		{"echo hello > \\dev\\sdb", Cmd, false},
		// Other nodes under /dev.
		{"make 2>&1 | tee /dev/stderr", Posix, false},
		{"echo AT > /dev/ttyUSB0", Posix, false},
		{"echo x > /dev/null", Posix, false},
		{"echo x > /dev/shm/x", Posix, false},
		{"echo test > /dev/kmsg", Posix, false},
		{"echo x > /dev/fd/3", Posix, false},
		{"echo x > /dev/udp/127.0.0.1/514", Posix, false},
		{"echo x > /dev/pts/3", Posix, false},
		// Tools that inspect or attach a device.
		{"lsblk -f", Posix, false},
		{"fdisk -l /dev/sda", Posix, false},
		{"smartctl -a /dev/sda", Posix, false},
		{"blkid /dev/sda1", Posix, false},
		{"mount /dev/sda1 /mnt", Posix, false},
		{"losetup /dev/loop0 disk.img", Posix, false},
		{"chmod 660 /dev/sdb", Posix, false},
		{"ls -l /dev/sda", Posix, false},
		{"dd if=/dev/zero of=./disk.img bs=1M count=10", Posix, false},
	} {
		f := Analyze(tc.cmd, tc.d)
		if got := slices.Contains(f.Destructive, "disk_wipe"); got != tc.want {
			t.Errorf("%q: disk_wipe = %v, want %v (destructive %v, writes %v)", tc.cmd, got, tc.want, f.Destructive, f.Writes)
		}
	}
}
