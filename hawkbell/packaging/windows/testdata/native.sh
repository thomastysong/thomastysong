#!/bin/sh
# Stand-in for icacls.exe and sc.exe in packaging/winscripts_test.go: a real
# native program for PowerShell (argument passing, $LASTEXITCODE), installed
# under both names. It logs its argument vector to $EMU_ROOT/calls.log and
# keeps the service state that testdata/emu.ps1 reads under $EMU_ROOT/svc.
# EMU_FAIL_NATIVE="tool:verb ..." makes those calls fail with exit code 5.
tool=${0##*/}
{
	printf '%s' "$tool"
	for a in "$@"; do printf ' [%s]' "$a"; done
	echo
} >>"$EMU_ROOT/calls.log"
case " $EMU_FAIL_NATIVE " in
*" $tool:$1 "*)
	echo 'Access is denied.' >&2
	exit 5
	;;
esac
case $tool in
icacls.exe)
	[ -e "$1" ] || {
		echo "$1: The system cannot find the file specified." >&2
		exit 2
	}
	echo "processed file: $1"
	;;
sc.exe)
	d=$EMU_ROOT/svc/$2
	[ -d "$d" ] || {
		echo '[SC] OpenService FAILED 1060: The specified service does not exist as an installed service.'
		exit 36
	}
	case $1 in
	delete)
		# A running service is only marked for deletion; its process runs on.
		[ "$(cat "$d/status")" = Running ] && echo "$2" >>"$EMU_ROOT/zombies"
		rm -rf "$d"
		;;
	config) shift 2 && echo "$*" >"$d/start" ;;
	failure) shift 2 && echo "$*" >"$d/failure" ;;
	*) exit 87 ;;
	esac
	echo "[SC] $1 SUCCESS"
	;;
*) exit 127 ;;
esac
exit 0
